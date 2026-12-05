//! Per-address observations: the ranking and its prune.

use super::*;

impl DecisionEngine {
    #[cfg(test)]
    pub(in crate::decision) fn score_ip(&self, domain: &str, ip: IpAddr) -> f64 {
        self.ip_scores
            .read()
            .entries()
            .get(domain)
            .and_then(|by_ip| by_ip.get(&ip))
            .map(|score| score.rank())
            .unwrap_or(UNSEEN_RANK)
    }
    #[cfg(test)]
    pub(crate) fn ip_failures(&self, domain: &str, ip: IpAddr) -> u32 {
        self.ip_scores
            .read()
            .entries()
            .get(domain)
            .and_then(|by_ip| by_ip.get(&ip))
            .map(IpScore::failures)
            .unwrap_or(0)
    }
    /// Score a cursor's candidate list under one read lock. A cold route can
    /// have several candidates; taking the score lock once per candidate adds
    /// avoidable synchronization to every new connection.
    pub(in crate::decision) fn score_candidates(
        &self,
        domain: &str,
        candidates: &[Candidate],
    ) -> Vec<f64> {
        let scores = self.ip_scores.read();
        let by_ip = scores.entries().get(domain);
        candidates
            .iter()
            .map(|candidate| {
                by_ip
                    .and_then(|by_ip| by_ip.get(&candidate.ip))
                    .map(IpScore::rank)
                    .unwrap_or(UNSEEN_RANK)
            })
            .collect()
    }
    /// Update the in-memory quality table and report whether the proven route
    /// degraded. Nothing here touches the cache: a sample is relearned in a few
    /// connections and must never reach the disk.
    pub(in crate::decision) fn record_ip(
        &self,
        domain: &str,
        ip: IpAddr,
        latency_ms: Option<u64>,
        outcome: IpOutcome,
    ) -> bool {
        let mut scores = self.ip_scores.write();
        let (is_new, degraded) = {
            // Most outcomes update a domain that is already known; avoid
            // allocating a fresh key until the entry is actually missing.
            let by_ip = match scores.entries_mut().get_mut(domain) {
                Some(by_ip) => by_ip,
                None => scores.entries_mut().entry(Arc::from(domain)).or_default(),
            };
            let is_new = !by_ip.contains_key(&ip);
            let entry = by_ip.entry(ip).or_default();
            let degraded;
            match outcome {
                IpOutcome::AddressFailed | IpOutcome::NameFailed => {
                    if outcome == IpOutcome::AddressFailed {
                        entry.address_failures = entry.address_failures.saturating_add(1);
                    } else {
                        entry.name_failures = entry.name_failures.saturating_add(1);
                    }
                    entry.ewma_ms = if entry.ewma_ms == 0.0 {
                        10_000.0
                    } else {
                        entry.ewma_ms * 0.7 + 10_000.0 * 0.3
                    };
                    degraded = false;
                }
                IpOutcome::Connected | IpOutcome::Reachable => {
                    entry.successes = entry.successes.saturating_add(1);
                    // Pay the failure history down with each success, or an
                    // address that ever failed would stay sunk for the whole
                    // session even after it recovered. A bare TCP success only
                    // proves the address; the name-level verdicts need a real
                    // connection through the domain.
                    entry.address_failures = entry.address_failures.saturating_sub(1);
                    if outcome == IpOutcome::Connected {
                        entry.name_failures = entry.name_failures.saturating_sub(1);
                    }
                    let sample = latency_ms.unwrap_or(500) as f64;
                    // A sample far worse than the established average means the proven route
                    // degraded (network flap, congestion). Signal the caller to re-race.
                    degraded = entry.successes > 2
                        && sample > 800.0
                        && entry.ewma_ms > 0.0
                        && sample > entry.ewma_ms * 2.5;
                    entry.ewma_ms = if entry.successes == 1 {
                        sample
                    } else {
                        entry.ewma_ms * 0.7 + sample * 0.3
                    };
                }
            }
            (is_new, degraded)
        };
        if is_new {
            scores.inserted();
        }
        // Bounded map: when full, drop the least valuable entries — the ones
        // with the worst measured quality — instead of wiping everything. A
        // flood of dead IPs must never erase knowledge of a proven route.
        if scores.count() > IP_SCORE_CAP {
            prune(&mut scores);
        }
        degraded
    }
}

/// Drop the worst-ranked observations until the table is back under
/// [`IP_SCORE_PRUNE_TO`]. Runs under the caller's write lock, so the count, the
/// ranking and the removals all describe the same table: no other success can
/// change an entry between being ranked and being dropped.
fn prune(scores: &mut IpScores) {
    let mut ranked: Vec<(f64, Arc<str>, IpAddr)> = scores
        .entries()
        .iter()
        .flat_map(|(domain, by_ip)| {
            by_ip
                .iter()
                .map(move |(ip, score)| (score.rank(), Arc::clone(domain), *ip))
        })
        .collect();
    let victims = ranked.len().saturating_sub(IP_SCORE_PRUNE_TO);
    if victims == 0 {
        return;
    }
    ranked.select_nth_unstable_by(victims - 1, |a, b| b.0.total_cmp(&a.0));
    let mut emptied: Vec<Arc<str>> = Vec::new();
    let mut removed = 0usize;
    for (_, domain, ip) in ranked.into_iter().take(victims) {
        let Some(by_ip) = scores.entries_mut().get_mut(&*domain) else {
            continue;
        };
        if by_ip.remove(&ip).is_some() {
            removed += 1;
        }
        if by_ip.is_empty() {
            emptied.push(domain);
        }
    }
    for domain in emptied {
        scores.entries_mut().remove(&*domain);
    }
    scores.removed(removed);
}
