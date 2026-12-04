//! DoH expansion and the post-timeout escalation, kept off the success path.

use super::*;

/// Below `FOLLOWER_WAIT` (3 s) so concurrent requests still see the answer.
const ESCALATE_BUDGET: Duration = Duration::from_secs(2);
/// One post-timeout lookup per domain per window.
const ESCALATE_COOLDOWN: Duration = Duration::from_secs(60);
const ESCALATE_MAX_DOMAINS: usize = 256;


impl DecisionEngine {
    pub(in crate::decision) async fn expand_doh(
        &self,
        domain: &str,
        candidates: &mut Vec<Candidate>,
        limit: usize,
    ) -> DohExpansion {
        let started = std::time::Instant::now();
        let result = self.resolver.doh_ips(domain).await;
        self.absorb_doh_result(domain, candidates, limit, result, started, "doh expansion")
    }
    /// Last resort after every candidate failed with a TCP timeout: bypass the
    /// cache that produced those addresses and ask for a second source.
    pub(in crate::decision) async fn expand_doh_after_timeouts(
        &self,
        domain: &str,
        candidates: &mut Vec<Candidate>,
        limit: usize,
    ) -> DohExpansion {
        if !self.claim_escalation(domain) {
            tracing::debug!(
                domain,
                "skipped the post-timeout DoH lookup: this domain had one recently"
            );
            return DohExpansion::default();
        }
        let started = std::time::Instant::now();
        let result = match tokio::time::timeout(
            ESCALATE_BUDGET,
            self.resolver.doh_ips_uncached(domain),
        )
        .await
        {
            Ok(result) => result,
            Err(_) => Err(anyhow::anyhow!(
                "post-timeout DoH lookup exceeded {} ms",
                ESCALATE_BUDGET.as_millis()
            )),
        };
        self.absorb_doh_result(
            domain,
            candidates,
            limit,
            result,
            started,
            "post-timeout doh expansion",
        )
    }
    /// `false` when this domain already had a lookup within the cooldown.
    fn claim_escalation(&self, domain: &str) -> bool {
        let now = Instant::now();
        let mut table = self.escalate_after.lock();
        if table.get(domain).is_some_and(|until| *until > now) {
            return false;
        }
        if table.len() >= ESCALATE_MAX_DOMAINS {
            table.retain(|_, until| *until > now);
            if table.len() >= ESCALATE_MAX_DOMAINS {
                table.clear();
            }
        }
        table.insert(domain.to_string(), now + ESCALATE_COOLDOWN);
        true
    }
    fn absorb_doh_result(
        &self,
        domain: &str,
        candidates: &mut Vec<Candidate>,
        limit: usize,
        result: anyhow::Result<DohResolution>,
        started: std::time::Instant,
        label: &str,
    ) -> DohExpansion {
        match result {
            Ok(DohResolution {
                ips,
                source,
                endpoint,
                stale,
                ..
            }) => {
                let elapsed = started.elapsed().as_millis() as u64;
                let candidate_source = if stale {
                    IpSource::DohCache
                } else {
                    IpSource::Doh
                };
                let before = candidates.len();
                for ip in ips.iter().copied() {
                    if candidates.len() >= limit {
                        break;
                    }
                    // The list is bounded (the initial cap plus at most one
                    // DoH fallback wave), so a linear scan replaces the
                    // per-cursor hash set.
                    if !candidates.iter().any(|candidate| candidate.ip == ip)
                        && !self.ip_rejected(domain, ip)
                    {
                        candidates.push(Candidate {
                            ip,
                            source: candidate_source,
                        });
                    }
                }
                // DoH is the expensive fallback: its cost and yield decide
                // whether the catalog needs better coverage. The answer itself
                // is logged too: "DoH added nothing" and "DoH answered with
                // the address that is already black-holed" need different
                // fixes, and only the raw IPs tell them apart.
                //
                // A cached answer cannot be slow by itself: its elapsed time is
                // the wait on the resolver's single-flight lock while another
                // request ran the real query, so it never belongs on the
                // was-slow path.
                if elapsed > 1000 && !matches!(source, DohSource::Cache) {
                    tracing::warn!(
                        domain = %domain,
                        source = ?source,
                        endpoint = %endpoint,
                        stale,
                        answered_ips = %format_ips(&ips),
                        added = candidates.len() - before,
                        elapsed_ms = elapsed,
                        "{}",
                        format!("{label} was slow")
                    );
                } else {
                    tracing::info!(
                        domain = %domain,
                        source = ?source,
                        endpoint = %endpoint,
                        stale,
                        answered_ips = %format_ips(&ips),
                        added = candidates.len() - before,
                        elapsed_ms = elapsed,
                        "{}",
                        label
                    );
                }
                DohExpansion {
                    source: Some(source),
                    error: None,
                    stale,
                }
            }
            Err(error) => {
                tracing::warn!(
                    domain = %domain,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    error = %format!("{error:#}"),
                    "{}",
                    format!("{label} failed")
                );
                DohExpansion {
                    source: None,
                    error: Some(format!("{error:#}")),
                    stale: false,
                }
            }
        }
    }
}
