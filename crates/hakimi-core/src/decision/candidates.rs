//! The candidate list and its cursor, kept together so a filter cannot leave
//! the cursor pointing at the wrong address.

use std::net::IpAddr;

use super::types::{Candidate, CandidatePolicy};

#[derive(Debug, Default, Clone, Copy)]
pub(super) struct NormalizeReport {
    pub(super) duplicates: usize,
    pub(super) rejected: usize,
    pub(super) v6_late: usize,
    pub(super) truncated: usize,
}

impl NormalizeReport {
    pub(super) fn dropped(&self) -> usize {
        self.duplicates + self.rejected + self.truncated
    }
}

#[derive(Debug, Default)]
pub(super) struct CandidateList {
    items: Vec<Candidate>,
    cursor: usize,
    /// Verdict generation the filter last ran against. `None` means the list
    /// has not been normalized (a forced diagnostic address).
    normalized_with: Option<u64>,
}

impl CandidateList {
    pub(super) fn new(items: Vec<Candidate>) -> Self {
        Self {
            items,
            cursor: 0,
            normalized_with: None,
        }
    }

    /// A diagnostic probe dials exactly the entered address, bypassing every
    /// verdict. The explicit method keeps that exception visible.
    pub(super) fn replace_forced(&mut self, candidate: Candidate) {
        self.items = vec![candidate];
        self.cursor = 0;
        self.normalized_with = None;
    }

    pub(super) fn append_normalized(
        &mut self,
        items: impl IntoIterator<Item = Candidate>,
        policy: &CandidatePolicy,
        limit: usize,
    ) -> NormalizeReport {
        self.items.extend(items);
        self.normalize(policy, limit)
    }

    pub(super) fn normalize(&mut self, policy: &CandidatePolicy, limit: usize) -> NormalizeReport {
        let mut report = NormalizeReport::default();
        let mut seen = std::collections::HashSet::with_capacity(self.items.len());
        Self::retain_with_cursor(&mut self.items, &mut self.cursor, |candidate| {
            if !seen.insert(candidate.ip) {
                report.duplicates += 1;
                return false;
            }
            if policy.rejected.contains(&candidate.ip) {
                report.rejected += 1;
                return false;
            }
            true
        });
        report.v6_late = self.demote_v6(policy);
        report.truncated = self.items.len().saturating_sub(limit);
        self.items.truncate(limit);
        self.cursor = self.cursor.min(self.items.len());
        self.normalized_with = Some(policy.generation);
        report
    }

    pub(super) fn demote_v6(&mut self, policy: &CandidatePolicy) -> usize {
        if !policy.ipv6_dead {
            return 0;
        }
        let tail = &mut self.items[self.cursor..];
        if !tail.iter().any(|candidate| candidate.ip.is_ipv6()) {
            return 0;
        }
        tail.sort_by_key(|candidate| !candidate.ip.is_ipv4());
        tail.iter()
            .filter(|candidate| candidate.ip.is_ipv6())
            .count()
    }

    /// Rank the first wave. Only valid before the first plan; the caller owns
    /// the scores and the one-shot source nudge.
    pub(super) fn sort_by_score(
        &mut self,
        scores: &[f64],
        adjust: impl Fn(&Candidate, f64) -> f64,
    ) {
        debug_assert_eq!(scores.len(), self.items.len());
        let mut ranked: Vec<(f64, Candidate)> = self
            .items
            .drain(..)
            .zip(scores.iter().copied())
            .map(|(candidate, score)| (adjust(&candidate, score), candidate))
            .collect();
        ranked.sort_by(|a, b| a.0.partial_cmp(&b.0).unwrap_or(std::cmp::Ordering::Equal));
        self.items = ranked.into_iter().map(|(_, candidate)| candidate).collect();
        self.cursor = 0;
    }

    pub(super) fn truncate(&mut self, limit: usize) {
        self.items.truncate(limit);
        self.cursor = self.cursor.min(self.items.len());
    }

    pub(super) fn take_next(&mut self) -> Option<Candidate> {
        let candidate = self.items.get(self.cursor)?.clone();
        self.cursor += 1;
        Some(candidate)
    }

    pub(super) fn len(&self) -> usize {
        self.items.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    pub(super) fn remaining(&self) -> usize {
        self.items.len().saturating_sub(self.cursor)
    }

    pub(super) fn cursor(&self) -> usize {
        self.cursor
    }

    pub(super) fn generation(&self) -> Option<u64> {
        self.normalized_with
    }

    pub(super) fn contains(&self, ip: IpAddr) -> bool {
        self.items.iter().any(|candidate| candidate.ip == ip)
    }

    pub(super) fn items(&self) -> &[Candidate] {
        &self.items
    }

    /// `retain` shifts the list under the cursor, so recompute how many
    /// survivors sit before it or the appended answers are skipped.
    fn retain_with_cursor(
        items: &mut Vec<Candidate>,
        cursor: &mut usize,
        mut keep: impl FnMut(&Candidate) -> bool,
    ) {
        let mut kept_before = 0;
        let mut index = 0;
        items.retain(|candidate| {
            let keep = keep(candidate);
            if keep && index < *cursor {
                kept_before += 1;
            }
            index += 1;
            keep
        });
        *cursor = kept_before;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::IpSource;

    fn candidate(ip: &str, source: IpSource) -> Candidate {
        Candidate {
            ip: ip.parse().unwrap(),
            source,
        }
    }

    fn policy(ipv6_dead: bool, rejected: &[&str]) -> CandidatePolicy {
        CandidatePolicy {
            ipv6_dead,
            rejected: rejected.iter().map(|ip| ip.parse().unwrap()).collect(),
            generation: 1,
        }
    }

    #[test]
    fn a_rejected_v4_does_not_drop_the_v6_fallback() {
        let mut list = CandidateList::new(vec![
            candidate("20.205.243.166", IpSource::User),
            candidate("2606:4700::1", IpSource::User),
        ]);
        let report = list.normalize(&policy(true, &["20.205.243.166"]), usize::MAX);
        assert_eq!(report.rejected, 1);
        assert_eq!(list.len(), 1);
        assert!(list.take_next().unwrap().ip.is_ipv6());
    }

    #[test]
    fn a_dead_stack_moves_v6_behind_the_v4() {
        let mut list = CandidateList::new(vec![
            candidate("2606:4700::1", IpSource::Remote),
            candidate("20.205.243.166", IpSource::Remote),
        ]);
        let report = list.normalize(&policy(true, &[]), usize::MAX);
        assert_eq!(report.v6_late, 1);
        assert_eq!(list.len(), 2, "the address must survive the verdict");
        assert!(list.take_next().unwrap().ip.is_ipv4());
        assert!(list.take_next().unwrap().ip.is_ipv6());

        let mut v6_only = CandidateList::new(vec![candidate("2606:4700::1", IpSource::Remote)]);
        v6_only.normalize(&policy(true, &[]), usize::MAX);
        assert_eq!(v6_only.len(), 1);
    }

    #[test]
    fn demoting_v6_leaves_the_consumed_prefix_alone() {
        let mut list = CandidateList::new(vec![
            candidate("20.205.243.166", IpSource::Remote),
            candidate("2606:4700::1", IpSource::Remote),
            candidate("8.8.8.8", IpSource::Remote),
        ]);
        list.take_next();
        list.normalize(&policy(true, &[]), usize::MAX);
        assert_eq!(list.cursor(), 1);
        assert_eq!(list.take_next().unwrap().ip.to_string(), "8.8.8.8");
        assert!(list.take_next().unwrap().ip.is_ipv6());
    }

    #[test]
    fn filtering_keeps_the_cursor_on_the_next_survivor() {
        let mut list = CandidateList::new(vec![
            candidate("1.1.1.1", IpSource::Remote),
            candidate("8.8.8.8", IpSource::Remote),
            candidate("9.9.9.9", IpSource::Remote),
        ]);
        assert_eq!(list.take_next().unwrap().ip.to_string(), "1.1.1.1");
        list.normalize(&policy(false, &["8.8.8.8"]), usize::MAX);
        assert_eq!(list.cursor(), 1);
        assert_eq!(list.take_next().unwrap().ip.to_string(), "9.9.9.9");
    }

    #[test]
    fn dedupe_keeps_the_first_source() {
        let mut list = CandidateList::new(vec![
            candidate("1.1.1.1", IpSource::User),
            candidate("1.1.1.1", IpSource::Remote),
        ]);
        let report = list.normalize(&policy(false, &[]), usize::MAX);
        assert_eq!(report.duplicates, 1);
        assert_eq!(list.len(), 1);
        assert_eq!(
            list.take_next().unwrap().source,
            IpSource::User,
            "the source that entered first owns the address"
        );
    }

    #[test]
    fn truncation_clamps_a_cursor_past_the_end() {
        let mut list = CandidateList::new(vec![
            candidate("1.1.1.1", IpSource::Remote),
            candidate("8.8.8.8", IpSource::Remote),
        ]);
        list.take_next();
        list.take_next();
        list.truncate(0);
        assert!(list.is_empty());
        assert_eq!(list.cursor(), 0);
        assert!(list.take_next().is_none());
    }

    #[test]
    fn sorting_starts_the_walk_from_the_top() {
        let mut list = CandidateList::new(vec![
            candidate("1.1.1.1", IpSource::Remote),
            candidate("8.8.8.8", IpSource::Remote),
        ]);
        list.take_next();
        list.sort_by_score(&[50_000.0, 10.0], |_, score| score);
        assert_eq!(list.cursor(), 0);
        assert_eq!(list.take_next().unwrap().ip.to_string(), "8.8.8.8");
    }
}
