//! Per-domain IP quality scores.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

/// Rank of an address that has never been observed. Lower is better.
///
/// It deliberately sits below the all-failure floor (90_000): an untested
/// address is a better bet than one that has only ever timed out, while any
/// address that has succeeded at least once still leads. Using `f64::MAX`
/// here made every failed address outrank every untested one, so a black-holed
/// cached route kept its first-place slot.
pub(super) const UNSEEN_RANK: f64 = 50_000.0;

/// What one observation proved about an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IpOutcome {
    /// A real connection through the domain completed: the address answers and
    /// the name was accepted.
    Connected,
    /// A bare TCP probe answered: the address is reachable, the name is not
    /// proven either way.
    Reachable,
    /// The address itself did not answer.
    AddressFailed,
    /// The address answered but rejected the name (a block page, a failed
    /// handshake variant).
    NameFailed,
}

#[derive(Clone, Copy, Default)]
pub(super) struct IpScore {
    pub(super) ewma_ms: f64,
    pub(super) successes: u32,
    /// Failures that prove the address itself did not answer. A TCP probe can
    /// pay these down.
    pub(super) address_failures: u32,
    /// Failures where the address answered but the name was rejected (a block
    /// page, a failed handshake variant). Only a real connection through the
    /// domain can pay these down.
    pub(super) name_failures: u32,
}

impl IpScore {
    /// Total recorded failures, both kinds.
    pub(super) fn failures(&self) -> u32 {
        self.address_failures.saturating_add(self.name_failures)
    }

    /// Lower is better. Latency dominates; failures are penalised hard.
    pub(super) fn rank(&self) -> f64 {
        let failures = self.failures();
        if self.successes == 0 && failures == 0 {
            return UNSEEN_RANK;
        }
        // Widen before adding: both counters are u32 and `successes` grows
        // monotonically, so their sum can exceed u32::MAX in a long session.
        let total = self.successes as f64 + failures as f64;
        let fail_rate = failures as f64 / total;
        let base = if self.successes == 0 {
            10_000.0
        } else {
            self.ewma_ms.max(1.0)
        };
        base * (1.0 + fail_rate * 8.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saturated_counter_does_not_overflow_the_rank() {
        // `successes` grows monotonically over a long session. Adding it to
        // `failures` as u32 used to panic in debug and wrap to a bogus (tiny)
        // total in release, distorting the failure rate.
        let score = IpScore {
            ewma_ms: 100.0,
            successes: u32::MAX,
            address_failures: 1,
            name_failures: u32::MAX,
        };
        let rank = score.rank();
        assert!(
            rank.is_finite() && rank > 0.0,
            "a saturated counter must still produce a sane rank, got {rank}"
        );
    }

    #[test]
    fn unseen_addresses_rank_between_healthy_and_never_working() {
        let healthy = IpScore {
            ewma_ms: 100.0,
            successes: 1,
            address_failures: 0,
            name_failures: 0,
        }
        .rank();
        let failed = IpScore {
            ewma_ms: 10_000.0,
            successes: 0,
            address_failures: 0,
            name_failures: 1,
        }
        .rank();

        assert_eq!(IpScore::default().rank(), UNSEEN_RANK);
        assert!(healthy < UNSEEN_RANK, "a proven address must lead");
        assert!(
            UNSEEN_RANK < failed,
            "an untested address must rank ahead of a known-dead one"
        );
    }
}

/// How many (domain, ip) quality entries to keep in memory. The active set of a
/// heavy user stays well below this; growth past it evicts the worst-ranked.
/// A page loading assets from dozens of hosts already produces several hundred
/// entries, so a smaller cap made every connection sort the whole map.
pub(super) const IP_SCORE_CAP: usize = 1024;
/// Evict down to this many entries so the next few hundred observations do not
/// each pay for a full rank-and-sort pass.
pub(super) const IP_SCORE_PRUNE_TO: usize = IP_SCORE_CAP * 3 / 4;

/// The score table and its O(1) entry count under the same lock. Keeping the
/// count beside the map makes cap checks constant-time without letting a
/// concurrent prune underflow a detached atomic.
#[derive(Default)]
pub(super) struct IpScores {
    /// `Arc<str>` keys: the prune has to name the entries it drops, and a
    /// refcount bump keeps that off the allocator while the table is bounded.
    entries: HashMap<Arc<str>, HashMap<IpAddr, IpScore>>,
    count: usize,
}

impl IpScores {
    pub(super) fn count(&self) -> usize {
        self.count
    }

    pub(super) fn clear(&mut self) {
        self.entries.clear();
        self.count = 0;
    }

    pub(super) fn entries(&self) -> &HashMap<Arc<str>, HashMap<IpAddr, IpScore>> {
        &self.entries
    }

    pub(super) fn entries_mut(&mut self) -> &mut HashMap<Arc<str>, HashMap<IpAddr, IpScore>> {
        &mut self.entries
    }

    pub(super) fn inserted(&mut self) {
        self.count += 1;
    }

    pub(super) fn removed(&mut self, n: usize) {
        self.count = self.count.saturating_sub(n);
    }
}
