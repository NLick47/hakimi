//! Everything a decision can be denied by, and the two events that reset it.
//!
//! The fields are private to the module on purpose: a verdict's lifetime is only
//! meaningful together with the `clear` arm that ends it, so they are kept in one
//! place rather than spread across the engine.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::config::EchSource;
use crate::strategy::TlsMode;

use super::types::CandidatePolicy;

/// How long an HTTP-rejected route stays out of the candidate set. The same
/// mode flips between working and rejected within seconds on this network, so
/// this is a burst brake, not a verdict; ranking carries the long memory.
const ROUTE_REJECTION_TTL: Duration = Duration::from_secs(10);
/// How long a block-page IP stays out of a domain's candidate set.
const IP_REJECTION_TTL: Duration = Duration::from_secs(300);
/// How long a fake-SNI name stays out after the origin answered for another name.
pub(crate) const SNI_REJECTION_TTL: Duration = Duration::from_secs(30);
/// How long an ECH profile stays out after its public name proved unusable.
/// Seconds, not hours: the window only has to deduplicate one page load's
/// burst of connections, and a wrong verdict must not hide a working route.
const ECH_PROFILE_TTL: Duration = Duration::from_secs(5);
/// How long a host without a working IPv6 path keeps its v6 candidates out.
const V6_DEAD_TTL: Duration = Duration::from_secs(600);
/// Entry cap for every table here, matching the other observation tables.
const CAP: usize = 1024;
/// Cap on the inner entries of one domain's rejection table. The outer
/// `CAP` alone would let a single hot domain grow without bound.
const INNER_CAP: usize = 256;
/// How long one domain's post-timeout DoH bypass lookup stays claimed.
pub(crate) const ESCALATE_COOLDOWN: Duration = Duration::from_secs(60);
/// Cap on domains holding an escalation claim.
const ESCALATE_MAX_DOMAINS: usize = 256;

/// What changed. Every field in [`Observations`] must name its arm here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClearCause {
    /// The route a verdict was learned for no longer exists.
    Route,
    /// The local network changed; verdicts describe the old path.
    Network,
}

#[derive(Default)]
pub(crate) struct Observations {
    pub(super) route_rejections: RwLock<HashMap<String, Instant>>,
    pub(super) ip_rejections: RwLock<HashMap<String, HashMap<IpAddr, Instant>>>,
    pub(super) sni_rejections: RwLock<HashMap<String, HashMap<Option<String>, Instant>>>,
    /// Bumped by every write to `sni_rejections`, so a cached candidate list
    /// knows when its filtering is out of date without re-reading the table.
    sni_generation: AtomicU64,
    /// Bumped when IP rejections or the local v6 verdict change, for the same
    /// reason: a cursor's filtered candidate list is a cache of these verdicts.
    candidate_generation: AtomicU64,
    pub(super) ech_profile_off: RwLock<HashMap<String, HashMap<EchSource, Instant>>>,
    escalate_after: RwLock<HashMap<String, Instant>>,
    /// The local IPv6 path verdict. Count and deadline live under one lock so
    /// a success and a timeout cannot overwrite each other out of order.
    v6: RwLock<V6Verdict>,
}

#[derive(Default)]
struct V6Verdict {
    timeouts: usize,
    dead_until: Option<Instant>,
}

/// Keep only entries inside `ttl`, using one captured `now` for the whole table.
fn retain_recent<V>(table: &mut HashMap<V, Instant>, ttl: Duration, now: Instant) {
    table.retain(|_, at| now.duration_since(*at) < ttl);
}

/// Expire, then evict the oldest entries until there is room.
fn make_room<K: Eq + std::hash::Hash + Clone>(
    by_key: &mut HashMap<K, Instant>,
    ttl: Duration,
    cap: usize,
    now: Instant,
) {
    retain_recent(by_key, ttl, now);
    while by_key.len() >= cap {
        let oldest = by_key
            .iter()
            .min_by_key(|(_, at)| **at)
            .map(|(key, _)| key.clone());
        let Some(key) = oldest else { break };
        by_key.remove(&key);
    }
}

impl Observations {
    // ---- routes ----------------------------------------------------------

    pub(super) fn route_rejected(&self, domain: &str, mode: TlsMode) -> bool {
        // The overwhelmingly common case is an empty rejection map. Check it
        // under a shared lock before formatting a key or taking the exclusive
        // lock that `note_route_rejection` needs. This runs for every route
        // attempt of every cold connection.
        if self.route_rejections.read().is_empty() {
            return false;
        }
        let key = format!("{domain}|{}", mode.as_str());
        let expired = {
            let rejections = self.route_rejections.read();
            match rejections.get(&key) {
                Some(at) if at.elapsed() < ROUTE_REJECTION_TTL => return true,
                Some(_) => true,
                None => false,
            }
        };
        if !expired {
            return false;
        }
        let mut rejections = self.route_rejections.write();
        match rejections.get(&key) {
            Some(at) if at.elapsed() < ROUTE_REJECTION_TTL => true,
            Some(_) => {
                rejections.remove(&key);
                false
            }
            None => false,
        }
    }

    pub(super) fn note_route_rejection(&self, domain: &str, mode: TlsMode) {
        let mut rejections = self.route_rejections.write();
        if rejections.len() > CAP {
            rejections.retain(|_, at| at.elapsed() < ROUTE_REJECTION_TTL);
        }
        rejections.insert(format!("{domain}|{}", mode.as_str()), Instant::now());
    }

    pub(super) fn clear_route_rejections(&self) {
        self.route_rejections.write().clear();
    }

    // ---- addresses -------------------------------------------------------

    pub(super) fn ip_rejected(&self, domain: &str, ip: IpAddr) -> bool {
        self.ip_rejections
            .read()
            .get(domain)
            .and_then(|by_ip| by_ip.get(&ip))
            .is_some_and(|at| at.elapsed() < IP_REJECTION_TTL)
    }

    pub(super) fn note_ip_rejection(&self, domain: &str, ip: IpAddr) {
        let mut rejected = self.ip_rejections.write();
        let now = Instant::now();
        if rejected.len() > CAP {
            for by_ip in rejected.values_mut() {
                retain_recent(by_ip, IP_REJECTION_TTL, now);
            }
            rejected.retain(|_, by_ip| !by_ip.is_empty());
        }
        let by_ip = rejected.entry(domain.to_string()).or_default();
        make_room(by_ip, IP_REJECTION_TTL, INNER_CAP, now);
        by_ip.insert(ip, now);
        self.candidate_generation.fetch_add(1, Ordering::Relaxed);
    }

    // ---- fake-SNI names --------------------------------------------------

    pub(super) fn sni_rejected(&self, domain: &str, name: Option<&str>) -> bool {
        let rejected = self.sni_rejections.read();
        let Some(by_name) = rejected.get(domain) else {
            return false;
        };
        by_name
            .iter()
            .any(|(known, at)| known.as_deref() == name && at.elapsed() < SNI_REJECTION_TTL)
    }

    pub(super) fn note_sni_rejection(&self, domain: &str, name: Option<&str>) {
        let mut rejected = self.sni_rejections.write();
        let now = Instant::now();
        if rejected.len() > CAP {
            for by_name in rejected.values_mut() {
                retain_recent(by_name, SNI_REJECTION_TTL, now);
            }
            rejected.retain(|_, by_name| !by_name.is_empty());
        }
        let by_name = rejected.entry(domain.to_string()).or_default();
        make_room(by_name, SNI_REJECTION_TTL, INNER_CAP, now);
        by_name.insert(name.map(ToOwned::to_owned), now);
        self.sni_generation.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn sni_generation(&self) -> u64 {
        self.sni_generation.load(Ordering::Relaxed)
    }

    pub(super) fn clear_sni_rejection(&self, domain: &str, name: Option<&str>) {
        if self.sni_rejections.read().is_empty() {
            return;
        }
        let mut rejected = self.sni_rejections.write();
        if let Some(by_name) = rejected.get_mut(domain) {
            by_name.retain(|known, _| known.as_deref() != name);
            if by_name.is_empty() {
                rejected.remove(domain);
            }
        }
        self.sni_generation.fetch_add(1, Ordering::Relaxed);
    }

    // ---- ECH profiles ----------------------------------------------------

    pub(super) fn ech_profile_disabled(&self, domain: &str, source: EchSource) -> bool {
        let off = self.ech_profile_off.read();
        off.get(domain)
            .and_then(|by_source| by_source.get(&source))
            .is_some_and(|at| at.elapsed() < ECH_PROFILE_TTL)
    }

    /// The shared profile borrows Cloudflare's public name, so a non-Cloudflare
    /// origin can never cover it: one verdict retires it for this domain.
    pub(super) fn disable_ech_profile(&self, domain: &str, source: EchSource) {
        let mut off = self.ech_profile_off.write();
        let now = Instant::now();
        if off.len() > CAP {
            for by_source in off.values_mut() {
                retain_recent(by_source, ECH_PROFILE_TTL, now);
            }
            off.retain(|_, by_source| !by_source.is_empty());
        }
        off.entry(domain.to_string())
            .or_default()
            .insert(source, now);
    }

    // ---- post-timeout DoH escalation -------------------------------------

    /// Claim one post-timeout lookup for `domain`. `false` means it was claimed
    /// recently and the caller must skip. The claim describes the local path,
    /// so a network change retires it with the other path verdicts.
    pub(super) fn claim_escalation(&self, domain: &str) -> bool {
        let now = Instant::now();
        let mut table = self.escalate_after.write();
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

    // ---- local IPv6 path -------------------------------------------------

    pub(super) fn ipv6_dead(&self) -> bool {
        self.v6
            .read()
            .dead_until
            .is_some_and(|until| Instant::now() < until)
    }

    pub(super) fn note_v6_timeout(&self) {
        let now = Instant::now();
        let mut v6 = self.v6.write();
        let was_dead = v6.dead_until.is_some_and(|until| now < until);
        // An expired verdict starts a fresh observation period.
        if v6.dead_until.is_some_and(|at| now >= at) {
            v6.dead_until = None;
            v6.timeouts = 0;
        }
        v6.timeouts += 1;
        if v6.timeouts >= 2 {
            tracing::info!("ipv6 dials keep failing; ranking v6 candidates last for a while");
            v6.dead_until = Some(now + V6_DEAD_TTL);
        }
        if was_dead != v6.dead_until.is_some_and(|until| now < until) {
            self.candidate_generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn note_v6_alive(&self) {
        let mut v6 = self.v6.write();
        let was_dead = v6.dead_until.is_some_and(|until| Instant::now() < until);
        v6.timeouts = 0;
        v6.dead_until = None;
        if was_dead {
            self.candidate_generation.fetch_add(1, Ordering::Relaxed);
        }
    }

    // ---- candidate list policy -------------------------------------------

    pub(super) fn candidate_generation(&self) -> u64 {
        self.candidate_generation.load(Ordering::Relaxed)
    }

    /// One consistent view of the verdicts a candidate list filters against.
    /// Holding both read locks keeps each table stable while it is read;
    /// writers bump only after mutating, so a snapshot never pairs a new
    /// generation with an old table.
    pub(super) fn candidate_policy(&self, domain: &str) -> CandidatePolicy {
        let ip_rejections = self.ip_rejections.read();
        let v6 = self.v6.read();
        let now = Instant::now();
        let rejected: HashSet<IpAddr> = ip_rejections
            .get(domain)
            .map(|by_ip| {
                by_ip
                    .iter()
                    .filter(|(_, at)| now.duration_since(**at) < IP_REJECTION_TTL)
                    .map(|(ip, _)| *ip)
                    .collect()
            })
            .unwrap_or_default();
        CandidatePolicy {
            ipv6_dead: v6.dead_until.is_some_and(|until| now < until),
            rejected,
            generation: self.candidate_generation.load(Ordering::Relaxed),
        }
    }

    /// Retire everything learned about the configuration or the path that just ended.
    pub(super) fn clear(&self, cause: ClearCause) {
        self.clear_route_rejections();
        self.sni_rejections.write().clear();
        self.sni_generation.fetch_add(1, Ordering::Relaxed);
        self.ech_profile_off.write().clear();
        match cause {
            ClearCause::Route => {}
            ClearCause::Network => {
                // Address and IPv6 verdicts are answers about a specific path,
                // so a route edit must leave them alone and a network move must not.
                self.ip_rejections.write().clear();
                self.escalate_after.write().clear();
                *self.v6.write() = V6Verdict::default();
                self.candidate_generation.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn domain() -> &'static str {
        "example.test"
    }

    #[test]
    fn a_route_change_keeps_address_verdicts() {
        let obs = Observations::default();
        obs.note_route_rejection(domain(), TlsMode::Direct);
        obs.note_sni_rejection(domain(), Some("fake.test"));
        obs.disable_ech_profile(domain(), EchSource::Shared);
        obs.note_ip_rejection(domain(), "1.1.1.1".parse().unwrap());
        obs.note_v6_timeout();
        obs.note_v6_timeout();

        obs.clear(ClearCause::Route);

        assert!(!obs.route_rejected(domain(), TlsMode::Direct));
        assert!(!obs.sni_rejected(domain(), Some("fake.test")));
        assert!(!obs.ech_profile_disabled(domain(), EchSource::Shared));
        assert!(obs.ip_rejected(domain(), "1.1.1.1".parse().unwrap()));
        assert!(obs.ipv6_dead());
    }

    #[test]
    fn a_network_change_clears_the_path_verdicts_too() {
        let obs = Observations::default();
        obs.note_ip_rejection(domain(), "1.1.1.1".parse().unwrap());
        obs.note_v6_timeout();
        obs.note_v6_timeout();
        assert!(obs.claim_escalation(domain()));

        obs.clear(ClearCause::Network);

        assert!(!obs.ip_rejected(domain(), "1.1.1.1".parse().unwrap()));
        assert!(!obs.ipv6_dead());
        assert!(
            obs.claim_escalation(domain()),
            "a new network must be able to escalate DoH again"
        );
    }

    /// A verdict that expired on its own must start from zero: a single v6
    /// timeout after recovery is not two, and must not re-arm the full window.
    #[test]
    fn an_expired_v6_verdict_needs_two_fresh_timeouts() {
        let obs = Observations::default();
        obs.note_v6_timeout();
        obs.note_v6_timeout();
        assert!(obs.ipv6_dead());

        // Move the stamp into the past so the window is over but the count is
        // still the one from the old window.
        obs.v6.write().dead_until = Some(Instant::now() - Duration::from_secs(1));
        assert!(!obs.ipv6_dead());

        obs.note_v6_timeout();
        assert!(
            !obs.ipv6_dead(),
            "the first timeout after recovery must only start a new count"
        );
        obs.note_v6_timeout();
        assert!(obs.ipv6_dead());
    }

    #[test]
    fn a_single_domains_ip_rejections_stay_bounded() {
        let obs = Observations::default();
        for index in 0..(INNER_CAP * 2) {
            obs.note_ip_rejection(
                domain(),
                IpAddr::from([10, 0, (index >> 8) as u8, index as u8]),
            );
        }
        assert!(
            obs.ip_rejections.read().get(domain()).unwrap().len() <= INNER_CAP,
            "one domain must not grow an unbounded rejection table"
        );
    }

    #[test]
    fn candidate_policy_snapshots_rejections_and_v6() {
        let obs = Observations::default();
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        let before = obs.candidate_generation();

        obs.note_ip_rejection(domain(), ip);
        let policy = obs.candidate_policy(domain());
        assert!(policy.rejected.contains(&ip));
        assert!(policy.generation > before);
        assert!(!policy.ipv6_dead);

        obs.note_v6_timeout();
        assert!(!obs.candidate_policy(domain()).ipv6_dead);
        obs.note_v6_timeout();
        let policy = obs.candidate_policy(domain());
        assert!(policy.ipv6_dead);
        let before = policy.generation;

        obs.note_v6_alive();
        let policy = obs.candidate_policy(domain());
        assert!(!policy.ipv6_dead);
        assert!(policy.generation > before);

        obs.clear(ClearCause::Network);
        let policy = obs.candidate_policy(domain());
        assert!(!policy.rejected.contains(&ip));
        assert!(!policy.ipv6_dead);
        assert!(policy.generation > before);
    }

    /// Destructuring without `..` is the checklist: a new field fails to compile
    /// here until its lifetime is decided in `clear`.
    #[test]
    fn every_verdict_is_named_where_it_is_cleared() {
        let Observations {
            route_rejections: _,
            ip_rejections: _,
            sni_rejections: _,
            sni_generation: _,
            candidate_generation: _,
            ech_profile_off: _,
            escalate_after: _,
            v6: _,
        } = Observations::default();
    }
}
