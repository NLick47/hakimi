//! The read/retire surface of the verdict tables, kept next to their exits.

use super::*;
use crate::decision::types::CandidatePolicy;

impl DecisionEngine {
    /// True while an HTTP rejection (421 anywhere, 403/451 for GitHub) keeps
    /// this mode out of the candidate set for the domain.
    pub(in crate::decision) fn route_rejected(&self, domain: &str, mode: TlsMode) -> bool {
        self.observations.route_rejected(domain, mode)
    }
    /// True while `ip` is excluded for `domain` after an abuse/block response.
    pub(in crate::decision) fn ip_rejected(&self, domain: &str, ip: IpAddr) -> bool {
        self.observations.ip_rejected(domain, ip)
    }
    /// True while this fake-SNI name is not worth dialling for `domain`.
    ///
    /// Only a certificate mismatch lands here: the name is what the server
    /// answered with, not the address, so another IP of the same origin would
    /// answer the same way. A reset or a stalled handshake says nothing about
    /// the name and must keep its turn.
    ///
    /// `name` is compared as the dialer spells it (lowercase, `None` for "no
    /// SNI"); both the recorder and this lookup take the name straight from the
    /// ladder, so the two spellings cannot drift.
    pub(in crate::decision) fn sni_rejected(&self, domain: &str, name: Option<&str>) -> bool {
        self.observations.sni_rejected(domain, name)
    }
    /// Changes whenever any fake-SNI name is rejected or cleared.
    pub(in crate::decision) fn sni_generation(&self) -> u64 {
        self.observations.sni_generation()
    }
    /// The shared profile borrows Cloudflare's public name, so a non-Cloudflare
    /// origin can never cover it: one verdict retires it for this domain.
    pub(in crate::decision) fn ech_profile_disabled(
        &self,
        domain: &str,
        source: EchSource,
    ) -> bool {
        self.observations.ech_profile_disabled(domain, source)
    }
    pub(in crate::decision) fn ipv6_dead(&self) -> bool {
        self.observations.ipv6_dead()
    }
    pub(in crate::decision) fn candidate_policy(&self, domain: &str) -> CandidatePolicy {
        self.observations.candidate_policy(domain)
    }
    pub(in crate::decision) fn candidate_generation(&self) -> u64 {
        self.observations.candidate_generation()
    }
    pub(in crate::decision) fn note_v6_timeout(&self) {
        self.observations.note_v6_timeout();
    }
    pub(in crate::decision) fn disable_ech_profile(&self, domain: &str, source: EchSource) {
        self.observations.disable_ech_profile(domain, source);
    }
    /// Drop the cached ECH config that just proved unusable, so the next
    /// connection asks DoH again instead of replaying the same bytes. The
    /// shared profile is one cache entry for every Cloudflare-fronted host, so
    /// this heals them all at once.
    pub(in crate::decision) fn invalidate_ech(&self, domain: &str, source: EchSource) {
        let key = match source {
            EchSource::Own => domain,
            EchSource::Shared => crate::resolver::SHARED_ECH_DOMAIN,
        };
        self.cache.remove_ech(key);
    }
    /// Remember that `name` got a certificate that cannot cover `domain`.
    pub(in crate::decision) fn note_sni_rejection(&self, domain: &str, name: Option<String>) {
        self.observations
            .note_sni_rejection(domain, name.as_deref());
    }
    /// A name that just validated is no longer rejected.
    pub(in crate::decision) fn clear_sni_rejection(&self, domain: &str, name: Option<&str>) {
        self.observations.clear_sni_rejection(domain, name);
    }
    /// Configuration edits can change the route a rejection belonged to.
    pub fn clear_route_rejections(&self) {
        self.observations.clear_route_rejections();
    }
    /// Every observation derived from a route decision, dropped together.
    ///
    /// An edited route must not inherit verdicts learned for the old one: a name
    /// rejected under the previous configuration may be the right one now.
    pub fn forget_route_observations(&self) {
        self.forget_all_plans();
        self.observations.clear(ClearCause::Route);
    }
    /// Forget all observations tied to the previous local network. The
    /// remembered last-good entry is intentionally kept (the fresh race still
    /// tests it first), but route decisions, rejection timers, quality
    /// rankings and the route-change log stamps were learned on a path that
    /// may no longer exist.
    pub fn on_network_change(&self) {
        self.forget_all_plans();
        self.cache.clear_route_modes();
        self.observations.clear(ClearCause::Network);
        // The stamp is (ip, mode) from the old network. Keeping it would
        // suppress the first "resolved connection strategy" line after the
        // switch whenever the new race lands on the same tuple — exactly the
        // line that shows what the new network picked.
        self.logged_routes.write().clear();
        self.ip_scores.write().clear();
    }
}
