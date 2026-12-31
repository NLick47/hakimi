use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

use crate::config::{AppConfig, EchSource, GroupConfig, RouteAttempt, RoutePolicy, VerifyMode};
use crate::resolver::EchOutcome;
use crate::status::AttemptRecord;
use crate::strategy::{FailureReason, IpSource, TlsMode};
use crate::util::{network_id_arc, now};

use super::candidates::{CandidateList, NormalizeReport};
use super::engine::DecisionEngine;
use super::plan::{ConnectPlan, DecisionOutcome};
use super::retire::Retirement;
use super::score::IpOutcome;
use super::types::{Candidate, DohAnswers, DohExpansion};

/// The cheap discriminant of a configured route attempt. Copying this instead
/// of the whole `RouteAttempt` keeps the per-plan path free of the SNI host
/// list's deep copy.
#[derive(Clone, Copy)]
enum Attempt {
    Direct,
    Ech(EchSource),
    Sni,
}

impl Attempt {
    fn mode(self) -> TlsMode {
        match self {
            Self::Direct => TlsMode::Direct,
            Self::Ech(_) => TlsMode::Ech,
            Self::Sni => TlsMode::FakeSni,
        }
    }
}

/// How many fake-SNI names one discovery may dial per address.
///
/// The first three cover the filter classes; a longer sweep only adds handshakes
/// to the race window, and names that cannot work are dropped by the rejection
/// list anyway.
const MAX_SNI_CANDIDATES: usize = 3;

/// A variant that produced no plan leaves no attempt record, so it must say so here.
const MAX_SKIP_NOTES: usize = 8;

/// Result of matching a host against the configured groups.
pub enum Route {
    /// No interception: the caller should connect directly.
    Bypass(DecisionOutcome),
    /// The host belongs to a group but cannot be routed (invalid config, CA-independent error).
    Blocked(DecisionOutcome),
    /// The host belongs to an enabled group. Plans are produced lazily and without probing:
    /// the real upstream TLS handshake is the probe, so the hot path never pays for two
    /// handshakes per connection.
    Group(Box<RouteCursor>),
}

/// Lazy, probe-free route generator. The design's candidate order (cache/remote ->
/// DoH -> stale DoH) is unchanged, but in `auto` mode the TLS routes no longer run as
/// strict priority blocks: the generator walks rounds over the candidate list, pairing
/// one IP with every configured route (direct, ECH, fake SNI). The connection race then
/// compares routes instead of stopping at the first route that merely works — a slow
/// direct connection loses to a faster accelerated one, and `last_good` remembers which
/// route won. Only DoH and ECH resolution stay lazy.
///
/// The caller attempts each returned plan for real and reports the outcome with
/// [`RouteCursor::note_failure`] / [`RouteCursor::note_success`]. Because the real
/// connection performs the same TCP + TLS + certificate validation a probe would, this
/// removes the duplicate handshake from the proxy hot path without weakening validation.
pub struct RouteCursor {
    engine: Arc<DecisionEngine>,
    domain: String,
    port: u16,
    tls: bool,
    /// Index into the immutable `config` snapshot. Keeping only the index avoids
    /// cloning the group (including all of its domain strings) per connection.
    group_index: usize,
    /// Index of the matched `DomainRule` inside the group.
    rule_index: usize,
    config: Arc<AppConfig>,
    max: usize,
    candidates: CandidateList,
    /// Manual probe: dial exactly the forced address and never expand to DoH.
    forced_ip: bool,
    doh_loaded: bool,
    doh_escalated: bool,
    escalation: Option<tokio::sync::watch::Receiver<Option<DohAnswers>>>,
    doh: DohExpansion,
    skip_once: bool,
    /// Whether this cursor already consumed the one-shot catalog update hint.
    /// The hint is deliberately not consumed by `new`: follower and preconnect
    /// cursors are constructed but never race, and must not steal the marker
    /// from the connection that actually produces plans.
    skip_consumed: bool,
    remember: bool,
    remote_available: bool,
    /// Ordered attempts of the matched domain rule.
    route_attempts: Vec<RouteAttempt>,
    attempt_index: usize,
    current: Option<Candidate>,
    /// ECHConfigList cache per source (own / shared).
    ech_configs: [Option<Vec<u8>>; 2],
    /// Which record each slot's config came from; a borrowed profile answers
    /// an `ech:shared` attempt, but the ladder may have found an own record.
    ech_kinds: [Option<EchSource>; 2],
    ech_checked: [bool; 2],
    ech_errors: [Option<String>; 2],
    /// Fake SNI candidates for the current SNI attempt.
    sni_candidates: Vec<Option<String>>,
    sni_attempt: Option<usize>,
    /// The rejection-table generation `sni_candidates` was filtered against.
    sni_candidates_generation: u64,
    /// Whether this cursor already asked for the borrowed profile, so one
    /// discovery never pays a DoH lookup per address for it.
    ech_borrow_tried: [bool; 2],
    sni_index: usize,
    network: Arc<str>,
    attempts: Vec<AttemptRecord>,
    skips: Vec<String>,
    last_reason: Option<FailureReason>,
    last_detail: Option<String>,
    skipped: HashSet<u64>,
    finished: bool,
    /// True once the plan list ran out.
    ///
    /// The failure is deliberately *not* published at that moment: the racing
    /// callers still have attempts in flight, and their results are the only
    /// explanation of why the connection failed. Publishing early turned
    /// every real timeout into a misleading "no candidate address was
    /// available", because the aggregate reason was computed before the
    /// first attempt had reported back.
    exhausted: bool,
    /// True once a connection succeeded; a success suppresses the failure.
    succeeded: bool,
    failure: Option<DecisionOutcome>,
}

impl RouteCursor {
    #[allow(clippy::too_many_arguments)] // one immutable snapshot is passed by value instead of re-read per candidate
    pub(super) fn new(
        engine: Arc<DecisionEngine>,
        domain: String,
        port: u16,
        tls: bool,
        group_index: usize,
        rule_index: usize,
        config: Arc<AppConfig>,
        user: Option<Arc<[IpAddr]>>,
        only_ip: Option<IpAddr>,
        remember: bool,
    ) -> Self {
        let group = &config.groups[group_index];
        let max = config.advanced.max_candidates_per_domain;
        let (skip_hint, last_good) = engine
            .cache
            .route_hints(&domain, config.advanced.last_good_days);
        // Do not consume the one-shot marker here. `connect_group` builds
        // cursors for followers and preconnect-only workspaces too; consuming
        // on construction let one of them steal the hint before the elected
        // leader raced. The candidate order still uses the read-only hint.
        let skip_once = skip_hint;
        // One catalog snapshot for both the IPs and the "catalog loaded" flag.
        let (remote, remote_available) = engine.remote.remote_ips_with_catalog(&domain);

        let user_candidates: Vec<Candidate> = user
            .iter()
            .flat_map(|ips| ips.iter().copied())
            .map(|ip| Candidate {
                ip,
                source: IpSource::User,
            })
            .collect();
        let remote_candidates: Vec<Candidate> = remote
            .iter()
            .flat_map(|ips| ips.iter().copied())
            .map(|ip| Candidate {
                ip,
                source: IpSource::Remote,
            })
            .collect();
        let cache_candidate = last_good.as_ref().and_then(|entry| {
            // Every source revokes its own remembered addresses: a catalog
            // entry dies when the catalog stops serving the domain, a user
            // entry when the table no longer lists it. Both were already read
            // for the candidate list, so the snapshots are reused instead of
            // looking the domain up a second time.
            if !engine.route_still_serves_in(
                user.as_deref(),
                remote.as_deref(),
                remote_available,
                entry.ip,
                entry.source,
            ) {
                tracing::debug!(
                    domain = %domain,
                    ip = %entry.ip,
                    source = %entry.source,
                    "remembered route left its source; dialling the remaining candidates instead"
                );
                return None;
            }
            Some(Candidate {
                ip: entry.ip,
                source: IpSource::Cache,
            })
        });
        let mut raw = Vec::with_capacity(
            user_candidates.len()
                + remote_candidates.len()
                + if cache_candidate.is_some() { 1 } else { 0 },
        );
        if skip_once {
            raw.extend(user_candidates.iter().cloned());
            raw.extend(remote_candidates.iter().cloned());
            raw.extend(cache_candidate.iter().cloned());
        } else {
            raw.extend(cache_candidate.iter().cloned());
            raw.extend(user_candidates.iter().cloned());
            raw.extend(remote_candidates.iter().cloned());
        }

        let policy = engine.candidate_policy(&domain);
        let mut candidates = CandidateList::new(raw);
        log_normalize(&domain, candidates.normalize(&policy, usize::MAX));

        // Order by measured quality on this network: proven fast IPs lead, failures sink.
        // Unknown addresses keep the catalog order, so a fresh start is still deterministic.
        // Score the whole candidate list under one read lock. The previous
        // per-candidate lookups took the same lock up to `max` times for every
        // cold connection.
        let scores = engine.score_candidates(&domain, candidates.items());
        candidates.sort_by_score(&scores, |candidate, score| {
            // The one-shot nudge after a catalog update pushes the new
            // catalog addresses ahead of the proven cache. A domain the
            // user vouched for keeps that priority: the update's new
            // addresses must not jump the user's own, so the demotion only
            // applies where no user entry exists.
            if skip_once && candidate.source == IpSource::Remote && user.is_none() {
                0.0
            } else {
                score
            }
        });
        candidates.truncate(max);
        candidates.demote_v6(&policy);

        // The first wave is ranked; every remaining manual, last-good and
        // catalog address still gets one turn, in that order.
        let mut extra = Vec::new();
        for candidate in &user_candidates {
            if !candidates.contains(candidate.ip) {
                extra.push(candidate.clone());
            }
        }
        if let Some(candidate) = &cache_candidate {
            if !candidates.contains(candidate.ip) {
                extra.push(candidate.clone());
            }
        }
        for candidate in &remote_candidates {
            if !candidates.contains(candidate.ip) {
                extra.push(candidate.clone());
            }
        }
        if !extra.is_empty() {
            log_normalize(
                &domain,
                candidates.append_normalized(extra, &policy, usize::MAX),
            );
        }

        let mut skips: Vec<String> = Vec::new();
        let known = user
            .iter()
            .flat_map(|ips| ips.iter().copied())
            .map(|ip| (ip, "user"))
            .chain(
                remote
                    .iter()
                    .flat_map(|ips| ips.iter().copied())
                    .map(|ip| (ip, "remote")),
            );
        for (ip, label) in known {
            if policy.rejected.contains(&ip) {
                skips.push(format!(
                    "{ip} ({label}) not dialled: address rejection window is active"
                ));
            }
        }

        let route = group
            .domains
            .get(rule_index)
            .and_then(|rule| rule.route.as_ref())
            .unwrap_or(&group.default_route);
        let mut route_attempts = if tls {
            route.attempts.clone()
        } else {
            vec![RouteAttempt::Direct]
        };
        // Lead with the mode that last worked: the configured first attempt is
        // often the handshake this network resets. `Direct` never leads over a
        // configured accelerated mode: the race sees handshakes, so a throttled
        // direct route keeps winning while its transfers crawl.
        if let Some(mode) = last_good
            .as_ref()
            .and_then(|entry| entry.mode)
            .filter(|mode| *mode != TlsMode::Direct)
        {
            if let Some(index) = route_attempts
                .iter()
                .position(|attempt| attempt.mode() == mode)
            {
                let attempt = route_attempts.remove(index);
                route_attempts.insert(0, attempt);
                tracing::debug!(
                    domain = %domain,
                    learned_mode = %mode,
                    configured_first = %route
                        .attempts
                        .first()
                        .map(|attempt| attempt.mode().as_str())
                        .unwrap_or("-"),
                    "cold route leads with the learned mode"
                );
            }
        }
        let mut cursor = Self {
            engine,
            domain,
            port,
            tls,
            group_index,
            rule_index,
            config,
            max,
            candidates,
            forced_ip: false,
            doh_loaded: false,
            doh_escalated: false,
            escalation: None,
            doh: DohExpansion::default(),
            skip_once,
            skip_consumed: false,
            remote_available,
            route_attempts,
            attempt_index: 0,
            current: None,
            ech_configs: [None, None],
            ech_kinds: [None, None],
            ech_checked: [false, false],
            ech_errors: [None, None],
            sni_candidates: Vec::new(),
            sni_attempt: None,
            sni_candidates_generation: 0,
            ech_borrow_tried: [false; 2],
            sni_index: 0,
            network: network_id_arc(),
            remember: remember && only_ip.is_none(),
            attempts: Vec::new(),
            skips,
            last_reason: None,
            last_detail: None,
            skipped: HashSet::new(),
            finished: false,
            exhausted: false,
            succeeded: false,
            failure: None,
        };
        if let Some(ip) = only_ip {
            cursor.restrict_to_ip(ip);
        }
        cursor
    }

    fn group(&self) -> &GroupConfig {
        &self.config.groups[self.group_index]
    }

    /// Force the race onto one address, for a manual diagnostic probe.
    pub(super) fn restrict_to_ip(&mut self, ip: IpAddr) {
        self.candidates.replace_forced(Candidate {
            ip,
            source: IpSource::User,
        });
        self.forced_ip = true;
    }

    pub fn group_id(&self) -> &str {
        self.group().id.as_str()
    }

    pub fn domain(&self) -> &str {
        &self.domain
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// True when a catalog update asked this domain to try its new remote IPs before
    /// any cached route.
    pub fn skip_once(&self) -> bool {
        self.skip_once
    }

    /// Consume the catalog marker only when this cursor actually starts racing.
    /// Followers and preconnect cursors are dropped without calling `next_plan`,
    /// so they leave the marker for the elected leader.
    fn consume_skip_once(&mut self) {
        if self.skip_consumed {
            return;
        }
        self.skip_consumed = true;
        if self.skip_once {
            self.engine.cache.take_skip_once(&self.domain);
        }
    }

    /// Restrict this cursor to raw direct tunnels.
    ///
    /// A raw tunnel forwards bytes to the origin and lets the browser perform the TLS
    /// handshake itself, so only `Direct` plans are usable. Restricting the mode list
    /// avoids generating (and, for ECH, awaiting a DoH lookup for) plans the caller
    /// would immediately discard. That lookup used to sit between direct candidates,
    /// which could keep a later address from ever being tried when the first one failed
    /// quickly.
    ///
    /// Locked ECH/fake-SNI groups have no direct mode: a raw tunnel cannot
    /// carry them, so this returns a ready-to-publish failure outcome instead
    /// of silently leaving a cursor the raw race would discard plan by plan.
    /// Must be called before the first plan.
    pub fn restrict_to_direct(&mut self) -> Result<(), DecisionOutcome> {
        if !self
            .route_attempts
            .iter()
            .any(|attempt| attempt.mode() == TlsMode::Direct)
        {
            // No Direct route means the raw CONNECT path cannot serve this
            // site at all. Make that an explicit, attributable failure rather
            // than letting every ECH/SNI plan be skipped and reporting
            // "no candidate" or "ECH unavailable".
            self.last_reason = Some(FailureReason::UnsupportedWithoutProxy);
            self.last_detail = Some(format!(
                "the route for `{}` has no direct attempt; raw tunnels cannot use ECH or fake SNI",
                self.domain
            ));
            self.exhausted = true;
            self.finish_failure();
            return Err(self
                .failure
                .as_ref()
                .expect("finish_failure produced an outcome")
                .clone());
        }
        self.route_attempts
            .retain(|attempt| matches!(attempt, RouteAttempt::Direct));
        self.attempt_index = 0;
        self.sni_candidates.clear();
        self.sni_attempt = None;
        self.sni_index = 0;
        Ok(())
    }

    fn configured_route(&self) -> &RoutePolicy {
        let group = self.group();
        group
            .domains
            .get(self.rule_index)
            .and_then(|rule| rule.route.as_ref())
            .unwrap_or(&group.default_route)
    }

    /// Ordered modes of the matched route, used by status diagnostics.
    pub fn configured_modes(&self) -> Vec<TlsMode> {
        self.configured_route()
            .attempts
            .iter()
            .map(RouteAttempt::mode)
            .collect()
    }

    fn sni_candidates_for(&self, hosts: &[String]) -> Vec<Option<String>> {
        let configured = self.config.advanced.fake_sni_candidates.as_slice();
        let mut out: Vec<Option<String>> = Vec::new();
        let mut push = |candidate: Option<String>| {
            if !out.contains(&candidate) {
                out.push(candidate);
            }
        };
        // A learned name still leads: it is the one that passed certificate
        // validation on this network. It has to belong to the ladder, otherwise
        // a stale cache entry would outlive the route that produced it.
        if let Some(cached) = self
            .engine
            .cache
            .sni(&self.group().id, &self.domain, &self.network)
        {
            let allowed = if hosts.is_empty() {
                crate::config::global_sni_allowed(&self.domain, cached.sni.as_deref(), configured)
            } else {
                match cached.sni.as_deref() {
                    Some(sni) => hosts.iter().any(|host| {
                        crate::config::resolve_sni_candidate(host, &self.domain)
                            .is_some_and(|resolved| resolved.eq_ignore_ascii_case(sni))
                    }),
                    None => hosts.iter().any(|host| host.trim().is_empty()),
                }
            };
            if allowed {
                push(cached.sni);
            }
        }
        if hosts.is_empty() {
            // The ladder, not a longer list: no SNI, the domain's own root-dot
            // name, then the configured name. See `config::global_sni_ladder`.
            for candidate in crate::config::global_sni_ladder(&self.domain, configured) {
                push(candidate);
            }
        } else {
            for candidate in hosts {
                push(crate::config::resolve_sni_candidate(candidate, &self.domain));
            }
        }
        // A name that just answered with a foreign certificate will answer the
        // same way on every address of that origin, so it is out until the
        // rejection expires. Resets and stalls are not recorded: they may be
        // about the address, not the name.
        out.retain(|candidate| !self.engine.sni_rejected(&self.domain, candidate.as_deref()));
        // Beyond this the marginal chance does not pay for another handshake in
        // the race window, and a name that keeps failing is already out above.
        if out.len() > MAX_SNI_CANDIDATES {
            tracing::debug!(
                domain = %self.domain,
                configured = out.len(),
                limit = MAX_SNI_CANDIDATES,
                "fake-SNI sweep capped; the names beyond the limit are not dialled"
            );
            out.truncate(MAX_SNI_CANDIDATES);
        }
        out
    }

    /// Skip an already-attempted plan (for example one taken from the plan cache).
    pub fn skip_plan(&mut self, plan: &ConnectPlan) {
        self.skipped.insert(plan.identity());
    }

    /// Drop a failed plan so the next cold connection re-races instead of
    /// pinning the same address again.
    pub fn forget_plan(&self, plan: &ConnectPlan) {
        self.engine.forget_plan(&plan.domain, plan.port, plan.tls);
    }

    pub fn outcome(&mut self) -> Option<&DecisionOutcome> {
        // Finalize lazily: by the time the caller asks, every in-flight
        // attempt has reported back and the attempt trace is complete.
        if self.failure.is_none() && self.exhausted && !self.succeeded {
            self.finish_failure();
        }
        self.failure.as_ref()
    }

    /// Produce the next plan in round-robin order. Each round pairs one candidate IP
    /// with every configured attempt, so the connection race compares attempts instead
    /// of stopping at the first one that merely connects. `None` means every attempt
    /// and candidate was exhausted; a failure diagnostic has been recorded in that case.
    pub async fn next_plan(&mut self) -> Option<ConnectPlan> {
        if self.finished {
            return None;
        }
        self.consume_skip_once();
        loop {
            if self.finished {
                return None;
            }
            if self.route_attempts.is_empty() {
                self.exhausted = true;
                return None;
            }
            // Advance to the next candidate when the round is done (or not started).
            if self.current.is_none() || self.attempt_index >= self.route_attempts.len() {
                match self.next_candidate().await {
                    Some(candidate) => {
                        self.current = Some(candidate);
                        self.attempt_index = 0;
                        self.sni_index = 0;
                    }
                    None => {
                        // The plan list is exhausted, but the race may still have
                        // attempts in flight. The failure is published by
                        // `outcome()` once they reported back.
                        self.exhausted = true;
                        return None;
                    }
                }
            }
            let index = self.attempt_index;
            let attempt = match &self.route_attempts[index] {
                RouteAttempt::Direct => Attempt::Direct,
                RouteAttempt::Ech { ech } => Attempt::Ech(*ech),
                RouteAttempt::Sni { .. } => Attempt::Sni,
            };
            if self.engine.route_rejected(&self.domain, attempt.mode()) {
                let mode = attempt.mode();
                self.note_skip(format!(
                    "{} not dialled: route rejected by an HTTP error in the window",
                    mode.as_str()
                ));
                self.attempt_index += 1;
                continue;
            }
            let Some(candidate) = self.current.clone() else {
                self.finish_failure();
                return None;
            };

            match attempt {
                Attempt::Direct => {
                    self.attempt_index += 1;
                    let plan = self.build_plan(candidate, TlsMode::Direct, None, None, None);
                    if self.take_skipped_plan(&plan) {
                        continue;
                    }
                    return Some(plan);
                }
                Attempt::Ech(ech) => {
                    let slot = ech_slot(ech);
                    if !self.ech_checked[slot] {
                        // Only an `own` request can be skipped before the lookup:
                        // it never borrows, so the retired profile is the only
                        // answer it could get. `ech:shared` is answered by the
                        // domain's own record first, and that record has its own
                        // verdict, which is checked on the resolved `kind` below.
                        if ech == EchSource::Own
                            && self.engine.ech_profile_disabled(&self.domain, ech)
                        {
                            self.ech_errors[slot] = Some(format!(
                                "{ech:?} profile retired: its public name is not covered by this origin's certificate"
                            ));
                            self.ech_checked[slot] = true;
                        } else {
                            match self
                                .engine
                                .resolver
                                .doh_ech_config(&self.domain, ech == EchSource::Shared)
                                .await
                            {
                                Ok(EchOutcome {
                                    config,
                                    kind,
                                    source,
                                    stale,
                                    ..
                                }) => {
                                    self.ech_kinds[slot] = Some(kind);
                                    self.ech_configs[slot] = Some(config);
                                    if self.doh.source.is_none() {
                                        self.doh.source = Some(source);
                                    }
                                    self.doh.stale |= stale;
                                }
                                Err(error) => {
                                    self.ech_errors[slot] = Some(format!("{error:#}"));
                                }
                            }
                            // Mark the attempt only after the await: if the race that
                            // requested this plan is cancelled mid-query, the next plan
                            // request retries instead of permanently dropping ECH.
                            self.ech_checked[slot] = true;
                        }
                    }
                    self.attempt_index += 1;
                    // A missing config never dialled; keep the real reason.
                    let Some(mut config) = self.ech_configs[slot].clone() else {
                        self.note_skip(format!(
                            "ech:{} not dialled: no ECHConfig was resolved",
                            if ech == EchSource::Shared {
                                "shared"
                            } else {
                                "own"
                            }
                        ));
                        continue;
                    };
                    let mut kind = self.ech_kinds[slot].unwrap_or(ech);
                    // The declared source is only a request: the ladder may have
                    // answered with the other record, and that is the one whose
                    // verdict applies.
                    if self.engine.ech_profile_disabled(&self.domain, kind) {
                        // `shared` was answered by the domain's own record. When
                        // that is the retired one, the borrowed profile is still
                        // worth one dial — rewriting the resolved kind makes the
                        // borrow happen at most once per symbol.
                        let borrow = ech == EchSource::Shared
                            && kind == EchSource::Own
                            && !self.ech_borrow_tried[slot]
                            && !self
                                .engine
                                .ech_profile_disabled(&self.domain, EchSource::Shared);
                        let borrowed = if borrow {
                            let outcome = self.engine.resolver.borrowed_ech().await.ok();
                            // After the await: a cancelled race retries, and a
                            // failed borrow is not repeated for every address.
                            self.ech_borrow_tried[slot] = true;
                            outcome
                        } else {
                            None
                        };
                        match borrowed {
                            Some(outcome) => {
                                self.ech_kinds[slot] = Some(EchSource::Shared);
                                self.ech_configs[slot] = Some(outcome.config.clone());
                                if self.doh.source.is_none() {
                                    self.doh.source = Some(outcome.source);
                                }
                                self.doh.stale |= outcome.stale;
                                config = outcome.config;
                                kind = EchSource::Shared;
                            }
                            None => {
                                self.ech_errors[slot] = Some(format!(
                                    "{kind:?} profile retired: the resolved record is disabled for this domain"
                                ));
                                self.note_skip(format!(
                                    "ech:{} not dialled: the resolved profile is retired",
                                    if kind == EchSource::Shared {
                                        "shared"
                                    } else {
                                        "own"
                                    }
                                ));
                                continue;
                            }
                        }
                    }
                    let plan =
                        self.build_plan(candidate, TlsMode::Ech, None, Some(config), Some(kind));
                    if self.take_skipped_plan(&plan) {
                        continue;
                    }
                    return Some(plan);
                }
                Attempt::Sni => {
                    // The sweep restarts at index 0 for every address, which is
                    // also the only moment a newer rejection table may change the
                    // list: re-filtering mid-sweep would drop names this address
                    // has not dialled yet.
                    let generation = self.engine.sni_generation();
                    let restart = self.sni_index == 0;
                    if self.sni_attempt != Some(self.attempt_index)
                        || (restart && self.sni_candidates_generation != generation)
                    {
                        let hosts = match &self.route_attempts[index] {
                            RouteAttempt::Sni { sni } => sni.as_slice(),
                            _ => &[],
                        };
                        self.sni_candidates = self.sni_candidates_for(hosts);
                        self.sni_attempt = Some(self.attempt_index);
                        self.sni_candidates_generation = generation;
                    }
                    if self.sni_index >= self.sni_candidates.len() {
                        // The SNI list is exhausted for this candidate; the next
                        // candidate sweeps the same list again.
                        if self.sni_candidates.is_empty() {
                            self.note_skip(
                                "sni not dialled: every candidate name is in a rejection window"
                                    .to_string(),
                            );
                        }
                        self.attempt_index += 1;
                        continue;
                    }
                    let sni = self.sni_candidates[self.sni_index].clone();
                    self.sni_index += 1;
                    let plan = self.build_plan(candidate, TlsMode::FakeSni, sni, None, None);
                    if self.take_skipped_plan(&plan) {
                        continue;
                    }
                    return Some(plan);
                }
            }
        }
    }

    fn build_plan(
        &self,
        candidate: Candidate,
        mode: TlsMode,
        sni: Option<String>,
        ech: Option<Vec<u8>>,
        ech_source: Option<EchSource>,
    ) -> ConnectPlan {
        ConnectPlan {
            domain: self.domain.clone(),
            group_id: self.group().id.clone(),
            ip: candidate.ip,
            port: self.port,
            mode,
            sni,
            // Verification is one mode per site. Direct and ECH always verify
            // the real name; only masked attempts use the group's setting.
            verify: if mode == TlsMode::FakeSni {
                self.group().verify
            } else {
                VerifyMode::Real
            },
            ech_source,
            ech_config: ech,
            tls: self.tls,
            source: candidate.source,
            rule_index: Some(self.rule_index),
        }
    }

    fn take_skipped(&mut self, plan: &ConnectPlan) -> bool {
        // The common case has no skip set at all (only a failed cached plan
        // populates it); avoid hashing and formatting a plan identity for
        // every candidate in the race.
        if self.skipped.is_empty() {
            return false;
        }
        self.skipped.remove(&plan.identity())
    }

    fn take_skipped_plan(&mut self, plan: &ConnectPlan) -> bool {
        if !self.take_skipped(plan) {
            return false;
        }
        self.note_skip(format!(
            "{}@{} not dialled: already attempted through the cached route",
            plan.mode.as_str(),
            plan.ip
        ));
        true
    }

    fn note_skip(&mut self, detail: String) {
        tracing::debug!(domain = %self.domain, detail = %detail, "candidate not dialled");
        if self.skips.len() < MAX_SKIP_NOTES {
            self.skips.push(detail);
        }
    }

    /// The list is a cache of the verdicts it was filtered against. Checking
    /// the generation is one atomic load; only a change rebuilds the snapshot.
    /// Dropping is monotonic: this cursor never revives an address it already
    /// removed, so a TTL expiry waits for the next cursor.
    fn refresh_candidates(&mut self) {
        let generation = self.engine.candidate_generation();
        if self.candidates.generation() == Some(generation) {
            return;
        }
        let policy = self.engine.candidate_policy(&self.domain);
        let report = self.candidates.normalize(&policy, usize::MAX);
        log_normalize(&self.domain, report);
    }

    async fn next_candidate(&mut self) -> Option<Candidate> {
        loop {
            if !self.forced_ip {
                self.refresh_candidates();
            }
            if let Some(candidate) = self.candidates.take_next() {
                return Some(candidate);
            }
            // A manual probe dials the address the user entered, not the
            // resolver's answer for the same name. Expanding here made a
            // failing IPv6 entry report the first working DoH address as if
            // the entered one had passed.
            if self.forced_ip {
                return None;
            }
            let within_initial_cap = self.candidates.len() < self.max;
            if !self.doh_loaded {
                let limit = if within_initial_cap {
                    self.max
                } else {
                    self.candidates.len().saturating_add(self.max)
                };
                let engine = self.engine.clone();
                let answers = engine.expand_doh(&self.domain).await;
                self.merge_doh(answers, limit);
                // Set the flag only after the await: a cancelled race must not
                // permanently skip the DoH expansion for this route cursor.
                self.doh_loaded = true;
                if self.candidates.remaining() > 0 {
                    continue;
                }
            }
            // Every attempt failed with a TCP timeout: the answer set is
            // exhausted, not the name. Ask once more without the cache. The
            // lookup is domain-level and keeps running if this race cancels us;
            // only the wait is cancelled, so a retry reattaches to the same
            // ticket instead of consuming the one-shot claim.
            if !self.doh_escalated && self.only_tcp_timeouts() {
                if self.escalation.is_none() {
                    self.escalation = self.engine.start_post_timeout_doh(&self.domain);
                }
                let Some(mut receiver) = self.escalation.clone() else {
                    self.doh_escalated = true;
                    return None;
                };
                let answers = match receiver.wait_for(|value| value.is_some()).await {
                    Ok(value) => Option::clone(&value).unwrap_or_default(),
                    Err(_) => DohAnswers {
                        source: None,
                        error: Some("post-timeout DoH lookup ended without a result".into()),
                        stale: false,
                        candidates: Vec::new(),
                    },
                };
                self.escalation = None;
                self.doh_escalated = true;
                let limit = self.candidates.len().saturating_add(self.max);
                self.merge_doh(answers, limit);
                if self.candidates.remaining() > 0 {
                    continue;
                }
            }
            return None;
        }
    }

    fn merge_doh(&mut self, answers: DohAnswers, limit: usize) {
        let DohAnswers {
            source,
            error,
            stale,
            candidates,
        } = answers;
        let before: std::collections::HashSet<IpAddr> = self
            .candidates
            .items()
            .iter()
            .map(|candidate| candidate.ip)
            .collect();
        let policy = self.engine.candidate_policy(&self.domain);
        log_normalize(
            &self.domain,
            self.candidates
                .append_normalized(candidates, &policy, limit),
        );
        let added = self
            .candidates
            .items()
            .iter()
            .filter(|candidate| !before.contains(&candidate.ip))
            .count();
        let expansion = DohExpansion {
            source,
            error,
            stale,
            added,
        };
        tracing::debug!(
            domain = %self.domain,
            source = ?expansion.source,
            added = expansion.added,
            "doh answers merged"
        );
        merge_expansion(&mut self.doh, expansion);
    }

    fn only_tcp_timeouts(&self) -> bool {
        !self.attempts.is_empty()
            && self
                .attempts
                .iter()
                .all(|attempt| attempt.error == Some(FailureReason::TcpTimeout))
    }

    /// Record a failed real connection attempt. The caller then asks for the next plan.
    pub fn note_failure(
        &mut self,
        plan: &ConnectPlan,
        reason: FailureReason,
        detail: String,
        latency_ms: Option<u64>,
    ) {
        // Per candidate, so it stays at debug level: a race that fails
        // completely emits one line per candidate, and the trace is already
        // published twice at a higher level - by "failed candidate before
        // success" when another candidate wins, and by "all connection
        // strategies failed" when none does. This line is the raw record for
        // a deep dive, not the summary.
        tracing::debug!(
            domain = %plan.domain,
            ip = %plan.ip,
            mode = %plan.mode,
            source = %plan.source,
            sni = ?plan.sni,
            reason = %reason,
            latency_ms = latency_ms.unwrap_or_default(),
            detail = %detail,
            "upstream candidate failed"
        );
        // A masked failure cannot become the headline *over* a verdict from a
        // real name: it only proves reachability. It may still be the only
        // evidence there is, so it has to be able to set the first headline.
        // Equal ranks too: an origin certificate verdict and a plain TLS error
        // rank the same, but the former names the layer to fix.
        let masked = plan.mode == TlsMode::FakeSni;
        let outranks = match self.last_reason {
            None => true,
            Some(_) if masked => false,
            Some(known) => reason.priority() >= known.priority(),
        };
        if outranks {
            self.last_reason = Some(reason);
            self.last_detail = Some(detail.clone());
        }
        self.attempts.push(AttemptRecord {
            strategy: plan.mode,
            ip: plan.ip,
            source: plan.source,
            sni: plan.sni.clone(),
            error: Some(reason),
            detail: Some(detail),
            latency_ms,
        });
        if self.remember {
            match Retirement::of(plan.mode, reason) {
                Retirement::Nothing => {}
                Retirement::Address => {
                    self.engine
                        .record_ip(&plan.domain, plan.ip, None, IpOutcome::AddressFailed);
                }
                Retirement::Name => self
                    .engine
                    .note_sni_rejection(&plan.domain, plan.sni.clone()),
                Retirement::Profile => {
                    if let Some(source) = plan.ech_source {
                        // Only a server that rejects the offer proves the cached
                        // bytes are stale. A certificate mismatch says the origin
                        // cannot borrow, which is no evidence about the config.
                        if reason == FailureReason::EchConfigRejected {
                            self.engine.invalidate_ech(&plan.domain, source);
                        }
                        self.engine.disable_ech_profile(&plan.domain, source);
                    }
                }
            }
        }
        // No route at all fails at once; a black hole fails only after a timeout.
        if self.remember
            && plan.ip.is_ipv6()
            && matches!(
                reason,
                FailureReason::TcpTimeout | FailureReason::TcpNoRoute
            )
        {
            self.engine.note_v6_timeout();
        }
    }

    /// A TUN dial cannot see the TLS layer: a reset after ClientHello only proves
    /// the address answered. Sink that address without retiring it, and drop the
    /// cached plan so the next connection re-plans instead of pinning it again.
    pub fn note_name_failure(&mut self, plan: &ConnectPlan, detail: String) {
        if !self.remember {
            return;
        }
        self.forget_plan(plan);
        self.attempts.push(AttemptRecord {
            strategy: plan.mode,
            ip: plan.ip,
            source: plan.source,
            sni: plan.sni.clone(),
            error: Some(FailureReason::TlsReset),
            detail: Some(detail.clone()),
            latency_ms: None,
        });
        if self.last_reason.is_none() {
            self.last_reason = Some(FailureReason::TlsReset);
            self.last_detail = Some(detail);
        }
        self.engine
            .record_ip(&plan.domain, plan.ip, None, IpOutcome::NameFailed);
    }

    /// Record a successful real connection (TLS + certificate validation already passed).
    ///
    /// The plan is taken by value: the caller usually owns the only copy, and
    /// the plan cache and the outcome can share it instead of deep-copying
    /// the domain, group and SNI strings.
    pub fn note_success(&mut self, plan: Arc<ConnectPlan>, latency_ms: u64) -> DecisionOutcome {
        self.succeed(plan, latency_ms, true)
    }

    /// Record a successful raw-CONNECT dial: TCP answered, the browser performs
    /// the TLS handshake on the tunnel, so only the address is proven.
    pub fn note_tunnel_success(
        &mut self,
        plan: Arc<ConnectPlan>,
        latency_ms: u64,
    ) -> DecisionOutcome {
        self.succeed(plan, latency_ms, false)
    }

    fn succeed(
        &mut self,
        plan: Arc<ConnectPlan>,
        latency_ms: u64,
        tls_proven: bool,
    ) -> DecisionOutcome {
        let diagnostics = self.engine.record_success(
            &plan,
            latency_ms,
            std::mem::take(&mut self.attempts),
            &self.doh,
            &self.config,
            self.remember,
            tls_proven,
        );
        if self.remember
            && tls_proven
            && plan.mode == TlsMode::FakeSni
            && plan.verify == crate::config::VerifyMode::Real
        {
            self.engine
                .clear_sni_rejection(&plan.domain, plan.sni.as_deref());
            // Only a verified name is a proven route; an unverified handshake
            // would lead the next `real` connection into a known failure.
            self.engine.cache.put_sni(crate::cache::CachedSni {
                group: self.group().id.clone(),
                domain: self.domain.clone(),
                network_id: self.network.to_string(),
                sni: plan.sni.clone(),
                saved_at: now(),
            });
        }
        self.finished = true;
        self.succeeded = true;
        DecisionOutcome {
            plan: Some(plan),
            diagnostics,
        }
    }

    /// Consume this cursor and produce its final failure diagnostics.
    ///
    /// Races call this only after every in-flight dial has been accounted for,
    /// so the attempt trace is complete. Taking `self` by value makes it
    /// impossible to ask twice or to keep using a cursor after it finalized.
    pub fn into_failure_outcome(mut self) -> Arc<crate::status::DomainDiagnostics> {
        if self.failure.is_none() {
            self.finish_failure();
        }
        self.failure
            .expect("finish_failure produced an outcome")
            .diagnostics
            .clone()
    }

    fn finish_failure(&mut self) {
        if self.failure.is_some() {
            return;
        }
        self.finished = true;
        let reason = if let Some(reason) = self.last_reason {
            reason
        } else if self.configured_route().contains_mode(TlsMode::Ech)
            && self.ech_configs.iter().all(Option::is_none)
        {
            FailureReason::EchUnavailable
        } else if self.doh.error.is_some() {
            FailureReason::DohFailed
        } else if !self.remote_available {
            FailureReason::RemoteCatalogUnavailable
        } else {
            FailureReason::NoCandidate
        };
        let mut detail = Vec::new();
        if let Some(error) = &self.doh.error {
            detail.push(format!("DoH: {error}"));
        } else if self.doh_loaded || self.doh_escalated {
            detail.push(format!(
                "DoH added {} new candidate address(es) after the catalog candidates were exhausted",
                self.doh.added
            ));
        }
        for error in self.ech_errors.iter().flatten() {
            detail.push(format!("ECH: {error}"));
        }
        if let Some(error) = &self.last_detail {
            detail.push(error.clone());
        }
        if !self.remote_available {
            detail.push("remote IP catalog is not loaded".into());
        }
        if self.skip_once {
            detail.push("last-good cache was skipped once after a catalog update".into());
        }
        if !self.skips.is_empty() {
            detail.push(format!("not dialled: {}", self.skips.join(", ")));
        }
        // An empty route policy and an empty candidate list both end the
        // cursor, but they are different problems. Without this note the
        // aggregate reason reads like "no address was known" even though the
        // route itself was never tried.
        if self.route_attempts.is_empty() {
            detail.push(format!(
                "the route policy for `{}` has no connection attempts (configured modes: {:?})",
                self.domain,
                self.configured_modes()
            ));
        }
        if self.candidates.is_empty() {
            detail.push(format!(
                "no candidate address was available for `{}` (catalog loaded: {}, DoH source: {:?})",
                self.domain,
                self.remote_available,
                self.doh.source
            ));
        }
        // The cursor state is what turns "no route worked" into "why did no
        // route work": how far the candidate list was walked, how many modes
        // were configured and how many of them were actually tried.
        detail.push(format!(
            "cursor state: candidates={} of {}, route_attempts={}, attempt_index={}",
            self.candidates.cursor(),
            self.candidates.len(),
            self.route_attempts.len(),
            self.attempt_index
        ));
        let attempts = std::mem::take(&mut self.attempts);
        let diagnostics = self.engine.failure_diagnostics(
            self.group(),
            &self.domain,
            self.rule_index,
            &self.config,
            reason,
            attempts,
            &self.doh,
            if detail.is_empty() {
                None
            } else {
                Some(detail.join("; "))
            },
            self.candidates.items(),
            self.remember,
        );
        self.failure = Some(DecisionOutcome {
            plan: None,
            diagnostics,
        });
    }
}

fn ech_slot(source: EchSource) -> usize {
    match source {
        EchSource::Own => 0,
        EchSource::Shared => 1,
    }
}

fn log_normalize(domain: &str, report: NormalizeReport) {
    if report.dropped() == 0 && report.v6_late == 0 {
        return;
    }
    tracing::debug!(
        domain = %domain,
        duplicates = report.duplicates,
        rejected = report.rejected,
        v6_late = report.v6_late,
        truncated = report.truncated,
        "candidate list normalized"
    );
}

fn merge_expansion(target: &mut DohExpansion, expansion: DohExpansion) {
    target.added = target.added.saturating_add(expansion.added);
    if target.source.is_none() {
        target.source = expansion.source;
    }
    if target.error.is_none() {
        target.error = expansion.error;
    }
    target.stale |= expansion.stale;
}
