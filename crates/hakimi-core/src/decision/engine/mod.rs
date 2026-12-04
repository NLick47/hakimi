use std::borrow::Cow;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::StatusCode;

use crate::cache::{CacheManager, LastGoodEntry};
use crate::catalog::RemoteIpProvider;
use crate::config::{
    AppConfig, ConfigManager, EchSource, GroupConfig, RoutePolicy, RoutingSnapshot,
};
use crate::domain::normalize_hostname;
use crate::resolver::{DohResolution, IpResolver};
use crate::status::{AttemptRecord, DomainDiagnostics, State, StatusStore};
use crate::strategy::{CacheStatus, DohSource, FailureReason, IpSource, TlsMode};
use crate::util::now;

use super::cursor::{Route, RouteCursor};
use super::plan::{ConnectPlan, DecisionOutcome, Prober};
use super::score::{IpOutcome, IpScore, IP_SCORE_CAP, IP_SCORE_PRUNE_TO, UNSEEN_RANK};
use super::types::{Candidate, DohExpansion, EARLY_DOH_AFTER};
use super::state::{ClearCause, Observations};
use super::verdict::AddressVerdicts;

mod format;
mod plan_cache;
mod scores;
mod doh;
mod observe;
mod record;

#[cfg(test)]
pub(super) use self::plan_cache::{PLAN_CACHE_MAX, PLAN_CACHE_PRUNE_TO};

use self::format::{
    format_attempt, format_attempts, format_candidates, format_ips, format_modes, format_optional,
};

pub struct DecisionEngine {
    pub config: Arc<ConfigManager>,
    pub cache: Arc<CacheManager>,
    pub remote: Arc<dyn RemoteIpProvider>,
    pub resolver: Arc<dyn IpResolver>,
    pub prober: Arc<dyn Prober>,
    pub status: Arc<StatusStore>,
    /// Last successful route per authority. New pooled connections start here, so a
    /// connection failure is the only event that triggers re-resolution.
    /// Read on every new connection, written on every success. Keyed by
    /// domain first so a lookup needs no formatted key.
    pub(super) observations: Observations,
    pub(super) plan_cache:
        parking_lot::RwLock<HashMap<String, HashMap<(u16, bool), (Instant, Arc<ConnectPlan>)>>>,
    /// Per (domain, IP) observations. Candidates are ordered by score, so a host picks the
    /// address that has actually been fast on this network instead of a static list.
    pub(super) ip_scores: parking_lot::RwLock<HashMap<String, HashMap<IpAddr, IpScore>>>,
    /// Number of entries in `ip_scores`, maintained under its write lock. Avoids a
    /// full-map sum on every connection outcome.
    ip_score_count: AtomicUsize,
    /// Number of entries in `plan_cache`, maintained under its write lock. The
    /// cache is read on every cold connection and written on every success, so
    /// a full-map sum there would put an O(cache size) scan under an exclusive
    /// lock on the success path.
    plan_cache_count: AtomicUsize,
    /// Routes that produced an HTTP rejection. A 421 rejects the route of
    /// every group; 403/451 do so only for groups that opt in (GitHub). Keyed
    /// by `domain|mode`; entries expire after [`ROUTE_REJECTION_TTL`].
    /// Individual IPs that returned an abuse/block page for a domain. Unlike
    /// `route_rejections`, only the address is dropped; other IPs on the same
    /// route mode may still work.
    /// Fake-SNI names that answered with a certificate which cannot cover the
    /// domain. This is the one failure that is a property of the *name*: the
    /// same CDN edge serves the same foreign certificate on every address, so
    /// redialling the name on the next cold connection only burns a handshake.
    /// Keyed by domain (the cert has to cover that name), then by the name
    /// (`None` is "no SNI"); entries expire after [`SNI_REJECTION_TTL`].
    /// The route that was last logged for a domain.
    ///
    /// The resolution line is by far the most frequent line in the log: a
    /// route that is reused for every connection of a domain says nothing
    /// new, while a route *change* is exactly what an operator wants to see.
    /// The map is bounded; when it overflows the stale entries are dropped,
    /// which costs one extra line per domain and nothing else.
    logged_routes: parking_lot::RwLock<HashMap<String, (IpAddr, TlsMode, Instant)>>,
    /// True while the initial warmup is probing. Failures are published as
    /// Checking instead of Failed so the first probe's retry does not flash
    /// red; the runtime settles the remaining ones after warmup.
    warming: AtomicBool,
    /// Per-domain post-timeout lookup cooldown; memory only, like `ip_scores`.
    pub(super) escalate_after: parking_lot::Mutex<HashMap<String, Instant>>,
}



/// Scope guard for the warmup window opened by [`DecisionEngine::begin_warmup`].
///
/// Dropping the guard while it is still armed finishes the window, so a
/// warm-up future cancelled mid-flight (it runs inside a shutdown `select!`)
/// cannot leave the engine warming forever — every later probe would then
/// stay provisional.
pub struct WarmupGuard<'a> {
    engine: &'a DecisionEngine,
    armed: bool,
}

impl WarmupGuard<'_> {
    /// Hand the finish to a later task (the warm-up summary). The guard then
    /// stays silent when it drops.
    pub fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WarmupGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.engine.finish_warmup();
        }
    }
}

impl DecisionEngine {
    pub fn new(
        config: Arc<ConfigManager>,
        cache: Arc<CacheManager>,
        remote: Arc<dyn RemoteIpProvider>,
        resolver: Arc<dyn IpResolver>,
        prober: Arc<dyn Prober>,
        status: Arc<StatusStore>,
    ) -> Arc<Self> {
        // Quality scores are learned per process: they describe the path this
        // run actually measured, so nothing is carried over from a restart.
        Arc::new(Self {
            config,
            cache,
            remote,
            resolver,
            prober,
            status,
            plan_cache: parking_lot::RwLock::new(HashMap::new()),
            ip_scores: parking_lot::RwLock::new(HashMap::new()),
            ip_score_count: AtomicUsize::new(0),
            plan_cache_count: AtomicUsize::new(0),
            observations: Observations::default(),
            logged_routes: parking_lot::RwLock::new(HashMap::new()),
            escalate_after: parking_lot::Mutex::new(HashMap::new()),
            warming: AtomicBool::new(false),
        })
    }


    /// Mark the start of the initial warmup. Probe failures stay in Checking
    /// until [`Self::finish_warmup`] so a first attempt that is immediately
    /// retried does not publish Failed and then Normal.
    ///
    /// The returned guard finishes the window on drop unless it is
    /// [`WarmupGuard::disarm`]ed: the warm-up future runs inside a
    /// shutdown `select!`, and a cancellation between here and the summary
    /// task would otherwise leave the engine warming forever — every later
    /// probe would then stay provisional.
    pub fn begin_warmup(&self) -> WarmupGuard<'_> {
        self.warming.store(true, Ordering::SeqCst);
        WarmupGuard {
            engine: self,
            armed: true,
        }
    }

    /// End the warmup window. The runtime also settles any probe that is still
    /// Checking with a recorded failure into Failed.
    pub fn finish_warmup(&self) {
        self.warming.store(false, Ordering::SeqCst);
    }

    pub async fn decide_https(self: &Arc<Self>, domain: &str) -> DecisionOutcome {
        self.decide(domain, 443, true).await
    }

    /// A diagnostic must leave no trace: persisting its winner would pin real
    /// traffic to whichever address an operator happened to test.
    pub async fn decide_https_diagnostic(self: &Arc<Self>, domain: &str) -> DecisionOutcome {
        self.decide_with_ip(domain, 443, true, None, false).await
    }

    /// Probe one forced address through the domain's real route rules.
    pub async fn decide_https_for_ip(
        self: &Arc<Self>,
        domain: &str,
        ip: IpAddr,
    ) -> DecisionOutcome {
        self.decide_with_ip(domain, 443, true, Some(ip), false).await
    }

    /// Decide how to reach `domain` by actually probing candidates. This is used by
    /// diagnostics and background checks; the proxy hot path uses [`Self::route`] and lets
    /// the real upstream connection perform validation instead.
    ///
    /// `tls` is false for plaintext HTTP, which can only use direct TCP (ECH and fake SNI
    /// are TLS-only).
    pub async fn decide(self: &Arc<Self>, domain: &str, port: u16, tls: bool) -> DecisionOutcome {
        self.decide_with_ip(domain, port, tls, None, true).await
    }

    async fn decide_with_ip(
        self: &Arc<Self>,
        domain: &str,
        port: u16,
        tls: bool,
        only_ip: Option<IpAddr>,
        remember: bool,
    ) -> DecisionOutcome {
        let timeout = Duration::from_millis(self.config.snapshot().advanced.ip_timeout_ms);
        // A diagnostic probe is an observation, not routing: it must keep
        // working while acceleration is paused. The paused check belongs to
        // `route` (the proxy hot path), not to the probe path.
        match self.route_inner(domain, port, tls, true, only_ip, remember) {
            Route::Bypass(outcome) | Route::Blocked(outcome) => outcome,
            Route::Group(mut cursor) => {
                // The same verdict the race uses.
                let mut verdicts = AddressVerdicts::default();
                let mut skipped = 0usize;
                loop {
                    let Some(plan) = cursor.next_plan().await else {
                        if skipped > 0 {
                            tracing::debug!(
                                domain = %domain,
                                skipped,
                                "skipped the remaining variants of an address that failed at the TCP level"
                            );
                        }
                        return cursor
                            .outcome()
                            .cloned()
                            .unwrap_or_else(|| self.internal_failure(domain));
                    };
                    if verdicts.is_retired(plan.ip) {
                        skipped += 1;
                        continue;
                    }
                    verdicts.begin(plan.ip);
                    let attempt_started = std::time::Instant::now();
                    let result = if plan.tls {
                        self.prober
                            .probe_tls(
                                plan.ip,
                                plan.port,
                                &plan.domain,
                                plan.mode,
                                plan.sni.as_deref(),
                                plan.ech_config.as_deref(),
                                plan.verify,
                                timeout,
                            )
                            .await
                            .map(|probe| probe.latency_ms)
                    } else {
                        self.prober.probe_tcp(plan.ip, plan.port, timeout).await
                    };
                    match result {
                        Ok(latency_ms) => return cursor.note_success(Arc::new(plan), latency_ms),
                        Err(error) => {
                            let reason = error.reason_for(&plan.domain, plan.mode);
                            verdicts.failed(plan.ip, reason);
                            cursor.note_failure(
                                &plan,
                                reason,
                                error.detail(),
                                Some(attempt_started.elapsed().as_millis() as u64),
                            );
                        }
                    }
                }
            }
        }
    }

    /// Match a host to its group and return a lazy, probe-free plan generator.
    ///
    /// The caller is expected to attempt each plan for real. A successful TLS handshake
    /// validates the certificate exactly like [`Self::decide`], but costs only one
    /// handshake instead of a probe plus the actual connection.
    pub fn route(self: &Arc<Self>, domain: &str, port: u16, tls: bool) -> Route {
        self.route_inner(domain, port, tls, false, None, true)
    }

    /// Hot-path variant for callers that already normalized `domain` (the proxy
    /// does this once per CONNECT / upstream authority). Skipping the second
    /// normalize removes a String allocation and two label-validation passes
    /// from every new upstream connection.
    ///
    /// `domain` must already be lowercase ASCII without a trailing root dot.
    pub(crate) fn route_normalized(self: &Arc<Self>, domain: &str, port: u16, tls: bool) -> Route {
        self.route_with_config(Cow::Borrowed(domain), port, tls, false, None, true)
    }

    /// Routing variant used by diagnostic probes. `probing` skips the paused
    /// gate: pausing controls whether traffic is intercepted, not whether a
    /// manual health check may run.
    fn route_inner(
        self: &Arc<Self>,
        domain: &str,
        port: u16,
        tls: bool,
        probing: bool,
        only_ip: Option<IpAddr>,
        remember: bool,
    ) -> Route {
        let normalized = match normalize_hostname(domain) {
            Ok(domain) => domain,
            Err(error) => {
                let config = self.config.snapshot();
                return Route::Blocked(self.config_failure(
                    None,
                    domain,
                    &config,
                    FailureReason::ConfigInvalid,
                    format!("invalid domain: {error}"),
                ));
            }
        };
        self.route_with_config(Cow::Owned(normalized), port, tls, probing, only_ip, remember)
    }

    fn route_with_config(
        self: &Arc<Self>,
        normalized: Cow<'_, str>,
        port: u16,
        tls: bool,
        probing: bool,
        only_ip: Option<IpAddr>,
        remember: bool,
    ) -> Route {
        let RoutingSnapshot {
            config,
            matcher,
            user_ips,
        } = self.config.routing_snapshot();
        let Some((group_id, rule_index)) = matcher.match_entry_normalized(&normalized) else {
            return Route::Bypass(DecisionOutcome {
                plan: None,
                diagnostics: Arc::new(DomainDiagnostics {
                    group: None,
                    domain: normalized.into_owned(),
                    state: State::Direct,
                    strategy: None,
                    configured_modes: Vec::new(),
                    ip: None,
                    ip_source: None,
                    doh_source: None,
                    latency_ms: None,
                    last_check: now(),
                    catalog_version: config.catalog_version,
                    cache: CacheStatus::None,
                    error: None,
                    detail: Some(
                        "domain is not covered by any group; traffic is connected directly".into(),
                    ),
                    attempts: Vec::new(),
                    suggestions: Vec::new(),
                }),
            });
        };
        let Some(group_index) = config.group_index_of(group_id) else {
            return Route::Blocked(self.config_failure(
                Some(group_id.to_string()),
                &normalized,
                &config,
                FailureReason::ConfigInvalid,
                "matched group no longer exists in the configuration".into(),
            ));
        };
        let Some(group) = config.groups.get(group_index) else {
            return Route::Blocked(self.config_failure(
                Some(group_id.to_string()),
                &normalized,
                &config,
                FailureReason::ConfigInvalid,
                "matched group no longer exists in the configuration".into(),
            ));
        };
        if !group.enabled {
            return Route::Bypass(self.state_only(
                group,
                &normalized,
                rule_index,
                &config,
                State::Disabled,
                "group is disabled; traffic is not intercepted",
            ));
        }
        if !probing && self.status.paused() {
            return Route::Bypass(self.state_only(
                group,
                &normalized,
                rule_index,
                &config,
                State::Paused,
                "hakimi is paused; traffic is not intercepted",
            ));
        }
        // The matcher already resolved the rule index. Building the mode list
        // lazily avoids both a rule scan and an allocation when the status
        // debounce below decides that this reconnect needs no new record.
        if only_ip.is_none() {
            self.status.mark_checking_lazy(
                Some(group.id.as_str()),
                &normalized,
                || group.route_modes_at(rule_index),
                config.catalog_version,
            );
        }
        // The cursor keeps an index into this immutable config snapshot, so a
        // new connection does not clone the whole group (and all its domains).
        let user = user_ips.lookup_normalized(&normalized).cloned();
        let cursor = RouteCursor::new(
            self.clone(),
            normalized.into_owned(),
            port,
            tls,
            group_index,
            rule_index,
            config,
            user,
            only_ip,
            remember,
        );
        Route::Group(Box::new(cursor))
    }


    /// Start cold DNS/ECH work while the browser is still doing its local TLS
    /// handshake. A MITM CONNECT already knows the destination before the
    /// first HTTP request arrives, so doing this from the request path leaves
    /// the DoH round trip on the critical path for no reason.
    ///
    /// Only cold routes are touched: a valid plan cache entry or a cached
    /// catalog/last-good address means the route already has an IP to race.
    ///
    /// `prefetch_ech` is false on the raw path, where only direct plans are usable.
    pub(crate) fn prefetch_cold_route(
        &self,
        domain: &str,
        port: u16,
        route: &RoutePolicy,
        prefetch_ech: bool,
    ) {
        if self.cached_plan(domain, port, true).is_some() {
            return;
        }
        let snapshot = self.config.routing_snapshot();
        let config = &snapshot.config;
        let (_, last_good) = self
            .cache
            .route_hints(domain, config.advanced.last_good_days);
        let (remote, _) = self.remote.remote_ips_with_catalog(domain);
        let user = snapshot.user_ips.lookup(domain);
        // A domain with no known address at all and a domain with exactly one
        // known address need the same thing: a second address to fall back to.
        // The second case is the dangerous one, because a single remembered
        // address that is black-holed leaves the connection with nowhere to
        // go — and the DoH lookup that could have supplied an alternative only
        // starts once the first attempt has already burned its timeout.
        let known = last_good.is_some() as usize
            + user.map_or(0, |ips| ips.len())
            + remote.as_ref().map_or(0, |ips| ips.len());
        // A thin list has no fallback. A *full* list is the other dangerous
        // case: the cursor only expands to DoH after one of those candidates
        // has already failed, and all of them may be black-holed. Start the
        // lookup during the browser handshake in both cases, so the answer is
        // cached by the time the first failure releases the fallback.
        if known < EARLY_DOH_AFTER || known >= config.advanced.max_candidates_per_domain {
            let resolver = self.resolver.clone();
            let domain = domain.to_string();
            tokio::spawn(async move {
                let _ = resolver.doh_ips(&domain).await;
            });
        }

        // ECH is a separate DoH lookup, skipped on the raw path.
        let mut prefetch_own = false;
        let mut prefetch_shared = false;
        if prefetch_ech {
            for attempt in &route.attempts {
                let Some(source) = attempt.ech_source() else {
                    continue;
                };
                if self.cache.ech(domain, true).is_some() {
                    continue;
                }
                match source {
                    EchSource::Own => prefetch_own = true,
                    EchSource::Shared => prefetch_shared = true,
                }
            }
        }
        for allow_shared in [false, true] {
            let should = if allow_shared {
                prefetch_shared
            } else {
                prefetch_own
            };
            if !should {
                continue;
            }
            let resolver = self.resolver.clone();
            let domain = domain.to_string();
            tokio::spawn(async move {
                let _ = resolver.doh_ech_config(&domain, allow_shared).await;
            });
        }
    }


    /// True while a *remembered* address may still be dialled for `domain`.
    ///
    /// `last_good` and the plan cache remember which source produced an
    /// address, and every source owns the revocation of its own addresses:
    ///
    /// - `Remote` — valid only while the catalog still gives it for the
    ///   domain: origin hosts under a CDN wildcard are deliberately left to
    ///   the resolver (see `catalog::ip`), and a remembered CDN address for
    ///   such a host would be dialled forever. Fastly answers it with
    ///   `500 unknown domain` — a response that looks like a healthy route,
    ///   keeps re-saving itself as `last_good` and pushes the resolver's
    ///   correct answer out of the candidate list. That is exactly how
    ///   `objects-origin.githubusercontent.com` uploads stayed broken while
    ///   every handshake "succeeded".
    /// - `User` — valid only while the user's table still lists it: removing
    ///   the entry must retire the remembered address at once, the same way a
    ///   catalog rule retiring does.
    /// - `Cache`/`Doh`/`DohCache` — neither the catalog nor the user table was
    ///   ever theirs to revoke, so they pass unchecked.
    ///
    /// `user` is the domain's list from the snapshot the caller already read;
    /// the catalog lookup happens here because only the `Remote` branch needs
    /// it.
    pub(super) fn route_still_serves(
        &self,
        domain: &str,
        ip: IpAddr,
        source: IpSource,
        user: Option<&[IpAddr]>,
    ) -> bool {
        let (remote, available) = if source == IpSource::Remote {
            self.remote.remote_ips_with_catalog(domain)
        } else {
            (None, false)
        };
        self.route_still_serves_in(user, remote.as_deref(), available, ip, source)
    }

    /// Snapshot-passing variant for the candidate build, which has already
    /// read the catalog and the user table for the domain and would otherwise
    /// read them a second time for the same connection.
    pub(super) fn route_still_serves_in(
        &self,
        user: Option<&[IpAddr]>,
        remote: Option<&[IpAddr]>,
        remote_available: bool,
        ip: IpAddr,
        source: IpSource,
    ) -> bool {
        match source {
            IpSource::Remote => !remote_available || remote.is_some_and(|ips| ips.contains(&ip)),
            IpSource::User => user.is_some_and(|ips| ips.contains(&ip)),
            IpSource::Cache | IpSource::Doh | IpSource::DohCache => true,
        }
    }


}


