//! Recording an outcome: the only place that writes route memory.

use super::*;

/// How many domains keep a "last logged route" stamp.
const LOGGED_ROUTE_MAX: usize = 1024;
/// How long a route stamp survives. A domain that has not been seen for this
/// long is treated as new the next time it connects.
const LOGGED_ROUTE_TTL: Duration = Duration::from_secs(600);

impl DecisionEngine {
    /// Remember the route that was last logged for `domain` and report whether
    /// it changed.
    ///
    /// The stamp expires so a domain that has not been seen for a while is
    /// treated as new the next time it connects.
    fn route_changed(&self, domain: &str, ip: IpAddr, mode: TlsMode) -> bool {
        let now = Instant::now();
        // The common case is an unchanged route. A read lock is enough for
        // it, which keeps the success path off the exclusive lock.
        {
            let routes = self.logged_routes.read();
            if let Some((known_ip, known_mode, at)) = routes.get(domain) {
                if *known_ip == ip
                    && *known_mode == mode
                    && now.duration_since(*at) < LOGGED_ROUTE_TTL
                {
                    return false;
                }
            }
        }
        let mut routes = self.logged_routes.write();
        if routes.len() >= LOGGED_ROUTE_MAX {
            routes.retain(|_, (_, _, at)| now.duration_since(*at) < LOGGED_ROUTE_TTL);
            if routes.len() >= LOGGED_ROUTE_MAX {
                routes.clear();
            }
        }
        match routes.get_mut(domain) {
            // Unchanged route: refresh the stamp so the read-lock fast path
            // keeps working and the retention below never drops an active
            // domain (which would log a phantom "changed" route).
            Some((known_ip, known_mode, at)) if *known_ip == ip && *known_mode == mode => {
                *at = now;
                false
            }
            _ => {
                routes.insert(domain.to_string(), (ip, mode, now));
                true
            }
        }
    }
    /// Called after an upstream response with a status that indicates the route
    /// itself was rejected. A TLS handshake is not enough: GitHub's edge answers
    /// a valid route with a block page, which makes that route unusable.
    ///
    /// 421 is a verdict on the route for every group: the origin answered a
    /// request whose Host does not match the SNI, so the mismatch is in the
    /// route, not in the site. 403/451 are only routed verdicts for groups that
    /// opt in ([`GroupConfig::rejects_blocked_routes`], currently GitHub). A
    /// Cloudflare challenge or a WAF 403 is a content-level answer: Linux.do
    /// returns 403 for `/favicon.ico` and challenge pages through the very ECH
    /// or fake-SNI route that is the only one passing network filtering. Treating
    /// those as route verdicts left the domain with Direct only for five minutes,
    /// which turned one blocked path into a dead domain.
    ///
    /// Every action here is mode-scoped, never IP-scoped: a route-level verdict
    /// says nothing about the address (the same policy as
    /// [`Self::note_blocked_candidate`]), so a route rejection must not touch
    /// `ip_scores`. The plan comes from the cache — a pooled response cannot
    /// be attributed to the connection that produced it — which is safe
    /// precisely because no action depends on the plan's IP.
    ///
    /// Returns true when the plan (route) was actually rejected, so the pool
    /// can retire the connection that produced the response instead of handing
    /// it to the next request.
    #[must_use]
    pub fn note_http_rejection(
        &self,
        domain: &str,
        port: u16,
        tls: bool,
        status: StatusCode,
    ) -> bool {
        if !matches!(status.as_u16(), 403 | 421 | 451) {
            return false;
        }
        let Some(plan) = self.cached_plan_for_response(domain, port, tls) else {
            return false;
        };
        if plan.mode == TlsMode::Direct {
            return false;
        }
        if status != StatusCode::MISDIRECTED_REQUEST {
            let config = self.config.snapshot();
            let route_level = config
                .group(&plan.group_id)
                .is_some_and(|group| group.rejects_blocked_routes());
            if !route_level {
                tracing::debug!(
                    domain = %plan.domain,
                    mode = %plan.mode,
                    status = status.as_u16(),
                    "content-level block status; keeping the route"
                );
                return false;
            }
        }
        tracing::warn!(
            domain = %plan.domain,
            mode = %plan.mode,
            sni = plan.sni.as_deref().unwrap_or(""),
            status = status.as_u16(),
            "upstream rejected the selected route; re-planning"
        );
        self.forget_plan(&plan.domain, plan.port, plan.tls);
        self.cache.mark_skip_once([plan.domain.clone()]);
        self.observations
            .note_route_rejection(&plan.domain, plan.mode);
        true
    }
    /// Apply the status policy shared by real upstream traffic. Candidate-level
    /// block pages take precedence for groups that opt in, so one abusive IP
    /// does not discard an otherwise healthy route mode. Everything else falls
    /// back to the route-level rejection policy.
    ///
    /// The return value says whether the response invalidated the selected
    /// route/IP; only then must the pooled connection that produced it stop
    /// serving later requests.
    #[must_use]
    pub fn note_upstream_response(
        &self,
        domain: &str,
        port: u16,
        tls: bool,
        status: StatusCode,
    ) -> bool {
        if matches!(status.as_u16(), 400 | 403 | 429 | 451)
            && self.note_blocked_candidate(domain, port, tls, status, false)
        {
            return true;
        }
        self.note_http_rejection(domain, port, tls, status)
    }
    /// A block or rate-limit page is tied to the candidate IP, not necessarily
    /// to the route mode. Penalize just that IP and re-plan; rejecting the
    /// whole mode would also discard its healthy addresses. Only groups that
    /// opt in (currently GitHub) are affected; for every other site the
    /// response remains a normal warm-up result.
    ///
    /// `penalize_ip` marks callers that can attribute the response to the
    /// connection's own plan. The warm-up dials fresh and may penalize; the
    /// traffic path looks the plan up in the cache, where a newer generation
    /// may have replaced it — penalizing then would block the current best IP
    /// for the rejection window while the real offender keeps serving. The
    /// traffic path still retires the route (`forget_plan` + `skip_once`) so
    /// the next connection re-plans; the IP-level feedback is left to warm-up,
    /// whose dial is freshly planned.
    pub fn note_blocked_candidate(
        &self,
        domain: &str,
        port: u16,
        tls: bool,
        status: StatusCode,
        penalize_ip: bool,
    ) -> bool {
        let Some(plan) = self.cached_plan_for_response(domain, port, tls) else {
            return false;
        };
        if plan.mode != TlsMode::Direct {
            // A masked-SNI request is rejected by the origin for the name
            // mismatch itself: api.github.com answers such warm-ups with a
            // steady 403/429, which says nothing about the address. Only a
            // block page on the real SNI proves the IP serves one.
            tracing::debug!(
                domain = %plan.domain,
                ip = %plan.ip,
                mode = %plan.mode,
                status = status.as_u16(),
                "block-page status on a masked-SNI route; not penalizing"
            );
            return false;
        }
        let config = self.config.snapshot();
        let Some(group) = config.group(&plan.group_id) else {
            return false;
        };
        if !group.recovers_blocked_ips() {
            return false;
        }
        tracing::warn!(
            domain = %plan.domain,
            ip = %plan.ip,
            mode = %plan.mode,
            status = status.as_u16(),
            "upstream returned a block page; retiring the route"
        );
        self.forget_plan(&plan.domain, plan.port, plan.tls);
        self.cache.mark_skip_once([plan.domain.clone()]);
        if !penalize_ip {
            return true;
        }
        self.record_ip(&plan.domain, plan.ip, None, IpOutcome::NameFailed);
        self.observations.note_ip_rejection(&plan.domain, plan.ip);
        true
    }
    /// Record a follower's successful connection after it reused the leader's
    /// plan: it dialled the same TLS route itself, so the route is proven.
    pub fn note_tunnel_success(&self, plan: &Arc<ConnectPlan>, latency_ms: u64) {
        let config = self.config.snapshot();
        self.record_success(
            plan,
            latency_ms,
            Vec::new(),
            &DohExpansion::default(),
            &config,
            true,
            true,
        );
    }
    /// `tls_proven` is false for a caller that only dialled TCP: the raw CONNECT
    /// tunnel leaves the handshake to the browser, so its success proves the
    /// address and must not be remembered as a validated route.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::decision) fn record_success(
        &self,
        plan: &Arc<ConnectPlan>,
        latency_ms: u64,
        attempts: Vec<AttemptRecord>,
        doh: &DohExpansion,
        config: &AppConfig,
        remember: bool,
        tls_proven: bool,
    ) -> Arc<DomainDiagnostics> {
        let cache_status = match plan.source {
            IpSource::Cache | IpSource::User => CacheStatus::Fresh,
            IpSource::DohCache => CacheStatus::Stale,
            IpSource::Remote | IpSource::Doh => CacheStatus::None,
        };
        let doh_source = match plan.source {
            IpSource::Doh | IpSource::DohCache => doh.source,
            _ => None,
        };
        if attempts.len() > 1 {
            // The candidates that died before the winner. This is the partial
            // failure case, so it is published at the default level; the same
            // compact rendering as the total failure line keeps both greppable.
            for (index, attempt) in attempts.iter().enumerate() {
                tracing::info!(
                    domain = %plan.domain,
                    attempt = index + 1,
                    failed = %format_attempt(attempt),
                    "failed candidate before success"
                );
            }
        }
        let attempts_total = attempts.len();
        let diagnostics = Arc::new(DomainDiagnostics {
            group: Some(plan.group_id.clone()),
            domain: plan.domain.clone(),
            state: if plan.mode == TlsMode::Direct {
                State::Direct
            } else {
                State::Normal
            },
            strategy: Some(plan.mode),
            configured_modes: config
                .group(&plan.group_id)
                .map(|group| match plan.rule_index {
                    // Index lookup for the common (matched) plan: the same
                    // route as `route_for`, without scanning every rule of
                    // the group on every successful connection.
                    Some(rule_index) => group.route_modes_at(rule_index),
                    None => group.route_modes(&plan.domain),
                })
                .unwrap_or_default(),
            ip: Some(plan.ip),
            ip_source: Some(plan.source),
            doh_source,
            latency_ms: Some(latency_ms),
            last_check: now(),
            catalog_version: config.catalog_version,
            cache: cache_status,
            error: None,
            detail: None,
            // The failed candidates are logged above and only shown on the
            // error page, which is built for a failed state.  Keeping them
            // would make every visited domain carry a few strings.
            attempts: Vec::new(),
            suggestions: Vec::new(),
        });
        if !remember {
            // A forced-address diagnostic is an observation, not the route:
            // writing it here would pin real traffic to the tested address, and
            // the ranking/v6 samples would pin it just as effectively.
            return diagnostics;
        }
        if plan.ip.is_ipv6() {
            self.observations.note_v6_alive();
        }
        // A bare TCP dial proves the address and nothing about the name, so it
        // must not pay down `name_failures` the way a validated connection does.
        let outcome = if tls_proven && plan.tls {
            IpOutcome::Connected
        } else {
            IpOutcome::Reachable
        };
        let degraded = self.record_ip(&plan.domain, plan.ip, Some(latency_ms), outcome);
        // Only a verified handshake names a route: ip+mode are one observation,
        // so an unverified one must not relabel the address that carried it.
        if tls_proven && plan.is_verified() {
            self.cache.put_last_good(LastGoodEntry {
                domain: plan.domain.clone(),
                ip: plan.ip,
                source: plan.source,
                saved_at: now(),
                catalog_version: config.catalog_version,
                mode: Some(plan.mode),
            });
        }
        self.remember_plan_arc(plan.clone());
        if degraded {
            // The proven route suddenly got slow: drop the cached plan so the next
            // connection re-races the routes instead of staying pinned to it.
            tracing::info!(
                domain = %plan.domain,
                latency_ms,
                "route degraded; re-racing routes on the next connection"
            );
            self.forget_plan(&plan.domain, plan.port, plan.tls);
        }
        self.status.record_arc(diagnostics.clone());
        // Only a route change is worth a line. A route that is reused for
        // every connection of a domain is the normal case and would drown
        // the log; a change is the interesting event.
        if self.route_changed(&plan.domain, plan.ip, plan.mode) {
            tracing::info!(
                group = %plan.group_id,
                domain = %plan.domain,
                ip = %plan.ip,
                mode = %plan.mode,
                source = %plan.source,
                doh_source = ?doh_source,
                latency_ms,
                attempts = attempts_total,
                "resolved connection strategy"
            );
        }
        diagnostics
    }
    #[allow(clippy::too_many_arguments)]
    pub(in crate::decision) fn failure_diagnostics(
        &self,
        group: &GroupConfig,
        domain: &str,
        rule_index: usize,
        config: &AppConfig,
        reason: FailureReason,
        attempts: Vec<AttemptRecord>,
        doh: &DohExpansion,
        detail: Option<String>,
        candidates: &[Candidate],
        remember: bool,
    ) -> Arc<DomainDiagnostics> {
        let mut suggestions = vec![reason.suggestion().to_string()];
        if !self.remote.has_ip_catalog() {
            let extra = "No remote IP catalog is loaded; configure catalogs.ip or wait for the next refresh.";
            if !suggestions.iter().any(|item| item == extra) {
                suggestions.push(extra.to_string());
            }
        }
        if let Some(error) = &doh.error {
            suggestions.push(format!("DoH error: {error}"));
        } else if doh.added > 0 {
            suggestions.push(format!(
                "DoH found {} new candidate address(es), but none passed a connection attempt",
                doh.added
            ));
        }
        let provisional = self.warming.load(Ordering::Relaxed);
        let diagnostics = Arc::new(DomainDiagnostics {
            group: Some(group.id.clone()),
            domain: domain.to_string(),
            state: if provisional {
                State::Checking
            } else {
                State::Failed
            },
            strategy: None,
            // The cursor already matched the rule; index lookup instead of
            // rescanning the group's rules on every total failure.
            configured_modes: group.route_modes_at(rule_index),
            ip: None,
            ip_source: None,
            doh_source: doh.source,
            latency_ms: None,
            last_check: now(),
            catalog_version: config.catalog_version,
            cache: if doh.stale {
                CacheStatus::Stale
            } else {
                CacheStatus::None
            },
            error: Some(reason),
            detail,
            attempts,
            suggestions,
        });
        if remember {
            self.status.record_arc(diagnostics.clone());
        }
        // The aggregate `reason` alone cannot explain a total failure: it says
        // that every strategy died, not which address died, in which mode and
        // with what error. The attempt trace is already in the diagnostics
        // (the local error page shows it), so log it here too — otherwise a
        // black-holed address is indistinguishable from a filtered SNI.
        tracing::warn!(
            group = %group.id,
            domain = %domain,
            reason = %reason,
            modes = %format_modes(&diagnostics.configured_modes),
            candidates = %format_candidates(candidates),
            doh_source = %format_optional(doh.source.map(|source| source.as_str())),
            // The error and the detail contain spaces, so they are recorded in
            // the quoted form: an unquoted value would swallow the fields that
            // follow it.
            doh_error = ?doh.error.clone().unwrap_or_default(),
            doh_added = doh.added,
            attempts = %format_attempts(&diagnostics.attempts),
            detail = ?diagnostics.detail.clone().unwrap_or_default(),
            "all connection strategies failed"
        );
        diagnostics
    }
    pub(in crate::decision) fn internal_failure(&self, domain: &str) -> DecisionOutcome {
        let config = self.config.snapshot();
        self.config_failure(
            None,
            domain,
            &config,
            FailureReason::Internal,
            "route generator ended without a result".into(),
        )
    }
    pub(super) fn config_failure(
        &self,
        group: Option<String>,
        domain: &str,
        config: &AppConfig,
        reason: FailureReason,
        detail: String,
    ) -> DecisionOutcome {
        let diagnostics = Arc::new(DomainDiagnostics {
            group,
            domain: domain.to_string(),
            state: State::Failed,
            strategy: None,
            configured_modes: Vec::new(),
            ip: None,
            ip_source: None,
            doh_source: None,
            latency_ms: None,
            last_check: now(),
            catalog_version: config.catalog_version,
            cache: CacheStatus::None,
            error: Some(reason),
            detail: Some(detail),
            attempts: Vec::new(),
            suggestions: vec![reason.suggestion().to_string()],
        });
        self.status.record_arc(diagnostics.clone());
        DecisionOutcome {
            plan: None,
            diagnostics,
        }
    }
    pub(super) fn state_only(
        &self,
        group: &GroupConfig,
        domain: &str,
        rule_index: usize,
        config: &AppConfig,
        state: State,
        detail: &str,
    ) -> DecisionOutcome {
        let diagnostics = Arc::new(DomainDiagnostics {
            group: Some(group.id.clone()),
            domain: domain.to_string(),
            state,
            strategy: None,
            // The caller already matched the rule; index lookup instead of
            // rescanning the group on every bypass connection.
            configured_modes: group.route_modes_at(rule_index),
            ip: None,
            ip_source: None,
            doh_source: None,
            latency_ms: None,
            last_check: now(),
            catalog_version: config.catalog_version,
            cache: CacheStatus::None,
            error: None,
            detail: Some(detail.to_string()),
            attempts: Vec::new(),
            suggestions: Vec::new(),
        });
        DecisionOutcome {
            plan: None,
            diagnostics,
        }
    }
}
