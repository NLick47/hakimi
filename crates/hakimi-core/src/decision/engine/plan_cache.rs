//! The plan cache: one entry per (domain, port, tls).

use super::*;

pub(in crate::decision) const PLAN_CACHE_MAX: usize = 2048;
/// Leave headroom after a prune so a burst of new hosts does not sort the map
/// on every success.
pub(in crate::decision) const PLAN_CACHE_PRUNE_TO: usize = PLAN_CACHE_MAX * 3 / 4;

/// The key a plan is stored under.  Hot-path callers already pass a
/// normalized host, so the common case borrows.
fn plan_cache_domain(domain: &str) -> std::borrow::Cow<'_, str> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.bytes().any(|byte| byte.is_ascii_uppercase()) {
        std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
    } else {
        std::borrow::Cow::Borrowed(trimmed)
    }
}

impl DecisionEngine {
    /// The raw entry and its age. Expiry is the caller's decision: a query
    /// must not drop a route behind its back.
    fn cached_plan_entry(
        &self,
        domain: &str,
        port: u16,
        tls: bool,
    ) -> Option<(Duration, Arc<ConnectPlan>)> {
        // The key must be spelled the same way the plan was stored, so a
        // caller that passes a raw host still finds its entry.
        let key = plan_cache_domain(domain);
        let cache = self.plan_cache.read();
        let (at, plan) = cache.get(key.as_ref())?.get(&(port, tls))?;
        Some((at.elapsed(), plan.clone()))
    }

    /// Attribution for a response that came back; never a dial decision.
    pub(crate) fn cached_plan_for_response(
        &self,
        domain: &str,
        port: u16,
        tls: bool,
    ) -> Option<Arc<ConnectPlan>> {
        let ttl = Duration::from_secs(self.config.snapshot().advanced.plan_cache_secs);
        let (age, plan) = self.cached_plan_entry(domain, port, tls)?;
        if age >= ttl {
            self.forget_plan(domain, port, tls);
            return None;
        }
        Some(plan)
    }

    /// Last successful plan for a new connection. Established pooled connections never
    /// consult this, so it only affects cold connections and raw CONNECT tunnels.
    pub fn cached_plan(&self, domain: &str, port: u16, tls: bool) -> Option<Arc<ConnectPlan>> {
        let RoutingSnapshot {
            config,
            matcher,
            user_ips,
        } = self.config.routing_snapshot();
        let ttl = Duration::from_secs(config.advanced.plan_cache_secs);
        let (age, plan) = self.cached_plan_entry(domain, port, tls)?;
        if age >= ttl {
            self.forget_plan(domain, port, tls);
            return None;
        }
        // A rejection window is a brake with a TTL: skip the route, keep it.
        if self.ip_rejected(&plan.domain, plan.ip) {
            return None;
        }
        if plan.ip.is_ipv6() && self.ipv6_dead() {
            tracing::debug!(
                domain = %plan.domain,
                ip = %plan.ip,
                "cached v6 route skipped: the local v6 stack is dead"
            );
            return None;
        }
        // The catalog may have stopped speaking for this address since the
        // plan was cached (an origin host under a CDN wildcard, a refreshed
        // list). Dialling it would reuse a route the catalog refuses.
        let user = user_ips.lookup(&plan.domain).map(|ips| ips.as_ref());
        if !self.route_still_serves(&plan.domain, plan.ip, plan.source, user) {
            tracing::debug!(
                domain = %plan.domain,
                ip = %plan.ip,
                "cached route left the IP catalog; re-planning"
            );
            self.forget_plan(domain, port, tls);
            return None;
        }

        // A catalog update marks affected domains skipOnce: do not reuse the old route
        // before the new remote IPs have been attempted.
        if self.cache.has_skip_once(&plan.domain) {
            return None;
        }
        let (group_id, rule_index) = matcher.match_entry_normalized(&plan.domain)?;
        // The domain may have been moved to another group; its old route (and
        // especially its old fake SNI) must not leak into the new group.
        if plan.group_id != group_id {
            return None;
        }
        let group = config.group(group_id)?;
        if !group.enabled || self.status.paused() {
            return None;
        }
        if tls {
            // The matcher and the config snapshot are published together, so
            // the rule index resolves the same route as `route_for` did while
            // avoiding a scan over every domain in the group on every reused
            // cold plan.
            let route = group.route_at(rule_index);
            if !route.contains_mode(plan.mode) {
                return None;
            }
            // A route-level fake-SNI list is authoritative. Editing it must not
            // keep using an old name for the rest of the plan-cache lifetime.
            if plan.mode == TlsMode::FakeSni {
                let allowed = group.verify == plan.verify
                    && route.attempts.iter().any(|attempt| {
                        attempt.sni_hosts().is_some_and(|hosts| {
                            if hosts.is_empty() {
                                // A global-list route may dial anything the ladder
                                // contains, including the two implicit entries.
                                crate::config::global_sni_allowed(
                                    &plan.domain,
                                    plan.sni.as_deref(),
                                    &config.advanced.fake_sni_candidates,
                                )
                            } else {
                                match plan.sni.as_deref() {
                                    Some(sni) => hosts.iter().any(|host| {
                                        crate::config::resolve_sni_candidate(host, &plan.domain)
                                            .is_some_and(|resolved| {
                                                resolved.eq_ignore_ascii_case(sni)
                                            })
                                    }),
                                    None => hosts.iter().any(|host| host.trim().is_empty()),
                                }
                            }
                        })
                    });
                if !allowed {
                    return None;
                }
            }
        } else if plan.mode != TlsMode::Direct {
            return None;
        }
        if self.route_rejected(&plan.domain, plan.mode) {
            return None;
        }
        Some(plan)
    }
    pub fn forget_plan(&self, domain: &str, port: u16, tls: bool) {
        let key = plan_cache_domain(domain);
        let mut cache = self.plan_cache.write();
        let mut empty = false;
        if let Some(inner) = cache.get_mut(key.as_ref()) {
            if inner.remove(&(port, tls)).is_some() {
                self.plan_cache_count.fetch_sub(1, Ordering::Relaxed);
            }
            empty = inner.is_empty();
        }
        if empty {
            cache.remove(key.as_ref());
        }
    }
    /// Drop every remembered route. A network change invalidates the in-memory
    /// shortcut even though the persisted last-good entry is kept (the design
    /// deliberately tests it first on the new network): new connections should
    /// hedge it against fresh candidates instead of blocking on it through the
    /// single-route fast path.
    pub fn forget_all_plans(&self) {
        let mut cache = self.plan_cache.write();
        cache.clear();
        self.plan_cache_count.store(0, Ordering::Relaxed);
    }
    /// Store a plan that is already shared. The plan cache keeps the same
    /// allocation, so a successful connection no longer deep-copies the
    /// domain, group and SNI strings.
    pub(in crate::decision) fn remember_plan_arc(&self, plan: Arc<ConnectPlan>) {
        let domain = plan_cache_domain(&plan.domain).into_owned();
        let port = plan.port;
        let tls = plan.tls;
        let entry = (Instant::now(), plan);
        {
            let mut cache = self.plan_cache.write();
            match cache.get_mut(&domain) {
                Some(inner) => {
                    if inner.insert((port, tls), entry).is_none() {
                        self.plan_cache_count.fetch_add(1, Ordering::Relaxed);
                    }
                }
                None => {
                    let mut inner = HashMap::new();
                    inner.insert((port, tls), entry);
                    cache.insert(domain, inner);
                    self.plan_cache_count.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        // The cache is bounded, and pruning it means sorting every entry to
        // find the oldest ones. That sort must not run under the write lock:
        // every routing decision reads the plan cache, and a full sort of a
        // few thousand entries blocked all of them.
        if self.plan_cache_count.load(Ordering::Relaxed) >= PLAN_CACHE_MAX {
            self.prune_plan_cache();
        }
    }
    /// Drop the expired and the oldest entries of the plan cache.
    ///
    /// The write lock is only held for the map edits; the sort of the entry
    /// ages happens without it.
    fn prune_plan_cache(&self) {
        let ttl = Duration::from_secs(self.config.snapshot().advanced.plan_cache_secs);
        // Phase 1: drop the expired entries and collect the ages of the rest.
        let mut ages: Vec<(String, u16, bool, Instant)> = Vec::new();
        {
            let mut cache = self.plan_cache.write();
            let mut retained = 0;
            cache.retain(|_, inner| {
                inner.retain(|_, (at, _)| at.elapsed() < ttl);
                retained += inner.len();
                !inner.is_empty()
            });
            self.plan_cache_count.store(retained, Ordering::Relaxed);
            if retained < PLAN_CACHE_MAX {
                return;
            }
            for (domain, inner) in cache.iter() {
                for ((port, tls), (at, _)) in inner.iter() {
                    ages.push((domain.clone(), *port, *tls, *at));
                }
            }
        }
        // Phase 2: the sort runs without the lock.
        ages.sort_by_key(|(_, _, _, at)| *at);
        let excess = ages.len().saturating_sub(PLAN_CACHE_PRUNE_TO);
        // Phase 3: apply the eviction.
        let mut removed = 0usize;
        {
            let mut cache = self.plan_cache.write();
            for (domain, port, tls, at) in ages.into_iter().take(excess) {
                let mut empty = false;
                if let Some(inner) = cache.get_mut(&domain) {
                    // Only drop the entry that was ranked. A connection that
                    // succeeded during the unlocked sort replaced it with a
                    // fresher one, and that one is worth keeping.
                    let stale = inner.get(&(port, tls)).is_some_and(|(seen, _)| *seen == at);
                    if stale && inner.remove(&(port, tls)).is_some() {
                        removed += 1;
                    }
                    empty = inner.is_empty();
                }
                if empty {
                    cache.remove(&domain);
                }
            }
        }
        self.plan_cache_count.fetch_sub(removed, Ordering::Relaxed);
    }
    #[cfg(test)]
    pub(in crate::decision) fn plan_cache_len(&self) -> usize {
        self.plan_cache_count.load(Ordering::Relaxed)
    }
}
