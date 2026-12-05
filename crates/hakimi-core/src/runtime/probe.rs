//! Diagnostics and warm-up: what the runtime measures about its own routes.

use super::*;

/// Run a warm attempt, then release the concurrency slot while waiting before
/// the retry. Holding the slot through the backoff serialized the retry sleeps:
/// with N failing hosts and C slots, the next C hosts could not start their
/// first attempt until the previous C finished sleeping, even though no network
/// work was in flight.
pub(super) async fn warm_with_retry<F, Fut>(
    permit: OwnedSemaphorePermit,
    semaphore: Arc<Semaphore>,
    delay: Duration,
    mut warm: F,
) -> bool
where
    F: FnMut() -> Fut + Send,
    Fut: std::future::Future<Output = bool> + Send,
{
    if warm().await {
        return true;
    }
    drop(permit);
    tokio::time::sleep(delay).await;
    let Ok(_permit) = semaphore.acquire_owned().await else {
        return false;
    };
    warm().await
}

impl HakimiRuntime {
    pub async fn diagnose(&self, domain: &str) -> DomainDiagnostics {
        self.engine
            .decide_https_diagnostic(domain)
            .await
            .diagnostics
            .as_ref()
            .clone()
    }
    pub async fn probe_domain(&self, domain: &str) -> DomainDiagnostics {
        self.engine
            .decide_https_diagnostic(domain)
            .await
            .diagnostics
            .as_ref()
            .clone()
    }
    /// Probe every exact domain of every enabled group once, honouring the
    /// shared concurrency limit. Resolves when the whole sweep is done, so a
    /// manual speed test is one atomic operation instead of N futures the caller
    /// has to count.
    pub async fn probe_sweep(self: &Arc<Self>) {
        // Single-flight with join: a sweep arriving while another runs waits
        // for it and skips its own pass, instead of scanning every domain
        // twice (double click, two JNI threads). One arriving on an idle
        // runtime always runs.
        //
        // Sample `done` before waiting: if it advances while this call is
        // parked, another sweep was (or started) running after this call
        // arrived and has already covered the same domain set. Sampling a
        // "was running" flag before the lock is not enough: two callers that
        // both arrive just before the leader takes the gate see an idle
        // runtime, so both think they are the leader. An aborted leader never
        // advances `done`, which is what lets the next waiter take over.
        let done_at_arrival = self.sweep_done.load(Ordering::SeqCst);
        let _gate = self.sweep_gate.lock().await;
        if self.sweep_done.load(Ordering::SeqCst) > done_at_arrival {
            return;
        }
        let epoch = self.sweep_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let config = self.config.snapshot();
        let mut seen = HashSet::new();
        let mut hosts = Vec::new();
        for group in config.enabled_groups() {
            for host in group.exact_domains() {
                if seen.insert(host.to_string()) {
                    hosts.push(host.to_string());
                }
            }
        }
        self.probe_hosts(hosts, "all").await;
        self.sweep_done.store(epoch, Ordering::SeqCst);
    }
    /// Probe a set of hosts through the shared gate. Each task checks out one
    /// permit for the duration of its probe, so a sweep never opens dozens of
    /// TLS connections at once.
    async fn probe_hosts(self: &Arc<Self>, hosts: Vec<String>, scope: &str) {
        // The startup probe sweep is the same kind of background probing as the
        // warm-up: it fills the DoH and last-good caches before the first real
        // request. A harness that has to observe a cold connection turns both
        // off.
        if crate::hooks::skip_warmup() {
            tracing::debug!("probe sweep skipped by the test hook");
            return;
        }
        let started = std::time::Instant::now();
        let total = hosts.len();
        if total == 0 {
            return;
        }
        let mut tasks = Vec::new();
        for host in hosts {
            let gate = self.probe_gate.clone();
            let engine = self.engine.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = gate.acquire_owned().await;
                let _ = engine.decide_https(&host).await;
            }));
        }
        tracing::info!(scope = scope, domains = total, "probe sweep started");
        for task in tasks {
            let _ = task.await;
        }
        tracing::info!(
            scope = scope,
            domains = total,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "probe sweep finished"
        );
    }
    /// Warm every exact domain of every enabled group. Wildcards stay lazy because their
    /// concrete host set is unbounded. A HEAD request establishes (or reuses) the pooled
    /// upstream connection, resolves DoH/ECH only when needed, and records a reusable route.
    /// True when `host` belongs to an enabled group, so warming it is useful.
    pub(super) fn host_in_enabled_group(
        config: &AppConfig,
        matcher: &crate::domain::DomainMatcher,
        host: &str,
    ) -> bool {
        matcher
            .match_host(host)
            .and_then(|id| config.group(id))
            .map(|group| group.enabled)
            .unwrap_or(false)
    }
    /// Whether `domain` is due for another warm attempt.
    pub(super) fn warm_backoff_ready(&self, domain: &str) -> bool {
        let map = self.warm_backoff.lock();
        map.get(domain)
            .is_none_or(|(_, next)| *next <= Instant::now())
    }
    pub(super) fn note_warm_failure(&self, domain: &str) {
        let mut map = self.warm_backoff.lock();
        let consecutive = map.get(domain).map_or(0, |(n, _)| *n).saturating_add(1);
        let delay = 300u64.saturating_mul(1u64 << consecutive.saturating_sub(1).min(4));
        let next = Instant::now() + Duration::from_secs(delay.min(Self::WARM_BACKOFF_MAX_SECS));
        map.insert(domain.to_string(), (consecutive, next));
        if map.len() > Self::WARM_BACKOFF_MAX_ENTRIES {
            // Evict the most overdue entry: its backoff has long passed, so it
            // is retried on the next warm-up either way — only its failure
            // counter resets, which simply restarts its backoff ramp.
            let stale = map
                .iter()
                .min_by_key(|(_, entry)| entry.1)
                .map(|(key, _)| key.clone());
            if let Some(key) = stale {
                map.remove(&key);
            }
        }
    }
    pub(super) fn note_warm_success(&self, domain: &str) {
        self.warm_backoff.lock().remove(domain);
    }
    pub(super) async fn warm_groups(self: &Arc<Self>) {
        // A harness that needs a cold connection can turn the warm-up off.
        if crate::hooks::skip_warmup() {
            tracing::debug!("upstream warm-up skipped by the test hook");
            return;
        }
        let config = self.config.snapshot();
        let limit = config.advanced.prewarm_concurrency.clamp(1, 32);
        let semaphore = Arc::new(Semaphore::new(limit));
        let mut seen = HashSet::new();
        let mut primaries = Vec::new();
        let mut rest = Vec::new();
        let mut deferred = 0usize;
        for group in config.enabled_groups() {
            let primary = group.primary_domain().map(ToOwned::to_owned);
            for domain in group.exact_domains() {
                if !seen.insert(domain.to_string()) {
                    continue;
                }
                // A domain whose last warm-up failed is re-tried on a
                // backoff schedule instead of every trigger: a walled
                // address will not recover within seconds, and retrying
                // means a full timeout round per warm-up for nothing.
                if !self.warm_backoff_ready(domain) {
                    deferred += 1;
                    continue;
                }
                if primary.as_deref() == Some(domain) {
                    primaries.push(domain.to_string());
                } else {
                    rest.push(domain.to_string());
                }
            }
        }
        if deferred > 0 {
            tracing::debug!(deferred, "warm-up deferred by the failure backoff");
        }
        // Wildcard-matched hosts never appear in `exact_domains`, but the catalog
        // names concrete subdomains (github.githubassets.com, ...) and lastGood
        // remembers what was active before the last shutdown. Pre-warm both so a
        // page's asset burst reuses pooled connections instead of paying ~1s
        // cold dials per request.
        let matcher = config.matcher().unwrap_or_default();
        if let Some(catalog) = self.catalogs.ip_catalog() {
            for host in catalog.ips.keys() {
                if host.starts_with("*.") || !seen.insert(host.clone()) {
                    continue;
                }
                if Self::host_in_enabled_group(&config, &matcher, host) {
                    rest.push(host.clone());
                } else {
                    seen.remove(host);
                }
            }
        }
        // Cap the lastGood tail: an unbounded warm list would dial hundreds of
        // hosts after months of use. The 20 most recent cover the active set.
        for host in self.cache.last_good_hosts().into_iter().take(20) {
            if !seen.insert(host.clone()) {
                continue;
            }
            if Self::host_in_enabled_group(&config, &matcher, &host) {
                rest.push(host);
            } else {
                seen.remove(&host);
            }
        }
        tracing::info!(
            primaries = primaries.len(),
            domains = primaries.len() + rest.len(),
            concurrency = limit,
            "warming upstream routes"
        );
        // The guard closes the warm-up window if this future is cancelled
        // between here and the summary task — both call sites run it inside a
        // shutdown `select!`, and a dropped future would otherwise leave the
        // engine warming forever, keeping every later probe provisional.
        let mut warmup = self.engine.begin_warmup();

        // Prefetch shared ECH configs so the first browser request does not pay the
        // HTTPS-RR DoH query inside the CONNECT path.
        for group in config.enabled_groups() {
            if group.uses_shared_ech() {
                if let Some(domain) = group.primary_domain().map(ToOwned::to_owned) {
                    let resolver = self.resolver.clone();
                    tokio::spawn(async move {
                        let _ = resolver.ech_config(&domain, true).await;
                    });
                }
            }
        }

        let mut handles = Vec::new();
        let probed: Vec<String> = primaries.iter().chain(rest.iter()).cloned().collect();
        for domain in primaries {
            let permit = match semaphore.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => return,
            };
            let upstream = self.upstream.clone();
            let runtime = self.clone();
            let domain_for_result = domain.clone();
            let retry_semaphore = semaphore.clone();
            handles.push(tokio::spawn(async move {
                let ok = warm_with_retry(permit, retry_semaphore, WARM_RETRY_DELAY, move || {
                    let upstream = upstream.clone();
                    let domain = domain.clone();
                    async move { upstream.warm(&domain, 443).await }
                })
                .await;
                if ok {
                    runtime.note_warm_success(&domain_for_result);
                } else {
                    runtime.note_warm_failure(&domain_for_result);
                }
                ok
            }));
        }
        // Give primary checks a head start so group state becomes useful earlier.
        tokio::time::sleep(Duration::from_millis(250)).await;
        for domain in rest {
            let permit = match semaphore.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => return,
            };
            let upstream = self.upstream.clone();
            let runtime = self.clone();
            let domain_for_result = domain.clone();
            let retry_semaphore = semaphore.clone();
            handles.push(tokio::spawn(async move {
                let ok = warm_with_retry(permit, retry_semaphore, WARM_RETRY_DELAY, move || {
                    let upstream = upstream.clone();
                    let domain = domain.clone();
                    async move { upstream.warm(&domain, 443).await }
                })
                .await;
                if ok {
                    runtime.note_warm_success(&domain_for_result);
                } else {
                    runtime.note_warm_failure(&domain_for_result);
                }
                ok
            }));
        }
        // Summarize the warmup: how many routes are hot before the user opens
        // a browser, and how many hosts stayed cold.
        let engine = self.engine.clone();
        let status = self.status.clone();
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let (mut ok, mut fail) = (0usize, 0usize);
            for handle in handles {
                match handle.await {
                    Ok(true) => ok += 1,
                    _ => fail += 1,
                }
            }
            // Any probe that never recovered is a real failure, but publish it
            // only after every retry has finished.
            engine.finish_warmup();
            status.settle_provisional(&probed);
            tracing::info!(
                ok,
                cold = fail,
                elapsed_ms = started.elapsed().as_millis() as u64,
                "upstream warmup finished"
            );
        });
        // The summary task owns the finish from here on; disarm the guard so
        // this function returning does not close the window early.
        warmup.disarm();
    }
}
