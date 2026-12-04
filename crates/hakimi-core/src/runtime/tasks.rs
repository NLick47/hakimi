//! Background tasks owned by the runtime: one place that spawns and tracks them.

use super::*;

impl HakimiRuntime {
    pub(super) fn spawn_background_tasks(self: &Arc<Self>, shutdown: watch::Sender<bool>) {
        // Boot sequence: refresh the catalogs, then probe DoH health and warm
        // the groups. The order matters and is why this is one linear task:
        // the health pass lists the effective endpoints, which the remote DoH
        // catalog extends, so probing before the refresh lands would leave the
        // catalog endpoints without any observation — the UI showed them as
        // checking forever. A failed fetch keeps the cached copy, so an
        // offline start still uses the last known good catalog.
        let runtime = self.clone();
        let mut receiver = shutdown.subscribe();
        self.spawn(async move {
            let started = Instant::now();
            // An upgrade re-reads the catalog once even when the server would
            // answer 304: the new binary's built-in groups and defaults expect
            // a catalog published for that version.
            let force = runtime.catalogs.app_version_changed();
            if force {
                tracing::info!(
                    app_version = crate::VERSION,
                    "catalog cache is from another app version; forcing a full refresh"
                );
            }
            let results = tokio::select! {
                _ = receiver.changed() => return,
                results = runtime.refresh_catalogs(force) => results,
            };
            for result in results {
                match result {
                    Ok(report) => tracing::info!(
                        kind = %report.kind,
                        updated = report.updated,
                        version = report.version,
                        "catalog refresh finished"
                    ),
                    Err(error) => tracing::warn!(error = %error, "catalog refresh failed"),
                }
            }
            // With the catalogs in place the endpoint list is complete: probe
            // every DoH endpoint and warm the groups in parallel. Warm-up runs
            // resolves and connects; a shutdown that lands mid-warm must not
            // hold stop() for the full per-task timeout.
            let health = {
                let runtime = runtime.clone();
                tokio::spawn(async move { runtime.resolver.health_check().await })
            };
            tokio::select! {
                _ = receiver.changed() => return,
                _ = runtime.warm_groups() => {}
            }
            let health = tokio::select! {
                _ = receiver.changed() => None,
                // The child only ever returns the probe results; a JoinError
                // would mean it panicked, which is a bug worth surfacing.
                health = health => Some(health.expect("the DoH health task panicked")),
            };
            if let Some(health) = &health {
                let failed = health.iter().filter(|entry| !entry.healthy).count();
                tracing::info!(
                    endpoints = health.len(),
                    failed,
                    elapsed_ms = started.elapsed().as_millis() as u64,
                    "boot finished: catalogs refreshed, DoH endpoints probed, groups warmed"
                );
            }
        });

        // Mirror list: once at startup, then every six hours. Sites go offline
        // routinely and the list expires before the binary does, so this runs in
        // the background and never blocks startup.
        let runtime = self.clone();
        let refresh = self.mirror_refresh.clone();
        let mut receiver = shutdown.subscribe();
        self.spawn(async move {
            tokio::select! {
                _ = receiver.changed() => return,
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
            loop {
                // The fetch can sit on a stalled source for its full HTTP
                // timeout; shutdown must not queue behind it.
                let refreshed = tokio::select! {
                    _ = receiver.changed() => break,
                    refreshed = runtime.refresh_mirrors() => refreshed,
                };
                match refreshed {
                    Ok(0) => {}
                    Ok(count) => tracing::info!(mirrors = count, "mirror list refreshed"),
                    Err(error) => tracing::warn!(error = %error, "mirror list refresh failed"),
                }
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = refresh.notified() => {}
                    _ = tokio::time::sleep(Duration::from_secs(6 * 3600)) => {}
                }
            }
        });

        // Network-change detector: re-run DoH health and probes when the local address changes.
        let runtime = self.clone();
        let mut receiver = shutdown.subscribe();
        self.spawn(async move {
            let mut current = crate::util::network_id();
            loop {
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(10)) => {}
                }
                let next = crate::util::refresh_network_id();
                if next != current {
                    tracing::info!(from = %current, to = %next, "network changed");
                    current = next.clone();
                    *runtime.status_provider.current_network.write() = next;
                    // A remembered route may be unreachable on the new network. Force
                    // new connections to re-race routes while still testing the
                    // last-good IP first.
                    runtime.engine.on_network_change();
                    // Clearing the plans is not enough on its own: the pooled
                    // sockets still point at the old network's addresses, so the
                    // next request would reuse one instead of opening a
                    // connection that re-races. Same swap as `resume`.
                    runtime.upstream.retire_pools();
                    // Cached resolver answers belong to the old network
                    crate::proxy::clear_dns_cache();
                    tokio::select! {
                        _ = receiver.changed() => break,
                        _ = runtime.resolver.health_check() => {}
                    }
                    runtime.warm_backoff.lock().clear();
                    tokio::select! {
                        _ = receiver.changed() => break,
                        _ = runtime.warm_groups() => {}
                    }
                }
            }
        });

        // WinINet keeps serving a cached PAC until told the settings changed,
        // and Chromium keys its in-memory PAC cache on the URL. A changed
        // script therefore changes the configured URL, and the re-apply makes
        // every browser re-fetch it.
        let mut watch = PacWatch::default();
        // Record the baseline at once: the first event must measure against
        // the applied state, not become the baseline itself.
        watch.poll(
            self.config.revision(),
            self.status.paused(),
            || self.pac_script(),
            || self.pac_refresh_eligible(),
        );
        let runtime = self.clone();
        let mut receiver = shutdown.subscribe();
        let mut revision_rx = runtime.config.revision_watch();
        self.spawn(async move {
            loop {
                tokio::select! {
                    _ = receiver.changed() => break,
                    Ok(_) = revision_rx.changed() => {},
                }
                let revision = runtime.config.revision();
                let paused = runtime.status.paused();
                let script = || runtime.pac_script();
                let eligible = || runtime.pac_refresh_eligible();
                if watch.poll(revision, paused, script, eligible) {
                    runtime.apply_system_proxy_async();
                }
            }
        });
    }
}
