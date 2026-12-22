use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use serde_json::json;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::ca::{CaStatus, CertificateAuthority};
use crate::cache::CacheManager;
use crate::catalog::{CatalogManager, RefreshReport};
use crate::config::{AppConfig, ConfigManager, GroupConfig, ProxyMode, RoutePolicy};
use crate::decision::DecisionEngine;
use crate::ip_tester::TlsContext;
use crate::logging;
use crate::paths::Paths;
use crate::proxy::{self, ProxyContext, ProxyHandle, UpstreamPool};
use crate::resolver::Resolver;
use crate::status::{DomainDiagnostics, StatusStore};
use crate::system_proxy::{SystemProxyManager, SystemProxyStatus};
use crate::user_ips;
mod admin;
mod probe;
mod tasks;

#[cfg(test)]
mod tests;

use crate::util::{network_id, now};

/// Shared view used by `/hakimi/status`, the CLI and the C ABI.
struct StatusProvider {
    config: Arc<ConfigManager>,
    cache: Arc<CacheManager>,
    catalogs: Arc<CatalogManager>,
    resolver: Arc<Resolver>,
    ca: Arc<CertificateAuthority>,
    status: Arc<StatusStore>,
    upstream: Arc<UpstreamPool>,
    started_at: DateTime<Utc>,
    proxy_running: Arc<AtomicBool>,
    proxy_listen: Arc<RwLock<Option<SocketAddr>>>,
    proxy_error: Arc<RwLock<Option<String>>>,
    proxy_applied: Arc<RwLock<Option<bool>>>,
    current_network: Arc<RwLock<String>>,
    /// Config revision + the exact domain set the UI snapshot needs, kept in
    /// display order so a status poll does not have to sort it again.
    wanted_cache: RwLock<Option<(u64, Arc<Vec<String>>)>>,
}

impl StatusProvider {
    fn wanted_domains(&self, config: &AppConfig, revision: u64) -> Arc<Vec<String>> {
        if let Some((cached_revision, wanted)) = self.wanted_cache.read().as_ref() {
            if *cached_revision == revision {
                return wanted.clone();
            }
        }
        let mut wanted: Vec<String> = config
            .groups
            .iter()
            .flat_map(|group| group.exact_domains())
            .map(str::to_owned)
            .collect();
        wanted.sort_unstable();
        wanted.dedup();
        let wanted = Arc::new(wanted);
        *self.wanted_cache.write() = Some((revision, wanted.clone()));
        wanted
    }

    /// The snapshot the UI polls. It carries the diagnostics of the exact
    /// domains of the configured groups, because that is all the UI shows.
    ///
    /// Sending every visited domain made the payload grow with the session:
    /// 8192 domains meant 1.4 MB and 40 ms of building and serializing per
    /// poll. The counts still cover every domain.
    fn snapshot_json(&self) -> serde_json::Value {
        self.snapshot_json_inner(false)
    }

    /// The same snapshot with every known domain, for the diagnostics export.
    fn snapshot_json_full(&self) -> serde_json::Value {
        self.snapshot_json_inner(true)
    }

    fn snapshot_json_inner(&self, every_domain: bool) -> serde_json::Value {
        let (config, config_revision) = self.config.snapshot_with_revision();
        // The CA state is polled every second by the UI; a stale snapshot is
        // served straight away and re-probed on the blocking pool so a poll
        // never waits for `security(1)`.
        let ca = self.ca.status_cached();
        let catalogs = self.catalogs.status();
        let groups = self.status.groups_snapshot(&config);
        // Serialize borrowed values: the status map stores shared records, and
        // serde does not implement Serialize for Arc without the `rc` feature.
        let (domains, counts) = if every_domain {
            self.status.domains_snapshot_with_counts()
        } else {
            let wanted = self.wanted_domains(&config, config_revision);
            self.status.domains_for_with_counts(&wanted)
        };
        let domains: Vec<&DomainDiagnostics> = domains.iter().map(Arc::as_ref).collect();
        let cache = self.cache.stats();
        let listen = *self.proxy_listen.read();
        let pac_url = listen.map(|addr| format!("http://{addr}/proxy.pac"));
        let proxy_error = self.proxy_error.read().clone();
        // The snapshot must not touch the OS proxy: it is polled every second
        // by the UI. The last apply result is recorded by the runtime instead.
        let proxy_applied = *self.proxy_applied.read();
        let mut warnings = Vec::new();
        if !ca.installed {
            warnings.push("ca_untrusted");
        }
        if config.proxy.mode != ProxyMode::Off
            && config.proxy.takeover
            && self.proxy_running.load(Ordering::SeqCst)
            && proxy_applied == Some(false)
        {
            warnings.push("proxy_not_applied");
        }
        json!({
            "app": "hakimi",
            "version": env!("CARGO_PKG_VERSION"),
            "startedAt": self.started_at,
            "paused": self.status.paused(),
            "networkId": self.current_network.read().clone(),
            "warnings": warnings,
            "proxy": {
                "running": self.proxy_running.load(Ordering::SeqCst),
                "listen": listen.map(|addr| addr.to_string()),
                "mode": match config.proxy.mode {
                    ProxyMode::Pac => "pac",
                    ProxyMode::Http => "http",
                    ProxyMode::Off => "off",
                },
                "pacUrl": pac_url,
                "applied": proxy_applied,
                "error": proxy_error,
            },
            "ca": ca,
            "catalogs": catalogs,
            "dohHealth": self.resolver.health_snapshot(),
            "dohStats": self.resolver.stats_snapshot(),
            "upstream": self.upstream.stats_json(),
            "cache": cache,
            "logDropped": crate::logging::dropped_events(),
            "counts": counts,
            "groups": groups,
            "domains": domains,
        })
    }
}

/// What `start` does with the OS proxy setting.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StartPolicy {
    /// Apply it when the config asks for it.
    Apply,
    /// Roll back a stale takeover of ours, apply nothing.
    Release,
    /// Read and write nothing; the flag belongs to this run only.
    Skip,
}

#[derive(Default)]
struct PacWatch {
    revision: u64,
    paused: Option<bool>,
    script: Option<String>,
}

impl PacWatch {
    /// True means the script changed while the PAC takeover is ours
    /// The first poll only records a baseline
    fn poll(
        &mut self,
        revision: u64,
        paused: bool,
        script: impl FnOnce() -> String,
        eligible: impl FnOnce() -> bool,
    ) -> bool {
        if self.paused == Some(paused) && self.revision == revision {
            return false;
        }
        self.paused = Some(paused);
        self.revision = revision;
        let current = script();
        let changed = self
            .script
            .as_deref()
            .is_some_and(|previous| previous != current.as_str());
        self.script = Some(current);
        changed && eligible()
    }
}

/// Top-level core runtime. The desktop shell (C ABI) and CLI share this object.
pub struct HakimiRuntime {
    paths: Paths,
    config: Arc<ConfigManager>,
    cache: Arc<CacheManager>,
    catalogs: Arc<CatalogManager>,
    resolver: Arc<Resolver>,
    ca: Arc<CertificateAuthority>,
    tls: Arc<TlsContext>,
    status: Arc<StatusStore>,
    engine: Arc<DecisionEngine>,
    upstream: Arc<UpstreamPool>,
    mirrors: Arc<crate::mirror::MirrorList>,
    /// Wakes the mirror refresh task when the configured source changes, so a
    /// newly enabled/custom list is fetched now instead of up to six hours later.
    mirror_refresh: Arc<tokio::sync::Notify>,
    system_proxy: Arc<SystemProxyManager>,
    status_provider: Arc<StatusProvider>,
    proxy_running: Arc<AtomicBool>,
    proxy_listen: Arc<RwLock<Option<SocketAddr>>>,
    proxy_error: Arc<RwLock<Option<String>>>,
    proxy_applied: Arc<RwLock<Option<bool>>>,
    handle: RwLock<Option<ProxyHandle>>,
    /// Raw relay listener, present only while `advanced.relay.enabled` is set.
    /// Kept separate from `handle` so the proxy stop path is untouched when the
    /// feature is off.
    #[cfg(not(target_os = "android"))]
    relay: RwLock<Option<crate::relay::RelayHandle>>,
    shutdown: RwLock<Option<watch::Sender<bool>>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    started: AtomicBool,
    /// The background half is up (boot sequence, network detector, flush).
    /// TUN mode starts it without the HTTP listener, so it has its own flag.
    background_started: AtomicBool,
    /// Bounds concurrent diagnostic probes so one sweep does not open dozens
    /// of TLS connections at once.
    probe_gate: Arc<Semaphore>,
    /// Per-domain warm-up backoff: domains whose last warm-up failed are
    /// re-tried on a growing interval instead of on every warm trigger.
    warm_backoff: Mutex<HashMap<String, (u32, Instant)>>,
    /// Serializes the OS proxy writes: apply/restore/disable each run several
    /// OS commands and must not interleave (the manual re-apply button races
    /// the network-change monitor).
    proxy_write: Mutex<()>,
    /// Monotonic intent counter for OS proxy writes. Every apply/release/
    /// disable captures a sequence when the intent happens; a write that
    /// lands after a newer intent was captured is skipped, so a toggle race
    /// resolves to the last user action instead of the last scheduler winner.
    proxy_intent: AtomicU64,
    /// Merge concurrent probe sweeps: a sweep arriving while another runs
    /// waits for it and skips its own pass.
    sweep_gate: tokio::sync::Mutex<()>,
    sweep_epoch: AtomicU64,
    sweep_done: AtomicU64,
    started_at: DateTime<Utc>,
}

impl Drop for HakimiRuntime {
    /// The routes file is a hint and writes are deferred. One-shot commands
    /// never start the background checkpoint, so the last flush happens here.
    fn drop(&mut self) {
        self.cache.stop_auto_flush();
        self.cache.flush_if_dirty();
    }
}

/// The first warm attempt can race DoH resolution and fail without any route
/// to dial. Give the resolver a quiet moment before trying once more.
const WARM_RETRY_DELAY: Duration = Duration::from_millis(1500);

impl HakimiRuntime {
    pub fn new(data_dir: Option<PathBuf>) -> Result<Arc<Self>> {
        crate::util::install_crypto_provider();
        let paths = match data_dir {
            Some(path) => Paths::new(path),
            None => Paths::default_location()?,
        };
        paths.ensure()?;
        let config = Arc::new(ConfigManager::load_or_create(&paths)?);
        // A host that installs its own subscriber (the CLI, to add stderr
        // output) keeps it; the runtime only fills the default.
        if !logging::initialized() {
            logging::init(&paths, &config.snapshot().log.level)?;
        }
        let cache = Arc::new(CacheManager::load(paths.state_file())?);
        let catalogs = CatalogManager::load(&paths, config.clone(), cache.clone())?;
        let ca = CertificateAuthority::load_or_create(&paths)?;
        let tls = TlsContext::new()?;
        let status = Arc::new(StatusStore::new());
        let resolver = Resolver::new(cache.clone(), config.clone(), catalogs.clone());
        let engine = DecisionEngine::new(
            config.clone(),
            cache.clone(),
            catalogs.clone(),
            resolver.clone(),
            tls.clone(),
            status.clone(),
        );
        let upstream = UpstreamPool::new(engine.clone(), tls.clone(), &config.snapshot());
        let mirrors = Arc::new(crate::mirror::MirrorList::load(Some(
            paths.mirror_list_file(),
        )));
        let system_proxy = Arc::new(SystemProxyManager::new(paths.system_proxy_state_file()));
        let started_at = now();
        let proxy_running = Arc::new(AtomicBool::new(false));
        let proxy_listen = Arc::new(RwLock::new(None));
        let proxy_error = Arc::new(RwLock::new(None));
        let proxy_applied = Arc::new(RwLock::new(None));
        let current_network = Arc::new(RwLock::new(network_id()));
        let status_provider = Arc::new(StatusProvider {
            config: config.clone(),
            cache: cache.clone(),
            catalogs: catalogs.clone(),
            resolver: resolver.clone(),
            ca: ca.clone(),
            status: status.clone(),
            upstream: upstream.clone(),
            started_at,
            proxy_running: proxy_running.clone(),
            proxy_listen: proxy_listen.clone(),
            proxy_error: proxy_error.clone(),
            proxy_applied: proxy_applied.clone(),
            current_network,
            wanted_cache: RwLock::new(None),
        });
        let runtime = Arc::new(Self {
            paths,
            config,
            cache,
            catalogs,
            resolver,
            ca,
            tls,
            status,
            engine,
            upstream,
            mirrors,
            mirror_refresh: Arc::new(tokio::sync::Notify::new()),
            system_proxy,
            status_provider,
            proxy_running,
            proxy_listen,
            proxy_error,
            proxy_applied,
            handle: RwLock::new(None),
            #[cfg(not(target_os = "android"))]
            relay: RwLock::new(None),
            shutdown: RwLock::new(None),
            tasks: Mutex::new(Vec::new()),
            started: AtomicBool::new(false),
            background_started: AtomicBool::new(false),
            probe_gate: Arc::new(Semaphore::new(8)),
            warm_backoff: Mutex::new(HashMap::new()),
            proxy_write: Mutex::new(()),
            proxy_intent: AtomicU64::new(0),
            sweep_gate: tokio::sync::Mutex::new(()),
            sweep_epoch: AtomicU64::new(0),
            sweep_done: AtomicU64::new(0),
            started_at,
        });
        // A previous crash may have left the OS proxy pointing at us.
        if runtime.system_proxy.saved_state_exists() {
            tracing::info!("found a saved system proxy state from a previous run");
        }
        Ok(runtime)
    }

    pub fn paths(&self) -> &Paths {
        &self.paths
    }

    pub fn config(&self) -> Arc<ConfigManager> {
        self.config.clone()
    }

    /// Shared decision engine, used by the Android TUN path to pick a Direct IP.
    pub fn engine(&self) -> Arc<crate::decision::DecisionEngine> {
        self.engine.clone()
    }

    pub fn cache(&self) -> Arc<CacheManager> {
        self.cache.clone()
    }

    pub fn catalogs(&self) -> Arc<CatalogManager> {
        self.catalogs.clone()
    }

    pub fn resolver(&self) -> Arc<Resolver> {
        self.resolver.clone()
    }

    pub fn ca(&self) -> Arc<CertificateAuthority> {
        self.ca.clone()
    }

    pub fn status(&self) -> Arc<StatusStore> {
        self.status.clone()
    }

    pub fn config_json(&self) -> serde_json::Value {
        serde_json::to_value(self.config.snapshot().as_ref()).unwrap_or(serde_json::Value::Null)
    }

    /// Bumped on every configuration mutation, so pollers can reuse a cached
    /// [`Self::config_json`] instead of re-serializing every tick.
    pub fn config_revision(&self) -> u64 {
        self.config.revision()
    }

    /// Bumped whenever the domain/pause state rendered by the desktop UI
    /// changes, so an idle poller can skip rebuilding the snapshot.
    pub fn status_revision(&self) -> u64 {
        self.status.revision()
    }

    pub fn status_json(&self) -> serde_json::Value {
        self.status_provider.snapshot_json()
    }

    /// Cheap, lock-free health read used by the Android service supervisor.
    pub fn is_proxy_running(&self) -> bool {
        self.proxy_running.load(Ordering::SeqCst)
    }

    pub fn is_started(&self) -> bool {
        self.started.load(Ordering::SeqCst)
    }

    /// Watches the shutdown signal raised by `stop()` or by `/hakimi/stop`.
    /// `None` before the runtime is started, which is also when there is no
    /// proxy to signal it.
    pub fn shutdown_receiver(&self) -> Option<watch::Receiver<bool>> {
        self.shutdown.read().as_ref().map(watch::Sender::subscribe)
    }

    pub fn pac_url(&self) -> Option<String> {
        (*self.proxy_listen.read()).map(|addr| format!("http://{addr}/proxy.pac"))
    }

    /// Base URL of the local proxy, once it is listening.
    pub fn proxy_url(&self) -> Option<String> {
        (*self.proxy_listen.read()).map(|addr| format!("http://{addr}"))
    }

    pub fn pac_script(&self) -> String {
        let config = self.config.snapshot();
        let addr = (*self.proxy_listen.read())
            .unwrap_or_else(|| SocketAddr::new(config.proxy.bind, config.proxy.port));
        crate::pac::generate(&config, addr, self.status.paused())
    }

    fn pac_refresh_eligible(&self) -> bool {
        let config = self.config.snapshot();
        config.proxy.mode == ProxyMode::Pac
            && config.proxy.takeover
            && *self.proxy_applied.read() == Some(true)
            && self.is_started()
    }

    pub fn started_at(&self) -> DateTime<Utc> {
        self.started_at
    }

    pub async fn start(self: &Arc<Self>) -> Result<()> {
        self.start_inner(StartPolicy::Apply).await
    }

    /// Like [`Self::start`], but leaves the OS proxy untouched: used when the
    /// startup environment check failed, so a broken setup does not take over
    /// the user's network. A stale takeover from a previous run is still rolled
    /// back, so browsing keeps working (direct) while the environment is fixed.
    pub async fn start_deferring_proxy(self: &Arc<Self>) -> Result<()> {
        self.start_inner(StartPolicy::Release).await
    }

    /// Start without reading or writing the OS proxy setting at all. The CLI's
    /// `serve --no-takeover` uses it, so a one-off flag never ends up in the
    /// config and never disables a proxy the user configured themselves.
    pub async fn start_without_takeover(self: &Arc<Self>) -> Result<()> {
        self.start_inner(StartPolicy::Skip).await
    }

    /// Start only the background half: the boot sequence (catalog refresh, DoH
    /// health, group warm-up), the network-change detector and the cache flush.
    /// TUN mode has no HTTP listener to bind but still needs all of them.
    ///
    /// Must run inside the tokio runtime. Idempotent, and `stop_background`
    /// ends it.
    pub fn start_background(self: &Arc<Self>) {
        self.start_background_tasks();
    }

    fn start_background_tasks(self: &Arc<Self>) -> bool {
        if self.background_started.swap(true, Ordering::SeqCst) {
            return false;
        }
        // Only the remembered routes reach the disk, and only when they changed.
        // The checkpoint bounds what a crash can lose; shutdown does a final
        // flush, so the request path never touches the disk.
        self.cache
            .clone()
            .start_auto_flush(crate::cache::CHECKPOINT_INTERVAL);
        let (shutdown_tx, _) = watch::channel(false);
        *self.shutdown.write() = Some(shutdown_tx.clone());
        self.spawn_background_tasks(shutdown_tx);
        tracing::info!("hakimi background tasks started");
        true
    }

    /// Stop what [`Self::start_background`] started. A full `start` owns the
    /// tasks itself, so this defers to `stop` in that case.
    pub async fn stop_background(self: &Arc<Self>) {
        if self.started.load(Ordering::SeqCst) {
            return;
        }
        self.cache.stop_auto_flush();
        let was_background = self.background_started.swap(false, Ordering::SeqCst);
        if was_background {
            if let Some(shutdown) = self.shutdown.write().take() {
                let _ = shutdown.send(true);
            }
        }
        self.join_tasks().await;
        if was_background {
            let cache = Arc::clone(&self.cache);
            let _ = tokio::task::spawn_blocking(move || cache.flush_if_dirty()).await;
        }
    }

    async fn start_inner(self: &Arc<Self>, policy: StartPolicy) -> Result<()> {
        if self.started.load(Ordering::SeqCst) {
            return Ok(());
        }
        let started_background = self.start_background_tasks();
        let shutdown_tx = self
            .shutdown
            .read()
            .clone()
            .expect("background tasks hold a shutdown sender");
        let config = self.config.snapshot();

        if config.proxy.mode != ProxyMode::Off {
            let status_provider = self.status_provider.clone();
            let status_json = Arc::new(move |every: bool| {
                if every {
                    status_provider.snapshot_json_full()
                } else {
                    status_provider.snapshot_json()
                }
            });
            // `/hakimi/stop` only raises the shutdown signal; the caller of
            // `stop()` still performs the flush and the OS-proxy restore.
            let on_stop = {
                let shutdown = shutdown_tx.clone();
                Arc::new(move || {
                    let _ = shutdown.send(true);
                }) as Arc<dyn Fn() + Send + Sync>
            };
            let on_pause = {
                let runtime = Arc::clone(self);
                Arc::new(move || runtime.pause()) as Arc<dyn Fn() + Send + Sync>
            };
            let on_resume = {
                let runtime = Arc::clone(self);
                Arc::new(move || runtime.resume()) as Arc<dyn Fn() + Send + Sync>
            };
            let ctx = ProxyContext::new(
                self.engine.clone(),
                self.ca.clone(),
                self.config.clone(),
                self.cache.clone(),
                self.catalogs.clone(),
                self.status.clone(),
                self.resolver.clone(),
                self.tls.clone(),
                self.upstream.clone(),
                self.mirrors.clone(),
                status_json,
                on_stop,
                on_pause,
                on_resume,
            );
            let bind = SocketAddr::new(config.proxy.bind, config.proxy.port);
            let handle = match proxy::start(ctx, bind).await {
                Ok(handle) => handle,
                Err(error) => {
                    if started_background {
                        self.stop_background().await;
                    }
                    return Err(error)
                        .with_context(|| format!("starting local proxy on {bind}"));
                }
            };
            *self.proxy_listen.write() = Some(handle.local_addr);
            self.proxy_running.store(true, Ordering::SeqCst);
            tracing::info!(addr = %handle.local_addr, "local proxy started");
            *self.handle.write() = Some(handle);
        }

        if config.proxy.mode == ProxyMode::Off {
            // The restore runs OS commands with polling sleeps (up to seconds
            // per hung child); `spawn_blocking` keeps that off the async
            // worker while still settling the OS state before start returns,
            // so a following apply cannot race the snapshot removal.
            let this = Arc::clone(self);
            let _ = tokio::task::spawn_blocking(move || this.restore_system_proxy()).await;
        } else {
            match policy {
                // The caller (the UI state machine) owns OS-proxy policy; the
                // only thing handled here is a stale takeover of ours from a
                // previous run — this is the first moment `pac_url()` is known
                // (post-bind).
                StartPolicy::Release => {
                    tracing::info!("started without applying the system proxy");
                    let this = Arc::clone(self);
                    let _ = tokio::task::spawn_blocking(move || this.release_system_proxy()).await;
                }
                StartPolicy::Skip => {
                    tracing::info!("started without touching the system proxy");
                    *self.proxy_applied.write() = None;
                }
                StartPolicy::Apply => {
                    if self.status.paused() {
                        // Started paused: the system proxy stays untouched
                        // until the user resumes.
                        tracing::info!("started paused; the system proxy stays untouched");
                        *self.proxy_applied.write() = None;
                    } else if config.proxy.takeover {
                        // The apply records `proxy_applied`/`proxy_error` itself.
                        // It spawns child processes and polls their exit with a
                        // 20 ms sleep, so it belongs on the blocking pool —
                        // awaiting it keeps the ordering without starving the
                        // worker thread.
                        let this = Arc::clone(self);
                        match tokio::task::spawn_blocking(move || this.apply_system_proxy()).await {
                            Ok(Err(error)) => {
                                tracing::error!(error = %error, "failed to apply the system proxy");
                            }
                            Err(error) => {
                                tracing::error!(error = %error, "system proxy apply task failed");
                            }
                            Ok(Ok(_)) => {}
                        }
                    } else {
                        *self.proxy_applied.write() = None;
                    }
                }
            }
        }

        let ca_status = self.ca.status();
        if !ca_status.installed {
            tracing::warn!(
                error = ?ca_status.error,
                "local CA is not trusted; MITM strategies will show certificate errors"
            );
        }

        // Off unless the user turned it on. A failure here is reported but must
        // not stop the proxy: the relay is an auxiliary path, and a bad target
        // should not take browsing down with it.
        #[cfg(not(target_os = "android"))]
        if config.advanced.relay.enabled {
            match crate::relay::start(&config.advanced.relay, Some(self.resolver.clone())).await {
                Ok(handle) => {
                    tracing::info!(addr = %handle.local_addr(), "raw relay started");
                    *self.relay.write() = Some(handle);
                }
                Err(error) => {
                    tracing::error!(error = %error, "failed to start the raw relay");
                }
            }
        }

        self.started.store(true, Ordering::SeqCst);
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            data_dir = %self.paths.root().display(),
            network_id = %self.status_provider.current_network.read(),
            catalog_version = self.config.snapshot().catalog_version,
            "hakimi runtime started"
        );
        Ok(())
    }

    pub async fn stop(self: &Arc<Self>) -> Result<()> {
        self.cache.stop_auto_flush();
        let was_started = self.started.swap(false, Ordering::SeqCst);
        let was_background = self.background_started.swap(false, Ordering::SeqCst);
        if was_started || was_background {
            if let Some(shutdown) = self.shutdown.write().take() {
                let _ = shutdown.send(true);
            }
        }
        let handle = self.handle.write().take();
        if let Some(handle) = handle {
            handle.stop().await;
        }
        // `take()` on an absent relay is a no-op, so the default build pays one
        // uncontended lock and nothing else.
        #[cfg(not(target_os = "android"))]
        {
            let relay = self.relay.write().take();
            if let Some(relay) = relay {
                relay.stop().await;
            }
        }
        self.proxy_running.store(false, Ordering::SeqCst);
        *self.proxy_listen.write() = None;
        self.join_tasks().await;
        // Always restore: a previous process may have crashed while the OS proxy pointed at us.
        // Same pattern as the flush below: the restore spawns and polls child
        // processes, so it runs on the blocking pool — awaiting it still
        // guarantees the OS state is settled before the caller proceeds.
        let restore = Arc::clone(self);
        if let Err(error) = tokio::task::spawn_blocking(move || restore.restore_system_proxy())
            .await
            .map_err(anyhow::Error::from)?
        {
            tracing::warn!(error = %error, "failed to restore the system proxy");
        }
        // Final flush so the routes since the last checkpoint survive shutdown.
        // The write includes an fsync, so keep it off the async worker the
        // same way the auto-flush task does.
        let cache = Arc::clone(&self.cache);
        let _ = tokio::task::spawn_blocking(move || cache.flush_if_dirty()).await;
        tracing::info!("hakimi runtime stopped");
        Ok(())
    }

    /// Join every background task, aborting the ones that outlive the timeout.
    async fn join_tasks(self: &Arc<Self>) {
        let tasks: Vec<JoinHandle<()>> = std::mem::take(&mut *self.tasks.lock());
        for mut task in tasks {
            // Dropping a JoinHandle on timeout merely detaches the task. Abort
            // it explicitly so a slow sweep cannot keep running (and rewriting
            // status/cache) after the runtime has stopped.
            if tokio::time::timeout(Duration::from_secs(2), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
    }

    /// The result of the last system-proxy write. `None` means no takeover is
    /// active (off/deferred), which is not a failure. This reads memory only;
    /// the OS is never queried from the UI poll path.
    pub fn system_proxy_applied(&self) -> bool {
        self.proxy_applied.read().unwrap_or(true)
    }

    /// Whether a takeover is recorded at all: `true` covers a successful apply
    /// and one that failed (the intent is still ours to retry); `false` means
    /// nothing is installed — off, deferred, released or abandoned. The fix
    /// page uses this to keep from claiming 已写入 before the first apply.
    pub fn system_proxy_takeover_active(&self) -> bool {
        self.proxy_applied.read().is_some()
    }

    /// Read the OS back to see whether the takeover we installed is still in
    /// place. `Some(true)` means it was changed or switched off by someone
    /// else; `None` means there is nothing to check or the OS could not be
    /// read, which callers must treat as "unknown", never as "lost".
    ///
    /// This queries the OS (macOS spawns `scutil --proxy`), so it belongs on
    /// the environment probe thread, not on the UI thread.
    pub fn takeover_lost(&self) -> Option<bool> {
        if *self.proxy_applied.read() != Some(true) {
            return None;
        }
        match self.config.snapshot().proxy.mode {
            ProxyMode::Pac => {
                let url = self.pac_url()?;
                self.system_proxy
                    .still_ours(ProxyMode::Pac, &url)
                    .map(|ours| !ours)
            }
            ProxyMode::Http => {
                let listen = (*self.proxy_listen.read())?;
                self.system_proxy
                    .still_ours(ProxyMode::Http, &listen.to_string())
                    .map(|ours| !ours)
            }
            ProxyMode::Off => None,
        }
    }

    /// Give the takeover up because someone else changed the system proxy.
    ///
    /// The core is paused, any service that still points at us is switched
    /// off, and the snapshot is dropped: restoring it later would put our
    /// captured state on top of the settings the new owner just wrote.
    fn proxy_write_seq(&self) -> u64 {
        self.proxy_intent.fetch_add(1, Ordering::SeqCst) + 1
    }

    /// True when a newer write intent was captured after `seq`: this
    /// operation's outcome is obsolete and must not touch the OS or the
    /// status fields the newer intent now owns.
    fn proxy_write_stale(&self, seq: u64) -> bool {
        self.proxy_intent.load(Ordering::SeqCst) > seq
    }

    pub fn abandon_takeover(self: &Arc<Self>) {
        self.pause();
        self.disable_system_proxy_inner(self.proxy_write_seq());
        self.system_proxy.forget();
        *self.proxy_error.write() = Some("system proxy was changed by another program".to_string());
        tracing::warn!(
            "acceleration interrupted: the system proxy no longer points at this instance"
        );
    }

    /// [`Self::abandon_takeover`] on a worker thread: the proxy write runs
    /// several OS commands and must never block the UI thread, same as
    /// [`Self::apply_system_proxy_async`].
    pub fn abandon_takeover_async(self: &Arc<Self>) {
        let runtime = self.clone();
        std::thread::spawn(move || runtime.abandon_takeover());
    }

    /// Disable a PAC takeover that points at this instance. Only this
    /// instance's own PAC is touched; a user-configured proxy is left alone.
    pub fn disable_system_proxy(&self) {
        self.disable_system_proxy_inner(self.proxy_write_seq());
    }

    fn disable_system_proxy_inner(&self, seq: u64) {
        let _write = self.proxy_write.lock();
        if self.proxy_write_stale(seq) {
            return;
        }
        self.disable_system_proxy_unlocked();
    }

    fn disable_system_proxy_unlocked(&self) {
        *self.proxy_applied.write() = None;
        *self.proxy_error.write() = None;
        let Some(url) = self.pac_url() else {
            return;
        };
        // This is a one-shot check at startup, not a periodic probe. The
        // readable mirror is checked too: Chromium reads it directly, so a
        // stale takeover can still be live there after the WinINet blob lost
        // the PAC (for example when a write was not persisted).
        let ours = self
            .system_proxy
            .status(Some(ProxyMode::Pac), Some(url.clone()))
            .map(|status| status.applied)
            .unwrap_or(false)
            || self
                .system_proxy
                .legacy_pac_url()
                .as_deref()
                .is_some_and(|stored| crate::pac::same_url(stored, &url));
        if ours {
            tracing::info!("stale PAC takeover found; switching it off");
            self.system_proxy.pac_disable();
        }
    }

    pub fn apply_system_proxy(&self) -> Result<SystemProxyStatus> {
        let seq = self.proxy_write_seq();
        self.apply_system_proxy_inner(seq)
    }

    /// Apply the OS proxy on a worker thread: the write runs several OS
    /// commands and must never block the UI thread.
    ///
    /// The switch can be flipped before the listener has bound, and the PAC URL
    /// only exists after that. Waiting for it here keeps a fast toggle from
    /// returning silently with acceleration "on" and the OS proxy still off.
    pub fn apply_system_proxy_async(self: &Arc<Self>) {
        let seq = self.proxy_write_seq();
        let runtime = self.clone();
        std::thread::spawn(move || {
            if !runtime.wait_for_listener(Duration::from_secs(3)) {
                tracing::warn!("system proxy not applied: the local proxy is not listening");
                *runtime.proxy_error.write() =
                    Some("the local proxy was not listening when the proxy was applied".into());
                return;
            }
            if let Err(error) = runtime.apply_system_proxy_inner(seq) {
                tracing::error!(error = %error, "failed to apply the system proxy");
            }
        });
    }

    fn wait_for_listener(&self, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            if self.proxy_listen.read().is_some() {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    pub fn disable_system_proxy_async(self: &Arc<Self>) {
        let seq = self.proxy_write_seq();
        let runtime = self.clone();
        std::thread::spawn(move || {
            runtime.disable_system_proxy_inner(seq);
        });
    }

    /// Hand the OS proxy back while the process keeps running.
    ///
    /// Pausing only flips the PAC to DIRECT; the system still points at this
    /// instance and the user's own proxy never comes back. Stopping
    /// acceleration has to put the pre-takeover snapshot back, and fall back to
    /// switching our PAC off when no snapshot exists (a snapshot written by an
    /// older build, or a takeover whose state file is gone).
    pub fn release_system_proxy(&self) {
        self.release_system_proxy_seq(self.proxy_write_seq());
    }

    fn release_system_proxy_seq(&self, seq: u64) {
        let _write = self.proxy_write.lock();
        if self.proxy_write_stale(seq) {
            return;
        }
        if !self.system_proxy.saved_state_exists() {
            self.disable_system_proxy_unlocked();
            return;
        }
        match self.restore_system_proxy_unlocked() {
            Ok(_) => {
                // A snapshot written before the sanitizer (or by a killed run)
                // can still put our own PAC back; never leave the system
                // pointing at a proxy that is no longer accelerating.
                self.disable_system_proxy_unlocked();
                tracing::info!("system proxy released");
            }
            Err(error) => {
                tracing::warn!(error = %error, "failed to release the system proxy");
                self.disable_system_proxy_unlocked();
            }
        }
    }

    pub fn release_system_proxy_async(self: &Arc<Self>) {
        let seq = self.proxy_write_seq();
        let runtime = self.clone();
        std::thread::spawn(move || runtime.release_system_proxy_seq(seq));
    }

    /// Restore OS proxy settings saved by a previous `serve` (also usable from a separate
    /// process after the proxy was terminated). Terminal cleanup: this runs
    /// regardless of any pending intent.
    pub fn restore_system_proxy(&self) -> Result<bool> {
        let _write = self.proxy_write.lock();
        self.restore_system_proxy_unlocked()
    }

    fn restore_system_proxy_unlocked(&self) -> Result<bool> {
        let result = self.system_proxy.restore();
        *self.proxy_applied.write() = None;
        *self.proxy_error.write() = match &result {
            Ok(_) => None,
            Err(error) => Some(format!("{error:#}")),
        };
        result
    }

    /// Restore for the paused state. The user's original settings come back
    /// instead of a DIRECT-only script, so coexisting tools (fixed-proxy
    /// setups like v2rayN) keep working while acceleration is paused. A newer
    /// intent wins: if the user resumed while this restore was in flight, the
    /// stale restore aborts and the re-apply owns the outcome.
    pub fn restore_system_proxy_if_current(&self, seq: u64) -> Result<bool> {
        let _write = self.proxy_write.lock();
        if self.proxy_write_stale(seq) {
            return Ok(false);
        }
        self.restore_system_proxy_unlocked()
    }

    fn apply_system_proxy_inner(&self, seq: u64) -> Result<SystemProxyStatus> {
        let _write = self.proxy_write.lock();
        if self.proxy_write_stale(seq) {
            // A newer intent owns the outcome; do not clobber its state.
            return self.system_proxy.status(None, None);
        }
        let started = std::time::Instant::now();
        tracing::info!("applying the system proxy");
        let config = self.config.snapshot();
        if !config.proxy.takeover || config.proxy.mode == ProxyMode::Off {
            // Silent no-ops here are indistinguishable from a broken switch, so
            // say out loud why nothing was written.
            tracing::warn!(
                takeover = config.proxy.takeover,
                mode = ?config.proxy.mode,
                "system proxy takeover is off; nothing to apply"
            );
            *self.proxy_applied.write() = None;
            *self.proxy_error.write() = None;
            return self.system_proxy.status(Some(config.proxy.mode), None);
        }
        let Some(listen) = *self.proxy_listen.read() else {
            *self.proxy_applied.write() = None;
            *self.proxy_error.write() = None;
            return self.system_proxy.status(Some(config.proxy.mode), None);
        };
        let result = match config.proxy.mode {
            ProxyMode::Pac => {
                let script = crate::pac::generate(&config, listen, self.status.paused());
                self.system_proxy
                    .apply_pac(&crate::pac::versioned_url(listen, &script))
            }
            ProxyMode::Http => self.system_proxy.apply_http(listen),
            ProxyMode::Off => unreachable!(),
        };
        tracing::info!(
            elapsed_ms = started.elapsed().as_millis() as u64,
            "system proxy apply finished"
        );
        match &result {
            Ok(status) => {
                *self.proxy_applied.write() = Some(status.applied);
                *self.proxy_error.write() = status.error.clone().or_else(|| {
                    (!status.applied).then(|| "system proxy setting was not applied".into())
                });
                if status.applied {
                    if let Some(error) = &status.error {
                        tracing::warn!(
                            mode = %status.mode,
                            error = %error,
                            "system proxy applied with warnings"
                        );
                    }
                    tracing::info!(mode = %status.mode, "system proxy applied");
                } else {
                    tracing::warn!(
                        mode = %status.mode,
                        expected = ?status.expected,
                        current = ?status.current,
                        "system proxy setting was not applied"
                    );
                }
            }
            Err(error) => {
                *self.proxy_applied.write() = Some(false);
                *self.proxy_error.write() = Some(format!("{error:#}"));
                tracing::warn!(error = %error, "failed to apply the system proxy");
            }
        }
        result
    }

    pub fn pause(self: &Arc<Self>) {
        self.status.set_paused(true);
        // Pausing hands the system proxy back: the user's original settings
        // are restored instead of a DIRECT-only script staying applied, so
        // coexisting setups (fixed proxies like v2rayN) keep working while
        // paused. Resume re-applies the takeover.
        if *self.proxy_applied.read() == Some(true) {
            let seq = self.proxy_write_seq();
            let this = Arc::clone(self);
            // The restore runs OS child processes; keep it off the caller's
            // thread and let a newer intent (resume) win via the seq guard.
            std::thread::spawn(move || match this.restore_system_proxy_if_current(seq) {
                Ok(true) => tracing::info!("system proxy restored for the paused state"),
                Ok(false) => {}
                Err(error) => {
                    tracing::error!(error = %error, "failed to restore the system proxy on pause")
                }
            });
        }
        tracing::info!("hakimi paused");
    }

    pub fn resume(self: &Arc<Self>) {
        self.status.set_paused(false);
        // Connections pooled before the pause usually die while traffic is
        // not being intercepted; the first requests after the resume would
        // fail on them. Swap the pools so everything reopens fresh.
        self.upstream.retire_pools();
        let config = self.config.snapshot();
        if self.is_started() && config.proxy.takeover && config.proxy.mode != ProxyMode::Off {
            Arc::clone(self).apply_system_proxy_async();
        }
        tracing::info!("hakimi resumed");
    }

    /// Retire everything measured on the previous local path. New path-scoped
    /// resources go here and in `runtime/tests.rs` (the checklist test).
    pub fn on_network_change(&self) {
        *self.status_provider.current_network.write() = crate::util::network_id();
        self.engine.on_network_change();
        self.upstream.retire_pools();
        crate::proxy::clear_dns_cache();
        self.warm_backoff.lock().clear();
    }

    pub fn set_paused(self: &Arc<Self>, paused: bool) {
        if paused {
            self.pause();
        } else {
            self.resume();
        }
    }

    fn spawn<F>(self: &Arc<Self>, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle = tokio::spawn(future);
        self.tasks.lock().push(handle);
    }

    /// Cap for the warm-up backoff of domains whose warm-up keeps failing.
    const WARM_BACKOFF_MAX_SECS: u64 = 1800;
    /// Cap on the backoff map. Entries only clear on the next success, so
    /// without a bound a long session with catalog churn would accumulate a
    /// stale domain per failure forever.
    const WARM_BACKOFF_MAX_ENTRIES: usize = 4096;
}
