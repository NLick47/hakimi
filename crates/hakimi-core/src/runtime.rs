use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use chrono::{DateTime, Utc};
use parking_lot::{Mutex, RwLock};
use serde_json::json;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinHandle;

use crate::ca::{CaStatus, CertificateAuthority};
use crate::cache::CacheManager;
use crate::catalog::{CatalogManager, RefreshReport};
use crate::config::{AppConfig, ConfigManager, GroupConfig, ProxyMode, RoutePolicy, VerifyMode};
use crate::decision::DecisionEngine;
use crate::ip_tester::TlsContext;
use crate::strategy::TlsMode;
use crate::user_ips;
use crate::logging;
use crate::paths::Paths;
use crate::proxy::{self, ProxyContext, ProxyHandle, UpstreamPool};
use crate::resolver::Resolver;
use crate::status::{DomainDiagnostics, StatusStore};
use crate::system_proxy::{SystemProxyManager, SystemProxyStatus};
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

/// Whether any domain rule changed its certificate verification mode.
///
/// Only `verify` matters here: a rename or a homepage edit must not drop every
/// warm upstream connection in the process.
fn verify_modes_changed(current: &AppConfig, next: &AppConfig) -> bool {
    fn modes(config: &AppConfig) -> std::collections::HashMap<&str, VerifyMode> {
        config
            .groups
            .iter()
            .map(|group| (group.id.as_str(), group.verify))
            .collect()
    }
    modes(current) != modes(next)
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

/// Run a warm attempt, then release the concurrency slot while waiting before
/// the retry. Holding the slot through the backoff serialized the retry sleeps:
/// with N failing hosts and C slots, the next C hosts could not start their
/// first attempt until the previous C finished sleeping, even though no network
/// work was in flight.
async fn warm_with_retry<F, Fut>(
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
            logging::init(
                &paths,
                &config.snapshot().log.level,
                config.snapshot().log.format,
            )?;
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

    async fn start_inner(self: &Arc<Self>, policy: StartPolicy) -> Result<()> {
        if self.started.load(Ordering::SeqCst) {
            return Ok(());
        }
        // Only the remembered routes reach the disk, and only when they changed.
        // The checkpoint bounds what a crash can lose; shutdown does a final
        // flush, so the request path never touches the disk.
        self.cache
            .clone()
            .start_auto_flush(crate::cache::CHECKPOINT_INTERVAL);
        let config = self.config.snapshot();
        let (shutdown_tx, _) = watch::channel(false);
        *self.shutdown.write() = Some(shutdown_tx.clone());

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
            let handle = proxy::start(ctx, bind)
                .await
                .with_context(|| format!("starting local proxy on {bind}"))?;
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

        self.spawn_background_tasks(shutdown_tx);
        self.started.store(true, Ordering::SeqCst);
        tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            data_dir = %self.paths.root().display(),
            network_id = %self.status_provider.current_network.read(),
            catalog_version = self.config.snapshot().catalog_version,
            log_format = ?self.config.snapshot().log.format,
            "hakimi runtime started"
        );
        Ok(())
    }

    pub async fn stop(self: &Arc<Self>) -> Result<()> {
        self.cache.stop_auto_flush();
        let was_started = self.started.swap(false, Ordering::SeqCst);
        if was_started {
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
        // Always restore: a previous process may have crashed while the OS proxy pointed at us.
        // Same pattern as the flush below: the restore spawns and polls child
        // processes, so it runs on the blocking pool — awaiting it still
        // guarantees the OS state is settled before the caller proceeds.
        let restore = Arc::clone(self);
        if let Err(error) = async {
            tokio::task::spawn_blocking(move || restore.restore_system_proxy())
                .await
                .map_err(anyhow::Error::from)?
                .map_err(anyhow::Error::from)
        }
        .await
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

    pub fn set_paused(self: &Arc<Self>, paused: bool) {
        if paused {
            self.pause();
        } else {
            self.resume();
        }
    }

    pub async fn diagnose(&self, domain: &str) -> DomainDiagnostics {
        self.engine
            .decide_https(domain)
            .await
            .diagnostics
            .as_ref()
            .clone()
    }

    /// The download mirror list, for status output and manual refresh.
    pub fn mirrors(&self) -> &Arc<crate::mirror::MirrorList> {
        &self.mirrors
    }

    /// Fetch the remote mirror list. An empty source means mirroring is off.
    pub async fn refresh_mirrors(&self) -> Result<usize> {
        let source = self
            .config
            .snapshot()
            .advanced
            .download
            .mirror_source
            .clone();
        if source.trim().is_empty() {
            return Ok(0);
        }
        self.mirrors.refresh(&source).await
    }

    /// Push the configured host list into the pool so an edit applies to the
    /// next request instead of the next restart.
    fn apply_http1_hosts(&self) {
        let hosts = self.config.snapshot().advanced.http1_hosts.clone();
        self.upstream.set_http1_hosts(&hosts);
    }

    /// Replace the HTTP/1.1 host list and apply it to the running pool.
    /// A direct config write would leave the pool on the old matcher.
    pub fn set_http1_hosts(&self, hosts: Vec<String>) -> Result<()> {
        let mut next = self.config.snapshot().as_ref().clone();
        next.advanced.http1_hosts = hosts;
        self.update_config(next)
    }

    /// Wake the background mirror refresh task. Hosts that mutate the config
    /// through [`ConfigManager`] (instead of [`Self::update_config`]) call this
    /// after a source change so the new list is fetched now.
    pub fn request_mirror_refresh(&self) {
        self.mirror_refresh.notify_one();
    }

    pub async fn refresh_catalogs(&self, force: bool) -> Vec<Result<RefreshReport>> {
        let config = self.config.snapshot();
        let mut results = Vec::new();
        if !config.catalogs.ip.trim().is_empty() || !config.catalogs.ip_mirrors.is_empty() {
            results.push(self.catalogs.refresh_ip(force).await);
        }
        if !config.catalogs.doh.trim().is_empty() || !config.catalogs.doh_mirrors.is_empty() {
            results.push(self.catalogs.refresh_doh(force).await);
        }
        results
    }

    pub async fn refresh_catalog(&self, kind: &str, force: bool) -> Result<RefreshReport> {
        match kind {
            "ip" => self.catalogs.refresh_ip(force).await,
            "doh" => self.catalogs.refresh_doh(force).await,
            other => anyhow::bail!("unknown catalog kind `{other}` (expected ip or doh)"),
        }
    }

    pub async fn ca_status(&self) -> CaStatus {
        self.ca.status()
    }

    pub async fn doh_health(&self) -> Vec<crate::resolver::DohHealth> {
        self.resolver.health_check().await
    }

    pub fn ca_install(&self) -> Result<CaStatus> {
        self.ca.install()
    }

    pub fn ca_uninstall(&self) -> Result<CaStatus> {
        self.ca.uninstall()
    }

    pub fn ca_repair(&self) -> Result<CaStatus> {
        self.ca.repair()
    }

    pub fn ca_regenerate(&self) -> Result<CaStatus> {
        self.ca.regenerate()
    }

    pub fn set_group_enabled(&self, id: &str, enabled: bool) -> Result<AppConfig> {
        self.config.set_group_enabled(id, enabled)
    }

    pub fn set_group_enabled_visible(&self, id: &str, enabled: bool) -> Result<AppConfig> {
        self.config.set_group_enabled_visible(id, enabled)
    }

    pub fn set_group_hidden(&self, id: &str, hidden: bool) -> Result<AppConfig> {
        self.config.set_group_hidden(id, hidden)
    }

    pub fn set_group_default_route(&self, id: &str, route: RoutePolicy) -> Result<AppConfig> {
        self.config.set_group_default_route(id, route)
    }

    pub fn upsert_group(&self, group: GroupConfig) -> Result<AppConfig> {
        let saved = self.config.upsert_group(group)?;
        self.upstream.retire_pools();
        Ok(saved)
    }

    pub fn remove_group(&self, id: &str) -> Result<AppConfig> {
        self.config.remove_group(id)
    }

    // ---- 自定义 IP ----

    /// The user table as UI JSON, with the site group derived from the
    /// config's own matcher. Fetched on demand (a sheet opening), never by
    /// the status poll — the poll already carries `configJson`, so this map
    /// must not gain a per-tick serialization cost.
    pub fn user_ips_json(&self) -> serde_json::Value {
        let snapshot = self.config.routing_snapshot();
        let hosts: Vec<serde_json::Value> = snapshot
            .user_ips
            .entries()
            .iter()
            .map(|(host, ips)| {
                json!({
                    "host": host,
                    "ips": ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "count": ips.len(),
                    "group": user_ips::site_group_for(host, &snapshot.matcher),
                    "warn": user_ips::warn_for(host),
                })
            })
            .collect();
        json!({
            "hosts": hosts,
            "hostCount": snapshot.user_ips.host_count(),
            "ipCount": snapshot.user_ips.ip_count(),
        })
    }

    pub fn set_user_ip(&self, host: &str, ips: Vec<IpAddr>) -> Result<()> {
        self.config.mutate(|config| {
            config.user_ips.insert(host.to_string(), ips);
            Ok(())
        })?;
        Ok(())
    }

    /// Removing an absent entry is fine: the UI row is gone either way.
    pub fn remove_user_ip(&self, host: &str) -> Result<()> {
        self.config.mutate(|config| {
            config.user_ips.remove(host);
            Ok(())
        })?;
        Ok(())
    }

    /// The pure import preview: what would change, what would be dropped.
    /// Reads state only, so a UI can show it before anything is written.
    pub fn import_user_ips_preview(&self, text: &str) -> serde_json::Value {
        let parsed = user_ips::parse_text(text);
        let existing = &self.config.snapshot().user_ips;
        let mut new_count = 0usize;
        let mut replace_count = 0usize;
        // What the table would hold after applying: replaced hosts give back
        // their old lists before the import adds the new ones, so the cap is
        // checked against the real end state instead of the raw line count.
        let mut total_after: usize = existing.values().map(|ips| ips.len()).sum();
        let entries: Vec<serde_json::Value> = parsed
            .entries
            .iter()
            .map(|entry| {
                let is_new = !existing.contains_key(&entry.host);
                if is_new {
                    new_count += 1;
                } else {
                    replace_count += 1;
                }
                if let Some(old) = existing.get(&entry.host) {
                    total_after -= old.len();
                }
                total_after += entry.ips.len();
                json!({
                    "host": entry.host,
                    "ips": entry.ips.iter().map(|ip| ip.to_string()).collect::<Vec<_>>(),
                    "count": entry.ips.len(),
                    "dropped": entry.dropped,
                    "isNew": is_new,
                    "warn": user_ips::warn_for(&entry.host),
                })
            })
            .collect();
        json!({
            "entries": entries,
            "invalid": parsed.invalid,
            "newCount": new_count,
            "replaceCount": replace_count,
            "totalAfter": total_after,
            "overLimit": total_after > user_ips::MAX_USER_IPS_ENTRIES,
        })
    }

    /// Applies a previously previewed import and returns the number of
    /// applied hosts. `replace_all` empties the table first — the "maintain
    /// my whole catalog" path.
    pub fn apply_imported_user_ips(&self, text: &str, replace_all: bool) -> Result<usize> {
        let parsed = user_ips::parse_text(text);
        if parsed.entries.is_empty() {
            bail!("no importable entries");
        }
        if !parsed.invalid.is_empty() {
            bail!("{} line(s) could not be parsed", parsed.invalid.len());
        }
        self.config.mutate(|config| {
            if replace_all {
                config.user_ips.clear();
            }
            for entry in &parsed.entries {
                config
                    .user_ips
                    .insert(entry.host.clone(), entry.ips.clone());
            }
            Ok(())
        })?;
        Ok(parsed.entries.len())
    }

    pub fn export_user_ips_text(&self) -> String {
        user_ips::to_text(&self.config.snapshot().user_ips)
    }

    /// A one-shot TLS probe of a user-entered address: TCP + a full handshake
    /// carrying the host's real SNI, verified against the real certificate
    /// chain. The classification is the route race's own, so the UI's verdict
    /// words match the connection diagnostics (`cert_invalid` is the
    /// SNI-filtered fingerprint, `tcp_timeout` the dead address).
    pub async fn probe_user_ip(&self, host: &str, ip: IpAddr) -> serde_json::Value {
        let timeout = Duration::from_millis(self.config.snapshot().advanced.ip_timeout_ms);
        let sni = user_ips::probe_host_for(host);
        match self
            .tls
            .probe(ip, 443, &sni, TlsMode::Direct, None, None, timeout)
            .await
        {
            Ok(success) => json!({ "ok": true, "latencyMs": success.latency_ms }),
            Err(error) => probe_failure_json(&error),
        }
    }

    pub fn update_config(&self, config: AppConfig) -> Result<()> {
        let current = self.config.snapshot();
        if self.is_started() {
            if current.proxy != config.proxy {
                anyhow::bail!(
                    "proxy bind/port/mode/takeover changes require a restart; stop the runtime first"
                );
            }
            if current.advanced.upstream_idle_secs != config.advanced.upstream_idle_secs
                || current.advanced.upstream_max_idle_per_host
                    != config.advanced.upstream_max_idle_per_host
                || current.advanced.http1_max_concurrent != config.advanced.http1_max_concurrent
                // `DownloadManager` builds its connection semaphore once, at
                // construction. Accepting a new cap here would report success
                // while the old one keeps running.
                || current.advanced.download.max_conns != config.advanced.download.max_conns
            {
                anyhow::bail!(
                    "upstream pool and download connection limits require a restart; stop the runtime first"
                );
            }
            // `http1_hosts` is deliberately absent from that list: the pool
            // swaps its matcher in place, so an edited list applies to the next
            // request and keeps every warm connection. It is the one setting in
            // this section a user is expected to change while the proxy runs.
        }
        // Record which sections changed: settings edits are a common source of
        // "it stopped working" reports, and the diff points straight at cause.
        let sections: Vec<&str> = [
            ("groups", current.groups != config.groups),
            ("doh", current.doh != config.doh),
            ("catalogs", current.catalogs != config.catalogs),
            ("advanced", current.advanced != config.advanced),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name)
        .collect();
        if !sections.is_empty() {
            tracing::info!(sections = ?sections, "configuration updated");
        }
        // A new source (or the first enable) must take effect now, not after
        // the six-hour refresh tick.
        let mirror_source_changed =
            current.advanced.download.mirror_source != config.advanced.download.mirror_source;
        let http1_hosts_changed = current.advanced.http1_hosts != config.advanced.http1_hosts;
        // A pooled socket carries the verification mode it was opened with.
        // Switching a rule to `real` must not keep serving requests over a
        // connection whose certificate was never checked, so the pools are
        // retired like `upsert_group` does.
        let verify_changed = verify_modes_changed(&current, &config);
        let result = self.config.update(config);
        if result.is_ok() {
            self.engine.clear_route_rejections();
            if mirror_source_changed {
                self.mirror_refresh.notify_one();
            }
            if http1_hosts_changed {
                // Apply an edited host list to the running pool: the list is
                // the user's own, so an edit should not need a restart.
                self.apply_http1_hosts();
            }
            if verify_changed {
                self.upstream.retire_pools();
            }
        }
        result
    }

    pub fn export_diagnostics(&self) -> Result<PathBuf> {
        // The export carries every known domain; the polled snapshot only the
        // ones the UI shows.  The status holds DoH endpoint URLs, which can
        // have a token in their path, so the bundle gets the same redaction as
        // the config.
        let mut status = logging::redact_config_value(self.status_provider.snapshot_json_full());
        status["config"] = logging::redact_config_value(self.config_json());
        logging::export_diagnostics(&self.paths, status)
    }

    pub fn export_sites(
        &self,
        scope: crate::config::transfer::SiteScope<'_>,
        include_network: bool,
    ) -> Result<String> {
        let config = self.config.snapshot();
        crate::config::transfer::SiteBundle::export(&config, scope, include_network).to_text()
    }

    pub fn import_sites(&self, text: &str) -> Result<crate::config::transfer::ImportSummary> {
        let bundle = crate::config::transfer::SiteBundle::parse(text)?;
        let (next, mut summary) = bundle.apply(&self.config.snapshot())?;
        let backup = self.backup_before_import();
        if let Err(error) = self.update_config(next) {
            if let Some(path) = &backup {
                if let Err(remove_error) = std::fs::remove_file(path) {
                    tracing::warn!(
                        error = %remove_error,
                        path = %path,
                        "could not remove the unused backup after a failed import"
                    );
                }
            }
            return Err(error);
        }
        summary.backup = backup;
        Ok(summary)
    }

    fn backup_before_import(&self) -> Option<String> {
        let path = self.paths.config_file();
        if !path.exists() {
            return None;
        }
        let stamp = now().format("%Y%m%d-%H%M%S%.3f").to_string();
        let mut target = path.with_file_name(format!("config.before-import-{stamp}.json"));
        let mut suffix = 1;
        while target.exists() {
            target = path.with_file_name(format!("config.before-import-{stamp}-{suffix}.json"));
            suffix += 1;
        }
        match std::fs::copy(&path, &target) {
            Ok(_) => Some(target.display().to_string()),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    target = %target.display(),
                    "could not back up the config before import"
                );
                None
            }
        }
    }

    pub async fn probe_domain(&self, domain: &str) -> DomainDiagnostics {
        self.engine
            .decide_https(domain)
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

    fn spawn_background_tasks(self: &Arc<Self>, shutdown: watch::Sender<bool>) {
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

        // Re-probe IPs that failed recently so a temporary block does not bury
        // a working address under its failure score forever.
        let runtime = self.clone();
        let mut receiver = shutdown.subscribe();
        self.spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(60));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = interval.tick() => {}
                }
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = runtime.engine.reprobe_failed_ips(16) => {}
                }
                // A periodic snapshot, not an event. It repeats every minute
                // with mostly unchanged numbers and would otherwise be the
                // second largest block in the log.
                tracing::debug!(
                    stats = %serde_json::to_string(&runtime.upstream.stats_json())
                        .unwrap_or_default(),
                    "pool stats"
                );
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

        // Route recheck: a pooled connection never reports another handshake,
        // so without this the chosen route is never compared again. One check
        // per tick, two handshakes each, stays under six a minute.
        let runtime = self.clone();
        let mut receiver = shutdown.subscribe();
        self.spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(20));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = receiver.changed() => break,
                    _ = ticker.tick() => {}
                }
                if runtime.status.paused() {
                    continue;
                }
                let plans = tokio::select! {
                    _ = receiver.changed() => break,
                    plans = runtime.engine.recheck_routes(1) => plans,
                };
                for plan in plans {
                    runtime
                        .engine
                        .forget_plan(&plan.domain, plan.port, plan.tls);
                    runtime.upstream.retire_host(&plan.domain);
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

    fn spawn<F>(self: &Arc<Self>, future: F)
    where
        F: std::future::Future<Output = ()> + Send + 'static,
    {
        let handle = tokio::spawn(future);
        self.tasks.lock().push(handle);
    }

    /// Warm every exact domain of every enabled group. Wildcards stay lazy because their
    /// concrete host set is unbounded. A HEAD request establishes (or reuses) the pooled
    /// upstream connection, resolves DoH/ECH only when needed, and records a reusable route.
    /// True when `host` belongs to an enabled group, so warming it is useful.
    fn host_in_enabled_group(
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

    /// Cap for the warm-up backoff of domains whose warm-up keeps failing.
    const WARM_BACKOFF_MAX_SECS: u64 = 1800;
    /// Cap on the backoff map. Entries only clear on the next success, so
    /// without a bound a long session with catalog churn would accumulate a
    /// stale domain per failure forever.
    const WARM_BACKOFF_MAX_ENTRIES: usize = 4096;

    /// Whether `domain` is due for another warm attempt.
    fn warm_backoff_ready(&self, domain: &str) -> bool {
        let map = self.warm_backoff.lock();
        map.get(domain)
            .is_none_or(|(_, next)| *next <= Instant::now())
    }

    fn note_warm_failure(&self, domain: &str) {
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

    fn note_warm_success(&self, domain: &str) {
        self.warm_backoff.lock().remove(domain);
    }

    async fn warm_groups(self: &Arc<Self>) {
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

/// The offline-testable half of [`HakimiRuntime::probe_user_ip`]: every
/// failure lands in the shared `FailureReason` vocabulary, so both UIs map
/// one string to their verdict words.
fn probe_failure_json(error: &crate::ip_tester::ConnectError) -> serde_json::Value {
    json!({
        "ok": false,
        "reason": error.reason().as_str(),
        "detail": error.detail(),
    })
}

#[cfg(test)]
mod status_snapshot_tests {
    use super::*;
    use crate::cache::LastGoodEntry;
    use crate::config::{DomainRule, GroupConfig, RoutePolicy};
    use crate::status::DomainDiagnostics;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A failed first warm attempt must not keep the concurrency permit while
    /// its retry delay is just a timer. Otherwise the retry sleeps of all
    /// failing hosts serialize behind the Semaphore instead of overlapping.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_retry_releases_the_slot_during_backoff() {
        let semaphore = Arc::new(Semaphore::new(1));
        let permit = semaphore.clone().acquire_owned().await.unwrap();
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_for_task = attempts.clone();
        let semaphore_for_task = semaphore.clone();
        let task = tokio::spawn(async move {
            warm_with_retry(
                permit,
                semaphore_for_task,
                Duration::from_millis(300),
                move || {
                    let attempts = attempts_for_task.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::Relaxed);
                        false
                    }
                },
            )
            .await
        });

        let deadline = Instant::now() + Duration::from_secs(1);
        while attempts.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(attempts.load(Ordering::Relaxed), 1);

        // The first attempt failed and the task is in its retry delay. The
        // permit must already be free for another host to start warming.
        let extra = loop {
            match semaphore.clone().try_acquire_owned() {
                Ok(permit) => break permit,
                Err(_) if Instant::now() < deadline => {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                Err(error) => panic!("the retry delay must release its permit: {error}"),
            }
        };
        drop(extra);

        assert!(!task.await.unwrap());
        assert_eq!(attempts.load(Ordering::Relaxed), 2);
    }

    fn record(status: &StatusStore, domain: &str) {
        status.record(DomainDiagnostics {
            group: Some("test".into()),
            domain: domain.into(),
            state: crate::status::State::Normal,
            strategy: None,
            configured_modes: Vec::new(),
            ip: Some("93.184.216.34".parse().unwrap()),
            ip_source: None,
            doh_source: None,
            latency_ms: Some(120),
            last_check: crate::util::now(),
            catalog_version: 1,
            cache: crate::strategy::CacheStatus::None,
            error: None,
            detail: None,
            attempts: Vec::new(),
            suggestions: Vec::new(),
        });
    }

    /// The polled snapshot carries the diagnostics of the groups' exact
    /// domains, because that is all the UI shows.  The export keeps every
    /// known domain.
    #[test]
    fn the_polled_snapshot_only_carries_the_groups_domains() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config()
            .mutate(|config| {
                config.groups.clear();
                config.groups.push(GroupConfig {
                    id: "test".into(),
                    name: "Test".into(),
                    domains: vec![DomainRule::new("a.test"), DomainRule::new("*.wild.test")],
                    enabled: true,
                    homepage: None,
                    default_route: RoutePolicy::auto(),
                    verify: VerifyMode::Real,
                    hidden: false,
                });
                Ok(())
            })
            .unwrap();
        record(&runtime.status, "a.test");
        record(&runtime.status, "b.wild.test");
        record(&runtime.status, "other.test");

        let value = runtime.status_json();
        let domains: Vec<&str> = value["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["domain"].as_str().unwrap())
            .collect();
        assert_eq!(domains, vec!["a.test"], "only the exact group domains");
        // The counts still cover every known domain.
        assert_eq!(value["counts"]["total"], 3);

        let full = runtime.status_provider.snapshot_json_full();
        assert_eq!(
            full["domains"].as_array().unwrap().len(),
            3,
            "the export keeps every known domain"
        );

        // The domain-set cache is keyed by the config revision: adding an
        // exact domain must show its diagnostics on the very next poll.
        runtime
            .config()
            .mutate(|config| {
                config.groups[0].domains.push(DomainRule::new("c.test"));
                Ok(())
            })
            .unwrap();
        record(&runtime.status, "c.test");
        let value = runtime.status_json();
        let domains: Vec<&str> = value["domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|record| record["domain"].as_str().unwrap())
            .collect();
        assert_eq!(domains, vec!["a.test", "c.test"]);
    }

    /// The poll the desktop UI runs every second on its own thread.
    #[test]
    #[ignore = "micro benchmark"]
    fn bench_status_json_at_scale() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config()
            .mutate(|config| {
                config.groups.clear();
                for group in 0..32 {
                    let domains = (0..64)
                        .map(|index| DomainRule::new(format!("site{index}.group{group}.test")))
                        .collect();
                    config.groups.push(GroupConfig {
                        id: format!("group{group}"),
                        name: format!("Group {group}"),
                        domains,
                        enabled: true,
                        homepage: None,
                        default_route: RoutePolicy::auto(),
                        verify: VerifyMode::Real,
                        hidden: false,
                    });
                }
                Ok(())
            })
            .unwrap();
        for group in 0..32 {
            for index in 0..64 {
                record(&runtime.status, &format!("site{index}.group{group}.test"));
            }
        }
        // Warm the domain-set cache the way the first real poll does.
        let _ = runtime.status_json();
        crate::bench::measure("status.json(2k)", 200, || {
            let _ = runtime.status_json();
        });
    }

    /// Two probe sweeps that arrive while the gate is idle must still merge:
    /// the second one waits for the first and skips its own pass.
    ///
    /// The gate used to decide whether to skip from `was_running` sampled
    /// *before* waiting for the mutex. Two callers that both arrived on an idle
    /// runtime therefore both saw `false`, and both ran a full sweep one after
    /// the other. A fast double click (or two Android JNI threads) reproduced
    /// exactly that; the UI's own re-entry guard is only a fast path.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn simultaneous_probe_sweeps_are_merged() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        // No enabled group means each sweep has no host to probe, so the test
        // exercises the gate without touching the network.
        runtime
            .config
            .mutate(|config| {
                for group in &mut config.groups {
                    group.enabled = false;
                }
                Ok(())
            })
            .unwrap();

        // Hold the gate so both callers sample the idle epoch/done counters
        // before either can start, which is the double-click window.
        let gate = runtime.sweep_gate.lock().await;
        let (started_tx, mut started_rx) = tokio::sync::mpsc::channel(2);
        let mut tasks = Vec::new();
        for _ in 0..2 {
            let runtime = runtime.clone();
            let started_tx = started_tx.clone();
            tasks.push(tokio::spawn(async move {
                started_tx.send(()).await.unwrap();
                runtime.probe_sweep().await;
            }));
        }
        drop(started_tx);
        started_rx.recv().await.unwrap();
        started_rx.recv().await.unwrap();
        // Both tasks have entered `probe_sweep` and are parked on the gate.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(gate);

        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(
            runtime.sweep_epoch.load(Ordering::SeqCst),
            1,
            "the second simultaneous sweep must join the first instead of running again"
        );
        assert_eq!(
            runtime.sweep_done.load(Ordering::SeqCst),
            1,
            "the joined sweep must not leave the done counter behind"
        );
    }

    /// A domain whose warm-up failed is retried on a growing interval instead
    /// of on every warm trigger; one success clears the whole backoff.
    #[tokio::test]
    async fn warm_backoff_defers_failing_domains_until_the_interval_passes() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        assert!(runtime.warm_backoff_ready("steamcommunity.com"));

        runtime.note_warm_failure("steamcommunity.com");
        assert!(!runtime.warm_backoff_ready("steamcommunity.com"));

        runtime.note_warm_success("steamcommunity.com");
        assert!(runtime.warm_backoff_ready("steamcommunity.com"));

        // Repeated failures keep growing the consecutive counter, which is
        // what drives the interval in note_warm_failure.
        runtime.note_warm_failure("steamcommunity.com");
        runtime.note_warm_failure("steamcommunity.com");
        let consecutive = runtime
            .warm_backoff
            .lock()
            .get("steamcommunity.com")
            .map(|(count, _)| *count)
            .unwrap();
        assert_eq!(consecutive, 2);
        assert!(!runtime.warm_backoff_ready("steamcommunity.com"));
    }

    /// The real warm_groups run against a walled address: the first trigger
    /// warms it and records the failure, the second trigger defers it instead
    /// of burning another full timeout round on an address that cannot have
    /// recovered within seconds.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_groups_defers_domains_that_keep_failing() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.groups.retain(|group| group.id == "github");
                config.groups.push(GroupConfig {
                    id: "dead".into(),
                    name: "Dead".into(),
                    domains: vec![DomainRule::new("dead.test")],
                    enabled: true,
                    homepage: None,
                    default_route: RoutePolicy::direct(),
                    verify: VerifyMode::Real,
                    hidden: false,
                });
                config.advanced.ip_timeout_ms = 500;
                Ok(())
            })
            .unwrap();
        // The last-good address is an RFC 5737 documentation address: TCP to
        // it black-holes, so the warm-up can only fail.
        runtime.cache.put_last_good(LastGoodEntry {
            domain: "dead.test".into(),
            ip: "192.0.2.1".parse().unwrap(),
            source: crate::strategy::IpSource::Cache,
            saved_at: crate::util::now(),
            catalog_version: 0,
        });

        runtime.warm_groups().await;
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if runtime
                .warm_backoff
                .lock()
                .get("dead.test")
                .is_some_and(|(count, _)| *count >= 1)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the failed warm-up must enter the backoff table"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let after_first = runtime
            .warm_backoff
            .lock()
            .get("dead.test")
            .map(|(count, _)| *count)
            .unwrap();

        // The second trigger must skip the deferred domain entirely: no new
        // warm attempt means the consecutive counter stays put.
        runtime.warm_groups().await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let after_second = runtime
            .warm_backoff
            .lock()
            .get("dead.test")
            .map(|(count, _)| *count)
            .unwrap();
        assert_eq!(
            after_second, after_first,
            "a deferred domain must not be warmed again while backed off"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn warm_groups_skips_hidden_and_disabled_sites() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                config.groups.retain(|group| group.id == "github");
                for (id, hidden, enabled) in [
                    ("visible", false, true),
                    ("hiddenone", true, false),
                    ("offone", false, false),
                ] {
                    config.groups.push(GroupConfig {
                        id: id.into(),
                        name: id.into(),
                        domains: vec![DomainRule::new(format!("{id}.test"))],
                        enabled,
                        homepage: None,
                        default_route: RoutePolicy::direct(),
                        verify: VerifyMode::Real,
                        hidden,
                    });
                }
                config.advanced.ip_timeout_ms = 500;
                Ok(())
            })
            .unwrap();
        for id in ["visible", "hiddenone", "offone"] {
            runtime.cache.put_last_good(LastGoodEntry {
                domain: format!("{id}.test"),
                ip: "192.0.2.1".parse().unwrap(),
                source: crate::strategy::IpSource::Cache,
                saved_at: crate::util::now(),
                catalog_version: 0,
            });
        }

        runtime.warm_groups().await;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if runtime.warm_backoff.lock().contains_key("visible.test") {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the enabled site must be warmed, or the test proves nothing"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let tried = runtime.warm_backoff.lock().clone();
        assert!(
            !tried.contains_key("hiddenone.test"),
            "a hidden site must not be warmed after a restart"
        );
        assert!(
            !tried.contains_key("offone.test"),
            "a disabled site must not be warmed after a restart"
        );
    }

    /// Stop must not queue behind a background fetch that ignores the
    /// shutdown signal. The mirror refresh holds its HTTP timeout for ten
    /// seconds against a stalled source, and stop() gives each task two
    /// seconds before detaching it anyway — waiting bought nothing but a
    /// two-second shutdown stall.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stop_returns_while_a_background_fetch_is_stuck() {
        let dir = tempfile::tempdir().unwrap();
        // A mirror source that accepts the connection and never answers: the
        // first refresh stays in flight until the client's ten-second timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        runtime
            .config
            .mutate(|config| {
                // Off means no port to bind and no OS proxy to touch.
                config.proxy.mode = ProxyMode::Off;
                // Everything else that reaches for the network in the
                // background stays off, so only the mirror fetch can be in
                // flight when stop() runs.
                config.groups.clear();
                config.catalogs.ip.clear();
                config.catalogs.ip_mirrors.clear();
                config.catalogs.doh.clear();
                config.catalogs.doh_mirrors.clear();
                config.advanced.download.mirror_source = format!("http://{stalled}/mirrors.json");
                Ok(())
            })
            .unwrap();
        runtime.start_without_takeover().await.unwrap();
        // The mirror task sleeps 500 ms before its first refresh; by now the
        // fetch is parked on the stalled socket.
        tokio::time::sleep(Duration::from_millis(900)).await;

        let started = Instant::now();
        runtime.stop().await.unwrap();
        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_millis(1500),
            "stop() must not wait for the stuck mirror refresh, took {elapsed:?}"
        );
    }

    /// A background task that ignores the 2s join timeout must be aborted, not
    /// detached. Dropping a `JoinHandle` lets the task keep running and
    /// rewriting status/cache after the runtime has stopped.
    #[tokio::test]
    async fn stop_aborts_a_background_task_that_outlives_the_join_timeout() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

        let ticks = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let task = {
            let ticks = Arc::clone(&ticks);
            tokio::spawn(async move {
                loop {
                    ticks.fetch_add(1, Ordering::Relaxed);
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
        };
        runtime.tasks.lock().push(task);

        runtime.stop().await.unwrap();

        let after_stop = ticks.load(Ordering::Relaxed);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            ticks.load(Ordering::Relaxed),
            after_stop,
            "a timed-out background task must be aborted, not left running"
        );
    }

    /// The relay is opt-in. A default runtime must not open the relay port at
    /// all — this is the guarantee that makes the feature free when unused.
    #[cfg(not(target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_disabled_relay_binds_no_extra_port() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

        // Pick a free port, then hand it to the relay while leaving it off.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        runtime
            .config()
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Off;
                config.advanced.relay.listen = Some(([127, 0, 0, 1], port).into());
                config.advanced.relay.target = Some("127.0.0.1:7844".to_string());
                // enabled stays false
                Ok(())
            })
            .unwrap();

        runtime.start().await.unwrap();
        assert!(
            runtime.relay.read().is_none(),
            "no relay handle when disabled"
        );
        // Nothing may be listening on the reserved port.
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", port)).is_ok(),
            "the relay port must stay free while the feature is off"
        );

        runtime.stop().await.unwrap();
    }

    /// Enabling the relay opens the port and stopping releases it.
    #[cfg(not(target_os = "android"))]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_enabled_relay_listens_and_stop_releases_the_port() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

        // A closed loopback port: the relay resolves its candidate list up
        // front, so give it an explicit address instead of a hostname.
        let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let upstream_port = probe.local_addr().unwrap().port();
        drop(probe);
        let listen = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let listen_port = listen.local_addr().unwrap().port();
        drop(listen);

        runtime
            .config()
            .mutate(|config| {
                config.proxy.mode = ProxyMode::Off;
                config.advanced.relay.enabled = true;
                config.advanced.relay.listen = Some(([127, 0, 0, 1], listen_port).into());
                config.advanced.relay.target = Some(format!("127.0.0.1:{upstream_port}"));
                config.advanced.relay.candidates = vec![std::net::IpAddr::from([127, 0, 0, 1])];
                config.advanced.relay.use_doh = false;
                Ok(())
            })
            .unwrap();

        runtime.start().await.unwrap();
        assert!(runtime.relay.read().is_some(), "the relay must be running");
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", listen_port)).is_err(),
            "the relay must hold its listen port while enabled"
        );

        runtime.stop().await.unwrap();
        assert!(runtime.relay.read().is_none());
        assert!(
            std::net::TcpListener::bind(("127.0.0.1", listen_port)).is_ok(),
            "stop must release the relay port"
        );
    }

    #[test]
    fn pac_watch_only_nudges_when_the_script_changes() {
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mut config = AppConfig::default();
        config.groups.clear();
        let baseline = crate::pac::generate(&config, addr, false);
        config.groups.push(GroupConfig {
            id: "custom".into(),
            name: "Custom".into(),
            domains: vec![DomainRule::new("custom.example")],
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::auto(),
            verify: VerifyMode::Real,
            hidden: false,
        });
        let with_site = crate::pac::generate(&config, addr, false);
        let paused = crate::pac::generate(&config, addr, true);
        assert_ne!(baseline, with_site);
        assert_ne!(with_site, paused);

        let mut watch = PacWatch::default();
        assert!(
            !watch.poll(1, false, || baseline.clone(), || true),
            "the first poll only seeds the baseline"
        );
        assert!(
            !watch.poll(
                2,
                false,
                || baseline.clone(),
                || { panic!("an unchanged script must not check eligibility") }
            ),
            "an edit that leaves the PAC alone must not nudge"
        );
        assert!(
            !watch.poll(
                2,
                false,
                || panic!("an idle tick must not rebuild the PAC"),
                || { panic!("an idle tick must not check eligibility") }
            ),
            "an idle tick must not nudge"
        );
        assert!(
            watch.poll(3, false, || with_site.clone(), || true),
            "adding a site must nudge"
        );
        assert!(
            !watch.poll(3, false, || with_site.clone(), || true),
            "the same script must not nudge twice"
        );
        assert!(
            !watch.poll(3, true, || paused.clone(), || false),
            "a pause without takeover must not nudge"
        );
        assert!(
            !watch.poll(3, false, || with_site.clone(), || false),
            "a resume without takeover must not nudge"
        );
        assert!(
            !watch.poll(
                4,
                false,
                || with_site.clone(),
                || { panic!("an unchanged script must not check eligibility") }
            ),
            "a revision bump with an unchanged script must not nudge"
        );
        assert!(
            watch.poll(5, false, || baseline.clone(), || true),
            "removing a site must nudge"
        );
    }

    #[test]
    fn only_a_verify_change_retires_the_pools() {
        let base = AppConfig::default();
        let mut renamed = base.clone();
        renamed.groups[0].name.push_str(" renamed");
        renamed.groups[0].homepage = Some("https://example.com/".into());
        assert!(
            !verify_modes_changed(&base, &renamed),
            "a rename or a homepage edit must keep every warm connection"
        );

        let mut flipped = base.clone();
        flipped.groups[0].verify = VerifyMode::Off;
        assert!(
            verify_modes_changed(&base, &flipped),
            "turning verification off must force fresh connections"
        );

        let mut reordered = base.clone();
        reordered.groups.reverse();
        assert!(
            !verify_modes_changed(&base, &reordered),
            "reordering groups does not change any rule's mode"
        );
    }

    #[test]
    fn editing_http1_hosts_reaches_the_pool_without_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        assert!(runtime.upstream.http1_hosts_match("i.pximg.net"));

        runtime
            .set_http1_hosts(vec!["only.example".to_string()])
            .unwrap();

        assert!(runtime.upstream.http1_hosts_match("only.example"));
        assert!(!runtime.upstream.http1_hosts_match("i.pximg.net"));
    }
}

#[cfg(test)]
mod user_ip_api_tests {
    use super::*;
    use crate::ip_tester::ConnectError;

    fn runtime() -> (tempfile::TempDir, Arc<HakimiRuntime>) {
        let dir = tempfile::tempdir().unwrap();
        let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        (dir, runtime)
    }

    // Oracle: user_ips_json — the same payload both UIs render.
    #[test]
    fn user_ip_crud_round_trips_and_derives_site_groups() {
        let (dir, runtime) = runtime();
        runtime
            .set_user_ip(
                "github.com",
                vec!["140.82.121.3".parse().unwrap(), "140.82.121.4".parse().unwrap()],
            )
            .unwrap();
        runtime
            .set_user_ip("*.pximg.net", vec!["210.140.139.131".parse().unwrap()])
            .unwrap();

        let payload = runtime.user_ips_json();
        assert_eq!(payload["hostCount"], 2);
        assert_eq!(payload["ipCount"], 3);
        let hosts = payload["hosts"].as_array().unwrap();
        let github = hosts
            .iter()
            .find(|host| host["host"] == "github.com")
            .expect("the github entry");
        assert_eq!(github["group"], "github", "the exact key derives from the matcher");
        assert_eq!(github["count"], 2);
        let pximg = hosts
            .iter()
            .find(|host| host["host"] == "*.pximg.net")
            .expect("the wildcard entry");
        assert_eq!(
            pximg["group"], "pixiv",
            "a wildcard key derives its group from one synthetic subdomain"
        );

        // The table survives a restart through the config file.
        let reloaded = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
        assert_eq!(reloaded.user_ips_json()["hostCount"], 2);

        runtime.remove_user_ip("github.com").unwrap();
        runtime.remove_user_ip("github.com").unwrap();
        assert_eq!(runtime.user_ips_json()["hostCount"], 1);
    }

    // Oracle: the preview payload the import dialog renders before anything
    // is written.
    #[test]
    fn import_preview_flags_replacements_and_reports_unparsable_lines() {
        let (_dir, runtime) = runtime();
        runtime
            .set_user_ip("github.com", vec!["140.82.121.3".parse().unwrap()])
            .unwrap();

        let text = "# shared\n\
                    github.com 1.1.1.1\n\
                    *.pximg.net 2.2.2.2\n\
                    just-a-word\n\
                    example.org not-an-ip\n";
        let preview = runtime.import_user_ips_preview(text);
        assert_eq!(preview["entries"].as_array().unwrap().len(), 2);
        assert_eq!(preview["newCount"], 1);
        assert_eq!(preview["replaceCount"], 1);
        assert_eq!(preview["invalid"].as_array().unwrap().len(), 2);
        let github = preview["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["host"] == "github.com")
            .unwrap();
        assert_eq!(github["isNew"], false, "an existing host is a replacement");
        assert_eq!(github["count"], 1, "the replacement's own list, not the old one");
    }

    #[test]
    fn apply_import_rejects_invalid_lines_and_honours_replace_all() {
        let (_dir, runtime) = runtime();
        runtime
            .set_user_ip("github.com", vec!["140.82.121.3".parse().unwrap()])
            .unwrap();

        let dirty = "github.com 1.1.1.1\nbroken-line ???\n";
        assert!(
            runtime.apply_imported_user_ips(dirty, false).is_err(),
            "an import with unparsable lines must wait for a confirmed preview"
        );
        assert_eq!(
            runtime.user_ips_json()["hosts"].as_array().unwrap()[0]["count"],
            1,
            "the rejected import must not touch the table"
        );

        let clean = "github.com 1.1.1.1\n*.pximg.net 2.2.2.2\n";
        assert_eq!(runtime.apply_imported_user_ips(clean, false).unwrap(), 2);
        assert_eq!(runtime.user_ips_json()["hostCount"], 2);

        let single = "e-hentai.org 104.20.135.22\n";
        assert_eq!(runtime.apply_imported_user_ips(single, true).unwrap(), 1);
        let payload = runtime.user_ips_json();
        let hosts = payload["hosts"].as_array().unwrap();
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0]["host"], "e-hentai.org");
    }

    #[test]
    fn import_preview_reports_the_end_state_total_and_the_cap() {
        let (_dir, runtime) = runtime();
        runtime
            .set_user_ip("github.com", vec!["140.82.121.3".parse().unwrap()])
            .unwrap();

        // Replacing the only entry keeps the total at 1; the cap flag is off.
        let preview = runtime.import_user_ips_preview("github.com 1.1.1.1\n");
        assert_eq!(preview["totalAfter"], 1);
        assert_eq!(preview["overLimit"], false);

        // One new host of two addresses lands the total at 3.
        let preview = runtime.import_user_ips_preview("a.example.org 1.1.1.1, 1.1.1.2\n");
        assert_eq!(preview["totalAfter"], 3);
        assert_eq!(preview["overLimit"], false);
    }

    // The export is the import format: phone and desktop exchange exactly
    // these bytes over the clipboard.
    #[test]
    fn export_round_trips_through_import() {
        let (_dir, runtime) = runtime();
        runtime
            .set_user_ip("github.com", vec!["140.82.121.3".parse().unwrap()])
            .unwrap();
        runtime
            .set_user_ip("*.pximg.net", vec!["210.140.139.131".parse().unwrap()])
            .unwrap();

        let text = runtime.export_user_ips_text();
        let other_dir = tempfile::tempdir().unwrap();
        let other = HakimiRuntime::new(Some(other_dir.path().to_path_buf())).unwrap();
        assert_eq!(other.apply_imported_user_ips(&text, false).unwrap(), 2);
        assert_eq!(other.user_ips_json()["ipCount"], 2);
    }

    // Oracle: probe_failure_json — the verdict vocabulary both UIs display.
    #[test]
    fn probe_failures_speak_the_shared_reason_vocabulary() {
        let refused = probe_failure_json(&ConnectError::TcpRefused);
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["reason"], "tcp_refused");
        assert_eq!(probe_failure_json(&ConnectError::TlsTimeout)["reason"], "tls_timeout");
        assert_eq!(probe_failure_json(&ConnectError::TcpTimeout)["reason"], "tcp_timeout");
        let cert = probe_failure_json(&ConnectError::CertInvalid("bad".into()));
        assert_eq!(cert["reason"], "cert_invalid");
        assert!(cert["detail"].as_str().unwrap().contains("certificate"));
    }
}
