//! A small HTTP/2 connection pool keyed by authority.
//!
//! `hyper_util`'s legacy `Client` runs a connection-per-request policy for
//! `Ver::Auto`: it deduplicates connecting only for `Ver::Http2`
//! (`pool.connecting`), because HTTP/1 needs several sockets in parallel. A
//! browser opening a page fires 8-16 requests for the same authority at once;
//! against an empty pool every one of them starts its own TCP+TLS(ECH)
//! handshake. On a path that drops ClientHellos that turns into a burst of
//! TLS timeouts, and the whole page load fails together.
//!
//! This pool owns the HTTP/2 connections directly through
//! `hyper::client::conn::http2`. One connection per authority serves every
//! concurrent request (HTTP/2 multiplexes streams), dials are single-flight so
//! N simultaneous cold requests perform one handshake, and new handshakes are
//! capped by a global semaphore. The response body stays
//! `hyper::body::Incoming`, so the rest of the proxy is unchanged.
//!
//! HTTP/1 origins, `http1Hosts` image CDNs, WebSocket upgrades and requests
//! with a non-replayable body never enter this pool: they keep using the
//! existing `hyper_util` clients.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http::Uri;
use hyper::body::Incoming;
use hyper::client::conn::http2::SendRequest;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use tokio::runtime::Handle;
use tokio::sync::{Notify, Semaphore};
use tokio::task::JoinHandle;

use super::{
    PooledIo, RouteConnector, UpstreamBody, UpstreamStats, H2_CONNECTION_WINDOW, H2_STREAM_WINDOW,
};

/// Why a dial did not produce a reusable HTTP/2 connection.
#[derive(Clone, Debug)]
pub(crate) enum DialError {
    /// The origin negotiated HTTP/1.1 (or plaintext), so it must keep using
    /// the HTTP/1.1 path. Remembered per authority to avoid retrying.
    NotH2,
    /// The connection failed for any other reason.
    Failed(String),
    /// The request was written but no response headers arrived in time.
    Timeout,
}

/// Establishes an ALPN-negotiated HTTP/2 transport for one authority.
///
/// A trait rather than a direct `RouteConnector` call so the pool can be unit
/// tested against a plaintext h2 origin without a TLS harness.
impl std::fmt::Display for DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DialError::NotH2 => f.write_str("origin does not speak HTTP/2"),
            DialError::Failed(detail) => f.write_str(detail),
            DialError::Timeout => f.write_str("upstream response header timeout"),
        }
    }
}

#[async_trait]
pub(crate) trait H2Dialer: Send + Sync {
    async fn dial(&self, uri: &Uri) -> Result<PooledIo, DialError>;
}

/// Production dialer: reuses the existing route discovery and TLS stack.
pub(super) struct RouteDialer {
    connector: RouteConnector,
}

impl RouteDialer {
    pub(super) fn new(connector: RouteConnector) -> Self {
        Self { connector }
    }
}

#[async_trait]
impl H2Dialer for RouteDialer {
    async fn dial(&self, uri: &Uri) -> Result<PooledIo, DialError> {
        let io = self
            .connector
            .connect(uri.clone())
            .await
            .map_err(|error| DialError::Failed(format!("{error:#}")))?;
        // `connect` offers h2+http/1.1 for the auto connector. An HTTP/1.1
        // origin leaves the flag false; speaking h2 over that socket would
        // corrupt it, so the caller falls back to the hyper-util path.
        if !io.inner().h2 {
            return Err(DialError::NotH2);
        }
        Ok(io.into_inner())
    }
}

const H1_ONLY_TTL_MS: u64 = 10 * 60 * 1000;
const H1_ONLY_CAP: usize = 512;

#[derive(Clone, PartialEq, Eq, Hash)]
struct Key {
    tls: bool,
    host: String,
    port: u16,
}

struct Entry {
    state: Mutex<EntryState>,
    /// Set by `evict_host`. A dial that finishes after the eviction must not
    /// install its connection into the detached entry.
    retired: AtomicBool,
}

#[derive(Default)]
struct EntryState {
    conn: Option<Conn>,
    dialing: Option<Arc<Dial>>,
}

struct Conn {
    sender: SendRequest<UpstreamBody>,
    driver: JoinHandle<()>,
    metrics: Arc<ConnMetrics>,
    handle: Handle,
}

/// Shared with every lease so the pool can tell "no stream uses this
/// connection" without taking the entry lock on the hot path.
struct ConnMetrics {
    in_flight: AtomicUsize,
    /// Milliseconds since `epoch`; an atomic keeps the per-request checkout
    /// free of a mutex.
    last_used_ms: AtomicU64,
    epoch: Instant,
}

type DialResult = Result<(SendRequest<UpstreamBody>, Arc<ConnMetrics>), DialError>;

struct Dial {
    result: Mutex<Option<DialResult>>,
    notify: Notify,
}

impl Default for Dial {
    fn default() -> Self {
        Self {
            result: Mutex::new(None),
            notify: Notify::new(),
        }
    }
}

/// Keeps a connection's in-flight counter accurate for as long as its response
/// body is alive. Dropping it decrements the counter and refreshes the idle
/// clock, which is what lets the pool reap a retired connection only after its
/// last stream finished.
pub(crate) struct H2Lease {
    metrics: Arc<ConnMetrics>,
}

impl Drop for H2Lease {
    fn drop(&mut self) {
        self.metrics.in_flight.fetch_sub(1, Ordering::AcqRel);
        self.metrics.last_used_ms.store(
            self.metrics.epoch.elapsed().as_millis() as u64,
            Ordering::Release,
        );
    }
}

/// Publishes a cancellation verdict if the leader is dropped mid-dial.
///
/// Without this, aborting the browser navigation while the leader waits for a
/// socket leaves `dialing` set and `result` empty forever: every later request
/// for the authority would wait on a notify that never fires.
struct LeadGuard {
    entry: Arc<Entry>,
    dial: Arc<Dial>,
}

impl Drop for LeadGuard {
    fn drop(&mut self) {
        {
            let mut slot = self.dial.result.lock();
            if slot.is_none() {
                *slot = Some(Err(DialError::Failed("h2 dial was cancelled".into())));
            }
        }
        self.dial.notify.notify_waiters();
        let mut state = self.entry.state.lock();
        if state
            .dialing
            .as_ref()
            .is_some_and(|dialing| Arc::ptr_eq(dialing, &self.dial))
        {
            state.dialing = None;
        }
    }
}

pub(crate) struct H2Pool {
    dialer: Arc<dyn H2Dialer>,
    routes: Mutex<HashMap<Key, Arc<Entry>>>,
    handshakes: Arc<Semaphore>,
    stats: Arc<UpstreamStats>,
    idle_ttl: Duration,
    /// Deadline for response headers on a pooled h2 stream.
    header_timeout: Duration,
    /// Epoch milliseconds of the last opportunistic sweep.
    last_sweep_ms: AtomicU64,
    sweep_epoch: Instant,
    /// Authorities proven to speak HTTP/1.1 only, and when that was observed.
    /// Checked before every dial so a page load does not keep paying one wasted
    /// h2 attempt per request. Host → (port, epoch ms).
    h1_only: Mutex<HashMap<String, (u16, u64)>>,
    /// Lock-free fast path for the common case where no host is known to be
    /// HTTP/1.1-only.
    h1_only_seen: AtomicBool,
}

impl H2Pool {
    pub(crate) fn new(
        dialer: Arc<dyn H2Dialer>,
        stats: Arc<UpstreamStats>,
        idle_ttl: Duration,
        header_timeout: Duration,
        max_handshakes: usize,
    ) -> Self {
        Self {
            dialer,
            routes: Mutex::new(HashMap::new()),
            handshakes: Arc::new(Semaphore::new(max_handshakes.max(1))),
            stats,
            idle_ttl,
            header_timeout,
            last_sweep_ms: AtomicU64::new(0),
            sweep_epoch: Instant::now(),
            h1_only: Mutex::new(HashMap::new()),
            h1_only_seen: AtomicBool::new(false),
        }
    }

    /// Send one replayable request over a pooled connection. The caller owns
    /// rebuilding the request if this returns an error and it wants to fall
    /// back to the HTTP/1.1 path.
    pub(crate) async fn send(
        &self,
        request: http::Request<UpstreamBody>,
        uri: &Uri,
    ) -> Result<(http::Response<Incoming>, H2Lease), DialError> {
        let key = Self::key(uri)?;
        let (mut sender, lease) = self.acquire(key.clone(), uri.clone()).await?;
        let sent = tokio::time::timeout(self.header_timeout, sender.send_request(request)).await;
        match sent {
            Ok(Ok(response)) => {
                self.stats.h2_pool_hits.fetch_add(1, Ordering::Relaxed);
                Ok((response, lease))
            }
            // A connection that accepts the request and never answers is the
            // half-dead hop this pool must not keep.
            Err(_) => {
                drop(lease);
                self.evict_key(&key);
                Err(DialError::Timeout)
            }
            Ok(Err(error)) => {
                // The connection died between checkout and send. Drop it so the
                // next attempt dials a fresh one, and surface the error; the
                // caller replays on the HTTP/1.1 path for this request.
                drop(lease);
                self.evict_key(&key);
                Err(DialError::Failed(format!("{error:#}")))
            }
        }
    }

    fn key(uri: &Uri) -> Result<Key, DialError> {
        let host = uri
            .host()
            .ok_or_else(|| DialError::Failed("h2 pool: URI has no host".into()))?;
        let tls = uri.scheme_str() != Some("http");
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        Ok(Key {
            tls,
            host: host.to_owned(),
            port,
        })
    }

    async fn acquire(
        &self,
        key: Key,
        uri: Uri,
    ) -> Result<(SendRequest<UpstreamBody>, H2Lease), DialError> {
        if self.is_h1_only(&key.host, key.port) {
            return Err(DialError::NotH2);
        }

        // Every decision below is taken under the entry lock, but the lock is
        // released before any `await`: a `parking_lot` guard is not `Send`, and
        // this future is spawned.
        enum Step {
            Ready(SendRequest<UpstreamBody>, H2Lease),
            Reap(Conn),
            Follow(Arc<Dial>),
            Lead(Arc<Dial>),
        }

        self.maybe_sweep();
        loop {
            let entry = {
                let mut routes = self.routes.lock();
                routes
                    .entry(key.clone())
                    .or_insert_with(|| Arc::new(Self::new_entry()))
                    .clone()
            };
            if entry.retired.load(Ordering::Acquire) {
                return Err(DialError::Failed("h2 pool: entry was retired".into()));
            }

            let step = {
                let mut state = entry.state.lock();
                if let Some(conn) = state.conn.as_mut() {
                    if !conn.sender.is_closed() && !self.expired(conn) {
                        conn.metrics.in_flight.fetch_add(1, Ordering::AcqRel);
                        tracing::debug!(
                            host = %key.host,
                            port = key.port,
                            tls = key.tls,
                            reused = true,
                            in_flight = conn.metrics.in_flight.load(Ordering::Acquire),
                            "h2 connection reused"
                        );
                        Step::Ready(
                            conn.sender.clone(),
                            H2Lease {
                                metrics: conn.metrics.clone(),
                            },
                        )
                    } else {
                        Step::Reap(state.conn.take().expect("conn was just matched"))
                    }
                } else if let Some(dial) = state.dialing.clone() {
                    Step::Follow(dial)
                } else {
                    let dial = Arc::new(Dial::default());
                    state.dialing = Some(dial.clone());
                    Step::Lead(dial)
                }
            };

            match step {
                Step::Ready(sender, lease) => return Ok((sender, lease)),
                Step::Reap(dead) => {
                    self.reap(dead);
                    self.drop_if_empty(&key, &entry);
                }
                Step::Follow(dial) => {
                    // Register before checking the result: a leader that
                    // finishes between clone and wait must not be missed.
                    let notified = dial.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    if dial.result.lock().is_none()
                        && tokio::time::timeout(self.header_timeout, &mut notified)
                            .await
                            .is_err()
                    {
                        return Err(DialError::Failed("h2 dial wait timed out".into()));
                    }
                    match dial.result.lock().clone() {
                        Some(Ok((sender, metrics))) => {
                            metrics.in_flight.fetch_add(1, Ordering::AcqRel);
                            return Ok((sender, H2Lease { metrics }));
                        }
                        Some(Err(error)) => return Err(error),
                        None => {}
                    }
                }
                Step::Lead(dial) => {
                    self.stats.h2_pool_misses.fetch_add(1, Ordering::Relaxed);
                    // The guard publishes a cancellation verdict and clears
                    // `dialing` if this future is dropped mid-dial.
                    let _lead = LeadGuard {
                        entry: entry.clone(),
                        dial: dial.clone(),
                    };
                    let outcome = self.dial(&uri).await;
                    match outcome {
                        Ok((sender, metrics, driver)) => {
                            let handle = Handle::current();
                            {
                                let mut state = entry.state.lock();
                                state.dialing = None;
                                if !entry.retired.load(Ordering::Acquire) {
                                    state.conn = Some(Conn {
                                        sender: sender.clone(),
                                        driver,
                                        metrics: metrics.clone(),
                                        handle,
                                    });
                                } else {
                                    drop(state);
                                    Self::reap_parts(handle, metrics.clone(), driver);
                                }
                            }
                            *dial.result.lock() = Some(Ok((sender, metrics)));
                            dial.notify.notify_waiters();
                            // Loop back: the fast path hands out a lease from
                            // the connection just installed.
                        }
                        Err(error) => {
                            entry.state.lock().dialing = None;
                            *dial.result.lock() = Some(Err(error.clone()));
                            dial.notify.notify_waiters();
                            if matches!(error, DialError::NotH2) {
                                self.remember_h1_only(&key);
                            }
                            return Err(error);
                        }
                    }
                }
            }
        }
    }

    /// Establish one HTTP/2 connection. The handshake permit covers the whole
    /// TCP+TLS+h2 setup so a burst of cold authorities cannot exceed the cap.
    async fn dial(
        &self,
        uri: &Uri,
    ) -> Result<(SendRequest<UpstreamBody>, Arc<ConnMetrics>, JoinHandle<()>), DialError> {
        // Do not queue behind a full set of slow dials forever: a request that
        // cannot get a slot within the header budget falls back to the
        // hyper-util path instead of stalling the page.
        let _permit = tokio::time::timeout(self.header_timeout, self.handshakes.acquire())
            .await
            .map_err(|_| DialError::Failed("h2 pool: handshake slot wait timed out".into()))?
            .map_err(|_| DialError::Failed("h2 pool: handshake semaphore closed".into()))?;
        let dial_started = Instant::now();
        let io = tokio::time::timeout(Duration::from_secs(30), self.dialer.dial(uri))
            .await
            .map_err(|_| DialError::Failed("h2 dial timed out".into()))??;
        let dial_ms = dial_started.elapsed().as_millis() as u64;
        self.stats.h2_pool_dials.fetch_add(1, Ordering::Relaxed);
        let handshake_started = Instant::now();
        let handshake = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .initial_stream_window_size(H2_STREAM_WINDOW)
            .initial_connection_window_size(H2_CONNECTION_WINDOW)
            .keep_alive_interval(Duration::from_secs(10))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true)
            .handshake(TokioIo::new(io));
        let (sender, connection) = tokio::time::timeout(Duration::from_secs(15), handshake)
            .await
            .map_err(|_| DialError::Failed("h2 handshake timed out".into()))?
            .map_err(|error| DialError::Failed(format!("h2 handshake failed: {error:#}")))?;
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        let h2_ms = handshake_started.elapsed().as_millis() as u64;
        tracing::debug!(
            host = uri.host().unwrap_or(""),
            port = uri.port_u16().unwrap_or(0),
            reused = false,
            dial_ms,
            h2_ms,
            "h2 connection established"
        );
        let metrics = Arc::new(ConnMetrics {
            in_flight: AtomicUsize::new(0),
            last_used_ms: AtomicU64::new(0),
            epoch: Instant::now(),
        });
        Ok((sender, metrics, driver))
    }

    /// Reap idle connections and empty entries at most once a minute. Without
    /// this, a host visited once would keep a keep-alive connection (and its
    /// entry) forever because expiry was only checked on the next acquire.
    fn maybe_sweep(&self) {
        let now_ms = self.epoch_ms();
        if now_ms.saturating_sub(self.last_sweep_ms.load(Ordering::Acquire)) < 60_000 {
            return;
        }
        if self
            .last_sweep_ms
            .compare_exchange(
                self.last_sweep_ms.load(Ordering::Acquire),
                now_ms,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return;
        }
        let mut doomed = Vec::new();
        {
            let mut routes = self.routes.lock();
            routes.retain(|_, entry| {
                let mut state = entry.state.lock();
                let expired = state.conn.as_ref().is_some_and(|conn| self.expired(conn));
                if expired {
                    if let Some(conn) = state.conn.take() {
                        doomed.push(conn);
                    }
                }
                let empty = state.conn.is_none() && state.dialing.is_none();
                if empty {
                    entry.retired.store(true, Ordering::Release);
                }
                !empty
            });
        }
        for conn in doomed {
            self.reap(conn);
        }
        // The h1-only markers outlive a pool generation, so they age out here.
        let mut markers = self.h1_only.lock();
        if !markers.is_empty() {
            markers.retain(|_, (_, at)| now_ms.saturating_sub(*at) < H1_ONLY_TTL_MS);
            if markers.is_empty() {
                self.h1_only_seen.store(false, Ordering::Release);
            }
        }
    }

    fn epoch_ms(&self) -> u64 {
        self.sweep_epoch.elapsed().as_millis() as u64
    }

    /// Remove an entry that has neither a connection nor a dial in flight, so
    /// a long session does not accumulate one empty entry per visited host.
    fn drop_if_empty(&self, key: &Key, entry: &Arc<Entry>) {
        let mut routes = self.routes.lock();
        let Some(current) = routes.get(key) else {
            return;
        };
        if !Arc::ptr_eq(current, entry) {
            return;
        }
        let state = entry.state.lock();
        if state.conn.is_none() && state.dialing.is_none() {
            // A dialer may have cloned this entry just before the sweep. The
            // retired flag makes its install path reap the new connection
            // instead of attaching it to an entry no longer in the map.
            entry.retired.store(true, Ordering::Release);
            drop(state);
            routes.remove(key);
        }
    }

    fn expired(&self, conn: &Conn) -> bool {
        if conn.metrics.in_flight.load(Ordering::Acquire) > 0 {
            return false;
        }
        let idle_ms = conn
            .metrics
            .epoch
            .elapsed()
            .as_millis()
            .saturating_sub(conn.metrics.last_used_ms.load(Ordering::Acquire) as u128);
        idle_ms >= self.idle_ttl.as_millis()
    }

    pub(crate) fn is_h1_only(&self, host: &str, port: u16) -> bool {
        if !self.h1_only_seen.load(Ordering::Acquire) {
            return false;
        }
        self.h1_only
            .lock()
            .get(host)
            .is_some_and(|(known_port, _)| *known_port == port)
    }

    fn remember_h1_only(&self, key: &Key) {
        let now = self.epoch_ms();
        let mut markers = self.h1_only.lock();
        if markers.len() >= H1_ONLY_CAP && !markers.contains_key(&key.host) {
            markers.retain(|_, (_, at)| now.saturating_sub(*at) < H1_ONLY_TTL_MS);
            if markers.len() >= H1_ONLY_CAP {
                markers.clear();
            }
        }
        markers.insert(key.host.clone(), (key.port, now));
        self.h1_only_seen.store(true, Ordering::Release);
    }

    /// Drop one authority's connection (route rejected, slow, or retired).
    /// In-flight streams finish; the driver is aborted once the lease count
    /// reaches zero.
    pub(crate) fn evict_host(&self, host: &str) {
        let mut doomed = Vec::new();
        {
            let mut routes = self.routes.lock();
            routes.retain(|key, entry| {
                if key.host == host {
                    entry.retired.store(true, Ordering::Release);
                    if let Some(conn) = entry.state.lock().conn.take() {
                        doomed.push(conn);
                    }
                    self.stats.h2_pool_evictions.fetch_add(1, Ordering::Relaxed);
                    tracing::debug!(host = %key.host, port = key.port, "h2 connection evicted");
                    false
                } else {
                    true
                }
            });
        }
        for conn in doomed {
            self.reap(conn);
        }
    }

    fn evict_key(&self, key: &Key) {
        let entry = self.routes.lock().remove(key);
        if let Some(entry) = entry {
            entry.retired.store(true, Ordering::Release);
            if let Some(conn) = entry.state.lock().conn.take() {
                self.reap(conn);
            }
        }
    }

    /// Drop every pooled connection. Used by `retire_pools` after a pause or a
    /// network change.
    pub(crate) fn clear(&self) {
        let entries: Vec<Arc<Entry>> = {
            let mut routes = self.routes.lock();
            let entries = routes.values().cloned().collect();
            routes.clear();
            entries
        };
        for entry in entries {
            entry.retired.store(true, Ordering::Release);
            if let Some(conn) = entry.state.lock().conn.take() {
                self.reap(conn);
            }
        }
        // The h1-only markers describe the origin, not these sockets, so they
        // survive: otherwise every resume pays one wasted dial per h1-only host
        // again. They age out in `maybe_sweep`.
    }

    fn new_entry() -> Entry {
        Entry {
            state: Mutex::new(EntryState::default()),
            retired: AtomicBool::new(false),
        }
    }

    fn reap(&self, conn: Conn) {
        Self::reap_parts(conn.handle, conn.metrics, conn.driver);
    }

    /// Abort the driving task once no stream is using the connection. Aborting
    /// earlier would break in-flight responses.
    fn reap_parts(handle: Handle, metrics: Arc<ConnMetrics>, driver: JoinHandle<()>) {
        if metrics.in_flight.load(Ordering::Acquire) == 0 {
            driver.abort();
            return;
        }
        handle.spawn(async move {
            // Bound the wait: a stream that never finishes must not keep the
            // reaper task (and the socket) alive forever.
            let deadline = Instant::now() + Duration::from_secs(600);
            while metrics.in_flight.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            driver.abort();
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct NoDial;

    #[async_trait]
    impl H2Dialer for NoDial {
        async fn dial(&self, _uri: &Uri) -> Result<PooledIo, DialError> {
            Err(DialError::NotH2)
        }
    }

    fn pool() -> H2Pool {
        H2Pool::new(
            Arc::new(NoDial),
            Arc::new(UpstreamStats::default()),
            Duration::from_secs(60),
            Duration::from_secs(5),
            4,
        )
    }

    fn key(host: &str, port: u16) -> Key {
        Key {
            tls: true,
            host: host.to_string(),
            port,
        }
    }

    #[test]
    fn h1_only_markers_are_per_port_and_survive_a_pool_reset() {
        let pool = pool();
        pool.remember_h1_only(&key("h1.test", 443));
        assert!(pool.is_h1_only("h1.test", 443));
        assert!(!pool.is_h1_only("h1.test", 8443));
        assert!(!pool.is_h1_only("other.test", 443));

        pool.clear();
        assert!(pool.is_h1_only("h1.test", 443));
    }

    #[test]
    fn h1_only_markers_stay_bounded() {
        let pool = pool();
        for index in 0..H1_ONLY_CAP + 8 {
            pool.remember_h1_only(&key(&format!("h{index}.test"), 443));
        }
        assert!(pool.h1_only.lock().len() <= H1_ONLY_CAP);
    }
}
