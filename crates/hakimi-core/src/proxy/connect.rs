use std::borrow::Cow;
use std::collections::HashMap;
use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Context;
use futures_util::stream::{FuturesUnordered, StreamExt};
use http::{Request, Response, StatusCode};
use hyper::body::Incoming;
use hyper::server::conn::{http1, http2};
use hyper::service::service_fn;
use hyper::upgrade;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use crate::config::RoutingSnapshot;
use crate::decision::{ConnectPlan, Route, RouteCursor};
use crate::domain::{is_ip_literal, normalize_hostname_cow};
use crate::strategy::{FailureReason, TlsMode};
use crate::util::parse_authority;

use super::response::{empty_response, error_response};
use super::{upstream, ProxyBody, ProxyContext, COPY_BUFFER_SIZE};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Addresses raced in parallel while a direct tunnel hunts for a reachable path.
const RAW_RACE_SIZE: usize = 8;
const RAW_RACE_STAGGER: Duration = Duration::from_millis(150);

/// The browser starts its TLS handshake immediately after the CONNECT
/// response, so an accept that outlives this bound is a stalled client.
/// Without the bound the task, the socket and a concurrency slot stay pinned
/// for as long as the client stays alive.
const MITM_ACCEPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Short-TTL cache for system resolver answers. Bypass hosts otherwise pay a
/// blocking `getaddrinfo` on every new connection. Cleared on network changes
const DNS_CACHE_TTL: Duration = Duration::from_secs(60);
const DNS_CACHE_MAX: usize = 512;

#[derive(Debug, Clone)]
struct DnsCacheEntry {
    /// Shared so a cache hit hands the addresses out without copying them.
    addresses: Arc<[SocketAddr]>,
    fetched_at: Instant,
}

/// Resolver answers, keyed by host and then by port.
///
/// Two levels so the lookup can borrow the host instead of allocating a
/// lowercased copy of it on every call.
fn dns_cache() -> &'static parking_lot::Mutex<HashMap<String, HashMap<u16, DnsCacheEntry>>> {
    static CACHE: std::sync::OnceLock<
        parking_lot::Mutex<HashMap<String, HashMap<u16, DnsCacheEntry>>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| parking_lot::Mutex::new(HashMap::new()))
}

/// Forget every cached resolver answer; called when the network changes
pub(crate) fn clear_dns_cache() {
    dns_cache().lock().clear();
}

/// Cached wrapper over `tokio::net::lookup_host`. Only successful lookups are
/// cached; failures stay uncached so a flapping resolver recovers immediately
pub(super) async fn lookup_host_cached(
    host: &str,
    port: u16,
) -> std::io::Result<Arc<[SocketAddr]>> {
    if let Some(addresses) = cached_addresses(host, port) {
        return Ok(addresses);
    }
    let resolved = tokio::net::lookup_host((host, port)).await?;
    let mut addresses: Vec<SocketAddr> = Vec::new();
    for address in resolved {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    if !addresses.is_empty() {
        let shared: Arc<[SocketAddr]> = Arc::from(addresses.as_slice());
        let mut cache = dns_cache().lock();
        prune_dns_cache(&mut cache);
        let ports = cache.entry(host.to_ascii_lowercase()).or_default();
        ports.insert(
            port,
            DnsCacheEntry {
                addresses: shared.clone(),
                fetched_at: Instant::now(),
            },
        );
        return Ok(shared);
    }
    Ok(Arc::from(addresses.as_slice()))
}

/// Keep the resolver cache within its cap.
///
/// The cap covers the entries of every host, not the ports of one host, so a
/// proxy that bypasses many names cannot grow the cache without bound.
fn prune_dns_cache(cache: &mut HashMap<String, HashMap<u16, DnsCacheEntry>>) {
    let total: usize = cache.values().map(|ports| ports.len()).sum();
    if total < DNS_CACHE_MAX {
        return;
    }
    let now = Instant::now();
    for ports in cache.values_mut() {
        ports.retain(|_, entry| now.duration_since(entry.fetched_at) < DNS_CACHE_TTL);
    }
    cache.retain(|_, ports| !ports.is_empty());
    let total: usize = cache.values().map(|ports| ports.len()).sum();
    if total >= DNS_CACHE_MAX {
        cache.clear();
    }
}

/// The cached addresses for this host and port, if they are still fresh.
///
/// The stored key is lowercased, so a host that carries uppercase letters
/// needs the same spelling before it can be found. The common caller passes an
/// already normalized host, and that path allocates nothing.
fn cached_addresses(host: &str, port: u16) -> Option<Arc<[SocketAddr]>> {
    let cache = dns_cache().lock();
    let entry = cache
        .get(host)
        .and_then(|ports| ports.get(&port))
        .or_else(|| {
            if host.bytes().any(|byte| byte.is_ascii_uppercase()) {
                cache
                    .get(&host.to_ascii_lowercase())
                    .and_then(|ports| ports.get(&port))
            } else {
                None
            }
        })?;
    (entry.fetched_at.elapsed() < DNS_CACHE_TTL).then(|| entry.addresses.clone())
}

/// Context attached to a raw CONNECT tunnel. Raw tunnels bypass the pooled HTTP
/// client, so without this summary a stalled TLS handshake leaves no request-level
/// trace in the logs.
struct TunnelInfo {
    host: String,
    port: u16,
    mode: &'static str,
}

impl TunnelInfo {
    fn new(host: impl Into<String>, port: u16, mode: &'static str) -> Self {
        Self {
            host: host.into(),
            port,
            mode,
        }
    }
}

/// Whether a cached direct plan may be turned into a raw TCP tunnel.
///
/// Only routes that never use MITM may do this. A route that can use ECH or
/// fake SNI has to terminate the browser's TLS locally, and the browser must
/// not see a different certificate on the next connection to the same host:
/// the first CONNECT was intercepted, the next one has to be too.
pub(super) fn may_tunnel_directly(direct_only: bool, plan_mode: TlsMode) -> bool {
    direct_only && plan_mode == TlsMode::Direct
}

pub(super) async fn handle_connect(
    req: &mut Request<Incoming>,
    ctx: Arc<ProxyContext>,
) -> Response<ProxyBody> {
    // Borrow the authority instead of copying it: CONNECT is the entry point for
    // every new browser connection, and `parse_authority` owns the result anyway.
    let authority = match req.uri().authority() {
        Some(authority) => authority.as_str(),
        None => match req.uri().path().strip_prefix("//") {
            Some(value) => value,
            None => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "Invalid CONNECT target",
                    "The CONNECT request did not contain an authority.",
                )
            }
        },
    };
    let Some((host, port)) = parse_authority(authority, 443) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "Invalid CONNECT target",
            &format!("Could not parse `{authority}`."),
        );
    };
    // Normalize once here: the raw tunnel, plan cache and the MITM Host check
    // must all agree on one spelling (trailing root dot, IDNA, case).
    let is_ip = is_ip_literal(&host);
    let host = if is_ip {
        host
    } else {
        match normalize_hostname_cow(&host) {
            Ok(Cow::Owned(normalized)) => normalized,
            // Borrowed means the parsed host was already canonical; keep the
            // existing allocation instead of making a second identical String.
            Ok(Cow::Borrowed(_)) | Err(_) => host,
        }
    };

    let RoutingSnapshot {
        config, matcher, ..
    } = ctx.config.routing_snapshot();
    let matched = if is_ip {
        None
    } else {
        matcher.match_entry_normalized(&host)
    };
    let Some((group_id, rule_index)) = matched else {
        // These branches are terminal, so move the host into the tunnel info
        // instead of cloning it once more.
        return tunnel_to_host(req, host, port).await;
    };
    let Some(group) = config.group(group_id) else {
        return tunnel_to_host(req, host, port).await;
    };
    if !group.enabled || ctx.status.paused() {
        return tunnel_to_host(req, host, port).await;
    }
    // Resolve the per-domain route once from the matcher's rule index. The
    // previous code scanned every rule in the group twice per CONNECT.
    let route = group.route_at(rule_index);

    // Explicitly direct groups never need MITM. When the CA is not trusted we also keep
    // Auto groups on the raw path: a direct origin still works, while an ECH/fake-SNI
    // origin would only produce a browser certificate error anyway.
    //
    // A cached direct route is passed into the same race as the other candidates
    // instead of being awaited by itself. A stale cached address that accepts TCP
    // but never completes the handshake would otherwise hold CONNECT for the full
    // per-candidate timeout before the healthy catalog/DNS route is tried.
    let direct_only = route.is_direct_only();
    let cached_plan = if direct_only {
        ctx.engine
            .cached_plan(&host, port, true)
            .filter(|plan| may_tunnel_directly(direct_only, plan.mode))
    } else {
        None
    };
    // Prefetch before the raw-tunnel early return: a dead catalog has no
    // idle window of its own. The raw path can only use direct plans, so skip ECH.
    let raw_tunnel = direct_only || !ctx.ca.installed_async().await;
    ctx.engine
        .prefetch_cold_route(&host, port, route, !raw_tunnel);

    if raw_tunnel {
        return tunnel_direct_group(req, &ctx, host, port, cached_plan).await;
    }

    // The browser is about to perform its local TLS handshake. Use that time
    // to resolve the cold DoH/ECH route instead of waiting for the first HTTP
    // request to trigger it.
    // ECH / fake SNI / Auto without a direct route: terminate browser TLS locally and let
    // the pooled upstream client pick direct/ECH/SNI on the real request. The real
    // handshake is the probe; there is no separate decision connection.
    let tls_config = match ctx.ca.server_config(&host) {
        Ok(config) => config,
        Err(error) => {
            return error_response(
                StatusCode::BAD_GATEWAY,
                "Local certificate generation failed",
                &format!("{error:#}"),
            )
        }
    };
    // Build the normalized authority once for the whole tunnel. Every request
    // on this connection (HTTP/2 can multiplex many) only clones an `Arc` and
    // reuses the parsed authority, instead of cloning the host String and
    // formatting/re-parsing an absolute URI per request.
    let target = match upstream::MitmTarget::new(&host, port) {
        Ok(target) => target,
        Err(error) => {
            return error_response(StatusCode::BAD_GATEWAY, "Invalid MITM target", &error)
        }
    };
    let log_host = target.host.clone();
    let on_upgrade = upgrade::on(req);
    let ctx_for_task = ctx.clone();
    tokio::spawn(async move {
        let result =
            async {
                let upgraded = on_upgrade.await.context("waiting for CONNECT upgrade")?;
                let acceptor = TlsAcceptor::from(tls_config);
                let tls = tokio::time::timeout(
                    MITM_ACCEPT_TIMEOUT,
                    acceptor.accept(TokioIo::new(upgraded)),
                )
                .await
                .context("waiting for the browser TLS handshake")?
                .context("accepting browser TLS")?;
                let alpn = tls
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|protocol| protocol.to_vec());
                let service = service_fn(move |req| {
                    let ctx = ctx_for_task.clone();
                    let target = target.clone();
                    async move {
                        Ok::<_, Infallible>(upstream::handle_mitm_request(req, ctx, target).await)
                    }
                });
                let io = TokioIo::new(tls);
                if alpn.as_deref() == Some(b"h2") {
                    http2::Builder::new(TokioExecutor::new())
                        .adaptive_window(true)
                        .timer(TokioTimer::new())
                        .serve_connection(io, service)
                        .await
                        .context("serving MITM HTTP/2 connection")
                } else {
                    http1::Builder::new()
                        // The timer arms hyper's header-read timeout for the
                        // browser side of the MITM tunnel as well.
                        .timer(TokioTimer::new())
                        .serve_connection(io, service)
                        .with_upgrades()
                        .await
                        .context("serving MITM HTTP/1.1 connection")
                }
            }
            .await;
        if let Err(error) = result {
            tracing::debug!(domain = %log_host, error = %error, "MITM connection ended");
        }
    });
    empty_response(StatusCode::OK)
}

/// Raw TCP tunnel for an explicitly direct group. Candidate order comes from the same
/// lazy route generator used by MITM upstreams; no TLS probe is performed because the
/// browser's own handshake validates the origin certificate.
async fn tunnel_direct_group(
    req: &mut Request<Incoming>,
    ctx: &Arc<ProxyContext>,
    host: String,
    port: u16,
    cached_plan: Option<Arc<ConnectPlan>>,
) -> Response<ProxyBody> {
    let mut cursor = match ctx.engine.route_normalized(&host, port, true) {
        Route::Bypass(_) => return tunnel_to_host(req, host, port).await,
        Route::Blocked(outcome) => {
            return upstream::diagnostics_error_page(&host, &outcome.diagnostics, ctx)
        }
        Route::Group(cursor) => cursor,
    };
    // The browser performs the TLS handshake itself on a raw CONNECT tunnel, so only
    // direct plans can be used. Without this, an auto group whose last-good strategy
    // was ECH generates (and awaits DoH for) an ECH plan before every direct
    // candidate, and a fast-failing first address starves the rest of the list.
    cursor.restrict_to_direct();
    if let Some(plan) = cached_plan.as_ref() {
        // The cached route is seeded into the race, not generated again.
        cursor.skip_plan(plan);
    }
    let snapshot = ctx.config.snapshot();
    let timeout = Duration::from_millis(snapshot.advanced.ip_timeout_ms.clamp(500, 10_000));
    // The DoH expansion between candidate waves is bounded by the resolver;
    // hand that bound to the race so the whole attempt has one deadline.
    let doh_budget = crate::resolver::doh_lookup_budget(snapshot.catalogs.timeout_secs);
    match race_tcp_plans(&mut cursor, cached_plan, timeout, doh_budget).await {
        Some((plan, stream, latency)) => {
            let _ = cursor.note_success(plan, latency);
            tunnel_connect(req, stream, TunnelInfo::new(host, port, "raw-direct"))
        }
        None => {
            let diagnostics = cursor.outcome().map(|outcome| outcome.diagnostics.clone());
            match diagnostics {
                Some(diagnostics) => upstream::diagnostics_error_page(&host, &diagnostics, ctx),
                None => error_response(
                    StatusCode::BAD_GATEWAY,
                    "Upstream connection failed",
                    &format!("no candidate route succeeded for {host}:{port}"),
                ),
            }
        }
    }
}

/// Connect a raw tunnel with Happy-Eyeballs-style hedging: direct candidates are
/// raced in a rolling window instead of being tried one at a time. Non-direct
/// plans are skipped (the caller's browser performs the real TLS handshake, so a
/// direct candidate is the only usable one here).
///
/// `doh_budget` bounds one DoH expansion between candidate waves; the whole
/// race gets a single wall-clock deadline built from it and `timeout`.
pub(super) async fn race_tcp_plans(
    cursor: &mut RouteCursor,
    cached_plan: Option<Arc<ConnectPlan>>,
    timeout: Duration,
    doh_budget: Duration,
) -> Option<(Arc<ConnectPlan>, TcpStream, u64)> {
    // Two per-candidate windows — the initial candidates and the DoH wave
    // after the expansion — plus two lookup budgets, because a single-flight
    // queue behind another task's query doubles the expansion. Without one
    // deadline the browser's CONNECT stacked every per-candidate timeout and
    // a stalled DoH expansion on itself.
    let deadline = tokio::time::Instant::now() + (timeout + doh_budget) * 2;
    type RaceResult =
        Result<(Arc<ConnectPlan>, TcpStream, u64), (Arc<ConnectPlan>, FailureReason, String, u64)>;
    enum Event {
        Plan(Option<Arc<ConnectPlan>>),
        Result(RaceResult),
    }

    let mut pending: FuturesUnordered<Pin<Box<dyn Future<Output = RaceResult> + Send>>> =
        FuturesUnordered::new();
    let mut exhausted = false;
    let mut first_start: Option<Instant> = None;
    // As in the pooled race, a failed candidate releases the remaining
    // hedge delay immediately instead of making the fallback wait it out.
    let (failure_tx, failure_rx) = tokio::sync::watch::channel(false);

    // Seed the cached route as the first race member. Generated plans join
    // after the normal stagger, or immediately if this route fails. The old
    // code awaited the cached TCP connect alone and could spend the full
    // per-candidate timeout before even starting the fallback.
    if let Some(plan) = cached_plan {
        let address = SocketAddr::new(plan.ip, plan.port);
        let failed_plan = Arc::clone(&plan);
        pending.push(Box::pin(async move {
            let started = Instant::now();
            match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    crate::util::apply_tcp_keepalive(&stream);
                    Ok((plan, stream, started.elapsed().as_millis() as u64))
                }
                Ok(Err(error)) => Err((
                    failed_plan,
                    FailureReason::TcpRefused,
                    format!("connecting to {address} failed: {error}"),
                    started.elapsed().as_millis() as u64,
                )),
                Err(_) => Err((
                    failed_plan,
                    FailureReason::TcpTimeout,
                    format!("connecting to {address} timed out"),
                    started.elapsed().as_millis() as u64,
                )),
            }
        }));
        first_start = Some(Instant::now());
    }

    loop {
        let event = if !exhausted && pending.len() < RAW_RACE_SIZE {
            tokio::select! {
                plan = cursor.next_plan() => Event::Plan(plan.map(Arc::new)),
                Some(result) = pending.next(), if !pending.is_empty() => Event::Result(result),
                _ = tokio::time::sleep_until(deadline) => return None,
            }
        } else if !pending.is_empty() {
            match tokio::time::timeout_at(deadline, pending.next()).await {
                Ok(Some(result)) => Event::Result(result),
                Ok(None) | Err(_) => return None,
            }
        } else {
            return None;
        };

        match event {
            Event::Plan(Some(plan)) => {
                if plan.mode != TlsMode::Direct {
                    continue;
                }
                let delay = match first_start {
                    None => {
                        first_start = Some(Instant::now());
                        None
                    }
                    Some(start) => {
                        let deadline = start + RAW_RACE_STAGGER;
                        let now = Instant::now();
                        (now < deadline).then(|| deadline - now)
                    }
                };
                let mut failure_rx = failure_rx.clone();
                pending.push(Box::pin(async move {
                    if let Some(delay) = delay {
                        if !*failure_rx.borrow() {
                            tokio::select! {
                                _ = tokio::time::sleep(delay) => {}
                                _ = failure_rx.changed() => {}
                            }
                        }
                    }
                    let address = SocketAddr::new(plan.ip, plan.port);
                    let started = Instant::now();
                    match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
                        Ok(Ok(stream)) => {
                            let _ = stream.set_nodelay(true);
                            crate::util::apply_tcp_keepalive(&stream);
                            Ok((plan, stream, started.elapsed().as_millis() as u64))
                        }
                        Ok(Err(error)) => Err((
                            plan,
                            FailureReason::TcpRefused,
                            format!("connecting to {address} failed: {error}"),
                            started.elapsed().as_millis() as u64,
                        )),
                        Err(_) => Err((
                            plan,
                            FailureReason::TcpTimeout,
                            format!("connecting to {address} timed out"),
                            started.elapsed().as_millis() as u64,
                        )),
                    }
                }));
            }
            Event::Plan(None) => exhausted = true,
            Event::Result(result) => match result {
                Ok((plan, stream, latency)) => return Some((plan, stream, latency)),
                Err((plan, reason, detail, latency)) => {
                    cursor.forget_plan(&plan);
                    cursor.note_failure(&plan, reason, detail, Some(latency));
                    // A recorded failure can unlock a new plan, so ask the
                    // cursor again instead of treating `None` as final.
                    exhausted = false;
                    // Same rule as the pooled race: once a candidate has
                    // failed, the fallback is no longer speculative and should
                    // not wait for the rest of the initial hedge window.
                    first_start = None;
                    let _ = failure_tx.send(true);
                }
            },
        }
    }
}

#[cfg(test)]
pub(super) async fn connect_tcp_upstream(
    ip: std::net::IpAddr,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, (FailureReason, String)> {
    let address = SocketAddr::new(ip, port);
    match tokio::time::timeout(timeout, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => {
            let _ = stream.set_nodelay(true);
            crate::util::apply_tcp_keepalive(&stream);
            Ok(stream)
        }
        Ok(Err(error)) => Err((
            FailureReason::TcpRefused,
            format!("connecting to {address} failed: {error}"),
        )),
        Err(_) => Err((
            FailureReason::TcpTimeout,
            format!("connecting to {address} timed out"),
        )),
    }
}

/// RFC 8305: 首选地址族保持首位, 两族交替排布
/// 黑洞的 AAAA 不会挡住排在后面的全部 IPv4
///
/// The two families are interleaved by walking the input with one cursor per
/// family, so only the result is allocated.
pub(super) fn interleave_by_family<T, F>(items: &[T], is_preferred_family: F) -> Vec<T>
where
    T: Clone,
    F: Fn(&T) -> bool,
{
    if items.len() < 3 {
        return items.to_vec();
    }
    let preferred_first = is_preferred_family(&items[0]);
    let mut out = Vec::with_capacity(items.len());
    let mut preferred_at = 0usize;
    let mut other_at = 0usize;
    loop {
        while preferred_at < items.len()
            && is_preferred_family(&items[preferred_at]) != preferred_first
        {
            preferred_at += 1;
        }
        if preferred_at >= items.len() {
            break;
        }
        out.push(items[preferred_at].clone());
        preferred_at += 1;

        while other_at < items.len() && is_preferred_family(&items[other_at]) == preferred_first {
            other_at += 1;
        }
        if other_at >= items.len() {
            break;
        }
        out.push(items[other_at].clone());
        other_at += 1;
    }
    // Whichever family is left over keeps its own order at the end.
    while preferred_at < items.len() {
        if is_preferred_family(&items[preferred_at]) == preferred_first {
            out.push(items[preferred_at].clone());
        }
        preferred_at += 1;
    }
    while other_at < items.len() {
        if is_preferred_family(&items[other_at]) != preferred_first {
            out.push(items[other_at].clone());
        }
        other_at += 1;
    }
    out
}

/// Race the addresses `host` resolves to with a Happy-Eyeballs-style staggered start.
/// `TcpStream::connect((host, port))` walks the addresses one at a time, so a black-holed
/// IPv6 route can stall a direct tunnel for the whole connect timeout before IPv4 is tried.
/// Returns `(timed_out, detail)` so the caller can distinguish 504 from 502.
pub(super) async fn connect_host_staggered(
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, (bool, String)> {
    let started = tokio::time::Instant::now();
    // The system resolver runs in tokio's blocking pool; a stuck lookup must not
    // outlive the caller's connect deadline.
    let resolved = match tokio::time::timeout(timeout, lookup_host_cached(host, port)).await {
        Ok(Ok(resolved)) => resolved,
        Ok(Err(error)) => {
            return Err((false, format!("resolving {host}:{port} failed: {error}")));
        }
        Err(_) => {
            return Err((true, format!("resolving {host}:{port} timed out")));
        }
    };
    let addresses = interleave_by_family(&resolved, |address| address.is_ipv4());
    if addresses.is_empty() {
        return Err((false, format!("no address found for {host}")));
    }
    let remaining = timeout.saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return Err((true, format!("resolving {host}:{port} timed out")));
    }
    race_tcp_addresses(addresses, remaining).await
}

/// Connect the first address that answers, racing a rolling window of
/// staggered candidates.
///
/// The window slides the moment a candidate finishes instead of waiting for a
/// whole batch to drain: with batch-at-a-time draining, one black-holed
/// address pinned its batch until the deadline and every address after the
/// first batch lost its chance to race while time was still left. Every
/// attempt shares one overall deadline, so no candidate can extend the
/// caller's timeout.
pub(super) async fn race_tcp_addresses(
    addresses: Vec<SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream, (bool, String)> {
    type ConnectResult = Result<TcpStream, (bool, String)>;

    let deadline = tokio::time::Instant::now() + timeout;
    let mut next = 0usize;
    let mut timed_out = false;
    let mut last_error = String::from("no address available");
    let mut first_start: Option<tokio::time::Instant> = None;
    let mut pending: FuturesUnordered<Pin<Box<dyn Future<Output = ConnectResult> + Send>>> =
        FuturesUnordered::new();
    // One channel for the whole race: a failure releases the stagger of every
    // candidate that joins afterwards, so a refused first address never adds
    // 150 ms to a healthy fallback.
    let (failure_tx, failure_rx) = tokio::sync::watch::channel(false);

    // Seed the window; later candidates join through the same push as slots
    // free up.
    while next < addresses.len() && pending.len() < RAW_RACE_SIZE {
        push_race_candidate(
            &mut pending,
            addresses[next],
            deadline,
            &mut first_start,
            &failure_rx,
        );
        next += 1;
    }

    while let Some(result) = pending.next().await {
        match result {
            Ok(stream) => return Ok(stream),
            Err((hit_timeout, detail)) => {
                timed_out |= hit_timeout;
                last_error = detail;
                let _ = failure_tx.send(true);
            }
        }
        // Slide the window: the address behind a finished candidate joins the
        // race at once rather than waiting for the rest of its batch.
        if next < addresses.len() {
            push_race_candidate(
                &mut pending,
                addresses[next],
                deadline,
                &mut first_start,
                &failure_rx,
            );
            next += 1;
        }
    }
    Err((timed_out, last_error))
}

#[allow(clippy::type_complexity)]
fn push_race_candidate(
    pending: &mut FuturesUnordered<
        Pin<Box<dyn Future<Output = Result<TcpStream, (bool, String)>> + Send>>,
    >,
    address: SocketAddr,
    deadline: tokio::time::Instant,
    first_start: &mut Option<tokio::time::Instant>,
    failure_rx: &tokio::sync::watch::Receiver<bool>,
) {
    // The first candidate starts immediately; the rest follow together after
    // one stagger instead of a linear ramp. Candidates that join after the
    // stagger instant (a slot freed by a slow failure) start right away.
    let wake_at = match first_start {
        None => {
            *first_start = Some(tokio::time::Instant::now());
            None
        }
        Some(start) => Some(*start + RAW_RACE_STAGGER),
    };
    pending.push(Box::pin(race_one_address(
        address,
        deadline,
        wake_at,
        failure_rx.clone(),
    )));
}

async fn race_one_address(
    address: SocketAddr,
    deadline: tokio::time::Instant,
    wake_at: Option<tokio::time::Instant>,
    mut failure_rx: tokio::sync::watch::Receiver<bool>,
) -> Result<TcpStream, (bool, String)> {
    if let Some(wake_at) = wake_at {
        if !*failure_rx.borrow() {
            tokio::select! {
                _ = tokio::time::sleep_until(wake_at) => {}
                _ = failure_rx.changed() => {}
            }
        }
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    if remaining.is_zero() {
        return Err((true, format!("connecting to {address} timed out")));
    }
    match tokio::time::timeout(remaining, TcpStream::connect(address)).await {
        Ok(Ok(stream)) => {
            // Same socket tuning as every other upstream path: Nagle adds
            // latency to interactive tunnels (SSH/WebSocket), and keepalive
            // lets a dead peer release the tunnel instead of hanging it.
            let _ = stream.set_nodelay(true);
            crate::util::apply_tcp_keepalive(&stream);
            Ok(stream)
        }
        Ok(Err(error)) => Err((false, format!("connecting to {address} failed: {error}"))),
        Err(_) => Err((true, format!("connecting to {address} timed out"))),
    }
}

async fn tunnel_to_host(
    req: &mut Request<Incoming>,
    host: String,
    port: u16,
) -> Response<ProxyBody> {
    let upstream = match connect_host_staggered(&host, port, CONNECT_TIMEOUT).await {
        Ok(stream) => stream,
        Err((timed_out, detail)) => {
            return if timed_out {
                error_response(
                    StatusCode::GATEWAY_TIMEOUT,
                    "Upstream connection timed out",
                    &detail,
                )
            } else {
                error_response(
                    StatusCode::BAD_GATEWAY,
                    "Upstream connection failed",
                    &detail,
                )
            };
        }
    };
    tunnel_connect(req, upstream, TunnelInfo::new(host, port, "bypass"))
}

fn tunnel_connect(
    req: &mut Request<Incoming>,
    mut upstream: TcpStream,
    info: TunnelInfo,
) -> Response<ProxyBody> {
    let on_upgrade = upgrade::on(req);
    tokio::spawn(async move {
        let started = Instant::now();
        match on_upgrade.await {
            Ok(upgraded) => {
                let upstream_addr = upstream.peer_addr().ok();
                let mut upgraded = TokioIo::new(upgraded);
                match tokio::io::copy_bidirectional_with_sizes(
                    &mut upgraded,
                    &mut upstream,
                    COPY_BUFFER_SIZE,
                    COPY_BUFFER_SIZE,
                )
                .await
                {
                    Ok((to_upstream, from_upstream)) => {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        // A long-lived WebSocket/SSH tunnel is not a stall. The
                        // actionable case is a client that sent bytes but the
                        // upstream never answered (the raw TLS handshake hung).
                        let stalled = from_upstream == 0 && to_upstream > 0 && elapsed_ms >= 500;
                        if stalled {
                            tracing::warn!(
                                host = %info.host,
                                port = info.port,
                                mode = info.mode,
                                upstream = ?upstream_addr,
                                bytes_to_upstream = to_upstream,
                                bytes_from_upstream = from_upstream,
                                elapsed_ms,
                                "raw tunnel finished without upstream data"
                            );
                        } else {
                            tracing::debug!(
                                host = %info.host,
                                port = info.port,
                                mode = info.mode,
                                upstream = ?upstream_addr,
                                bytes_to_upstream = to_upstream,
                                bytes_from_upstream = from_upstream,
                                elapsed_ms,
                                "raw tunnel finished"
                            );
                        }
                    }
                    Err(error) => {
                        let elapsed_ms = started.elapsed().as_millis() as u64;
                        let upstream_addr = upstream.peer_addr().ok();
                        tracing::debug!(
                            host = %info.host,
                            port = info.port,
                            mode = info.mode,
                            upstream = ?upstream_addr,
                            elapsed_ms,
                            error = %error,
                            "raw tunnel failed"
                        );
                    }
                }
            }
            Err(error) => tracing::debug!(
                host = %info.host,
                port = info.port,
                mode = info.mode,
                error = %error,
                "CONNECT upgrade failed"
            ),
        }
    });
    empty_response(StatusCode::OK)
}

pub(crate) fn upstream_failure(
    ctx: &ProxyContext,
    plan: &ConnectPlan,
    reason: crate::strategy::FailureReason,
    detail: String,
) -> Response<ProxyBody> {
    let diagnostics = crate::status::DomainDiagnostics {
        group: Some(plan.group_id.clone()),
        domain: plan.domain.clone(),
        state: crate::status::State::Failed,
        strategy: Some(plan.mode),
        configured_modes: Vec::new(),
        ip: Some(plan.ip),
        ip_source: None,
        doh_source: None,
        latency_ms: None,
        last_check: crate::util::now(),
        catalog_version: ctx.config.snapshot().catalog_version,
        cache: crate::strategy::CacheStatus::None,
        error: Some(reason),
        detail: Some(detail),
        attempts: Vec::new(),
        suggestions: vec![reason.suggestion().to_string()],
    };
    ctx.status.record(diagnostics.clone());
    upstream::diagnostics_error_page(&plan.domain, &diagnostics, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hint::black_box;

    /// The cached addresses are shared, not copied, and the lookup does not
    /// allocate a key.
    #[tokio::test]
    async fn the_dns_cache_answers_a_repeated_lookup() {
        clear_dns_cache();
        let first = lookup_host_cached("localhost", 443)
            .await
            .expect("localhost resolves");
        assert!(!first.is_empty());
        let second = lookup_host_cached("localhost", 443)
            .await
            .expect("localhost resolves");
        // The second answer is the very same allocation.
        assert!(Arc::ptr_eq(&first, &second));

        // A different port is a different entry.
        let other = lookup_host_cached("localhost", 8443)
            .await
            .expect("localhost resolves");
        assert!(!Arc::ptr_eq(&first, &other));
        clear_dns_cache();
    }

    /// The addresses of both families alternate, and the family of the first
    /// address stays in front.
    #[test]
    fn interleaved_addresses_alternate_the_families() {
        let addresses: Vec<SocketAddr> = vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "[2001:db8::3]:443".parse().unwrap(),
        ];
        let out = interleave_by_family(&addresses, |address| address.is_ipv4());
        let families: Vec<bool> = out.iter().map(|address| address.is_ipv4()).collect();
        // The IPv6 address leads because it came first.
        assert_eq!(families, vec![false, true, false, true, false]);

        // With an IPv4 address first the order flips.
        let addresses: Vec<SocketAddr> = vec![
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
        ];
        let out = interleave_by_family(&addresses, |address| address.is_ipv4());
        let families: Vec<bool> = out.iter().map(|address| address.is_ipv4()).collect();
        assert_eq!(families, vec![true, false, true, false]);

        // A single address and a pair are returned unchanged.
        let one: Vec<SocketAddr> = vec!["192.0.2.1:443".parse().unwrap()];
        assert_eq!(interleave_by_family(&one, |address| address.is_ipv4()), one);
        let two: Vec<SocketAddr> = vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
        ];
        assert_eq!(interleave_by_family(&two, |address| address.is_ipv4()), two);
    }

    /// The new implementation must produce exactly what the previous one
    /// produced, for every mix of families and lengths.
    #[test]
    fn interleaving_matches_the_previous_implementation() {
        fn previous<T: Clone, F: Fn(&T) -> bool>(items: &[T], is_preferred_family: F) -> Vec<T> {
            if items.len() < 3 {
                return items.to_vec();
            }
            let preferred_first = is_preferred_family(&items[0]);
            let mut preferred = Vec::new();
            let mut other = Vec::new();
            for item in items {
                if is_preferred_family(item) == preferred_first {
                    preferred.push(item.clone());
                } else {
                    other.push(item.clone());
                }
            }
            let mut preferred = preferred.into_iter();
            let mut other = other.into_iter();
            let mut out = Vec::new();
            out.extend(preferred.next());
            loop {
                match other.next() {
                    Some(item) => out.push(item),
                    None => break,
                }
                match preferred.next() {
                    Some(item) => out.push(item),
                    None => break,
                }
            }
            out.extend(preferred);
            out.extend(other);
            out
        }

        // Every mix of the two families up to a length of eight, and every
        // order of it.
        for length in 0..=8usize {
            for mask in 0..(1u32 << length) {
                let items: Vec<bool> = (0..length).map(|index| (mask >> index) & 1 == 1).collect();
                let out = interleave_by_family(&items, |item| *item);
                assert_eq!(out, previous(&items, |item| *item), "mask {mask:#b}");
            }
        }
    }

    /// The cache stays bounded: the cap covers the entries of every host, not
    /// the ports of one host.
    #[test]
    fn the_dns_cache_stays_bounded() {
        let mut cache: HashMap<String, HashMap<u16, DnsCacheEntry>> = HashMap::new();
        for index in 0..(DNS_CACHE_MAX + 64) {
            cache
                .entry(format!("host{index}.invalid"))
                .or_default()
                .insert(
                    443,
                    DnsCacheEntry {
                        addresses: Arc::from(Vec::<SocketAddr>::new()),
                        fetched_at: Instant::now(),
                    },
                );
        }
        prune_dns_cache(&mut cache);
        let total: usize = cache.values().map(|ports| ports.len()).sum();
        assert!(
            total <= DNS_CACHE_MAX,
            "the cache held {total} entries, the cap is {DNS_CACHE_MAX}"
        );
    }

    #[test]
    #[ignore = "micro benchmark"]
    fn bench_dns_cache_and_interleave() {
        let addresses: Vec<SocketAddr> = vec![
            "[2001:db8::1]:443".parse().unwrap(),
            "192.0.2.1:443".parse().unwrap(),
            "[2001:db8::2]:443".parse().unwrap(),
            "192.0.2.2:443".parse().unwrap(),
        ];
        crate::bench::measure("connect.interleave_by_family", 1_000_000, || {
            black_box(interleave_by_family(&addresses, |address| {
                address.is_ipv4()
            }));
        });
    }

    /// A raw-tunnel CONNECT with a dead full catalog must prefetch DoH before
    /// the candidates exhaust (and skip the unused ECH lookup).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_tunnel_prefetches_doh_before_candidates_exhaust() {
        use crate::catalog::RemoteIpProvider;
        use crate::config::{DomainRule, GroupConfig, VerifyMode};
        use crate::decision::DecisionEngine;
        use crate::ip_tester::TlsContext;
        use crate::paths::Paths;
        use crate::resolver::{DohResolution, EchOutcome, IpResolver};
        use crate::status::StatusStore;
        use async_trait::async_trait;
        use std::net::IpAddr;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct CountingResolver {
            doh_calls: AtomicUsize,
            ech_calls: AtomicUsize,
        }

        #[async_trait]
        impl IpResolver for CountingResolver {
            async fn doh_ips(&self, _domain: &str) -> anyhow::Result<DohResolution> {
                self.doh_calls.fetch_add(1, Ordering::SeqCst);
                // Never answer; only the START matters.
                std::future::pending().await
            }
            async fn doh_ech_config(
                &self,
                _domain: &str,
                _allow_shared: bool,
            ) -> anyhow::Result<EchOutcome> {
                self.ech_calls.fetch_add(1, Ordering::SeqCst);
                Err(anyhow::anyhow!("no ECH"))
            }
        }

        struct DeadCatalog {
            ips: Vec<IpAddr>,
        }
        impl RemoteIpProvider for DeadCatalog {
            fn remote_ips(&self, _domain: &str) -> Option<Arc<[IpAddr]>> {
                Some(Arc::from(self.ips.clone()))
            }
            fn has_ip_catalog(&self) -> bool {
                true
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure().unwrap();
        let config = Arc::new(crate::config::ConfigManager::load_or_create(&paths).unwrap());
        config
            .mutate(|config| {
                config.groups.clear();
                config.proxy.takeover = false;
                // Outlast the 500 ms observation window.
                config.advanced.ip_timeout_ms = 10_000;
                Ok(())
            })
            .unwrap();
        config
            .upsert_group(GroupConfig {
                id: "dead".into(),
                name: "Dead".into(),
                domains: vec![DomainRule::new("blackhole.test")],
                enabled: true,
                homepage: None,
                default_route: crate::config::RoutePolicy::auto(),
                verify: VerifyMode::Real,
                hidden: false,
            })
            .unwrap();

        let cache = Arc::new(crate::cache::CacheManager::load(paths.state_file()).unwrap());
        let dead: Vec<IpAddr> = (1..=8)
            .map(|last| format!("203.0.113.{last}").parse().unwrap())
            .collect();
        let remote = Arc::new(DeadCatalog { ips: dead });
        let resolver = Arc::new(CountingResolver {
            doh_calls: AtomicUsize::new(0),
            ech_calls: AtomicUsize::new(0),
        });
        let tls = TlsContext::new().unwrap();
        let status = Arc::new(StatusStore::new());
        let engine = DecisionEngine::new(
            config.clone(),
            cache.clone(),
            remote.clone(),
            resolver.clone(),
            tls.clone(), // TlsContext implements Prober
            status.clone(),
        );
        let ca = crate::ca::CertificateAuthority::load_or_create(&paths).unwrap();
        let catalogs =
            crate::catalog::CatalogManager::load(&paths, config.clone(), cache.clone()).unwrap();
        let real_resolver =
            crate::resolver::Resolver::new(cache.clone(), config.clone(), catalogs.clone());
        let upstream =
            crate::proxy::UpstreamPool::new(engine.clone(), tls.clone(), &config.snapshot());
        let ctx = super::ProxyContext::new(
            engine,
            ca,
            config.clone(),
            cache,
            catalogs,
            status,
            real_resolver,
            tls,
            upstream,
            Arc::new(crate::mirror::MirrorList::load(None)),
            Arc::new(|_| serde_json::json!({})),
            Arc::new(|| {}),
            Arc::new(|| {}),
            Arc::new(|| {}),
        );

        let handle = super::super::start(ctx, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        // Raw CONNECT; the black-holed target keeps the request pending.
        let connect = async {
            if let Ok(mut stream) = tokio::net::TcpStream::connect(handle.local_addr).await {
                use tokio::io::AsyncWriteExt;
                let _ = stream
                    .write_all(
                        b"CONNECT blackhole.test:443 HTTP/1.1\r\nHost: blackhole.test:443\r\n\r\n",
                    )
                    .await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        };
        let observe = async {
            for _ in 0..50 {
                if resolver.doh_calls.load(Ordering::SeqCst) > 0 {
                    return true;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            false
        };
        let (started, _) = tokio::join!(observe, connect);
        assert!(
            started,
            "a direct-only CONNECT with a full dead catalog must start DoH prefetch before candidates exhaust"
        );
        assert_eq!(
            resolver.ech_calls.load(Ordering::SeqCst),
            0,
            "the raw tunnel can only use a direct plan; an ECH prefetch is wasted work"
        );
    }
}
