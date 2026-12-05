use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::cache::{CacheManager, LastGoodEntry};
use crate::catalog::RemoteIpProvider;
use crate::config::{ConfigManager, DomainRule, GroupConfig, RoutePolicy, VerifyMode};
use crate::decision::{DecisionEngine, Route};
use crate::ip_tester::TlsContext;
use crate::paths::Paths;
use crate::resolver::{DohResolution, EchOutcome, IpResolver};
use crate::status::StatusStore;
use crate::strategy::{FailureReason, IpSource, TlsMode};
use crate::util::now;

use super::connect::{
    connect_tcp_upstream, finish_race, may_tunnel_directly, race_tcp_addresses, race_tcp_plans,
};
use super::*;

/// Loopback throughput microbenchmark for the proxy's bidirectional copy
/// buffer size. Ignored by default because it moves a large payload.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "loopback throughput benchmark"]
async fn copy_buffer_size_throughput() {
    async fn run(buffer: usize, total: usize) -> Duration {
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let _ = socket.set_nodelay(true);
            let mut buf = vec![0u8; 64 * 1024];
            let mut read = 0usize;
            while read < total {
                let n = socket.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                read += n;
            }
            socket.write_all(b"ok").await.unwrap();
        });

        let relay = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_addr = relay.local_addr().unwrap();
        let relay_task = tokio::spawn(async move {
            let (mut client, _) = relay.accept().await.unwrap();
            let _ = client.set_nodelay(true);
            let mut upstream = TcpStream::connect(origin_addr).await.unwrap();
            let _ = upstream.set_nodelay(true);
            let _ = tokio::io::copy_bidirectional_with_sizes(
                &mut client,
                &mut upstream,
                buffer,
                buffer,
            )
            .await;
        });

        let mut client = TcpStream::connect(relay_addr).await.unwrap();
        let _ = client.set_nodelay(true);
        let chunk = vec![0u8; 64 * 1024];
        let started = Instant::now();
        let mut sent = 0usize;
        while sent < total {
            let n = (total - sent).min(chunk.len());
            client.write_all(&chunk[..n]).await.unwrap();
            sent += n;
        }
        client.shutdown().await.unwrap();
        let mut response = [0u8; 2];
        client.read_exact(&mut response).await.unwrap();
        let elapsed = started.elapsed();
        origin_task.await.unwrap();
        relay_task.await.unwrap();
        elapsed
    }

    const TOTAL: usize = 128 * 1024 * 1024;
    for buffer in [8 * 1024usize, 64 * 1024] {
        let mut samples = Vec::new();
        for _ in 0..3 {
            let elapsed = run(buffer, TOTAL).await;
            let mbps = (TOTAL as f64 / (1024.0 * 1024.0)) / elapsed.as_secs_f64();
            println!(
                "buffer={}KiB elapsed={elapsed:?} throughput={mbps:.1} MiB/s",
                buffer / 1024
            );
            samples.push(elapsed);
        }
        samples.sort();
        println!("buffer={}KiB median={:?}", buffer / 1024, samples[1]);
    }
}

#[test]
fn html_escape() {
    assert_eq!(escape_html("<a&b>"), "&lt;a&amp;b&gt;");
}

struct FakeRemote {
    ips: Vec<IpAddr>,
}

impl RemoteIpProvider for FakeRemote {
    fn remote_ips(&self, _domain: &str) -> Option<Arc<[IpAddr]>> {
        Some(Arc::from(self.ips.clone()))
    }

    fn has_ip_catalog(&self) -> bool {
        true
    }
}

struct FakeResolver;

#[async_trait::async_trait]
impl IpResolver for FakeResolver {
    async fn doh_ips(&self, _domain: &str) -> anyhow::Result<DohResolution> {
        Err(anyhow::anyhow!("no doh in this test"))
    }

    async fn doh_ech_config(
        &self,
        _domain: &str,
        _allow_shared: bool,
    ) -> anyhow::Result<EchOutcome> {
        Err(anyhow::anyhow!("no ech in this test"))
    }
}

#[derive(Default)]
struct SlowEchResolver {
    ech_calls: std::sync::atomic::AtomicUsize,
}

#[async_trait::async_trait]
impl IpResolver for SlowEchResolver {
    async fn doh_ips(&self, _domain: &str) -> anyhow::Result<DohResolution> {
        Err(anyhow::anyhow!("no doh in this test"))
    }

    async fn doh_ech_config(
        &self,
        _domain: &str,
        _allow_shared: bool,
    ) -> anyhow::Result<EchOutcome> {
        self.ech_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(5)).await;
        Err(anyhow::anyhow!("slow ECH resolver intentionally failed"))
    }
}

/// A DoH expansion that outlives any sane race budget: the initial
/// candidates fail fast, then the last-resort lookup stalls.
struct SlowDohResolver;

#[async_trait::async_trait]
impl IpResolver for SlowDohResolver {
    async fn doh_ips(&self, _domain: &str) -> anyhow::Result<DohResolution> {
        tokio::time::sleep(Duration::from_secs(6)).await;
        Err(anyhow::anyhow!("slow DoH resolver intentionally failed"))
    }

    async fn doh_ech_config(
        &self,
        _domain: &str,
        _allow_shared: bool,
    ) -> anyhow::Result<EchOutcome> {
        Err(anyhow::anyhow!("no ech in this test"))
    }
}

/// An ECH-first route waits for the HTTPS RR instead of dialling the real name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cold_ech_route_waits_for_ech_before_direct_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let resolver = Arc::new(SlowEchResolver::default());
    let engine = engine_for_test(
        dir.path(),
        RoutePolicy::ech_shared(),
        "203.0.113.10".parse().unwrap(),
        Vec::new(),
        resolver.clone(),
    );
    let mut cursor = match engine.route("upstream.test", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    let early = tokio::time::timeout(Duration::from_millis(500), cursor.next_plan()).await;
    assert!(
        early.is_err(),
        "a direct fallback must not be produced before the ECH lookup answers"
    );
    assert_eq!(
        resolver.ech_calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the first plan must start the ECH lookup"
    );
}

fn engine_for_test(
    dir: &std::path::Path,
    route: RoutePolicy,
    cached_ip: IpAddr,
    remote_ips: Vec<IpAddr>,
    resolver: Arc<dyn IpResolver>,
) -> Arc<DecisionEngine> {
    let paths = Paths::new(dir);
    paths.ensure().unwrap();
    let config = Arc::new(ConfigManager::load_or_create(&paths).unwrap());
    config
        .upsert_group(GroupConfig {
            id: "test".into(),
            name: "Test".into(),
            domains: vec![DomainRule::new("upstream.test")],
            enabled: true,
            homepage: None,
            default_route: route,
            verify: VerifyMode::Real,
            hidden: false,
        })
        .unwrap();
    let cache = Arc::new(CacheManager::load(paths.state_file()).unwrap());
    cache.put_last_good(LastGoodEntry {
        domain: "upstream.test".into(),
        ip: cached_ip,
        source: IpSource::Cache,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });
    let tls = TlsContext::new().unwrap();
    let status = Arc::new(StatusStore::new());
    DecisionEngine::new(
        config,
        cache,
        Arc::new(FakeRemote { ips: remote_ips }),
        resolver,
        tls,
        status,
    )
}

fn engine_for_direct_test(
    dir: &std::path::Path,
    cached_ip: IpAddr,
    remote_ips: Vec<IpAddr>,
) -> Arc<DecisionEngine> {
    engine_for_test(
        dir,
        RoutePolicy::direct(),
        cached_ip,
        remote_ips,
        Arc::new(FakeResolver),
    )
}

/// The raw CONNECT path must not wait ten seconds for a black-holed first
/// candidate when another candidate is reachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tunnel_races_past_a_blackholed_candidate() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Keep the listener alive for the duration of the test; the winning
    // connect only needs the kernel handshake, not an accept.
    let _listener = listener;

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_for_direct_test(
        dir.path(),
        "192.0.2.1".parse().unwrap(),
        vec!["127.0.0.1".parse().unwrap()],
    );
    let cursor = match engine.route("upstream.test", port, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    // Baseline: the previous implementation tried candidates one at a time.
    let serial_started = Instant::now();
    let _ = connect_tcp_upstream("192.0.2.1".parse().unwrap(), 443, Duration::from_secs(1)).await;
    let _ = connect_tcp_upstream("127.0.0.1".parse().unwrap(), port, Duration::from_secs(1)).await;
    let serial_elapsed = serial_started.elapsed();

    let started = Instant::now();
    let result = race_tcp_plans(*cursor, None, Duration::from_secs(1), Duration::ZERO).await;
    let elapsed = started.elapsed();
    println!("serial fallback took {serial_elapsed:?}; raw candidate race finished in {elapsed:?}");
    let (plan, _stream, _) = result.expect("the reachable candidate must win");
    assert_eq!(plan.ip.to_string(), "127.0.0.1");
    assert!(
        elapsed < Duration::from_millis(800),
        "serial fallback would wait for the black-holed candidate; elapsed={elapsed:?}"
    );
}

/// The raw race has no natural end: every candidate may burn a full
/// per-candidate timeout, and the DoH expansion between waves waits out its
/// own lookup budget. One wall-clock deadline of its own keeps the browser's
/// CONNECT from being held open for the sum of all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tunnel_race_stops_at_its_overall_deadline() {
    // Nothing listens on this port: the only candidate is refused instantly
    // and the race falls through to the stalled DoH expansion.
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_for_test(
        dir.path(),
        RoutePolicy::direct(),
        "127.0.0.1".parse().unwrap(),
        Vec::new(),
        Arc::new(SlowDohResolver),
    );
    let cursor = match engine.route("upstream.test", port, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    let started = Instant::now();
    let result = race_tcp_plans(
        *cursor,
        None,
        Duration::from_millis(500),
        Duration::from_secs(1),
    )
    .await;
    let elapsed = started.elapsed();

    assert!(result.is_err(), "no candidate is reachable");
    assert!(
        elapsed < Duration::from_secs(4),
        "the race must stop at its deadline instead of waiting out the stalled \
         DoH expansion (took {elapsed:?})"
    );
}

/// A race that runs out of wall-clock budget must not blame the addresses it
/// had in flight: the DoH expansion or the race budget may be the slow part.
/// Only a real TCP timeout may write an address verdict.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tunnel_deadline_is_not_an_address_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let blackholed: IpAddr = "192.0.2.1".parse().unwrap();
    let engine = engine_for_direct_test(dir.path(), blackholed, Vec::new());
    let mut cursor = match engine.route("upstream.test", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = Arc::new(cursor.next_plan().await.expect("a candidate plan"));

    let diagnostics = finish_race(*cursor, vec![plan]);

    assert_eq!(diagnostics.error, Some(FailureReason::RaceDeadline));
    assert_eq!(
        diagnostics.attempts.last().and_then(|attempt| attempt.error),
        Some(FailureReason::RaceDeadline)
    );
    assert_eq!(
        engine.ip_failures("upstream.test", blackholed),
        0,
        "a race deadline must not write an address failure"
    );
}

/// A refused first raw candidate must release the hedge window immediately.
/// The black-hole test above only proves that a slow first candidate is
/// eventually bypassed; this one measures the fast-failure path that a stale
/// last-good IP usually takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tunnel_releases_hedge_after_refusal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _listener = listener;

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_for_direct_test(
        dir.path(),
        "::1".parse().unwrap(),
        vec!["127.0.0.1".parse().unwrap()],
    );
    let cursor = match engine.route("upstream.test", port, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    let started = Instant::now();
    let result = race_tcp_plans(*cursor, None, Duration::from_secs(1), Duration::ZERO).await;
    let elapsed = started.elapsed();
    let (plan, _stream, _) = result.expect("the reachable candidate must win");
    assert_eq!(plan.ip.to_string(), "127.0.0.1");
    assert!(
        elapsed < Duration::from_millis(120),
        "a refused candidate made the raw tunnel wait for the hedge window: {elapsed:?}"
    );
}

/// The raw race only dials TCP, so its winner must not overwrite the remembered
/// route: the certificate is validated by the browser, not by this process.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tunnel_success_is_not_remembered_as_a_verified_route() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _listener = listener;

    let dir = tempfile::tempdir().unwrap();
    let seeded: IpAddr = "192.0.2.1".parse().unwrap();
    let engine = engine_for_direct_test(dir.path(), seeded, vec!["127.0.0.1".parse().unwrap()]);
    let cursor = match engine.route("upstream.test", port, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let result = race_tcp_plans(*cursor, None, Duration::from_secs(1), Duration::ZERO).await;
    let (plan, _stream, _) = result.expect("the reachable candidate must win");
    assert_eq!(plan.ip.to_string(), "127.0.0.1");

    let stored = engine
        .cache
        .last_good("upstream.test", 7)
        .expect("the seeded route survives");
    assert_eq!(
        stored.ip, seeded,
        "a TCP-only winner must not relabel the remembered route"
    );
}

/// The cached direct route is the first race member now. A refused cached
/// address must release the catalog candidate immediately, exactly like any
/// other first candidate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_cached_plan_releases_hedge_after_refusal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _listener = listener;

    let dir = tempfile::tempdir().unwrap();
    let engine = engine_for_direct_test(
        dir.path(),
        "::1".parse().unwrap(),
        vec!["127.0.0.1".parse().unwrap()],
    );
    let mut cursor = match engine.route("upstream.test", port, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    cursor.restrict_to_direct().unwrap();
    let cached = Arc::new(crate::decision::ConnectPlan {
        domain: "upstream.test".into(),
        group_id: "test".into(),
        ip: "::1".parse().unwrap(),
        port,
        mode: TlsMode::Direct,
        sni: None,
        verify: Default::default(),
        ech_config: None,
        ech_source: None,
        tls: true,
        source: IpSource::Cache,
        rule_index: None,
    });
    cursor.skip_plan(&cached);

    let started = Instant::now();
    let result = race_tcp_plans(
        *cursor,
        Some(cached),
        Duration::from_secs(1),
        Duration::ZERO,
    )
    .await;
    let elapsed = started.elapsed();
    let (plan, _stream, _) = result.expect("the reachable catalog candidate must win");
    assert_eq!(plan.ip.to_string(), "127.0.0.1");
    assert!(
        elapsed < Duration::from_millis(120),
        "the refused cached route made the fallback wait for the hedge window: {elapsed:?}"
    );
}

/// Same fast-failure rule for the address race used by bypass tunnels and
/// plain-HTTP upstreams.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn address_race_releases_hedge_after_refusal() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let _listener = listener;
    let addresses = vec![
        format!("[::1]:{port}").parse().unwrap(),
        format!("127.0.0.1:{port}").parse().unwrap(),
    ];

    let started = Instant::now();
    let stream = race_tcp_addresses(addresses, Duration::from_secs(1))
        .await
        .expect("the reachable address must win");
    let elapsed = started.elapsed();
    drop(stream);
    assert!(
        elapsed < Duration::from_millis(120),
        "a refused address made the fallback wait for the hedge window: {elapsed:?}"
    );
}

/// The raw CONNECT path can only use direct plans, but an auto group whose
/// last-good strategy is ECH used to put that route first and await an HTTPS-RR
/// DoH query before every direct candidate. With a fast-failing first address that
/// lookup restarted forever and later candidates were never tried.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_tunnel_never_waits_for_ech() {
    let dir = tempfile::tempdir().unwrap();
    let resolver = Arc::new(SlowEchResolver::default());
    let engine = engine_for_test(
        dir.path(),
        RoutePolicy::auto(),
        "192.0.2.1".parse().unwrap(),
        vec!["198.51.100.1".parse().unwrap()],
        resolver.clone(),
    );
    let mut cursor = match engine.route("upstream.test", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    assert!(cursor.restrict_to_direct().is_ok());
    let plan = tokio::time::timeout(Duration::from_secs(1), cursor.next_plan())
        .await
        .expect("next_plan waited for an ECH lookup")
        .expect("a direct plan");
    assert_eq!(plan.mode, TlsMode::Direct);
    assert_eq!(
        resolver.ech_calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "the raw tunnel must not resolve ECH"
    );
}

/// Before the fix this helper used the 10 s system connect timeout even for
/// accelerated candidates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn raw_candidate_uses_the_configured_timeout() {
    let started = Instant::now();
    let result = connect_tcp_upstream(
        "192.0.2.1".parse().unwrap(),
        443,
        Duration::from_millis(300),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(result.is_err(), "the TEST-NET candidate must not connect");
    assert!(
        elapsed < Duration::from_secs(2),
        "candidate timeout was not honored: {elapsed:?}"
    );
}

/// Bypass tunnels used to call `TcpStream::connect((host, port))`, which walks
/// resolved addresses serially: a black-holed first address stalled the whole
/// tunnel even when another address was reachable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_address_race_beats_a_blackholed_first_address() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let reachable = listener.local_addr().unwrap();

    // Serial baseline: the black-holed address consumes the whole first timeout.
    let serial_started = Instant::now();
    let _ = tokio::time::timeout(Duration::from_secs(1), TcpStream::connect("192.0.2.1:443")).await;
    let serial_elapsed = serial_started.elapsed();

    let started = Instant::now();
    let stream = race_tcp_addresses(
        vec!["192.0.2.1:443".parse().unwrap(), reachable],
        Duration::from_secs(1),
    )
    .await
    .expect("the reachable address must win");
    let elapsed = started.elapsed();
    drop(stream);
    println!("serial first-address wait {serial_elapsed:?}; staggered race {elapsed:?}");
    assert!(
        elapsed < Duration::from_millis(800),
        "the reachable address was blocked behind the black-holed one: {elapsed:?}"
    );
}

/// All addresses black-holed: the shared deadline still bounds the attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tunnel_address_race_honors_the_deadline() {
    let started = Instant::now();
    let result = race_tcp_addresses(
        vec![
            "192.0.2.1:443".parse().unwrap(),
            "198.51.100.1:443".parse().unwrap(),
        ],
        Duration::from_millis(400),
    )
    .await;
    let elapsed = started.elapsed();
    assert!(result.is_err(), "TEST-NET addresses must not connect");
    assert!(
        elapsed < Duration::from_secs(2),
        "the overall deadline was not honored: {elapsed:?}"
    );
}

/// A group that can use ECH or fake SNI has to keep intercepting the browser's
/// TLS.  Otherwise the second CONNECT to a host would present the origin's
/// certificate instead of the local one.
#[test]
fn only_direct_groups_may_use_the_cached_direct_tunnel() {
    assert!(may_tunnel_directly(
        RoutePolicy::direct().is_direct_only(),
        TlsMode::Direct
    ));
    assert!(!may_tunnel_directly(
        RoutePolicy::auto().is_direct_only(),
        TlsMode::Direct
    ));
    assert!(!may_tunnel_directly(
        RoutePolicy::sni(Vec::new()).is_direct_only(),
        TlsMode::Direct
    ));
    assert!(!may_tunnel_directly(
        RoutePolicy::direct().is_direct_only(),
        TlsMode::FakeSni
    ));
    assert!(!may_tunnel_directly(
        RoutePolicy::direct().is_direct_only(),
        TlsMode::Ech
    ));
}

#[test]
#[ignore = "micro benchmark"]
fn bench_proxy_body_construction() {
    use http_body_util::{BodyExt, Full};
    use std::hint::black_box;

    let data = Bytes::from_static(b"ok");
    let uri: http::Uri = "https://example.com/assets/app.js?v=2".parse().unwrap();
    crate::bench::measure("proxy.uri.clone", 5_000_000, || {
        black_box(uri.clone());
    });
    let request = http::Request::builder()
        .method("GET")
        .uri("https://example.com/assets/app.js?v=2")
        .header("user-agent", "Mozilla/5.0")
        .header("accept", "*/*")
        .header("accept-encoding", "gzip, deflate, br")
        .header("cookie", "session=0123456789abcdef")
        .header("referer", "https://example.com/")
        .header("connection", "keep-alive")
        .body(())
        .unwrap();
    let parts = request.into_parts().0;
    crate::bench::measure("proxy.parts.clone", 2_000_000, || {
        black_box(parts.clone());
    });
    crate::bench::measure("proxy.body.enum", 2_000_000, || {
        black_box(ProxyBody::full(data.clone()));
    });
    crate::bench::measure("proxy.body.boxed", 2_000_000, || {
        let body = Full::new(data.clone())
            .map_err(|never| -> BoxError { match never {} })
            .boxed_unsync();
        black_box(body);
    });
}

#[test]
#[ignore = "micro benchmark"]
fn bench_request_target_checks() {
    use std::hint::black_box;

    crate::bench::measure("domain.normalize_host", 5_000_000, || {
        black_box(crate::domain::normalize_hostname_cow("example.test").unwrap());
    });
    let matcher = crate::domain::DomainMatcher::from_patterns([
        ("http1", "i.pximg.net"),
        ("http1", "booth.pximg.net"),
        ("http1", "img.poipiku.com"),
        ("http1", "cdn.poipiku.com"),
    ])
    .unwrap();
    crate::bench::measure("domain.match_miss", 5_000_000, || {
        black_box(matcher.match_normalized("example.test"));
    });
}

/// Every state-changing endpoint must be listed here.
///
/// The list is a security boundary: a path that is not on it is forwarded
/// upstream as a normal request instead of being handled locally, so a missing
/// entry makes its CLI command silently fail rather than misbehave loudly. The
/// `refresh-parallel` endpoint was once added without this list and its command
/// was dead until a review caught it.
#[test]
fn every_control_endpoint_is_listed() {
    for path in [
        "/hakimi/pause",
        "/hakimi/resume",
        "/hakimi/stop",
        "/hakimi/refresh-mirrors",
    ] {
        assert!(
            super::is_control_endpoint(path),
            "{path} must require the control header"
        );
    }
    // Read-only endpoints stay open; they are not control paths.
    for path in ["/hakimi/health", "/hakimi/status", "/proxy.pac"] {
        assert!(!super::is_control_endpoint(path), "{path} is read-only");
    }
}
