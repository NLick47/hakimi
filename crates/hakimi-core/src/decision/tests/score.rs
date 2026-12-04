//! IP scoring and re-probe behavior tests.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::RoutePolicy;
use crate::strategy::{FailureReason, TlsMode};

use crate::decision::score::IpOutcome;
use crate::decision::tests::common::*;
use crate::decision::*;

#[tokio::test]
async fn reprobe_backs_off_addresses_that_keep_failing() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    h.engine
        .record_ip("example.com", ip, None, IpOutcome::AddressFailed);

    // First re-probe runs and fails: the address enters its backoff window.
    assert_eq!(h.engine.reprobe_failed_ips(8).await, 0);
    assert_eq!(h.prober.tcp_calls.load(Ordering::SeqCst), 1);
    assert!(!h.engine.probe_backoff_ready(ip));

    // Inside the window the address is not probed again.
    h.engine.reprobe_failed_ips(8).await;
    assert_eq!(h.prober.tcp_calls.load(Ordering::SeqCst), 1);

    // Once the window passes, the probe runs again; success clears the
    // backoff and the recovered address leaves the re-probe set entirely.
    {
        let mut map = h.engine.probe_backoff.lock();
        for (_, next) in map.values_mut() {
            *next = Instant::now() - Duration::from_secs(1);
        }
    }
    h.prober.working.lock().insert(ip);
    assert_eq!(h.engine.reprobe_failed_ips(8).await, 1);
    assert_eq!(h.prober.tcp_calls.load(Ordering::SeqCst), 2);
    assert!(h.engine.probe_backoff_ready(ip));

    h.engine.reprobe_failed_ips(8).await;
    assert_eq!(h.prober.tcp_calls.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn reprobe_restores_ips_that_answer_again() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    let ip: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    h.engine
        .record_ip("example.com", ip, None, IpOutcome::AddressFailed);
    let before = h.engine.score_ip("example.com", ip);

    // The fake prober answers for IPs in `working`.
    h.prober.working.lock().insert(ip);
    let restored = h.engine.reprobe_failed_ips(16).await;
    assert_eq!(restored, 1, "the answering ip must be restored");

    let after = h.engine.score_ip("example.com", ip);
    assert!(after < before, "rank {before} should drop to {after}");

    // An IP that still refuses connections gains nothing.
    let dead: std::net::IpAddr = "203.0.113.99".parse().unwrap();
    h.engine
        .record_ip("example.com", dead, None, IpOutcome::AddressFailed);
    let before_dead = h.engine.score_ip("example.com", dead);
    let restored = h.engine.reprobe_failed_ips(16).await;
    assert_eq!(
        restored, 0,
        "the recovered ip has left the re-probe set; the dead one still fails"
    );
    assert_eq!(
        h.engine.score_ip("example.com", dead),
        before_dead,
        "a dead ip must not be forgiven"
    );
}
#[tokio::test]
async fn a_successful_reprobe_pays_down_the_failure_history() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    let ip: IpAddr = "203.0.113.40".parse().unwrap();
    h.engine
        .record_ip("example.com", ip, None, IpOutcome::AddressFailed);
    h.prober.working.lock().insert(ip);

    assert_eq!(h.engine.reprobe_failed_ips(16).await, 1);
    let failures = h
        .engine
        .ip_scores
        .read()
        .get("example.com")
        .and_then(|by_ip| by_ip.get(&ip))
        .map(|score| score.address_failures)
        .unwrap();
    assert_eq!(failures, 0, "a success must forgive the failure history");
    assert_eq!(
        h.engine.reprobe_failed_ips(16).await,
        0,
        "a recovered ip must leave the re-probe set instead of being probed every minute"
    );
}
#[tokio::test]
async fn a_shared_ip_is_dialed_once_for_every_failing_domain() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    let ip: IpAddr = "203.0.113.77".parse().unwrap();
    let domains: Vec<String> = (0..19).map(|i| format!("shared-{i}.google.com")).collect();
    for domain in &domains {
        h.engine
            .record_ip(domain, ip, None, IpOutcome::AddressFailed);
    }
    h.prober.working.lock().insert(ip);
    assert_eq!(h.prober.tcp_calls.load(Ordering::SeqCst), 0);

    let restored = h.engine.reprobe_failed_ips(64).await;

    assert_eq!(
        h.prober.tcp_calls.load(Ordering::SeqCst),
        1,
        "TCP reachability is an address property: one dial must serve every domain"
    );
    assert_eq!(
        restored,
        domains.len(),
        "the shared probe must forgive every domain that failed on the address"
    );
    for domain in &domains {
        let failures = h
            .engine
            .ip_scores
            .read()
            .get(domain)
            .and_then(|by_ip| by_ip.get(&ip))
            .map(|score| score.address_failures)
            .unwrap();
        assert_eq!(
            failures, 0,
            "{domain} kept its failure after the shared probe"
        );
    }
}
#[tokio::test]
async fn a_tcp_probe_does_not_forgive_a_block_page_verdict() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    h.engine
        .config
        .mutate(|config| {
            config.groups.retain(|group| group.id != "github");
            let group = config
                .groups
                .iter_mut()
                .find(|group| {
                    group
                        .domains
                        .iter()
                        .any(|rule| rule.pattern == "example.com")
                })
                .expect("the harness group exists");
            group.id = "github".into();
            Ok(())
        })
        .unwrap();
    let ip: IpAddr = "203.0.113.60".parse().unwrap();
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = ip;
    plan.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(plan));

    // A block page is a verdict about the (name, address) pair.
    assert!(h.engine.note_blocked_candidate(
        "example.com",
        443,
        true,
        http::StatusCode::TOO_MANY_REQUESTS,
        true
    ));
    let (address, name) = failures(&h, "example.com", ip);
    assert_eq!((address, name), (0, 1));

    // A TCP probe proves only that the address answers; the verdict stays.
    h.prober.working.lock().insert(ip);
    assert_eq!(h.engine.reprobe_failed_ips(16).await, 0);
    let (address, name) = failures(&h, "example.com", ip);
    assert_eq!((address, name), (0, 1));

    // Only a real connection through the domain can pay it down.
    h.engine
        .record_ip("example.com", ip, Some(50), IpOutcome::Connected);
    let (_, name) = failures(&h, "example.com", ip);
    assert_eq!(name, 0);
}
pub(super) fn failures(h: &Harness, domain: &str, ip: IpAddr) -> (u32, u32) {
    h.engine
        .ip_scores
        .read()
        .get(domain)
        .and_then(|by_ip| by_ip.get(&ip))
        .map(|score| (score.address_failures, score.name_failures))
        .unwrap_or((0, 0))
}
#[tokio::test]
async fn a_dead_address_is_still_a_candidate_for_a_sibling_domain() {
    let h = harness(&["a.example", "b.example"], RoutePolicy::direct());
    let ip: IpAddr = "203.0.113.70".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![ip]);
    *h.remote.catalog.lock() = true;

    // Domain A learns the address is dead at the TCP level.
    h.engine
        .record_ip("a.example", ip, None, IpOutcome::AddressFailed);

    // Domain B knows nothing about that verdict and still offers the address.
    let mut cursor = match h.engine.route("b.example", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor
        .next_plan()
        .await
        .expect("the sibling domain still tries the address");
    assert_eq!(plan.ip, ip);
    assert_eq!(
        h.engine.ip_failures("b.example", ip),
        0,
        "the address verdict is domain-scoped"
    );
}
#[test]
fn masked_sni_block_status_does_not_penalize_the_ip() {
    // api.github.com answers warm-ups on the masked-SNI route with a steady
    // 403/429: that is the CDN rejecting the name mismatch, not a walled
    // address. Only the same status on the real SNI (direct) is a signal.
    let h = harness(&["example.com"], RoutePolicy::direct());
    let mut masked = test_plan(TlsMode::FakeSni, Some("www.bing.com"));
    masked.domain = "api.github.com".into();
    masked.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(masked));
    assert!(h.engine.cached_plan("api.github.com", 443, true).is_some());

    assert!(!h.engine.note_blocked_candidate(
        "api.github.com",
        443,
        true,
        http::StatusCode::FORBIDDEN,
        true,
    ));
    assert!(!h
        .engine
        .ip_rejected("api.github.com", "1.1.1.1".parse().unwrap()));
    assert!(h.engine.cached_plan("api.github.com", 443, true).is_some());

    // The same status on the real SNI is a block page: penalize the IP.
    let mut direct = test_plan(TlsMode::Direct, None);
    direct.domain = "api.github.com".into();
    direct.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(direct));
    assert!(h.engine.note_blocked_candidate(
        "api.github.com",
        443,
        true,
        http::StatusCode::FORBIDDEN,
        true,
    ));
    assert!(h
        .engine
        .ip_rejected("api.github.com", "1.1.1.1".parse().unwrap()));
    assert!(h.engine.cached_plan("api.github.com", 443, true).is_none());
}
#[tokio::test]
async fn a_timed_out_candidate_sinks_behind_an_untested_one() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let failed: IpAddr = "203.0.113.10".parse().unwrap();
    let untested: IpAddr = "203.0.113.11".parse().unwrap();
    // Catalog order puts the dead address first; the quality rank must
    // reverse it.
    *h.remote.ips.lock() = Some(vec![failed, untested]);
    h.engine
        .record_ip("example.com", failed, None, IpOutcome::AddressFailed);

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a direct plan");
    assert_eq!(
        plan.ip, untested,
        "an address that timed out must not be tried before an untested one"
    );
}
#[tokio::test]
async fn measured_latency_reorders_the_catalog() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let slow: IpAddr = "203.0.113.10".parse().unwrap();
    let medium: IpAddr = "203.0.113.11".parse().unwrap();
    let fast: IpAddr = "203.0.113.12".parse().unwrap();
    // The catalog deliberately puts the slowest address first: only a real
    // quality sort can make the fastest one lead.
    *h.remote.ips.lock() = Some(vec![slow, medium, fast]);
    h.engine
        .record_ip("example.com", slow, Some(100), IpOutcome::Connected);
    h.engine
        .record_ip("example.com", medium, Some(50), IpOutcome::Connected);
    h.engine
        .record_ip("example.com", fast, Some(10), IpOutcome::Connected);

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut ordered = Vec::new();
    for _ in 0..3 {
        ordered.push(cursor.next_plan().await.expect("a direct plan").ip);
    }
    assert_eq!(
        ordered,
        vec![fast, medium, slow],
        "candidate order must follow measured latency, not the catalog"
    );
}
#[tokio::test]
async fn ewma_smooths_a_slow_sample_before_ranking() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let fluctuated: IpAddr = "203.0.113.10".parse().unwrap();
    let steady: IpAddr = "203.0.113.11".parse().unwrap();
    // The catalog puts the steady address first, so only the EWMA rank —
    // not the insertion order — can put the fluctuated one ahead.
    *h.remote.ips.lock() = Some(vec![steady, fluctuated]);
    h.engine
        .record_ip("example.com", fluctuated, Some(10), IpOutcome::Connected);
    h.engine
        .record_ip("example.com", fluctuated, Some(1000), IpOutcome::Connected);
    // Two samples put the EWMA at 307ms, still under this 500ms address;
    // ranking on the raw sample instead would flip the order.
    h.engine
        .record_ip("example.com", steady, Some(500), IpOutcome::Connected);

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut ordered = Vec::new();
    for _ in 0..2 {
        ordered.push(cursor.next_plan().await.expect("a direct plan").ip);
    }
    assert_eq!(
        ordered,
        vec![fluctuated, steady],
        "a single slow sample must not outweigh the established average"
    );
}
#[tokio::test]
async fn failure_history_sinks_an_ip_below_a_slower_clean_one() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let flaky: IpAddr = "203.0.113.10".parse().unwrap();
    let clean: IpAddr = "203.0.113.11".parse().unwrap();
    // Catalog order puts the faster-but-flaky address first; the failure
    // penalty must reverse it.
    *h.remote.ips.lock() = Some(vec![flaky, clean]);
    h.engine
        .record_ip("example.com", flaky, Some(50), IpOutcome::Connected);
    h.engine
        .record_ip("example.com", flaky, None, IpOutcome::AddressFailed);
    h.engine
        .record_ip("example.com", clean, Some(100), IpOutcome::Connected);

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut ordered = Vec::new();
    for _ in 0..2 {
        ordered.push(cursor.next_plan().await.expect("a direct plan").ip);
    }
    assert_eq!(
        ordered,
        vec![clean, flaky],
        "a failure penalty must sink an otherwise-faster ip"
    );
}
#[tokio::test]
async fn variant_failure_does_not_punish_the_ip() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "203.0.113.10".parse().unwrap();
    // Record a baseline success so the score is a real measurement, not UNSEEN.
    h.engine
        .record_ip("example.com", ip, Some(50), IpOutcome::Connected);
    let before = h.engine.score_ip("example.com", ip);

    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = ip;
    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    cursor.note_failure(&plan, FailureReason::TlsReset, "reset".into(), None);

    assert_eq!(
        h.engine.score_ip("example.com", ip),
        before,
        "a TLS reset is a variant verdict, not an IP failure"
    );
}
#[tokio::test]
async fn tcp_failure_still_punishes_the_ip() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "203.0.113.10".parse().unwrap();
    h.engine
        .record_ip("example.com", ip, Some(50), IpOutcome::Connected);
    let before = h.engine.score_ip("example.com", ip);

    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = ip;
    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    cursor.note_failure(&plan, FailureReason::TcpTimeout, "timed out".into(), None);

    assert!(
        h.engine.score_ip("example.com", ip) > before,
        "a TCP timeout is a real address failure and must still raise the rank"
    );
}
#[test]
fn ip_score_overflow_keeps_known_good_ips() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    let good: std::net::IpAddr = "203.0.113.10".parse().unwrap();
    h.engine
        .record_ip("example.com", good, Some(80), IpOutcome::Connected);

    // Flood the map past its cap with failed routes.
    for i in 0..5000u32 {
        let ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(
            10,
            (i >> 16) as u8,
            (i >> 8) as u8,
            i as u8,
        ));
        h.engine
            .record_ip("example.com", ip, None, IpOutcome::AddressFailed);
    }

    let rank = h.engine.score_ip("example.com", good);
    assert!(
        rank < f64::MAX,
        "overflow wiped the known-good ip; its measured quality must survive"
    );
}
