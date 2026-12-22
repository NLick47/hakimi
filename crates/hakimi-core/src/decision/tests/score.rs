//! IP scoring tests: the ranking that decides which address is raced first.

use std::net::IpAddr;
use std::sync::Arc;

use crate::config::RoutePolicy;
use crate::strategy::{FailureReason, TlsMode};

use crate::decision::score::{IpOutcome, IP_SCORE_CAP};
use crate::decision::tests::common::*;
use crate::decision::*;

/// The prune's O(1) cap check trusts the manual count in [`IpScores`]. If that
/// count ever drifts from the tables, the cap silently stops working and the
/// observation map grows without bound. Drive real outcomes past the cap so the
/// prune runs, then compare the bookkeeping with the actual tables.
#[test]
fn the_score_entry_count_matches_the_tables_after_a_prune() {
    let h = harness(&["count.example"], RoutePolicy::direct());
    for index in 0..(IP_SCORE_CAP + 200) {
        let ip = IpAddr::from([10, (index >> 16) as u8, (index >> 8) as u8, index as u8]);
        h.engine
            .record_ip("count.example", ip, None, IpOutcome::AddressFailed);
    }
    let scores = h.engine.ip_scores.read();
    let actual: usize = scores
        .entries()
        .values()
        .map(|by_ip| by_ip.len())
        .sum();
    assert!(actual > 0, "the outcomes must have written some scores");
    assert!(
        actual <= IP_SCORE_CAP,
        "the prune must keep the table under the cap"
    );
    assert_eq!(
        scores.count(),
        actual,
        "the manual entry count must track the tables it bounds"
    );
}

/// The prune drops the worst-ranked observations. A flood of dead addresses
/// must not take the one address that actually works down with it.
#[test]
fn a_proven_route_survives_a_flood_of_dead_addresses() {
    let h = harness(&["flood.example"], RoutePolicy::direct());
    let good: IpAddr = "203.0.113.9".parse().unwrap();
    h.engine
        .record_ip("flood.example", good, Some(30), IpOutcome::Connected);
    for index in 0..(IP_SCORE_CAP + 200) {
        let ip = IpAddr::from([10, (index >> 16) as u8, (index >> 8) as u8, index as u8]);
        h.engine
            .record_ip("flood.example", ip, None, IpOutcome::AddressFailed);
    }
    let scores = h.engine.ip_scores.read();
    assert!(
        scores
            .entries()
            .get("flood.example")
            .is_some_and(|by_ip| by_ip.contains_key(&good)),
        "the one proven address must survive a flood of dead ones"
    );
    assert!(scores.count() <= IP_SCORE_CAP);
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

/// TUN never validates TLS, so a reset after the ClientHello is the only
/// evidence it can report: the address answered, the name did not. That must
/// sink the address below an untested one, and a bare dial must not pay it back
/// the way an address failure is paid back.
#[test]
fn a_client_hello_rejection_sinks_the_address() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let dead: IpAddr = "1.1.1.1".parse().unwrap();
    let unseen: IpAddr = "1.2.3.4".parse().unwrap();

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    cursor.note_name_failure(
        &test_plan(TlsMode::Direct, None),
        "client hello reset".into(),
    );

    assert!(
        h.engine.score_ip("example.com", dead) > h.engine.score_ip("example.com", unseen),
        "a rejected address must rank behind an untested one"
    );

    cursor.note_tunnel_success(Arc::new(test_plan(TlsMode::Direct, None)), 40);
    assert_eq!(
        h.engine.ip_failures("example.com", dead),
        1,
        "a bare dial must not pay down a name failure"
    );
}

/// A ClientHello reset must not leave the failed address pinned in the plan
/// cache: without dropping it the next cold connection would dial the very
/// address that just reset us, which is the symptom issue #42 reported.
#[test]
fn a_client_hello_reset_drops_the_pinned_plan() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let plan = Arc::new(test_plan(TlsMode::Direct, None));
    h.engine.remember_plan_arc(plan.clone());
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_some(),
        "the plan must be cached before the reset"
    );

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    cursor.note_name_failure(&plan, "client hello reset".into());

    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "a name-level reset must drop the cached plan so the next connection re-plans"
    );
    assert!(
        h.engine.score_ip("example.com", plan.ip) > h.engine.score_ip("example.com", "2.2.2.2".parse().unwrap()),
        "the reset address must still sink below an untested one"
    );
}
