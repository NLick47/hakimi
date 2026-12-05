//! Upstream status / route rejection tests.

use std::net::IpAddr;
use std::sync::Arc;

use crate::config::RoutePolicy;
use crate::strategy::TlsMode;

use crate::decision::tests::common::*;
use crate::decision::*;

#[test]
fn misdirected_request_drops_the_cached_route() {
    let h = harness(
        &["example.com"],
        RoutePolicy::sni(vec!["www.baidu.com".into()]),
    );
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::FakeSni, Some("www.baidu.com"))));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    assert!(
        h.engine.note_http_rejection(
            "example.com",
            443,
            true,
            http::StatusCode::MISDIRECTED_REQUEST
        ),
        "the cached fake-SNI route must be rejected"
    );

    assert!(h.engine.cached_plan("example.com", 443, true).is_none());
    assert!(h.engine.route_rejected("example.com", TlsMode::FakeSni));
}
#[tokio::test]
async fn blocked_warmup_penalizes_only_the_cached_ip() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let bad: IpAddr = "1.1.1.1".parse().unwrap();
    let good: IpAddr = "8.8.8.8".parse().unwrap();

    // The unopted test group keeps the old behavior: a block page is not a
    // candidate failure.
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    assert!(!h.engine.note_blocked_candidate(
        "example.com",
        443,
        true,
        http::StatusCode::BAD_REQUEST,
        true
    ));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());
    assert!(!h.engine.ip_rejected("example.com", bad));

    // GitHub opts in: the same status drops only that IP. The warm-up dials
    // fresh, so its plan attribution is trusted and the IP penalty applies.
    let mut github_plan = test_plan(TlsMode::Direct, None);
    github_plan.domain = "github.com".into();
    github_plan.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(github_plan));
    assert!(h.engine.note_blocked_candidate(
        "github.com",
        443,
        true,
        http::StatusCode::BAD_REQUEST,
        true
    ));

    assert!(h.engine.cached_plan("github.com", 443, true).is_none());
    let scores = h.engine.ip_scores.read();
    let entry = scores
        .entries()
        .get("github.com")
        .and_then(|by_ip| by_ip.get(&bad))
        .expect("the blocked IP should have a failure score");
    assert!(entry.failures() > 0);
    drop(scores);
    assert!(h.engine.ip_rejected("github.com", bad));
    assert!(!h.engine.ip_rejected("github.com", good));
    // Only the IP is penalized; the direct mode may still work via another IP.
    assert!(!h.engine.route_rejected("github.com", TlsMode::Direct));

    h.engine
        .config
        .set_group_default_route("github", RoutePolicy::direct())
        .unwrap();
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = Some(vec![bad, good]);
    h.prober.working.lock().insert(good);
    let mut cursor = match h.engine.route("github.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("good IP plan");
    assert_eq!(plan.ip, good);
}
/// Regression test (finding C1): the traffic path looks the plan up in the
/// cache, where a newer generation may have replaced the one that produced
/// the response. It must retire the route but never touch ip_scores or
/// ip_rejections.
#[tokio::test]
async fn traffic_path_block_pages_retire_without_penalizing_the_ip() {
    // The traffic path looks the plan up in the cache, where a newer
    // generation may have replaced the one that produced the response. It
    // must retire the route but never touch ip_scores or ip_rejections.
    let h = harness(&["example.com"], RoutePolicy::direct());
    let cached_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let mut github_plan = test_plan(TlsMode::Direct, None);
    github_plan.domain = "github.com".into();
    github_plan.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(github_plan));

    assert!(
        h.engine.note_blocked_candidate(
            "github.com",
            443,
            true,
            http::StatusCode::TOO_MANY_REQUESTS,
            false
        ),
        "the route must still be reported as invalidated"
    );
    assert!(
        h.engine.cached_plan("github.com", 443, true).is_none(),
        "the plan is forgotten so the next connection re-plans"
    );
    let scores = h.engine.ip_scores.read();
    assert!(
        scores.entries().get("github.com").is_none(),
        "an unattributable response must not write a failure record"
    );
    drop(scores);
    assert!(!h.engine.ip_rejected("github.com", cached_ip));
}
#[test]
fn real_traffic_block_pages_use_candidate_recovery_for_opted_groups() {
    // A custom group's 403 is content-level: the route must survive, or a
    // Cloudflare challenge would blacklist the only route that works.
    let h = harness(
        &["example.com"],
        RoutePolicy::sni(vec!["www.baidu.com".into()]),
    );
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::FakeSni, Some("www.baidu.com"))));
    assert!(
        !h.engine
            .note_upstream_response("example.com", 443, true, http::StatusCode::FORBIDDEN),
        "a content-level 403 must not invalidate the route"
    );
    assert!(!h.engine.route_rejected("example.com", TlsMode::FakeSni));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    let bad: IpAddr = "1.1.1.1".parse().unwrap();
    let mut github_plan = test_plan(TlsMode::Direct, None);
    github_plan.domain = "github.com".into();
    github_plan.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(github_plan));
    assert!(
        h.engine.note_upstream_response(
            "github.com",
            443,
            true,
            http::StatusCode::TOO_MANY_REQUESTS
        ),
        "the connection must still be retired so the next request re-plans"
    );
    assert!(
        !h.engine.route_rejected("github.com", TlsMode::Direct),
        "a block page for one opted-in candidate must not discard the whole mode"
    );
    // The traffic path cannot attribute the response to the connection's own
    // plan (the cache may hold a newer generation), so the IP-level penalty
    // is left to the warm-up, which dials fresh.
    assert!(!h.engine.ip_rejected("github.com", bad));

    // GitHub's 403 on a masked-SNI route *is* a route verdict.
    let mut masked = test_plan(TlsMode::FakeSni, None);
    masked.domain = "api.github.com".into();
    masked.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(masked));
    assert!(
        h.engine
            .note_upstream_response("api.github.com", 443, true, http::StatusCode::FORBIDDEN),
        "GitHub's block page must still retire the route"
    );
    assert!(h.engine.route_rejected("api.github.com", TlsMode::FakeSni));
}
/// Linux.do's exact regression: a Cloudflare 403 arrives through the very ECH
/// or fake-SNI route that passes network filtering. Both routes must stay in
/// the plan cache and in the cursor; rejecting them left the domain with
/// Direct only, which is the route the network reset.
#[tokio::test]
async fn a_custom_group_keeps_ech_and_sni_after_block_statuses() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);

    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Ech, None)));
    assert!(
        !h.engine
            .note_upstream_response("example.com", 443, true, http::StatusCode::FORBIDDEN),
        "an ECH route must survive a content-level 403"
    );
    assert!(!h.engine.route_rejected("example.com", TlsMode::Ech));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::FakeSni, None)));
    assert!(
        !h.engine
            .note_upstream_response("example.com", 443, true, http::StatusCode::FORBIDDEN),
        "a fake-SNI route must survive a content-level 403"
    );
    assert!(!h.engine.route_rejected("example.com", TlsMode::FakeSni));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut modes = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        modes.push(plan.mode);
    }
    assert!(
        modes.contains(&TlsMode::FakeSni),
        "the fake-SNI attempt must stay in the ladder: {modes:?}"
    );

    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::FakeSni, None)));
    assert!(
        !h.engine.note_http_rejection(
            "example.com",
            443,
            true,
            http::StatusCode::UNAVAILABLE_FOR_LEGAL_REASONS
        ),
        "451 is content-level outside GitHub"
    );
    assert!(!h.engine.route_rejected("example.com", TlsMode::FakeSni));
}
/// 403 is a route verdict for GitHub only. Pixiv used to be the motivating
/// case for the old rule; its fake-SNI route must now keep the route.
#[test]
fn a_pixiv_403_is_content_level() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let mut plan = test_plan(TlsMode::FakeSni, None);
    plan.domain = "i.pximg.net".into();
    plan.group_id = "pixiv".into();
    h.engine.remember_plan_arc(Arc::new(plan));

    assert!(!h
        .engine
        .note_http_rejection("i.pximg.net", 443, true, http::StatusCode::FORBIDDEN));
    assert!(!h.engine.route_rejected("i.pximg.net", TlsMode::FakeSni));
    assert!(h.engine.cached_plan("i.pximg.net", 443, true).is_some());
}
#[test]
fn a_github_403_still_rejects_the_route() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let mut plan = test_plan(TlsMode::FakeSni, None);
    plan.domain = "github.com".into();
    plan.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(plan));

    assert!(h
        .engine
        .note_http_rejection("github.com", 443, true, http::StatusCode::FORBIDDEN));
    assert!(h.engine.cached_plan("github.com", 443, true).is_none());
    assert!(h.engine.route_rejected("github.com", TlsMode::FakeSni));
}
/// 421 is a real SNI/Host mismatch and stays a route verdict for every group,
/// including custom ones.
#[test]
fn a_misdirected_request_rejects_a_custom_group_route() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Ech, None)));

    assert!(h.engine.note_http_rejection(
        "example.com",
        443,
        true,
        http::StatusCode::MISDIRECTED_REQUEST
    ));
    assert!(h.engine.route_rejected("example.com", TlsMode::Ech));
}
/// Regression test (audit finding 5, fixed): a route-level rejection retires
/// the route only and never records an IP failure. A masked-SNI request
/// rejected by the origin says something about the name, not the address — the
/// same policy as note_blocked_candidate. The old behavior pulled the healthy
/// IP's ewma toward 10s and degraded its direct-mode ranking.
///
/// GitHub is the only group where a 403 is a route verdict, so it is the only
/// one that can exercise this path now.
#[tokio::test]
async fn route_level_403_keeps_the_ip_unpunished() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    let mut plan = test_plan(TlsMode::FakeSni, None);
    plan.domain = "api.github.com".into();
    plan.group_id = "github".into();
    h.engine.remember_plan_arc(Arc::new(plan));

    assert!(h
        .engine
        .note_http_rejection("api.github.com", 443, true, http::StatusCode::FORBIDDEN));

    assert!(
        h.engine.cached_plan("api.github.com", 443, true).is_none(),
        "the rejected route is forgotten"
    );
    assert!(
        h.engine.route_rejected("api.github.com", TlsMode::FakeSni),
        "the mode is still retired"
    );
    let scores = h.engine.ip_scores.read();
    assert!(
        scores
            .entries()
            .get("api.github.com")
            .and_then(|by_ip| by_ip.get(&ip))
            .is_none(),
        "a route-level rejection must not write a failure record for the address"
    );
}

/// A suppressed variant never reaches the race, so the failure detail has to name it.
#[tokio::test]
async fn a_suppressed_route_is_named_in_the_failure_detail() {
    let h = harness(&["example.com"], RoutePolicy::auto());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    h.engine.observations
        .route_rejections
        .write()
        .insert("example.com|direct".into(), std::time::Instant::now());

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    while cursor.next_plan().await.is_some() {}
    let outcome = cursor.outcome().expect("an exhausted cursor reports");
    let detail = outcome
        .diagnostics
        .detail
        .as_deref()
        .unwrap_or_default()
        .to_string();

    assert!(
        detail.contains("direct not dialled"),
        "the suppressed route must be named, got: {detail}"
    );
}
