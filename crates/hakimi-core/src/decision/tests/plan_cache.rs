//! Plan-cache and cached-route tests.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::config::{RouteAttempt, RoutePolicy};
use crate::strategy::TlsMode;

use crate::decision::engine::PLAN_CACHE_MAX;
use crate::decision::score::IpOutcome;
use crate::decision::tests::common::*;

#[test]
fn plan_cache_stays_bounded_when_every_entry_is_fresh() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    for i in 0..(PLAN_CACHE_MAX + 100) {
        let mut plan = test_plan(TlsMode::Direct, None);
        plan.domain = format!("h{i}.example.com");
        h.engine.remember_plan_arc(Arc::new(plan));
    }
    let cache = h.engine.plan_cache.read();
    let total: usize = cache.values().map(|inner| inner.len()).sum();
    assert!(total <= PLAN_CACHE_MAX);
    assert_eq!(
        h.engine.plan_cache_len(),
        total,
        "the maintained count must match the cache after pruning"
    );
    assert!(
        cache
            .get(&format!("h{}.example.com", PLAN_CACHE_MAX + 99))
            .is_some_and(|inner| inner.contains_key(&(443, true))),
        "the newest plan must survive the prune"
    );
}
#[test]
fn plan_cache_count_tracks_inserts_replacements_and_removals() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    assert_eq!(h.engine.plan_cache_len(), 0);

    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    assert_eq!(
        h.engine.plan_cache_len(),
        1,
        "replacing the same route must not double-count it"
    );

    let mut plain = test_plan(TlsMode::Direct, None);
    plain.port = 80;
    plain.tls = false;
    h.engine.remember_plan_arc(Arc::new(plain));
    assert_eq!(h.engine.plan_cache_len(), 2);

    h.engine.forget_plan("example.com", 80, false);
    assert_eq!(h.engine.plan_cache_len(), 1);
    h.engine.forget_plan("example.com", 80, false);
    assert_eq!(
        h.engine.plan_cache_len(),
        1,
        "forgetting an absent route must not underflow the count"
    );

    h.engine.forget_all_plans();
    assert_eq!(h.engine.plan_cache_len(), 0);
}
#[test]
fn network_change_clears_network_scoped_state() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    h.engine
        .observations
        .route_rejections
        .write()
        .insert("example.com|direct".into(), Instant::now());
    h.engine
        .observations
        .ip_rejections
        .write()
        .entry("example.com".into())
        .or_default()
        .insert(ip, Instant::now());
    h.engine
        .record_ip("example.com", ip, Some(25), IpOutcome::Connected);
    assert!(h.engine.route_rejected("example.com", TlsMode::Direct));
    assert!(h.engine.ip_rejected("example.com", ip));

    h.engine.on_network_change();

    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "a plan remembered on the old network must not survive"
    );
    assert_eq!(h.engine.plan_cache_len(), 0);
    assert!(
        !h.engine.route_rejected("example.com", TlsMode::Direct),
        "route rejection timers must not leak across networks"
    );
    assert!(
        !h.engine.ip_rejected("example.com", ip),
        "candidate rejections must not leak across networks"
    );
    assert!(
        h.engine.ip_scores.read().entries().is_empty(),
        "quality scores describe the old network"
    );
}
#[test]
fn plan_cache_finds_entries_under_any_spelling_of_the_domain() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    for spelling in [
        "example.com",
        "EXAMPLE.com",
        "example.com.",
        " example.com. ",
    ] {
        assert!(
            h.engine.cached_plan(spelling, 443, true).is_some(),
            "`{spelling}` must find the stored plan"
        );
    }
    // Forgetting has to use the same spelling rules.
    h.engine.forget_plan("EXAMPLE.com.", 443, true);
    assert!(h.engine.cached_plan("example.com", 443, true).is_none());
}
#[test]
fn an_expired_plan_is_dropped() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    // Age the entry past the TTL (the default is ten minutes).
    {
        let mut cache = h.engine.plan_cache.write();
        let inner = cache.get_mut("example.com").expect("the domain is cached");
        let entry = inner.get_mut(&(443, true)).expect("the plan is cached");
        entry.0 = std::time::Instant::now() - Duration::from_secs(3600);
    }
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "an expired plan must not be used"
    );
    let cache = h.engine.plan_cache.read();
    assert!(
        !cache
            .get("example.com")
            .is_some_and(|inner| inner.contains_key(&(443, true))),
        "an expired plan must be removed"
    );
    assert_eq!(h.engine.plan_cache_len(), 0);
}
#[test]
fn plan_cache_separates_ports_and_tls_flags() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let mut plain = test_plan(TlsMode::Direct, None);
    plain.port = 80;
    plain.tls = false;
    h.engine.remember_plan_arc(Arc::new(plain));
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));

    assert!(h.engine.cached_plan("example.com", 443, true).is_some());
    assert!(h.engine.cached_plan("example.com", 80, false).is_some());
    assert!(h.engine.cached_plan("example.com", 80, true).is_none());
    assert!(h.engine.cached_plan("example.com", 443, false).is_none());

    h.engine.forget_plan("example.com", 443, true);
    assert!(h.engine.cached_plan("example.com", 443, true).is_none());
    assert!(
        h.engine.cached_plan("example.com", 80, false).is_some(),
        "forgetting one port must not drop the other"
    );
}
#[test]
fn cached_fake_sni_plan_follows_the_configured_route_sni() {
    let h = harness(
        &["example.com"],
        RoutePolicy::sni(vec!["old.example".into()]),
    );
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::FakeSni, Some("old.example"))));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    let mut group = h.engine.config.snapshot().group("test").unwrap().clone();
    group.default_route = RoutePolicy::new(vec![RouteAttempt::Sni {
        sni: vec!["new.example".into()],
    }]);
    h.engine.config.upsert_group(group).unwrap();
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "the cached plan still used the previous fake SNI"
    );
}
/// Regression test (audit finding 6, fixed): note_http_rejection looks the
/// plan up by (host, port, tls). When connection B overwrote the plan cache,
/// connection A's 403 used to penalize the innocent IP2. After the fix a
/// route-level rejection has no per-IP side effects at all, so neither IP is
/// touched no matter which plan the cache returns.
#[tokio::test]
async fn plan_cache_overwrite_does_not_penalize_either_ip() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let real_offender: IpAddr = "203.0.113.50".parse().unwrap();
    let innocent: IpAddr = "203.0.113.51".parse().unwrap();

    let mut plan = test_plan(TlsMode::FakeSni, None);
    plan.domain = "api.github.com".into();
    plan.group_id = "github".into();
    plan.ip = real_offender;
    h.engine.remember_plan_arc(Arc::new(plan));

    // Connection B succeeds with a different ip and overwrites the plan cache.
    let mut other = test_plan(TlsMode::FakeSni, None);
    other.domain = "api.github.com".into();
    other.group_id = "github".into();
    other.ip = innocent;
    h.engine.remember_plan_arc(Arc::new(other));

    // Connection A's 403 arrives now. GitHub is the only group where that is
    // still a route-level rejection.
    assert!(h
        .engine
        .note_http_rejection("api.github.com", 443, true, http::StatusCode::FORBIDDEN));

    let scores = h.engine.ip_scores.read();
    assert!(
        scores.entries().get("api.github.com").is_none(),
        "no ip may gain a failure record from a route-level rejection"
    );
}

#[test]
fn a_dead_v6_stack_skips_the_cached_v6_plan() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = "2606:4700::1".parse().unwrap();
    h.engine.remember_plan_arc(Arc::new(plan));
    assert!(h.engine.cached_plan("example.com", 443, true).is_some());

    h.engine.note_v6_timeout();
    h.engine.note_v6_timeout();
    assert!(h.engine.ipv6_dead());
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "a cached v6 plan must not bypass the dead-stack verdict"
    );
}

#[test]
fn a_temporary_v6_verdict_does_not_erase_the_proven_route() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = "2606:4700::1".parse().unwrap();
    h.engine.remember_plan_arc(Arc::new(plan));

    h.engine.note_v6_timeout();
    h.engine.note_v6_timeout();
    assert!(h.engine.ipv6_dead());
    assert!(h.engine.cached_plan("example.com", 443, true).is_none());
    assert_eq!(
        h.engine.plan_cache_len(),
        1,
        "a brake must not delete the only proven route"
    );

    h.engine.observations.note_v6_alive();
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_some(),
        "the route must be reusable as soon as the stack answers again"
    );
}

#[test]
fn a_temporary_ip_rejection_does_not_erase_the_proven_route() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "20.205.243.166".parse().unwrap();
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = ip;
    h.engine.remember_plan_arc(Arc::new(plan));

    h.engine.observations.note_ip_rejection("example.com", ip);
    assert!(h.engine.cached_plan("example.com", 443, true).is_none());
    assert_eq!(
        h.engine.plan_cache_len(),
        1,
        "a rejection window must not delete the proven route"
    );

    // Age the rejection out of its window.
    h.engine
        .observations
        .ip_rejections
        .write()
        .remove("example.com");
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_some(),
        "the route must return once the rejection window expires"
    );
}

#[test]
fn a_421_still_rejects_the_route_while_the_stack_is_dead() {
    let h = harness(
        &["example.com"],
        RoutePolicy::sni(vec!["www.baidu.com".into()]),
    );
    let mut plan = test_plan(TlsMode::FakeSni, Some("www.baidu.com"));
    plan.ip = "2606:4700::1".parse().unwrap();
    h.engine.remember_plan_arc(Arc::new(plan));
    h.engine.note_v6_timeout();
    h.engine.note_v6_timeout();
    assert!(h.engine.ipv6_dead());
    assert!(h.engine.cached_plan("example.com", 443, true).is_none());

    assert!(
        h.engine.note_http_rejection(
            "example.com",
            443,
            true,
            http::StatusCode::MISDIRECTED_REQUEST
        ),
        "the response came through this route; the dial verdict must not hide it"
    );
    assert!(h.engine.route_rejected("example.com", TlsMode::FakeSni));
}

#[test]
fn a_block_page_still_penalizes_the_ip_while_the_stack_is_dead() {
    let h = harness(&["github.com"], RoutePolicy::direct());
    let ip: IpAddr = "2606:4700::1".parse().unwrap();
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.domain = "github.com".into();
    plan.group_id = "github".into();
    plan.ip = ip;
    h.engine.remember_plan_arc(Arc::new(plan));
    h.engine.note_v6_timeout();
    h.engine.note_v6_timeout();
    assert!(h.engine.ipv6_dead());

    assert!(
        h.engine
            .note_blocked_candidate("github.com", 443, true, http::StatusCode::FORBIDDEN, true),
        "a block page on this route must still be recorded"
    );
    assert!(h.engine.ip_rejected("github.com", ip));
}
