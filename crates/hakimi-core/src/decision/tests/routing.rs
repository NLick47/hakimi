//! Route/cursor/DOH/learned-mode tests.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cache::LastGoodEntry;
use crate::config::{RouteAttempt, RoutePolicy, VerifyMode};
use crate::resolver::DohResolution;
use crate::status::State;
use crate::strategy::{DohSource, FailureReason, IpSource, TlsMode};
use crate::util::{network_id, now};

use crate::decision::tests::common::*;
use crate::decision::*;

#[tokio::test]
async fn cold_route_prefetch_starts_dns_and_ech_work() {
    let route = RoutePolicy::ech_shared();
    let h = harness(&["example.com"], route.clone());

    h.engine
        .prefetch_cold_route("example.com", 443, &route, true);

    for _ in 0..50 {
        if h.resolver.doh_calls.load(Ordering::SeqCst) > 0
            && h.resolver.ech_calls.load(Ordering::SeqCst) > 0
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        h.resolver.doh_calls.load(Ordering::SeqCst),
        1,
        "a cold route should start one DoH IP lookup"
    );
    assert_eq!(
        h.resolver.ech_calls.load(Ordering::SeqCst),
        1,
        "a cold ECH route should start one ECH lookup"
    );
}
#[tokio::test]
async fn cold_route_prefetch_queries_doh_when_catalog_is_full() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let dead: Vec<IpAddr> = (1..=8)
        .map(|last| format!("203.0.113.{last}").parse().unwrap())
        .collect();
    *h.remote.ips.lock() = Some(dead);

    h.engine
        .prefetch_cold_route("example.com", 443, &RoutePolicy::direct(), true);
    for _ in 0..50 {
        if h.resolver.doh_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        h.resolver.doh_calls.load(Ordering::SeqCst),
        1,
        "a full catalog cannot expand to DoH until a candidate fails; the lookup must start early"
    );
}
#[tokio::test]
async fn route_sni_hosts_drive_fake_sni_plans() {
    let route = RoutePolicy::new(vec![RouteAttempt::Sni {
        sni: vec!["WWW.Baidu.com".into()],
    }]);
    let harness = harness(&["example.com"], route);
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["203.0.113.10".parse().unwrap()]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(plan.mode, TlsMode::FakeSni);
    assert_eq!(plan.sni.as_deref(), Some("www.baidu.com"));
}
/// The fake-SNI sweep is candidate-major: every candidate IP must get the
/// full SNI list. Previously `sni_index` was never reset when the cursor
/// advanced to the next candidate, so only the first IP was ever tried.
#[tokio::test]
async fn fake_sni_sweep_restarts_for_each_candidate() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let first: IpAddr = "203.0.113.10".parse().unwrap();
    let second: IpAddr = "203.0.113.11".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![first, second]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut plans = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        plans.push(plan);
    }

    let first_plans = plans.iter().filter(|plan| plan.ip == first).count();
    let second_plans = plans.iter().filter(|plan| plan.ip == second).count();
    assert!(
        first_plans > 0,
        "the first candidate must get the SNI sweep: {plans:?}"
    );
    assert_eq!(
        first_plans, second_plans,
        "both candidate IPs must be paired with the same SNI list, got {plans:?}"
    );
}
#[tokio::test]
async fn a_forced_probe_never_expands_to_doh() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let forced: IpAddr = "203.0.113.99".parse().unwrap();
    let doh: IpAddr = "203.0.113.100".parse().unwrap();
    harness.prober.dead_tcp.lock().insert(forced);
    harness.prober.working.lock().insert(doh);
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![doh],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));

    let outcome = harness
        .engine
        .decide_https_for_ip("example.com", forced)
        .await;
    assert!(
        outcome.plan.is_none(),
        "a manual probe must report the entered address, not a DoH fallback"
    );
    assert_eq!(
        harness.resolver.doh_calls.load(Ordering::SeqCst),
        0,
        "the forced probe must not consult DoH for replacement addresses"
    );
}
#[tokio::test]
async fn direct_tries_remote_before_doh() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .prober
        .working
        .lock()
        .insert("1.1.1.1".parse().unwrap());
    let outcome = harness.engine.decide_https("example.com").await;
    let plan = outcome.plan.unwrap();
    assert_eq!(plan.ip.to_string(), "1.1.1.1");
    assert_eq!(plan.mode, TlsMode::Direct);
    assert_eq!(outcome.diagnostics.ip_source, Some(IpSource::Remote));
    assert!(harness.resolver.answers.lock().is_empty());
}
#[tokio::test]
async fn a_manual_probe_runs_while_routing_is_paused() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .prober
        .working
        .lock()
        .insert("1.1.1.1".parse().unwrap());
    harness.engine.status.set_paused(true);

    // Routing still bypasses while paused...
    assert!(matches!(
        harness.engine.route("example.com", 443, true),
        Route::Bypass(_)
    ));

    // ...but a diagnostic probe is an observation and must run.
    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(outcome.diagnostics.state, State::Direct);
    assert_eq!(outcome.diagnostics.ip, Some("1.1.1.1".parse().unwrap()));
}
#[tokio::test]
async fn route_cursor_needs_no_probe_and_caches_the_plan() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a direct plan");
    assert_eq!(plan.mode, TlsMode::Direct);
    assert_eq!(plan.ip.to_string(), "1.1.1.1");
    assert!(harness.prober.calls.lock().is_empty());

    let plan_ip = plan.ip;
    let outcome = cursor.note_success(Arc::new(plan), 7);
    assert_eq!(outcome.diagnostics.state, State::Direct);
    let cached = harness
        .engine
        .cached_plan("example.com", 443, true)
        .expect("successful plan should be cached");
    assert_eq!(cached.ip, plan_ip);
    assert_eq!(cached.source, IpSource::Remote);
    assert!(harness.prober.calls.lock().is_empty());
}
#[tokio::test]
async fn cached_plan_is_invalidated_when_route_changes() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .prober
        .working
        .lock()
        .insert("1.1.1.1".parse().unwrap());
    let outcome = harness.engine.decide_https("example.com").await;
    assert!(outcome.plan.is_some());
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_some());

    harness
        .engine
        .config
        .set_group_default_route(
            "test",
            RoutePolicy::new(vec![RouteAttempt::Sni { sni: Vec::new() }]),
        )
        .unwrap();
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_none());
}
#[tokio::test]
async fn a_plan_is_not_reused_after_the_rule_changes_its_verify_mode() {
    let harness = harness(&["example.com"], RoutePolicy::sni(vec!["fake.test".into()]));
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(plan.verify, VerifyMode::Real);
    cursor.note_success(Arc::new(plan), 7);
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_some());

    // Turning verification off changes what the same handshake proves, so the
    // remembered plan must not be reused with the old mode.
    let config = harness.engine.config.snapshot();
    let mut group = config.group("test").unwrap().clone();
    group.verify = VerifyMode::Off;
    harness.engine.config.upsert_group(group).unwrap();

    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_none());
}
#[tokio::test]
async fn an_unverified_fake_sni_is_not_remembered() {
    let harness = harness(&["example.com"], RoutePolicy::sni(vec!["fake.test".into()]));
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a fake-SNI plan");
    let sni = plan.sni.clone();
    let plan = ConnectPlan {
        verify: VerifyMode::Off,
        ..plan
    };
    cursor.note_success(Arc::new(plan), 7);

    let network = network_id();
    assert!(
        harness
            .engine
            .cache
            .sni("test", "example.com", &network)
            .is_none(),
        "a name that was never verified must not become the learned route \
         (it was {sni:?})"
    );
}
#[tokio::test]
async fn duplicate_addresses_from_catalog_and_doh_are_merged() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    h.resolver.answers.lock().push_back(Ok(DohResolution {
        // The first address is already known from the catalog.
        ips: vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));
    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut seen: Vec<IpAddr> = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        seen.push(plan.ip);
    }
    let first: IpAddr = "1.1.1.1".parse().unwrap();
    assert_eq!(
        seen.iter().filter(|ip| **ip == first).count(),
        1,
        "an address known from both sources must be tried once: {seen:?}"
    );
    assert!(seen.contains(&"2.2.2.2".parse().unwrap()));
}
#[tokio::test]
async fn catalog_update_bypasses_cached_plan_once() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .prober
        .working
        .lock()
        .insert("1.1.1.1".parse().unwrap());
    assert!(harness
        .engine
        .decide_https("example.com")
        .await
        .plan
        .is_some());
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_some());

    harness.cache.mark_skip_once(["example.com"]);
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_none());
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    assert!(cursor.skip_once());
    let plan = cursor.next_plan().await.expect("remote plan");
    assert_eq!(plan.source, IpSource::Remote);
}
#[tokio::test]
async fn falls_back_to_second_remote_ip_in_order() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap(), "8.8.8.8".parse().unwrap()]);
    harness
        .prober
        .working
        .lock()
        .insert("8.8.8.8".parse().unwrap());
    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(outcome.plan.unwrap().ip.to_string(), "8.8.8.8");
    let calls = harness.prober.calls.lock();
    assert_eq!(calls[0].0.to_string(), "1.1.1.1");
    assert_eq!(calls[1].0.to_string(), "8.8.8.8");
}
/// Masked failures must not become the headline reason.
#[tokio::test]
async fn masked_attempts_do_not_mask_the_real_failure() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    let ip: IpAddr = "203.0.113.11".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness
        .prober
        .stalled_tls
        .lock()
        .push((ip, TlsMode::FakeSni));

    let outcome = harness.engine.decide_https("example.com").await;

    assert!(outcome.plan.is_none());
    assert_eq!(
        outcome.diagnostics.error,
        Some(FailureReason::TlsReset),
        "the real-domain reset must stay the headline"
    );
}

/// A certificate verdict is a name-level answer: it must not replace "nothing
/// answered" as the headline, or the operator debugs the wrong layer.
#[tokio::test]
async fn a_certificate_verdict_does_not_outrank_a_transport_failure() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![
        "203.0.113.21".parse().unwrap(),
        "203.0.113.22".parse().unwrap(),
    ]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };

    let first = cursor.next_plan().await.expect("a plan");
    cursor.note_failure(&first, FailureReason::TcpTimeout, "silent".into(), None);
    let second = cursor.next_plan().await.expect("a second plan");
    cursor.note_failure(
        &second,
        FailureReason::CertInvalid,
        "certificate does not cover the name".into(),
        None,
    );
    assert!(cursor.next_plan().await.is_none());

    let outcome = cursor.outcome().expect("a failure outcome");
    assert_eq!(
        outcome.diagnostics.error,
        Some(FailureReason::TcpTimeout),
        "a certificate verdict must not headline a timeout"
    );
}

/// `verify = sni` proves the masked name, not the route through the real domain.
/// The route is remembered; the name is deliberately not, because a cached name
/// is reused under a different verify mode later.
#[tokio::test]
async fn a_sni_verified_success_remembers_the_route_but_not_the_name() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    harness
        .config
        .mutate(|config| {
            let group = config
                .groups
                .iter_mut()
                .find(|group| group.id == "test")
                .expect("the harness group");
            group.verify = crate::config::VerifyMode::Sni;
            Ok(())
        })
        .unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["203.0.113.31".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let plan = loop {
        let plan = cursor.next_plan().await.expect("a plan");
        if plan.mode == TlsMode::FakeSni {
            break plan;
        }
    };
    assert_eq!(plan.verify, crate::config::VerifyMode::Sni);
    assert!(plan.is_verified());
    cursor.note_success(Arc::new(plan), 30);

    assert!(
        harness.cache.last_good("example.com", 7).is_some(),
        "the route itself is proven"
    );
    assert!(
        harness
            .cache
            .sni("test", "example.com", &network_id())
            .is_none(),
        "a name proven under `verify = sni` must not be reused as the real route"
    );
}
/// A forced-address diagnostic must not become the remembered route: it would
/// pin real traffic (and the plan cache) to whichever IP the user just tested.
#[tokio::test]
async fn a_forced_ip_probe_does_not_change_the_remembered_route() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let remembered: IpAddr = "203.0.113.1".parse().unwrap();
    let tested: IpAddr = "203.0.113.2".parse().unwrap();
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: remembered,
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });
    harness.prober.working.lock().insert(tested);

    let outcome = harness
        .engine
        .decide_https_for_ip("example.com", tested)
        .await;
    assert_eq!(outcome.plan.expect("the tested ip works").ip, tested);

    let stored = harness
        .cache
        .last_good("example.com", 7)
        .expect("still stored");
    assert_eq!(
        stored.ip, remembered,
        "a diagnostic must not rewrite the route"
    );
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_none());
}

/// The ranking is what picks the first address of every cold connection, so a
/// diagnostic sample would pin real traffic just like a returned plan would.
#[tokio::test]
async fn a_diagnostic_failure_does_not_touch_the_ip_ranking() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let tested: IpAddr = "203.0.113.31".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![tested]);
    harness.prober.dead_tcp.lock().insert(tested);

    let outcome = harness
        .engine
        .decide_https_for_ip("example.com", tested)
        .await;
    assert!(outcome.plan.is_none());
    assert_eq!(
        harness.engine.ip_failures("example.com", tested),
        0,
        "a diagnostic failure must not sink the address for real traffic"
    );
}

/// A diagnostic success is the mirror image: it would lift the tested address
/// above the proven route, and a v6 answer would clear a verdict about the path.
#[tokio::test]
async fn a_diagnostic_success_does_not_touch_the_ranking_or_the_v6_verdict() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let tested: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![tested]);
    harness.prober.working.lock().insert(tested);
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let outcome = harness
        .engine
        .decide_https_for_ip("example.com", tested)
        .await;
    assert!(outcome.plan.is_some(), "the tested address answers");
    assert_eq!(
        harness.engine.score_ip("example.com", tested),
        crate::decision::score::UNSEEN_RANK,
        "a diagnostic success must not boost the address for real traffic"
    );
    assert!(
        harness.engine.ipv6_dead(),
        "a diagnostic dial must not clear the path verdict real traffic learned"
    );
}
/// The learned mode leads the next cold route.
#[tokio::test]
async fn a_learned_mode_leads_the_next_cold_route() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    let ip: IpAddr = "203.0.113.12".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness
        .prober
        .working_fake_sni
        .lock()
        .insert((ip, Some("www.bing.com".into())));

    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(
        outcome.plan.expect("the masked route works").mode,
        TlsMode::FakeSni
    );

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a plan");
    assert_eq!(first.mode, TlsMode::FakeSni, "the learned mode must lead");
}
/// Learning a mode only moves it to the front of the ladder; it must never
/// pin the route. A later failure of that mode still has to release the
/// remaining variants on an address that answered.
#[tokio::test]
async fn a_failed_learned_mode_still_runs_the_next_variant() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![
            RouteAttempt::Direct,
            RouteAttempt::Ech {
                ech: crate::config::EchSource::Shared,
            },
            RouteAttempt::Sni {
                sni: vec!["www.bing.com".into(), "www.apple.com".into()],
            },
        ]),
    );
    let ip: IpAddr = "203.0.113.31".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);

    // First discovery learns fake SNI with the first name.
    harness
        .prober
        .working_fake_sni
        .lock()
        .insert((ip, Some("www.bing.com".into())));
    let first = harness.engine.decide_https("example.com").await;
    assert_eq!(
        first.plan.expect("the first discovery works").mode,
        TlsMode::FakeSni
    );
    assert_eq!(
        harness
            .cache
            .last_good("example.com", 7)
            .expect("route remembered")
            .mode,
        Some(TlsMode::FakeSni)
    );

    // The learned name is now reset while another rung still works.
    harness.prober.working_fake_sni.lock().clear();
    harness
        .prober
        .working_fake_sni
        .lock()
        .insert((ip, Some("www.apple.com".into())));
    harness.prober.calls.lock().clear();

    let second = harness.engine.decide_https("example.com").await;
    let plan = second
        .plan
        .expect("a failed learned mode must not pin the route");
    assert_eq!(plan.mode, TlsMode::FakeSni);
    assert_eq!(plan.sni.as_deref(), Some("www.apple.com"));

    let calls = harness.prober.calls.lock().clone();
    assert_eq!(
        calls.first().map(|call| (call.1, call.2.as_deref())),
        Some((TlsMode::FakeSni, Some("www.bing.com"))),
        "the learned mode still leads: {calls:?}"
    );
    assert!(
        calls.iter().any(|(_, mode, sni)| {
            *mode == TlsMode::FakeSni && sni.as_deref() == Some("www.apple.com")
        }),
        "the working fallback rung must still be dialled: {calls:?}"
    );
}
/// A learned ECH mode must not turn a failed HTTPS-RR lookup into a dead end.
/// The lookup is allowed to fail; the cursor still has to reach the modes
/// configured after it.
#[tokio::test]
async fn a_failed_learned_ech_lookup_still_reaches_the_fallback() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    let ip: IpAddr = "203.0.113.32".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip,
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 0,
        mode: Some(TlsMode::Ech),
    });
    harness.prober.working.lock().insert(ip);

    let outcome = harness.engine.decide_https("example.com").await;

    let plan = outcome
        .plan
        .expect("a failed ECH lookup must not block the direct fallback");
    assert_eq!(plan.mode, TlsMode::Direct);
    let calls = harness.prober.calls.lock().clone();
    assert_eq!(
        calls,
        vec![(ip, TlsMode::Direct, None)],
        "with no ECHConfig the only dialable fallback is direct: {calls:?}"
    );
    assert_eq!(
        harness.resolver.ech_calls.load(Ordering::SeqCst),
        1,
        "the learned ECH lookup must still be attempted"
    );
}
/// A remembered mode is only a hint. When the configuration removes it,
/// planning must fall back to what is actually configured.
#[tokio::test]
async fn a_mode_missing_from_the_config_is_ignored() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "203.0.113.33".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip,
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 0,
        mode: Some(TlsMode::FakeSni),
    });
    harness.prober.working.lock().insert(ip);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    while let Some(plan) = cursor.next_plan().await {
        assert_eq!(
            plan.mode,
            TlsMode::Direct,
            "a stale learned mode must not resurrect a removed route"
        );
    }
}
/// A timeout after the address answered is transient.
#[tokio::test]
async fn a_tcp_timeout_after_an_answer_keeps_the_next_variant() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![
            RouteAttempt::Direct,
            RouteAttempt::Sni {
                sni: vec!["www.bing.com".into(), "www.apple.com".into()],
            },
        ]),
    );
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness
        .prober
        .working_fake_sni
        .lock()
        .insert((ip, Some("www.apple.com".into())));
    harness
        .prober
        .tcp_dead_names
        .lock()
        .push((ip, Some("www.bing.com".into())));

    let outcome = harness.engine.decide_https("example.com").await;

    let plan = outcome
        .plan
        .expect("the ladder must continue after the timeout");
    assert_eq!(plan.mode, TlsMode::FakeSni);
    assert_eq!(plan.sni.as_deref(), Some("www.apple.com"));
    let calls = harness.prober.calls.lock().clone();
    assert_eq!(
        calls.len(),
        3,
        "direct, the timed-out name, then the working one: {calls:?}"
    );
}
/// A TCP-level failure belongs to the address, so it retires every variant.
#[tokio::test]
async fn a_tcp_dead_address_is_probed_once_not_once_per_variant() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    let ip: IpAddr = "203.0.113.7".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.dead_tcp.lock().insert(ip);

    let outcome = harness.engine.decide_https("example.com").await;

    let calls = harness.prober.calls.lock().clone();
    assert_eq!(
        calls.len(),
        1,
        "the first TCP verdict must retire the address for every variant: {calls:?}"
    );
    assert_eq!(outcome.diagnostics.error, Some(FailureReason::TcpTimeout));
}
/// The other half of the same verdict: a stalled handshake proves the address
/// answered. Retiring it there would drop the direct fallback of a filtered
/// fake SNI, which is the whole point of the auto route.
#[tokio::test]
async fn a_stalled_handshake_keeps_the_other_variants_of_the_address() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![
            RouteAttempt::Sni {
                sni: vec!["www.bing.com".into()],
            },
            RouteAttempt::Direct,
        ]),
    );
    let ip: IpAddr = "203.0.113.8".parse().unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.working.lock().insert(ip);
    harness
        .prober
        .stalled_tls
        .lock()
        .push((ip, TlsMode::FakeSni));

    let outcome = harness.engine.decide_https("example.com").await;

    let plan = outcome
        .plan
        .expect("the direct fallback must still be planned");
    assert_eq!(plan.ip, ip);
    assert_eq!(plan.mode, TlsMode::Direct);
    let calls = harness.prober.calls.lock().clone();
    assert_eq!(
        calls.len(),
        2,
        "both variants of the reachable address must be dialled, got {calls:?}"
    );
    assert_eq!(calls[0].1, TlsMode::FakeSni);
    assert_eq!(calls[1].1, TlsMode::Direct);
}
#[tokio::test]
async fn doh_is_used_after_initial_candidates_fail() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .prober
        .working
        .lock()
        .insert("9.9.9.9".parse().unwrap());
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec!["9.9.9.9".parse().unwrap()],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));
    let outcome = harness.engine.decide_https("example.com").await;
    let plan = outcome.plan.unwrap();
    assert_eq!(plan.ip.to_string(), "9.9.9.9");
    assert_eq!(outcome.diagnostics.ip_source, Some(IpSource::Doh));
    assert_eq!(outcome.diagnostics.doh_source, Some(DohSource::Primary));
}
/// A catalog entry may legally fill the whole candidate cap. If every one of
/// those addresses is black-holed, DoH must still get a chance: otherwise a
/// full (but stale or poisoned) catalog permanently disables the fallback.
#[tokio::test]
async fn doh_is_used_when_the_catalog_fills_the_candidate_cap() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let dead: Vec<IpAddr> = (1..=8)
        .map(|last| format!("203.0.113.{last}").parse().unwrap())
        .collect();
    *harness.remote.ips.lock() = Some(dead.clone());
    harness
        .prober
        .working
        .lock()
        .insert("9.9.9.9".parse().unwrap());
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec!["9.9.9.9".parse().unwrap()],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));

    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(
        harness.resolver.doh_calls.load(Ordering::SeqCst),
        1,
        "the full catalog must not suppress the DoH fallback"
    );
    let plan = outcome
        .plan
        .expect("the working DoH address must be used after the catalog is exhausted");
    assert_eq!(plan.ip.to_string(), "9.9.9.9");
    assert_eq!(outcome.diagnostics.ip_source, Some(IpSource::Doh));
    assert_eq!(outcome.diagnostics.doh_source, Some(DohSource::Primary));
    let calls = harness.prober.calls.lock();
    assert_eq!(
        calls.len(),
        dead.len() + 1,
        "each catalog address must be attempted before the DoH address: {calls:?}"
    );
    assert!(
        calls[..dead.len()]
            .iter()
            .all(|(ip, _, _)| dead.contains(ip)),
        "the catalog addresses must be exhausted first: {calls:?}"
    );
    let doh_ip: IpAddr = "9.9.9.9".parse().unwrap();
    assert_eq!(calls[dead.len()].0, doh_ip);
}
/// A full catalog must not truncate a multi-address DoH answer to a single
/// fallback: if the first DoH address is also black-holed, the next one has to
/// be tried too.
#[tokio::test]
async fn every_doh_address_is_tried_after_a_full_catalog_fails() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let dead: Vec<IpAddr> = (1..=8)
        .map(|last| format!("203.0.113.{last}").parse().unwrap())
        .collect();
    *harness.remote.ips.lock() = Some(dead);
    let first_doh: IpAddr = "9.9.9.9".parse().unwrap();
    let working_doh: IpAddr = "8.8.8.8".parse().unwrap();
    harness.prober.working.lock().insert(working_doh);
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![first_doh, working_doh],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));

    let outcome = harness.engine.decide_https("example.com").await;
    let plan = outcome.plan.expect("the second DoH address must be tried");
    assert_eq!(plan.ip, working_doh);
    let calls = harness.prober.calls.lock();
    assert_eq!(calls.len(), 10, "eight catalog + two DoH probes: {calls:?}");
    assert_eq!(calls[8].0, first_doh);
    assert_eq!(calls[9].0, working_doh);
}
/// The fallback must not depend on the configured cap or on the catalog
/// having fewer addresses than the cap. Exercise every legal combination:
/// a catalog with 0..=8 addresses and `maxCandidatesPerDomain` 1..=8.
#[tokio::test]
async fn doh_fallback_works_for_every_catalog_and_cap_combination() {
    let doh_ip: IpAddr = "9.9.9.9".parse().unwrap();
    for max in 1..=8usize {
        for catalog_len in 0..=8usize {
            let harness = harness(&["example.com"], RoutePolicy::direct());
            harness
                .engine
                .config
                .mutate(|config| {
                    config.advanced.max_candidates_per_domain = max;
                    Ok(())
                })
                .unwrap();
            *harness.remote.catalog.lock() = true;
            let dead: Vec<IpAddr> = (1..=catalog_len)
                .map(|last| format!("203.0.113.{last}").parse().unwrap())
                .collect();
            *harness.remote.ips.lock() = Some(dead);
            harness.prober.working.lock().insert(doh_ip);
            harness.resolver.answers.lock().push_back(Ok(DohResolution {
                ips: vec![doh_ip],
                source: DohSource::Primary,
                endpoint: "primary".into(),
                stale: false,
                ttl: 60,
                fallback_used: false,
            }));

            let outcome = harness.engine.decide_https("example.com").await;
            let plan = outcome.plan.unwrap_or_else(|| {
                panic!("max={max} catalog_len={catalog_len}: DoH address was not used")
            });
            assert_eq!(
                plan.ip, doh_ip,
                "max={max} catalog_len={catalog_len}: wrong winning address"
            );
            assert_eq!(
                harness.resolver.doh_calls.load(Ordering::SeqCst),
                1,
                "max={max} catalog_len={catalog_len}: DoH must be queried exactly once"
            );
            let calls = harness.prober.calls.lock();
            assert_eq!(
                calls.len(),
                catalog_len + 1,
                "max={max} catalog_len={catalog_len}: every catalog candidate and \
                 then the DoH address must be probed: {calls:?}"
            );
            assert_eq!(
                calls.last().map(|call| call.0),
                Some(doh_ip),
                "max={max} catalog_len={catalog_len}: DoH must be the last attempt"
            );
        }
    }
}
#[tokio::test]
async fn a_failed_initial_catalog_tries_the_remaining_catalog() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    harness
        .engine
        .config
        .mutate(|config| {
            config.advanced.max_candidates_per_domain = 8;
            Ok(())
        })
        .unwrap();
    *harness.remote.catalog.lock() = true;
    let ips: Vec<IpAddr> = (1..=12)
        .map(|last| format!("203.0.113.{last}").parse().unwrap())
        .collect();
    let working = ips[8];
    *harness.remote.ips.lock() = Some(ips);
    harness.prober.working.lock().insert(working);

    let outcome = harness.engine.decide_https("example.com").await;

    assert_eq!(outcome.plan.unwrap().ip, working);
    let calls = harness.prober.calls.lock();
    assert_eq!(calls.len(), 9);
    assert_eq!(calls[8].0, working);
}

/// DoH is a fallback, not an unconditional second source: a healthy catalog
/// address must satisfy the route without a lookup, even when the list is full.
#[tokio::test]
async fn a_working_full_catalog_does_not_query_doh() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ips: Vec<IpAddr> = (1..=8)
        .map(|last| format!("203.0.113.{last}").parse().unwrap())
        .collect();
    let working = ips[2];
    *harness.remote.ips.lock() = Some(ips.clone());
    harness.prober.working.lock().insert(working);

    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(outcome.plan.unwrap().ip, working);
    assert_eq!(
        harness.resolver.doh_calls.load(Ordering::SeqCst),
        0,
        "a working catalog address must not trigger an unnecessary lookup"
    );
}
#[tokio::test]
async fn skip_once_prefers_new_remote_ip() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["8.8.8.8".parse().unwrap()]);
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: "1.1.1.1".parse().unwrap(),
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 1,
        mode: None,
    });
    harness.cache.mark_skip_once(["example.com"]);
    harness
        .prober
        .working
        .lock()
        .insert("1.1.1.1".parse().unwrap());
    harness
        .prober
        .working
        .lock()
        .insert("8.8.8.8".parse().unwrap());
    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(outcome.plan.unwrap().ip.to_string(), "8.8.8.8");
    assert!(!harness.cache.has_skip_once("example.com"));
}
#[tokio::test]
async fn skip_once_is_consumed_by_the_first_planner_not_by_construction() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["8.8.8.8".parse().unwrap()]);
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: "1.1.1.1".parse().unwrap(),
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 1,
        mode: None,
    });
    harness.cache.mark_skip_once(["example.com"]);

    let follower = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    assert!(follower.skip_once());
    assert!(
        harness.cache.has_skip_once("example.com"),
        "constructing a follower/preconnect cursor must not consume the hint"
    );
    drop(follower);

    let mut leader = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    assert!(harness.cache.has_skip_once("example.com"));
    let plan = leader.next_plan().await.expect("a remote plan");
    assert_eq!(plan.ip.to_string(), "8.8.8.8");
    assert!(
        !harness.cache.has_skip_once("example.com"),
        "the first cursor that actually plans must consume the one-shot hint"
    );
}
#[tokio::test]
async fn auto_interleaves_the_accelerated_route_after_direct() {
    // Even when direct works, the accelerated route must be the very next
    // plan so the connection race can pick the faster one.
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    harness
        .prober
        .working_fake_sni
        .lock()
        .insert((ip, Some("www.bing.com".into())));
    match harness.engine.route("example.com", 443, true) {
        Route::Group(mut cursor) => {
            let first = cursor.next_plan().await.unwrap();
            assert_eq!(first.mode, TlsMode::Direct);
            let second = cursor.next_plan().await.unwrap();
            assert_eq!(second.mode, TlsMode::FakeSni);
            assert_eq!(second.ip, ip);
            assert_eq!(
                second.sni, None,
                "the global ladder starts with a ClientHello that carries no SNI"
            );
            let third = cursor.next_plan().await.unwrap();
            assert_eq!(third.sni.as_deref(), Some("example.com."));
            let fourth = cursor.next_plan().await.unwrap();
            assert_eq!(fourth.sni.as_deref(), Some("www.bing.com"));
        }
        _ => panic!("expected a group cursor"),
    }
}
#[tokio::test]
async fn auto_falls_back_to_fake_sni_and_caches_it() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    harness
        .prober
        .working_fake_sni
        .lock()
        .insert((ip, Some("www.bing.com".into())));
    let outcome = harness.engine.decide_https("example.com").await;
    let plan = outcome.plan.expect("fake SNI should succeed");
    assert_eq!(plan.mode, TlsMode::FakeSni);
    assert_eq!(plan.sni.as_deref(), Some("www.bing.com"));
    let cached = harness
        .cache
        .sni("test", "example.com", &network_id())
        .expect("winning SNI should be cached");
    assert_eq!(cached.sni.as_deref(), Some("www.bing.com"));
}
#[tokio::test]
async fn every_configured_variant_is_planned_for_a_catalog_address() {
    // Pruning an address after a TCP failure belongs to the race gate, which
    // sees the TCP handshake while the dial is still in flight. The cursor only
    // enumerates variants: it cannot observe an attempt that has not reported
    // back yet, and the old skip-set here was always applied after the whole
    // variant list had been handed to the race. See
    // `proxy::gate::tests::a_tcp_failure_retires_the_address_and_its_queue`.
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![
            RouteAttempt::Sni {
                sni: vec!["www.bing.com".into(), "www.apple.com".into()],
            },
            RouteAttempt::Direct,
        ]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut modes = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        modes.push(plan.mode);
    }
    assert_eq!(
        modes,
        vec![TlsMode::FakeSni, TlsMode::FakeSni, TlsMode::Direct],
        "the cursor must enumerate every variant; the gate decides what dials"
    );
}
#[tokio::test]
async fn a_timed_out_fake_sni_still_allows_the_direct_fallback() {
    // A TLS handshake can be blocked for one fake SNI while the same address
    // answers the real SNI. Marking the whole address dead after that timeout
    // skipped the configured direct fallback and reported a total failure even
    // though direct would have worked.
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    // Every rung of the ladder fails after TCP came up. The collected names
    // also pin the ladder: no SNI, the domain's root-dot name, then the
    // configured name.
    let mut dialled = Vec::new();
    let mut address = None;
    loop {
        let plan = cursor
            .next_plan()
            .await
            .expect("the direct fallback for the same address must still be planned");
        if plan.mode == TlsMode::Direct {
            assert_eq!(Some(plan.ip), address);
            break;
        }
        if address.is_none() {
            address = Some(plan.ip);
        }
        dialled.push(plan.sni.clone());
        cursor.note_failure(
            &plan,
            FailureReason::TlsTimeout,
            "TLS handshake with 1.1.1.1:443 timed out".into(),
            None,
        );
    }
    assert_eq!(
        dialled,
        vec![
            None,
            Some("example.com.".to_string()),
            Some("www.bing.com".to_string())
        ],
        "no SNI, then the domain's root-dot name, then the configured name"
    );
}
/// A no-SNI handshake is a learned route like any other. If `cached_plan` did
/// not accept it, every later connection would re-walk the whole ladder even
/// though the first rung already works.
#[tokio::test]
async fn a_learned_no_sni_route_is_reused_from_the_plan_cache() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.working_fake_sni.lock().insert((ip, None));

    let outcome = harness.engine.decide_https("example.com").await;
    let plan = outcome.plan.expect("the no-SNI rung must work");
    assert_eq!(plan.mode, TlsMode::FakeSni);
    assert_eq!(plan.sni, None);

    let cached = harness
        .engine
        .cached_plan("example.com", 443, true)
        .expect("a learned no-SNI route must stay in the plan cache");
    assert_eq!(cached.sni, None);
    assert_eq!(cached.ip, ip);

    // The root-dot rung is a ladder entry too, so a route that only works with
    // it must be reusable instead of re-walking the ladder every connection.
    let dotted = ConnectPlan {
        sni: Some("example.com.".to_string()),
        ..(*plan).clone()
    };
    harness.engine.remember_plan_arc(Arc::new(dotted));
    let cached = harness
        .engine
        .cached_plan("example.com", 443, true)
        .expect("the root-dot name must be accepted by the plan cache");
    assert_eq!(cached.sni.as_deref(), Some("example.com."));
}
/// A name whose certificate cannot cover the domain is wrong for that domain on
/// every address, so redialling it on the next cold connection is pure waste.
#[tokio::test]
async fn a_certificate_mismatch_retires_the_name_for_that_domain() {
    let harness = harness(&["example.com", "other.test"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    // The no-SNI handshake gets a foreign certificate.
    harness.prober.bad_cert.lock().push((ip, None));

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(first.sni, None);
    cursor.note_failure(
        &first,
        FailureReason::CertInvalid,
        "foreign cert".into(),
        None,
    );

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let next = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(
        next.sni.as_deref(),
        Some("example.com."),
        "the rejected name must not be dialled again"
    );

    // The rejection is per domain: another host keeps the full ladder.
    let mut cursor = match harness.engine.route("other.test", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let other = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(other.sni, None);

    // A success (a concurrent attempt on another edge, a changed certificate)
    // puts the name back without waiting for the TTL.
    harness.engine.clear_sni_rejection("example.com", None);
    assert!(!harness.engine.sni_rejected("example.com", None));
}
/// Only a certificate mismatch is a verdict about the name. A reset or a stalled
/// handshake may be about the address, so the name keeps its turn.
#[tokio::test]
async fn a_handshake_failure_keeps_the_name_in_the_sweep() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness
        .prober
        .stalled_tls
        .lock()
        .push((ip, TlsMode::FakeSni));

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a fake-SNI plan");
    cursor.note_failure(
        &first,
        FailureReason::TlsTimeout,
        "handshake stalled".into(),
        None,
    );

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let next = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(
        next.sni, None,
        "a stalled handshake must not retire the name"
    );
}
/// A long configured list is not a longer sweep: three names is the budget.
#[tokio::test]
async fn the_sni_sweep_stops_at_three_names() {
    let route = RoutePolicy::sni(vec![
        "a.example".into(),
        "b.example".into(),
        "c.example".into(),
        "d.example".into(),
    ]);
    let harness = harness(&["example.com"], route);
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.bad_cert.lock().push((ip, None));

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut dialled = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        if plan.mode != TlsMode::FakeSni {
            break;
        }
        dialled.push(plan.sni.clone().unwrap_or_default());
    }
    assert_eq!(dialled, vec!["a.example", "b.example", "c.example"]);
}
/// An explicit list is dialled exactly as written, including an empty entry
/// first. The old code sorted "no SNI" to the end, which silently reversed the
/// order the user configured.
#[tokio::test]
async fn an_explicit_sni_list_keeps_the_written_order() {
    let route = RoutePolicy::sni(vec![
        String::new(),
        "example.com.".into(),
        "www.bing.com".into(),
    ]);
    let harness = harness(&["example.com"], route);
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(first.sni, None);
    let second = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(second.sni.as_deref(), Some("example.com."));
}
/// A rejected name is out only for the TTL: a changed certificate or a new CDN
/// edge must recover without restarting the app.
#[tokio::test]
async fn a_rejected_sni_name_returns_after_the_ttl() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.bad_cert.lock().push((ip, None));

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a fake-SNI plan");
    cursor.note_failure(
        &first,
        FailureReason::CertInvalid,
        "foreign cert".into(),
        None,
    );
    assert!(harness.engine.sni_rejected("example.com", None));

    {
        let mut rejected = harness.engine.observations.sni_rejections.write();
        for by_name in rejected.values_mut() {
            for at in by_name.values_mut() {
                *at = Instant::now()
                    - crate::decision::state::SNI_REJECTION_TTL
                    - Duration::from_secs(1);
            }
        }
    }
    assert!(
        !harness.engine.sni_rejected("example.com", None),
        "the rejection must expire on its own"
    );

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let next = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(next.sni, None, "the name is dialled again after the TTL");
}
/// Learning belongs to the network it was made on: a different path may behave
/// completely differently, so the whole table is forgotten.
#[tokio::test]
async fn a_network_change_forgets_rejected_sni_names() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    harness
        .engine
        .note_sni_rejection("example.com", Some("www.bing.com".into()));
    assert!(harness
        .engine
        .sni_rejected("example.com", Some("www.bing.com")));

    harness.engine.on_network_change();
    assert!(!harness
        .engine
        .sni_rejected("example.com", Some("www.bing.com")));
}
/// When every name is out, the route has no fake-SNI attempt left: it must fall
/// straight through to the next configured mode instead of dialling nothing.
#[tokio::test]
async fn a_fully_rejected_sweep_plans_no_fake_sni_attempt() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::sni(vec!["www.bing.com".into()]),
    );
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness
        .prober
        .bad_cert
        .lock()
        .push((ip, Some("www.bing.com".into())));

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a fake-SNI plan");
    assert_eq!(first.mode, TlsMode::FakeSni);
    cursor.note_failure(
        &first,
        FailureReason::CertInvalid,
        "foreign cert".into(),
        None,
    );

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let next = cursor.next_plan().await.expect("the direct fallback");
    assert_eq!(
        next.mode,
        TlsMode::Direct,
        "an empty sweep must be skipped, not planned"
    );
}
/// The cap drops configured names from the tail, never the name this network
/// already proved.
#[tokio::test]
async fn the_cap_keeps_the_learned_name() {
    let route = RoutePolicy::sni(vec![
        "a.example".into(),
        "b.example".into(),
        "c.example".into(),
        "d.example".into(),
    ]);
    let harness = harness(&["example.com"], route);
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness.cache.put_sni(crate::cache::CachedSni {
        group: "test".into(),
        domain: "example.com".into(),
        network_id: network_id(),
        sni: Some("d.example".into()),
        saved_at: now(),
    });

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut dialled = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        if plan.mode != TlsMode::FakeSni {
            break;
        }
        dialled.push(plan.sni.unwrap_or_default());
    }
    assert_eq!(
        dialled,
        vec!["d.example", "a.example", "b.example"],
        "the learned name leads and the tail is what the cap drops"
    );
}
/// A rejection says "do not spend another handshake", not "throw the proven
/// route away": the cached plan points at an address that already answered.
#[tokio::test]
async fn a_rejection_keeps_the_learned_plan() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.working_fake_sni.lock().insert((ip, None));

    let outcome = harness.engine.decide_https("example.com").await;
    assert!(outcome.plan.is_some());
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_some());

    harness.engine.note_sni_rejection("example.com", None);
    assert!(
        harness
            .engine
            .cached_plan("example.com", 443, true)
            .is_some(),
        "the proven route must survive a rejection recorded elsewhere"
    );
}
/// A direct handshake that fails certificate validation says nothing about the
/// no-SNI rung, even though both have `sni = None`.
#[tokio::test]
async fn a_direct_certificate_failure_does_not_reject_the_no_sni_rung() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.bad_cert.lock().push((ip, None));

    let outcome = harness.engine.decide_https("example.com").await;
    assert_eq!(outcome.diagnostics.error, Some(FailureReason::CertInvalid));
    assert!(
        !harness.engine.sni_rejected("example.com", None),
        "only a fake-SNI attempt may reject a name"
    );
}
#[tokio::test]
async fn failure_returns_reasons_and_attempts() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    let outcome = harness.engine.decide_https("example.com").await;
    assert!(outcome.plan.is_none());
    assert_eq!(outcome.diagnostics.state, State::Failed);
    assert_eq!(outcome.diagnostics.attempts.len(), 1);
    assert_eq!(
        outcome.diagnostics.attempts[0].error,
        Some(FailureReason::TlsReset)
    );
}
/// A total failure must be published only after the racing attempts reported
/// back.
///
/// The plan list runs out long before the in-flight connections do. Publishing
/// the failure at that moment computed the aggregate reason from an empty
/// attempt history, so every real timeout was reported as "no candidate
/// address was available" and the attempt trace stayed empty.
#[tokio::test]
async fn a_failure_is_published_only_after_the_attempts_reported_back() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a direct plan");

    // The plan list is exhausted while the connection is still in flight.
    assert!(
        cursor.next_plan().await.is_none(),
        "the cursor must run out of plans"
    );
    let published = h
        .engine
        .status
        .get("example.com")
        .expect("the cursor publishes a checking state");
    assert!(
        published.error.is_none(),
        "an exhausted plan list must not publish a failure: the attempts that \
         explain it have not reported back yet, so the reason would be a guess \
         (got {:?})",
        published.error
    );

    // Now the connection fails.
    cursor.note_failure(&plan, FailureReason::TcpTimeout, "timed out".into(), None);

    let outcome = cursor.outcome().expect("a failure outcome");
    assert_eq!(
        outcome.diagnostics.error,
        Some(FailureReason::TcpTimeout),
        "the published reason must be the real one, not a guess made before \
         the attempts reported back"
    );
    assert_eq!(
        outcome.diagnostics.attempts.len(),
        1,
        "the attempt trace must reach the diagnostics: {:?}",
        outcome.diagnostics.attempts
    );
    assert_eq!(outcome.diagnostics.attempts[0].ip, plan.ip);
    assert_eq!(
        outcome.diagnostics.attempts[0].error,
        Some(FailureReason::TcpTimeout)
    );
}
/// The same rule applies to the pool and raw races: the reason must be the
/// error of the attempt that actually failed, never "no candidate".
#[tokio::test]
async fn an_exhausted_cursor_reports_the_last_attempt_error() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let addresses: Vec<IpAddr> = vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()];
    *h.remote.ips.lock() = Some(addresses.clone());

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut plans = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        plans.push(plan);
    }
    assert_eq!(plans.len(), addresses.len());
    for plan in &plans {
        cursor.note_failure(plan, FailureReason::TcpTimeout, "timed out".into(), None);
    }

    let outcome = cursor.outcome().expect("a failure outcome");
    assert_eq!(outcome.diagnostics.error, Some(FailureReason::TcpTimeout));
    assert_eq!(
        outcome.diagnostics.attempts.len(),
        addresses.len(),
        "every candidate that was tried must appear in the trace"
    );
    for address in &addresses {
        assert!(
            outcome
                .diagnostics
                .attempts
                .iter()
                .any(|attempt| attempt.ip == *address),
            "the trace must name {address}: {:?}",
            outcome.diagnostics.attempts
        );
    }
}

// -- post-timeout DoH lookup ------------------------------------------------

fn resolution(ips: &[IpAddr]) -> DohResolution {
    DohResolution {
        ips: ips.to_vec(),
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }
}

/// Every known address times out, so the answer set itself must be re-resolved.
#[tokio::test]
async fn a_post_timeout_lookup_runs_when_every_candidate_tcp_times_out() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let catalog: IpAddr = "203.0.113.7".parse().unwrap();
    let burned: IpAddr = "203.0.113.9".parse().unwrap();
    let live: IpAddr = "9.9.9.9".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![catalog]);
    h.prober.dead_tcp.lock().extend([catalog, burned]);
    h.prober.working.lock().insert(live);
    h.resolver
        .answers
        .lock()
        .push_back(Ok(resolution(&[burned])));
    h.resolver
        .uncached_answers
        .lock()
        .push_back(Ok(resolution(&[live])));

    let outcome = h.engine.decide_https("example.com").await;

    let plan = outcome
        .plan
        .expect("the address from the cache-bypassing lookup must be dialled");
    assert_eq!(plan.ip, live);
    assert_eq!(
        h.resolver.doh_calls.load(Ordering::SeqCst),
        1,
        "the cached lookup still supplies the first answer"
    );
    assert_eq!(
        h.resolver.uncached_calls.load(Ordering::SeqCst),
        1,
        "the burned answer set must be re-resolved without the cache"
    );
}

#[tokio::test]
async fn a_second_connection_reuses_the_post_timeout_cooldown() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let catalog: IpAddr = "203.0.113.7".parse().unwrap();
    let burned: IpAddr = "203.0.113.9".parse().unwrap();
    let also_dead: IpAddr = "203.0.113.10".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![catalog]);
    h.prober
        .dead_tcp
        .lock()
        .extend([catalog, burned, also_dead]);

    h.resolver
        .answers
        .lock()
        .push_back(Ok(resolution(&[burned])));
    h.resolver
        .uncached_answers
        .lock()
        .push_back(Ok(resolution(&[also_dead])));
    let first = h.engine.decide_https("example.com").await;
    assert!(first.plan.is_none(), "every address times out");

    h.resolver
        .answers
        .lock()
        .push_back(Ok(resolution(&[burned])));
    h.resolver
        .uncached_answers
        .lock()
        .push_back(Ok(resolution(&[also_dead])));
    let second = h.engine.decide_https("example.com").await;
    assert!(second.plan.is_none());

    assert_eq!(
        h.resolver.doh_calls.load(Ordering::SeqCst),
        2,
        "each connection still runs the ordinary lookup"
    );
    assert_eq!(
        h.resolver.uncached_calls.load(Ordering::SeqCst),
        1,
        "the per-domain cooldown must absorb the second connection"
    );
}

#[tokio::test]
async fn a_mixed_failure_set_never_triggers_the_post_timeout_lookup() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let silent: IpAddr = "203.0.113.12".parse().unwrap();
    let reset: IpAddr = "203.0.113.13".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![silent, reset]);
    h.prober.dead_tcp.lock().insert(silent);

    let outcome = h.engine.decide_https("example.com").await;

    assert!(outcome.plan.is_none());
    assert_eq!(
        h.resolver.uncached_calls.load(Ordering::SeqCst),
        0,
        "only an all-timeout trace justifies re-resolving"
    );
}

/// A manual probe must stay on the address the user typed.
#[tokio::test]
async fn a_forced_probe_never_triggers_the_post_timeout_lookup() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    let ip: IpAddr = "203.0.113.14".parse().unwrap();
    h.prober.dead_tcp.lock().insert(ip);
    h.resolver
        .uncached_answers
        .lock()
        .push_back(Ok(resolution(&["9.9.9.9".parse().unwrap()])));

    let outcome = h.engine.decide_https_for_ip("example.com", ip).await;

    assert!(outcome.plan.is_none());
    assert_eq!(
        h.resolver.uncached_calls.load(Ordering::SeqCst),
        0,
        "the forced probe must stay on the entered address"
    );
}
/// A third party's certificate is a property of the path, not of the name.
#[tokio::test]
async fn an_intercepted_name_is_not_retired() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let plan = cursor.next_plan().await.expect("a fake-SNI plan");
    cursor.note_failure(
        &plan,
        FailureReason::CertIntercepted,
        "a third party answered".into(),
        None,
    );

    assert!(
        !harness
            .engine
            .sni_rejected("example.com", plan.sni.as_deref()),
        "interception must not retire a name that works once the path is clean"
    );
}

/// The shared ECH profile can never match a non-Cloudflare origin, so one
/// verdict retires it instead of burning a handshake per cold connection.
#[tokio::test]
async fn a_shared_ech_profile_is_retired_for_the_domain() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Shared);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    while let Some(plan) = cursor.next_plan().await {
        if plan.mode == TlsMode::Ech {
            cursor.note_failure(
                &plan,
                FailureReason::EchProfileMismatch,
                "public name not covered".into(),
                None,
            );
        }
    }

    assert!(harness
        .engine
        .ech_profile_disabled("example.com", crate::config::EchSource::Shared));
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    while let Some(plan) = cursor.next_plan().await {
        assert_ne!(
            plan.mode,
            TlsMode::Ech,
            "a retired profile must not be dialled again"
        );
    }
}

/// Only a server that rejects the offer proves the cached bytes are stale.
/// "This origin cannot borrow" is no evidence about the shared config, and
/// dropping it there makes every non-Cloudflare site refetch it.
#[tokio::test]
async fn only_a_server_rejection_drops_the_cached_ech_config() {
    let shared = crate::resolver::SHARED_ECH_DOMAIN;

    for (reason, dropped) in [
        (FailureReason::EchProfileMismatch, false),
        (FailureReason::EchConfigRejected, true),
    ] {
        let harness = harness(&["example.com"], RoutePolicy::auto());
        *harness.remote.catalog.lock() = true;
        *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
        *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1]);
        *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Shared);
        harness.cache.put_ech(crate::cache::CachedEch::from_record(
            shared.to_string(),
            vec![0xfe, 0x0d, 0, 1],
            300,
        ));

        let mut cursor = match harness.engine.route("example.com", 443, true) {
            Route::Group(cursor) => cursor,
            _ => panic!("expected a group cursor"),
        };
        loop {
            let plan = cursor.next_plan().await.expect("a plan");
            if plan.mode != TlsMode::Ech {
                continue;
            }
            assert_eq!(plan.ech_source, Some(crate::config::EchSource::Shared));
            cursor.note_failure(&plan, reason, "detail".into(), None);
            break;
        }

        assert_eq!(
            harness.cache.ech(shared, false).is_none(),
            dropped,
            "{reason} must{} drop the borrowed config",
            if dropped { "" } else { " not" }
        );
        assert!(
            harness
                .engine
                .ech_profile_disabled("example.com", crate::config::EchSource::Shared),
            "{reason} must still brake the profile for this domain"
        );
    }
}

/// The headline must describe why nothing worked, not one optional variant.
#[tokio::test]
async fn a_retired_ech_profile_does_not_become_the_headline() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "203.0.113.12".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.stalled_tls.lock().push((ip, TlsMode::Ech));

    let outcome = harness.engine.decide_https("example.com").await;

    assert!(outcome.plan.is_none());
    assert_eq!(outcome.diagnostics.error, Some(FailureReason::TlsReset));
}
/// A tunnel proves the address, not the strategy: remembering `direct` there
/// demoted the fake-SNI route that had just been validated.
#[tokio::test]
async fn a_tunnel_success_does_not_rewrite_the_learned_mode() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: "1.1.1.1".parse().unwrap(),
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 1,
        mode: Some(TlsMode::FakeSni),
    });

    let mut tunnel = test_plan(TlsMode::Direct, None);
    tunnel.tls = false;
    harness.engine.note_tunnel_success(&Arc::new(tunnel), 30);

    let entry = harness
        .cache
        .last_good("example.com", 7)
        .expect("the verified record must survive the tunnel");
    assert_eq!(entry.mode, Some(TlsMode::FakeSni));
    assert_eq!(
        entry.ip,
        "1.1.1.1".parse::<IpAddr>().unwrap(),
        "an unverified handshake must not relabel the address that carried the mode"
    );
}

/// A working IPv6 tunnel is evidence too, even though it says nothing about the route.
#[tokio::test]
async fn a_v6_tunnel_success_revives_the_stack_verdict() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut tunnel = test_plan(TlsMode::Direct, None);
    tunnel.tls = false;
    tunnel.ip = "2607:f8b0:4005:16::a".parse().unwrap();
    harness.engine.note_tunnel_success(&Arc::new(tunnel), 30);

    assert!(
        !harness.engine.ipv6_dead(),
        "a reachable v6 address disproves a dead local stack"
    );
}
/// A name that was never verified must not become the leading strategy.
#[tokio::test]
async fn a_verify_off_sni_success_is_not_remembered_as_a_route() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.working_fake_sni.lock().insert((ip, None));
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a fake-SNI plan");
    let plan = ConnectPlan {
        verify: VerifyMode::Off,
        ..plan
    };
    cursor.note_success(Arc::new(plan), 7);

    assert!(
        harness.cache.last_good("example.com", 7).is_none(),
        "`off` proves nothing about the peer, so it must not name a route"
    );
}

/// A raw CONNECT tunnel only dials TCP: the browser handshakes over it, so the
/// winner proves the address and says nothing about the name it will ask for.
#[tokio::test]
async fn a_tcp_only_tunnel_success_does_not_pay_down_name_failures() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "203.0.113.41".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.engine.record_ip(
        "example.com",
        ip,
        None,
        crate::decision::score::IpOutcome::NameFailed,
    );
    assert_eq!(harness.engine.ip_failures("example.com", ip), 1);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a direct plan");
    cursor.note_tunnel_success(Arc::new(plan), 5);

    assert_eq!(
        harness.engine.ip_failures("example.com", ip),
        1,
        "a TCP-only dial must not pay down a name-level failure"
    );
    assert!(
        harness.cache.last_good("example.com", 7).is_none(),
        "a TCP-only dial must not name a route"
    );
    assert_eq!(
        harness.engine.plan_cache_len(),
        1,
        "the address that answered is still worth skipping the race for"
    );
}

/// `verify=sni` still proves a trusted chain accepted the name, so the route is
/// worth leading with; only the remembered *name* stays restricted to `real`.
#[tokio::test]
async fn a_verify_sni_success_is_remembered_as_a_route() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a fake-SNI plan");
    let plan = ConnectPlan {
        verify: VerifyMode::Sni,
        ..plan
    };
    cursor.note_success(Arc::new(plan), 7);

    let entry = harness.cache.last_good("example.com", 7).expect("an entry");
    assert_eq!(entry.mode, Some(TlsMode::FakeSni));
    assert!(
        harness
            .engine
            .cache
            .sni("test", "example.com", &network_id())
            .is_none(),
        "the name itself stays restricted to a real-domain verdict"
    );
}
/// A diagnostic must not pin real traffic to the address it tested.
#[tokio::test]
async fn a_diagnostic_probe_writes_no_memory() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.working.lock().insert(ip);

    let outcome = harness.engine.decide_https_diagnostic("example.com").await;
    assert!(outcome.plan.is_some());
    assert!(
        harness.cache.last_good("example.com", 7).is_none(),
        "the diagnostic result must not become the remembered route"
    );
}
/// An edited route must not inherit the previous configuration's verdicts.
#[tokio::test]
async fn forgetting_route_observations_drops_every_verdict() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    harness
        .engine
        .note_sni_rejection("example.com", Some("www.bing.com".into()));
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Shared);
    harness
        .engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));

    let mut group = harness.config.snapshot().group("test").unwrap().clone();
    group.default_route = RoutePolicy::direct();
    harness.engine.config.upsert_group(group).unwrap();
    harness.engine.forget_route_observations();

    assert!(!harness
        .engine
        .sni_rejected("example.com", Some("www.bing.com")));
    assert!(!harness
        .engine
        .ech_profile_disabled("example.com", crate::config::EchSource::Shared));
    assert!(harness
        .engine
        .cached_plan("example.com", 443, true)
        .is_none());
}
/// The race only sees handshakes, so a learned direct route must not displace a
/// configured accelerated one: throttled transfers still handshake first.
#[tokio::test]
async fn a_learned_direct_route_does_not_displace_a_configured_sni_attempt() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![
            RouteAttempt::Sni { sni: Vec::new() },
            RouteAttempt::Direct,
        ]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: "1.1.1.1".parse().unwrap(),
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 1,
        mode: Some(TlsMode::Direct),
    });

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("a plan");
    assert_eq!(first.mode, TlsMode::FakeSni);
}
/// The fake-SNI ladder is filtered against the rejection table. Reusing it for
/// the next address must not resurrect a name that was retired in between.
#[tokio::test]
async fn a_rejected_name_does_not_come_back_for_the_next_address() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Sni {
            sni: vec!["a.test".into(), "b.test".into()],
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor.next_plan().await.expect("a plan");
    assert_eq!(first.ip, "1.1.1.1".parse::<IpAddr>().unwrap());
    assert_eq!(first.sni.as_deref(), Some("a.test"));
    cursor.note_failure(
        &first,
        FailureReason::CertInvalid,
        "foreign cert".into(),
        None,
    );

    let second = cursor.next_plan().await.expect("the next name");
    assert_eq!(second.sni.as_deref(), Some("b.test"));
    cursor.note_failure(&second, FailureReason::TlsReset, "reset".into(), None);

    let third = cursor.next_plan().await.expect("the next address");
    assert_eq!(third.ip, "2.2.2.2".parse::<IpAddr>().unwrap());
    assert_eq!(
        third.sni.as_deref(),
        Some("b.test"),
        "a retired name must not come back for another address"
    );
}

/// The fake-SNI ladder is computed once per route attempt, so the same names
/// are swept for every address of one discovery.
#[tokio::test]
async fn every_address_sweeps_the_same_name_list() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Sni {
            sni: vec!["a.test".into(), "b.test".into()],
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut seen = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        seen.push((plan.ip, plan.sni.clone()));
        cursor.note_failure(&plan, FailureReason::TlsReset, "reset".into(), None);
    }
    assert_eq!(
        seen,
        vec![
            ("1.1.1.1".parse::<IpAddr>().unwrap(), Some("a.test".into())),
            ("1.1.1.1".parse::<IpAddr>().unwrap(), Some("b.test".into())),
            ("2.2.2.2".parse::<IpAddr>().unwrap(), Some("a.test".into())),
            ("2.2.2.2".parse::<IpAddr>().unwrap(), Some("b.test".into())),
        ]
    );
}

/// A refused profile must only retire itself: own and shared are different records.
#[tokio::test]
async fn a_refused_own_profile_does_not_retire_the_shared_one() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut plan = cursor.next_plan().await.expect("a plan");
    plan.mode = TlsMode::Ech;
    plan.ech_source = Some(crate::config::EchSource::Own);
    plan.ech_config = Some(vec![0xfe, 0x0d, 0, 1]);
    cursor.note_failure(
        &plan,
        FailureReason::EchProfileMismatch,
        "public name not covered".into(),
        None,
    );

    assert!(harness
        .engine
        .ech_profile_disabled("example.com", crate::config::EchSource::Own));
    assert!(
        !harness
            .engine
            .ech_profile_disabled("example.com", crate::config::EchSource::Shared),
        "the borrowed profile was never dialled and must stay available"
    );
}

/// A retired shared profile must not stop an available own profile from running.
#[tokio::test]
async fn a_retired_shared_profile_does_not_block_the_own_one() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![
            RouteAttempt::Ech {
                ech: crate::config::EchSource::Shared,
            },
            RouteAttempt::Ech {
                ech: crate::config::EchSource::Own,
            },
        ]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Shared);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let plan = cursor
        .next_plan()
        .await
        .expect("the own profile must still be dialled");
    assert_eq!(plan.ech_source, Some(crate::config::EchSource::Own));
}

/// A `shared` route was answered by the domain's own record, and that record is
/// the retired one. The borrowed profile is still worth one dial, and the plan
/// must be blamed on the borrowed record, not on the one that was skipped.
#[tokio::test]
async fn a_retired_own_profile_still_borrows_for_a_shared_route() {
    let harness = harness(&["example.com"], RoutePolicy::ech_shared());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Own);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xAA]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Own);
    *harness.resolver.borrowed_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xBB]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let plan = cursor
        .next_plan()
        .await
        .expect("the borrowed profile must be dialled");
    assert_eq!(plan.mode, TlsMode::Ech);
    assert_eq!(plan.ech_source, Some(crate::config::EchSource::Shared));
    assert_eq!(plan.ech_config, Some(vec![0xfe, 0x0d, 0, 1, 0xBB]));
    assert_eq!(harness.resolver.borrowed_calls.load(Ordering::SeqCst), 1);
}

/// A borrow that fails must not be re-queried for every address of the same
/// discovery: one DoH lookup per discovery is the bound.
#[tokio::test]
async fn a_failed_borrow_is_attempted_once() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Ech {
            ech: crate::config::EchSource::Shared,
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Own);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xAA]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Own);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    while cursor.next_plan().await.is_some() {}

    assert_eq!(
        harness.resolver.borrowed_calls.load(Ordering::SeqCst),
        1,
        "two addresses must not each trigger a borrow lookup"
    );
}

/// `ech: own` never borrows, however broken its own record is. The own profile
/// can be retired *between* two plans of one discovery, which is the only way
/// this branch is reached with an `own` request.
#[tokio::test]
async fn an_own_only_route_never_borrows() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Ech {
            ech: crate::config::EchSource::Own,
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap(), "2.2.2.2".parse().unwrap()]);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xAA]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Own);
    *harness.resolver.borrowed_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xBB]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let first = cursor
        .next_plan()
        .await
        .expect("the own record is still alive");
    assert_eq!(first.ech_source, Some(crate::config::EchSource::Own));

    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Own);

    assert!(
        cursor.next_plan().await.is_none(),
        "an own-only route must not fall back to the borrowed profile"
    );
    assert_eq!(harness.resolver.borrowed_calls.load(Ordering::SeqCst), 0);
}

/// When the borrowed profile is retired too, there is nothing left to dial and
/// no lookup is spent on it.
#[tokio::test]
async fn a_shared_route_does_not_borrow_a_retired_profile() {
    let harness = harness(&["example.com"], RoutePolicy::ech_shared());
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Own);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Shared);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xAA]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Own);
    *harness.resolver.borrowed_config.lock() = Some(vec![0xfe, 0x0d, 0, 1, 0xBB]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    while let Some(plan) = cursor.next_plan().await {
        assert_ne!(plan.mode, TlsMode::Ech, "both records are retired");
    }
    assert_eq!(harness.resolver.borrowed_calls.load(Ordering::SeqCst), 0);
}

/// An `own` request cannot be answered by another record, so a retired own
/// profile is skipped before the resolver and costs no lookup.
#[tokio::test]
async fn a_retired_own_profile_costs_no_doh_lookup() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Ech {
            ech: crate::config::EchSource::Own,
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Own);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    assert!(cursor.next_plan().await.is_none());
    assert_eq!(
        harness.resolver.ech_calls.load(Ordering::SeqCst),
        0,
        "a retired own profile must not trigger a lookup"
    );
}

/// A route that only declares `ech:shared` still reaches the domain's own
/// record: the retired borrowed profile may not pre-empt the lookup.
#[tokio::test]
async fn a_shared_only_route_still_dials_the_own_record() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Ech {
            ech: crate::config::EchSource::Shared,
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Shared);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Own);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let plan = cursor
        .next_plan()
        .await
        .expect("the domain's own record must still be dialled");
    assert_eq!(plan.mode, TlsMode::Ech);
    assert_eq!(
        plan.ech_source,
        Some(crate::config::EchSource::Own),
        "the retired profile is the borrowed one, not this record"
    );
}

/// The borrowed profile is still gated after the lookup: when the ladder really
/// answers with it, the retired verdict applies and no handshake is spent.
#[tokio::test]
async fn a_retired_shared_profile_still_skips_the_borrowed_answer() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Ech {
            ech: crate::config::EchSource::Shared,
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Shared);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1]);
    *harness.resolver.ech_kind.lock() = Some(crate::config::EchSource::Shared);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    assert!(cursor.next_plan().await.is_none());
    assert_eq!(
        harness.prober.calls.lock().len(),
        0,
        "a retired profile must not be dialled even when the ladder answers with it"
    );
}

/// A network change invalidates every borrowed-profile verdict.
#[tokio::test]
async fn a_network_change_revives_retired_profiles() {
    let harness = harness(&["example.com"], RoutePolicy::auto());
    harness
        .engine
        .disable_ech_profile("example.com", crate::config::EchSource::Shared);
    assert!(harness
        .engine
        .ech_profile_disabled("example.com", crate::config::EchSource::Shared));

    harness.engine.on_network_change();

    assert!(
        !harness
            .engine
            .ech_profile_disabled("example.com", crate::config::EchSource::Shared),
        "the verdict was learned on the old path"
    );
}

#[tokio::test]
async fn a_dead_ipv6_stack_dials_v6_only_after_every_v4() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6, v4]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("a plan");
    assert_eq!(
        first.ip, v6,
        "v6 leads before the stack is known to be dead"
    );

    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut planned = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        planned.push(plan.ip);
    }
    assert_eq!(
        planned,
        vec![v4, v6],
        "the v4 must lead and the v6 must stay as the single last resort"
    );
}

#[tokio::test]
async fn a_dead_stack_demotes_a_proven_v6_behind_an_untested_v4() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6, v4]);
    harness.engine.record_ip(
        "example.com",
        v6,
        Some(10),
        crate::decision::score::IpOutcome::Connected,
    );
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("a plan");
    assert_eq!(
        first.ip, v4,
        "the dead verdict must outrank a proven v6's score"
    );
    let second = cursor
        .next_plan()
        .await
        .expect("the demoted v6 last resort");
    assert_eq!(second.ip, v6, "the v6 must stay behind, not disappear");
}

/// Filtering must never empty the list: an IPv6-only host keeps its candidates.
#[tokio::test]
async fn a_dead_v6_stack_keeps_ipv6_only_candidates() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6]);
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor
        .next_plan()
        .await
        .expect("the only known address must still be tried");
    assert_eq!(plan.ip, v6);
}

#[tokio::test]
async fn a_refused_v6_address_does_not_kill_the_stack_verdict() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("a plan");
    for _ in 0..3 {
        cursor.note_failure(&plan, FailureReason::TcpRefused, "refused".into(), None);
    }
    assert!(
        !harness.engine.ipv6_dead(),
        "a refusal is the peer answering, not a dead local stack"
    );
}

/// The IPv6 verdict belongs to the old path and must not survive a network change.
#[tokio::test]
async fn a_network_change_revives_ipv6_candidates() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    harness.engine.on_network_change();

    assert!(!harness.engine.ipv6_dead());
}

/// `ech: shared` may be answered with the host's own record, and the plan must
/// say so: a verdict on the borrowed profile would otherwise be recorded for a
/// profile that was never dialled — and the retired one would be retried forever.
#[tokio::test]
async fn an_ech_attempt_reports_the_record_it_actually_resolved() {
    let harness = harness(
        &["example.com"],
        RoutePolicy::new(vec![RouteAttempt::Ech {
            ech: crate::config::EchSource::Shared,
        }]),
    );
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    *harness.resolver.ech_config.lock() = Some(vec![0xfe, 0x0d, 0, 1]);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let plan = cursor.next_plan().await.expect("an ech plan");
    assert_eq!(plan.ech_source, Some(crate::config::EchSource::Own));

    cursor.note_failure(
        &plan,
        FailureReason::EchProfileMismatch,
        "public name not covered".into(),
        None,
    );
    assert!(harness
        .engine
        .ech_profile_disabled("example.com", crate::config::EchSource::Own));
    assert!(!harness
        .engine
        .ech_profile_disabled("example.com", crate::config::EchSource::Shared));

    // The next connection resolves the same own record; it must not be dialled again.
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    while let Some(plan) = cursor.next_plan().await {
        assert_ne!(
            plan.mode,
            TlsMode::Ech,
            "a retired resolved record must not be dialled again"
        );
    }
}

/// Filtering the dead v6 candidates must not skip the DoH answer appended after them.
#[tokio::test]
async fn a_dead_v6_stack_still_dials_the_doh_ipv4_fallback() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6]);
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![v4],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("the known v6 candidate");
    assert_eq!(first.ip, v6, "the only known address is still tried once");

    let second = cursor
        .next_plan()
        .await
        .expect("the resolved IPv4 fallback");
    assert_eq!(
        second.ip, v4,
        "the DoH answer must not be skipped because a dead v6 candidate preceded it"
    );
}

/// A diagnostic probe must not write the verdicts that steer real traffic.
#[tokio::test]
async fn a_diagnostic_failure_does_not_retire_the_sni_name() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.bad_cert.lock().push((ip, None));

    let outcome = harness.engine.decide_https_diagnostic("example.com").await;
    assert!(
        outcome.plan.is_none(),
        "the certificate must fail the probe"
    );
    assert!(
        !harness.engine.sni_rejected("example.com", None),
        "a diagnostic observation must not suppress a name for real traffic"
    );
}

/// A diagnostic success must not teach the name cache: it would lead real traffic.
#[tokio::test]
async fn a_diagnostic_success_does_not_write_the_sni_cache() {
    let harness = harness(&["example.com"], RoutePolicy::sni(Vec::new()));
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness.prober.working_fake_sni.lock().insert((ip, None));

    let outcome = harness.engine.decide_https_diagnostic("example.com").await;
    assert!(outcome.plan.is_some(), "the probe must succeed");

    assert!(
        harness
            .engine
            .cache
            .sni("test", "example.com", &network_id())
            .is_none(),
        "a diagnostic result must not pick the fake-SNI name for real traffic"
    );
}

/// A forced-address probe must not decide the local IPv6 verdict for everything.
#[tokio::test]
async fn a_forced_v6_diagnostic_does_not_kill_the_stack_verdict() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6]);
    harness.prober.dead_tcp.lock().insert(v6);

    for _ in 0..3 {
        let _ = harness.engine.decide_https_for_ip("example.com", v6).await;
    }
    assert!(
        !harness.engine.ipv6_dead(),
        "one forced address must not condemn IPv6 for every domain"
    );
}

/// A network without a v6 exit fails the dial immediately with TcpNoRoute,
/// never a timeout, so the timeout-only counter never fired at all.
#[tokio::test]
async fn v6_no_route_samples_condemn_the_stack() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let first: IpAddr = "2606:4700::1".parse().unwrap();
    let second: IpAddr = "2606:4700::2".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![first, second]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    let plan = cursor.next_plan().await.expect("a v6 plan");
    assert!(plan.ip.is_ipv6());
    cursor.note_failure(&plan, FailureReason::TcpNoRoute, "no route".into(), Some(0));
    assert!(
        !harness.engine.ipv6_dead(),
        "one sample is not proof about the whole stack"
    );

    let plan = cursor.next_plan().await.expect("the second v6 plan");
    cursor.note_failure(&plan, FailureReason::TcpNoRoute, "no route".into(), Some(0));
    assert!(harness.engine.ipv6_dead());
}

/// A host being unreachable is evidence about that destination, not about the
/// local v6 path: two such samples must not condemn the whole stack.
#[tokio::test]
async fn host_unreachable_samples_do_not_condemn_the_stack() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let first: IpAddr = "2606:4700::1".parse().unwrap();
    let second: IpAddr = "2606:4700::2".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![first, second]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    for expected in [first, second] {
        let plan = cursor.next_plan().await.expect("a v6 plan");
        assert_eq!(plan.ip, expected);
        cursor.note_failure(
            &plan,
            FailureReason::TcpUnreachable,
            "host unreachable".into(),
            Some(0),
        );
    }
    assert!(
        !harness.engine.ipv6_dead(),
        "a destination-level verdict must not close the local v6 path"
    );
}

/// A v6 timeout can be a slow path, so one sample is not proof.
#[tokio::test]
async fn a_single_v6_timeout_does_not_condemn_the_stack() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "2606:4700::3".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };

    let plan = cursor.next_plan().await.expect("a v6 plan");
    cursor.note_failure(&plan, FailureReason::TcpTimeout, "slow".into(), Some(1001));
    assert!(
        !harness.engine.ipv6_dead(),
        "a slow v6 path must not be condemned by one sample"
    );
}

#[tokio::test]
async fn a_dead_v6_stack_does_not_take_the_candidate_slots() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let mut ips: Vec<IpAddr> = (1..=8)
        .map(|index| format!("2606:4700::{index}").parse().unwrap())
        .collect();
    ips.push("20.205.243.166".parse().unwrap());
    harness
        .config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), ips);
            Ok(())
        })
        .unwrap();
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("the v4 entry must survive");
    assert!(
        !plan.ip.is_ipv6(),
        "a dead stack must not spend the cap on addresses that cannot answer"
    );
}

#[tokio::test]
async fn a_dead_v6_stack_keeps_every_v6_plan_behind_the_v4() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let cached: IpAddr = "2606:4700::11".parse().unwrap();
    let user_v6: IpAddr = "2606:4700::12".parse().unwrap();
    let user_v4: IpAddr = "20.205.243.166".parse().unwrap();
    let remote_v6: IpAddr = "2606:4700::13".parse().unwrap();
    let remote_v4: IpAddr = "140.82.116.3".parse().unwrap();

    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: cached,
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 1,
        mode: Some(TlsMode::Direct),
    });
    harness
        .config
        .mutate(|config| {
            config
                .user_ips
                .insert("example.com".into(), vec![user_v6, user_v4]);
            Ok(())
        })
        .unwrap();
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(vec![cached, remote_v6, remote_v4]);
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut planned = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        planned.push(plan.ip);
    }

    assert!(
        !planned.is_empty(),
        "the v4 entries must still reach the race"
    );
    let first_v6 = planned
        .iter()
        .position(|ip| ip.is_ipv6())
        .unwrap_or(planned.len());
    assert!(
        first_v6 < planned.len(),
        "every v6 plan must be kept behind the v4, got {planned:?}"
    );
    for ip in [cached, user_v6, remote_v6] {
        assert!(
            planned[first_v6..].contains(&ip),
            "the v6 {ip} must be kept behind the v4, got {planned:?}"
        );
    }
    assert!(
        planned[first_v6..].iter().all(|ip| ip.is_ipv6()),
        "a dead v6 stack must keep every v6 plan behind the v4, got {planned:?}"
    );
    for source in [user_v4, remote_v4] {
        assert!(
            planned[..first_v6].contains(&source),
            "the v4 {source} must still be dialled first, got {planned:?}"
        );
    }
}

#[tokio::test]
async fn doh_answers_are_v4_first_while_the_stack_is_dead() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let v6: IpAddr = "2606:4700::14".parse().unwrap();
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![v6, v4],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("a DoH plan");
    assert_eq!(first.ip, v4, "a dead stack must lead with the DoH v4");
    let second = cursor.next_plan().await.expect("the v6 last resort");
    assert_eq!(second.ip, v6);
}

#[tokio::test]
async fn doh_answers_keep_the_resolver_order_while_the_stack_is_alive() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let v6: IpAddr = "2606:4700::14".parse().unwrap();
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![v6, v4],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("a DoH plan");
    assert_eq!(first.ip, v6, "a healthy stack keeps the resolver order");
}

#[tokio::test]
async fn a_dead_stack_unblocks_when_the_last_resort_answers() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let v4: IpAddr = "20.205.243.166".parse().unwrap();
    let v6: IpAddr = "2606:4700::15".parse().unwrap();
    harness
        .config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), vec![v4, v6]);
            Ok(())
        })
        .unwrap();
    harness.engine.observations.note_v6_timeout();
    harness.engine.observations.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor.next_plan().await.expect("the v4 first");
    assert_eq!(plan.ip, v4);
    cursor.note_failure(&plan, FailureReason::TcpTimeout, "slow".into(), Some(2001));

    let plan = cursor.next_plan().await.expect("the v6 last resort");
    assert_eq!(plan.ip, v6);
    cursor.note_success(Arc::new(plan), 10);
    assert!(
        !harness.engine.ipv6_dead(),
        "a v6 dial that answered must lift the verdict"
    );
}

/// A rejected v4 is not a fallback: the v6 entry must survive when every v4
/// address is inside a rejection window.
#[tokio::test]
async fn a_rejected_v4_does_not_hide_the_v6_fallback() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let v4: IpAddr = "20.205.243.166".parse().unwrap();
    let v6: IpAddr = "2606:4700::21".parse().unwrap();
    harness
        .config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), vec![v4, v6]);
            Ok(())
        })
        .unwrap();
    harness
        .engine
        .observations
        .note_ip_rejection("example.com", v4);
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let plan = cursor
        .next_plan()
        .await
        .expect("the v6 fallback must survive a rejected v4");
    assert_eq!(plan.ip, v6);
}

#[tokio::test]
async fn a_full_remote_v6_list_does_not_bury_the_v4() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let mut ips: Vec<IpAddr> = (1..=8)
        .map(|index| format!("2606:4700::4{index}").parse().unwrap())
        .collect();
    let v4: IpAddr = "20.205.243.166".parse().unwrap();
    ips.push(v4);
    *harness.remote.catalog.lock() = true;
    *harness.remote.ips.lock() = Some(ips);
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut planned = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        planned.push(plan.ip);
    }
    assert!(!planned.is_empty(), "the v4 entry must reach the race");
    let first_v6 = planned
        .iter()
        .position(|ip| ip.is_ipv6())
        .unwrap_or(planned.len());
    assert!(
        first_v6 < planned.len(),
        "the v6 entries must stay as the last resort, got {planned:?}"
    );
    assert!(
        first_v6 > 0 && planned[..first_v6].contains(&v4),
        "the v4 entry must lead every v6, got {planned:?}"
    );
}

/// The dead verdict can flip while a cursor is already walking its list; the
/// remaining v6 entries must not each pay a timeout before the v4 fallback.
#[tokio::test]
async fn a_mid_cursor_v6_death_stops_dialling_v6() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let v6: Vec<IpAddr> = (1..=3)
        .map(|index| format!("2606:4700::3{index}").parse().unwrap())
        .collect();
    let v4: IpAddr = "20.205.243.166".parse().unwrap();
    let mut ips = v6.clone();
    ips.push(v4);
    harness
        .config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), ips);
            Ok(())
        })
        .unwrap();

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    for expected in &v6[..2] {
        let plan = cursor.next_plan().await.expect("a v6 plan");
        assert_eq!(plan.ip, *expected);
        cursor.note_failure(
            &plan,
            FailureReason::TcpTimeout,
            "timeout".into(),
            Some(1001),
        );
    }
    assert!(harness.engine.ipv6_dead());

    let plan = cursor.next_plan().await.expect("the v4 fallback");
    assert_eq!(plan.ip, v4, "a dead v6 stack must keep dialling v4");
}

/// The first wave is quality-ranked; a manual IP that ranks below the cap must
/// still get its extra wave before the catalog's remaining addresses.
#[tokio::test]
async fn a_manual_ip_still_gets_a_turn_after_a_full_first_wave() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let user: Vec<IpAddr> = (1..=8)
        .map(|last| format!("20.205.243.{last}").parse().unwrap())
        .collect();
    harness
        .config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), user.clone());
            Ok(())
        })
        .unwrap();
    for ip in &user {
        harness.engine.record_ip(
            "example.com",
            *ip,
            None,
            crate::decision::score::IpOutcome::AddressFailed,
        );
    }
    *harness.remote.catalog.lock() = true;
    let remote: Vec<IpAddr> = (1..=8)
        .map(|last| format!("140.82.116.{last}").parse().unwrap())
        .collect();
    *harness.remote.ips.lock() = Some(remote.clone());

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut planned = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        planned.push(plan.ip);
    }

    assert_eq!(planned.len(), 16, "8 first-wave + 8 manual: {planned:?}");
    assert!(
        planned[..8].iter().all(|ip| remote.contains(ip)),
        "the first wave must be the quality-ranked catalog: {planned:?}"
    );
    assert!(
        planned[8..].iter().all(|ip| user.contains(ip)),
        "manual addresses must fill the extra wave: {planned:?}"
    );
}

/// A rejection that lands after the list was built must drop the address before
/// the next plan instead of dialling it once more.
#[tokio::test]
async fn a_mid_race_ip_rejection_skips_the_next_plan() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let first: IpAddr = "20.205.243.166".parse().unwrap();
    let second: IpAddr = "140.82.116.3".parse().unwrap();
    harness
        .config
        .mutate(|config| {
            config
                .user_ips
                .insert("example.com".into(), vec![first, second]);
            Ok(())
        })
        .unwrap();

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    harness
        .engine
        .observations
        .note_ip_rejection("example.com", first);
    let plan = cursor.next_plan().await.expect("the surviving v4");
    assert_eq!(plan.ip, second);
}

/// The DoH count must include a v4 that replaced the v6 address removed by the
/// dead-stack filter, not just grow the length.
#[tokio::test]
async fn doh_added_counts_the_v4_that_replaced_the_removed_v6() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2606:4700::1".parse().unwrap();
    let v4: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6]);
    harness.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![v4],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));
    harness.prober.dead_tcp.lock().insert(v6);
    harness.engine.note_v6_timeout();
    harness.engine.note_v6_timeout();
    assert!(harness.engine.ipv6_dead());

    let outcome = harness.engine.decide_https("example.com").await;
    assert!(outcome.plan.is_none());
    assert!(
        outcome
            .diagnostics
            .suggestions
            .iter()
            .any(|suggestion| suggestion.contains("DoH found 1 new candidate")),
        "suggestions: {:?}",
        outcome.diagnostics.suggestions
    );
}

/// A cached route of unknown provenance is not in the user/catalog lists, so
/// the first wave can push it below the cap; it must still get its extra wave.
#[tokio::test]
async fn a_cached_route_still_gets_a_turn_after_a_full_first_wave() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    let cached: IpAddr = "1.1.1.1".parse().unwrap();
    harness.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: cached,
        source: IpSource::Cache,
        saved_at: now(),
        catalog_version: 1,
        mode: Some(TlsMode::Direct),
    });
    harness.engine.record_ip(
        "example.com",
        cached,
        None,
        crate::decision::score::IpOutcome::AddressFailed,
    );
    *harness.remote.catalog.lock() = true;
    let remote: Vec<IpAddr> = (1..=8)
        .map(|last| format!("140.82.116.{last}").parse().unwrap())
        .collect();
    *harness.remote.ips.lock() = Some(remote);

    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut planned = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        planned.push(plan.ip);
    }

    assert_eq!(planned.len(), 9, "8 first-wave + cache: {planned:?}");
    assert_eq!(planned[8], cached, "the cached route must get its turn");
}
