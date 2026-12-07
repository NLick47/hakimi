//! User-maintained IP and last-good candidate tests.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cache::LastGoodEntry;
use crate::config::RoutePolicy;
use crate::resolver::DohResolution;
use crate::strategy::{CacheStatus, DohSource, IpSource, TlsMode};
use crate::util::now;

use crate::decision::score::IpOutcome;
use crate::decision::tests::common::*;
use crate::decision::*;

/// The default candidate order: the remembered `last_good` address leads, the
/// catalog follows. Neither address has a score on a fresh start, so the
/// insertion order is what the operator observes in the failure trace.
#[tokio::test]
async fn default_order_tries_the_last_good_cache_before_the_catalog() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let cache_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let remote_ip: IpAddr = "8.8.8.8".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![remote_ip]);
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: cache_ip,
        source: IpSource::Cache,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("the cache plan");
    assert_eq!(
        (first.ip, first.source),
        (cache_ip, IpSource::Cache),
        "the last-good cache must be tried before the catalog"
    );
    let second = cursor.next_plan().await.expect("the catalog plan");
    assert_eq!(
        (second.ip, second.source),
        (remote_ip, IpSource::Remote),
        "the catalog address follows the cached one"
    );
    assert!(
        cursor.next_plan().await.is_none(),
        "only the cache and the catalog address exist before the DoH expansion"
    );
}
/// An unowned remembered route is dropped once the catalog loads without it.
#[tokio::test]
async fn a_last_good_with_no_user_or_remote_source_is_not_a_candidate() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = None;
    let stale_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let doh_ip: IpAddr = "140.82.113.21".parse().unwrap();
    for source in [IpSource::Cache, IpSource::Doh, IpSource::DohCache] {
        h.cache.put_last_good(LastGoodEntry {
            domain: "example.com".into(),
            ip: stale_ip,
            source,
            saved_at: now(),
            catalog_version: 0,
            mode: None,
        });
        h.resolver.answers.lock().push_back(Ok(DohResolution {
            ips: vec![doh_ip],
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
        let first = cursor
            .next_plan()
            .await
            .expect("the resolver must still offer an address");
        assert_eq!(
            (first.ip, first.source),
            (doh_ip, IpSource::Doh),
            "a remembered {source} route with no user/catalog entry must be dropped"
        );
        assert!(
            cursor.next_plan().await.is_none(),
            "the stale remembered address must not reappear as a candidate"
        );
    }
}

/// Before the catalog loads, a DoH-only domain keeps its remembered route.
#[tokio::test]
async fn a_last_good_survives_when_the_catalog_never_loaded() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = false;
    *h.remote.ips.lock() = None;
    let cache_ip: IpAddr = "1.1.1.1".parse().unwrap();
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: cache_ip,
        source: IpSource::Cache,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor
        .next_plan()
        .await
        .expect("the remembered route must still be planned");
    assert_eq!(
        (first.ip, first.source),
        (cache_ip, IpSource::Cache),
        "a DoH-only domain keeps its remembered route before the catalog loads"
    );
}

/// A remembered route older than `last_good_days` is a hint that expired: it
/// must not become a candidate, while the catalog still does.
#[tokio::test]
async fn an_expired_last_good_is_not_a_candidate() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let stale_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let remote_ip: IpAddr = "8.8.8.8".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![remote_ip]);
    // Saved eight days ago; the default `last_good_days` is seven.
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: stale_ip,
        source: IpSource::Remote,
        saved_at: now() - chrono::Duration::days(8),
        catalog_version: 0,
        mode: None,
    });
    assert!(
        h.cache.route_hints("example.com", 7).1.is_none(),
        "the routes file itself must report the entry as expired"
    );

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor
        .next_plan()
        .await
        .expect("the catalog address must still be planned");
    assert_eq!(
        (first.ip, first.source),
        (remote_ip, IpSource::Remote),
        "an expired last-good address must not be dialled"
    );
    assert!(
        cursor.next_plan().await.is_none(),
        "the expired cache entry must not reappear as a candidate"
    );
}
/// A remembered `last_good` address with `source: Remote` is only meaningful
/// while the IP catalog still offers it. Once the catalog stops serving the
/// domain (a rule retired, an origin moved to a new edge), the stale address
/// must be dropped instead of dialled: it is exactly the poisoned entry that
/// turns a healthy endpoint into a repeat 500.
#[tokio::test]
async fn a_remote_last_good_the_catalog_no_longer_serves_is_not_a_candidate() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let stale_ip: IpAddr = "185.199.110.133".parse().unwrap();
    let doh_ip: IpAddr = "140.82.113.21".parse().unwrap();
    // The catalog is loaded but no longer answers for this domain.
    *h.remote.ips.lock() = None;
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: stale_ip,
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });
    h.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![doh_ip],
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
    let first = cursor
        .next_plan()
        .await
        .expect("the resolver must still offer an address");
    assert_eq!(
        (first.ip, first.source),
        (doh_ip, IpSource::Doh),
        "a remembered route the catalog no longer serves must be dropped in favour of the resolver"
    );
    assert!(
        cursor.next_plan().await.is_none(),
        "the stale remembered address must not reappear as a candidate"
    );
}
/// The same verdict applies to a plan remembered after a successful connect:
/// `cached_plan` must refuse to reuse it once the catalog stops serving the
/// domain, so the next request re-routes through the resolver.
#[test]
fn a_cached_plan_the_catalog_no_longer_serves_is_forgotten() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = Some(vec!["1.1.1.1".parse().unwrap()]);
    h.engine
        .remember_plan_arc(Arc::new(test_plan(TlsMode::Direct, None)));
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_some(),
        "the plan must be served while the catalog still offers the address"
    );

    // The catalog reloads and the rule that served this domain is gone.
    *h.remote.ips.lock() = None;
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "a plan the catalog no longer serves must be forgotten, not reused"
    );
    assert_eq!(
        h.engine.plan_cache_len(),
        0,
        "the forgotten plan must be removed from the cache"
    );
}
/// With no user or catalog address, an unowned cached plan is forgotten too.
#[test]
fn an_unowned_cached_plan_is_forgotten_once_the_catalog_loads_without_it() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    *h.remote.ips.lock() = None;
    for source in [IpSource::Cache, IpSource::Doh, IpSource::DohCache] {
        let mut plan = test_plan(TlsMode::Direct, None);
        plan.source = source;
        h.engine.remember_plan_arc(Arc::new(plan));
        assert!(
            h.engine.cached_plan("example.com", 443, true).is_none(),
            "a {source} plan with no user/catalog entry must be forgotten"
        );
        assert_eq!(
            h.engine.plan_cache_len(),
            0,
            "the unowned plan must be removed from the cache"
        );
    }
}

/// Before the catalog loads, an unowned cached plan is still served.
#[test]
fn an_unowned_cached_plan_survives_before_the_catalog_loads() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = false;
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.source = IpSource::Cache;
    h.engine.remember_plan_arc(Arc::new(plan));
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_some(),
        "a DoH-only plan must survive before the catalog loads"
    );
}

/// `ip_rejected` is the same verdict for every source: a black-listed address
/// is out whether the cache, the catalog or DoH offered it.
#[tokio::test]
async fn rejected_addresses_are_filtered_from_every_candidate_source() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let rejected_cache: IpAddr = "1.1.1.1".parse().unwrap();
    let rejected_remote: IpAddr = "8.8.8.8".parse().unwrap();
    let live_remote: IpAddr = "9.9.9.9".parse().unwrap();
    let rejected_doh: IpAddr = "7.7.7.7".parse().unwrap();
    let live_doh: IpAddr = "6.6.6.6".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![rejected_remote, live_remote]);
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: rejected_cache,
        source: IpSource::Cache,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });
    h.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![rejected_doh, live_doh],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: false,
        ttl: 60,
        fallback_used: false,
    }));
    for ip in [rejected_cache, rejected_remote, rejected_doh] {
        h.engine.observations
        .ip_rejections
            .write()
            .entry("example.com".into())
            .or_default()
            .insert(ip, Instant::now());
    }

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut seen: Vec<(IpAddr, IpSource)> = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        seen.push((plan.ip, plan.source));
    }
    assert_eq!(
        seen,
        vec![(live_remote, IpSource::Remote), (live_doh, IpSource::Doh)],
        "a rejected address must be filtered from the cache, the catalog and DoH alike"
    );
}
/// A stale (past-TTL but still usable) DoH answer is a last resort, and the
/// diagnostics have to say so: `ip_source` is `doh-cache`, not `doh`.
#[tokio::test]
async fn a_stale_doh_answer_is_labelled_doh_cache() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let dead: IpAddr = "1.1.1.1".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![dead]);
    let stale_ip: IpAddr = "9.9.9.9".parse().unwrap();
    h.prober.working.lock().insert(stale_ip);
    h.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![stale_ip],
        source: DohSource::Primary,
        endpoint: "primary".into(),
        stale: true,
        ttl: 0,
        fallback_used: false,
    }));

    let outcome = h.engine.decide_https("example.com").await;
    let plan = outcome
        .plan
        .expect("the stale DoH address must still be usable");
    assert_eq!(plan.ip, stale_ip);
    assert_eq!(
        plan.source,
        IpSource::DohCache,
        "a stale answer must be labelled doh-cache"
    );
    assert_eq!(outcome.diagnostics.ip_source, Some(IpSource::DohCache));
    assert_eq!(outcome.diagnostics.cache, CacheStatus::Stale);
    assert_eq!(outcome.diagnostics.doh_source, Some(DohSource::Primary));
}
/// After a catalog update the new remote addresses lead even when the cached
/// route has the better measured score: the score of a remote candidate is
/// forced to zero for that one connection, otherwise the proven (but possibly
/// outdated) cache entry would sort ahead of the address the update wants
/// tried first.
#[tokio::test]
async fn skip_once_forces_the_catalog_ahead_of_a_proven_cache_route() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let cache_ip: IpAddr = "1.1.1.1".parse().unwrap();
    let remote_ip: IpAddr = "8.8.8.8".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![remote_ip]);
    // The cached route is proven fast on this network; the new catalog
    // address has never been measured.
    h.engine
        .record_ip("example.com", cache_ip, Some(50), IpOutcome::Connected);
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: cache_ip,
        source: IpSource::Remote,
        saved_at: now(),
        catalog_version: 1,
        mode: None,
    });
    h.cache.mark_skip_once(["example.com"]);
    h.prober.working.lock().insert(cache_ip);
    h.prober.working.lock().insert(remote_ip);

    let outcome = h.engine.decide_https("example.com").await;
    assert_eq!(
        outcome.plan.expect("one of the two addresses must win").ip,
        remote_ip,
        "the catalog address must lead while the skip-once hint is set, \
         even though the cached route has the better score"
    );
}
// ---- user-maintained IP table (manual IP) ----
/// The user table's addresses count towards the early-DoH budget: one user
/// address alone is a thin list, exactly like a thin catalog.
#[tokio::test]
async fn a_thin_user_list_starts_the_early_doh_lookup() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    h.config
        .mutate(|config| {
            config
                .user_ips
                .insert("example.com".into(), vec!["140.82.121.3".parse().unwrap()]);
            Ok(())
        })
        .unwrap();

    h.engine
        .prefetch_cold_route("example.com", 443, &RoutePolicy::direct(), false);
    for _ in 0..50 {
        if h.resolver.doh_calls.load(Ordering::SeqCst) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        h.resolver.doh_calls.load(Ordering::SeqCst),
        1,
        "a single user address is a thin list; the lookup must start early"
    );
}
/// User and catalog addresses together straddle the early-DoH threshold.
#[tokio::test]
async fn user_and_catalog_addresses_sum_into_the_prefetch_budget() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let remote: Vec<IpAddr> = (1..=2)
        .map(|last| format!("203.0.113.{last}").parse().unwrap())
        .collect();
    *h.remote.ips.lock() = Some(remote);
    h.config
        .mutate(|config| {
            config
                .user_ips
                .insert("example.com".into(), vec!["140.82.121.3".parse().unwrap()]);
            Ok(())
        })
        .unwrap();
    assert_eq!(crate::decision::types::EARLY_DOH_AFTER, 3);

    h.engine
        .prefetch_cold_route("example.com", 443, &RoutePolicy::direct(), false);
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        h.resolver.doh_calls.load(Ordering::SeqCst),
        0,
        "a list that reaches the threshold must not prewarm DoH"
    );
}
/// The merge contract: the user's entry leads and the catalog keeps racing
/// behind it. An entry never suppresses the catalog.
#[tokio::test]
async fn user_candidates_lead_and_the_catalog_still_races_behind() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let user_ip: IpAddr = "140.82.121.3".parse().unwrap();
    let remote_a: IpAddr = "8.8.8.8".parse().unwrap();
    let remote_b: IpAddr = "8.8.4.4".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![remote_a, remote_b]);
    h.config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), vec![user_ip]);
            Ok(())
        })
        .unwrap();

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("the user plan");
    assert_eq!(
        (first.ip, first.source),
        (user_ip, IpSource::User),
        "the user's own address must be the first candidate"
    );
    let second = cursor.next_plan().await.expect("the catalog plan");
    assert_eq!(
        (second.ip, second.source),
        (remote_a, IpSource::Remote),
        "the catalog's addresses must still be candidates behind the user's"
    );
    let third = cursor.next_plan().await.expect("the second catalog plan");
    assert_eq!((third.ip, third.source), (remote_b, IpSource::Remote));
}
/// A wildcard user entry covers subdomains through the same cursor path.
#[tokio::test]
async fn a_user_wildcard_entry_covers_subdomains() {
    let h = harness(&["sub.example.com", "*.example.com"], RoutePolicy::direct());
    let user_ip: IpAddr = "140.82.121.3".parse().unwrap();
    h.config
        .mutate(|config| {
            config
                .user_ips
                .insert("*.example.com".into(), vec![user_ip]);
            Ok(())
        })
        .unwrap();

    let mut cursor = match h.engine.route("other.example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let first = cursor.next_plan().await.expect("the user plan");
    assert_eq!(
        (first.ip, first.source),
        (user_ip, IpSource::User),
        "the wildcard entry must serve the subdomain"
    );
    assert!(
        cursor.next_plan().await.is_none(),
        "no catalog or cache entry exists for this subdomain"
    );
}
/// A dead user address loses the race instead of sinking the connection.
#[tokio::test]
async fn a_dead_user_address_falls_through_to_the_remaining_candidates() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let user_ip: IpAddr = "140.82.121.3".parse().unwrap();
    let remote_ip: IpAddr = "8.8.8.8".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![remote_ip]);
    h.prober.dead_tcp.lock().insert(user_ip);
    h.prober.working.lock().insert(remote_ip);
    h.config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), vec![user_ip]);
            Ok(())
        })
        .unwrap();

    let outcome = h.engine.decide_https("example.com").await;
    let plan = outcome.plan.expect("the catalog address must win the race");
    assert_eq!(
        plan.ip, remote_ip,
        "a dead user address must not sink the connection"
    );
    assert_eq!(
        h.prober.calls.lock()[0].0,
        user_ip,
        "the user address is dialled first, then falls through"
    );
}
/// A last_good entry with source User must be dropped once the entry is gone.
#[tokio::test]
async fn a_user_last_good_the_table_no_longer_serves_is_not_a_candidate() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.ips.lock() = None;
    let stale_ip: IpAddr = "198.51.100.10".parse().unwrap();
    let doh_ip: IpAddr = "140.82.113.21".parse().unwrap();
    h.cache.put_last_good(LastGoodEntry {
        domain: "example.com".into(),
        ip: stale_ip,
        source: IpSource::User,
        saved_at: now(),
        catalog_version: 0,
        mode: None,
    });
    h.resolver.answers.lock().push_back(Ok(DohResolution {
        ips: vec![doh_ip],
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
    let first = cursor
        .next_plan()
        .await
        .expect("the resolver must still offer an address");
    assert_eq!(
        (first.ip, first.source),
        (doh_ip, IpSource::Doh),
        "a remembered route the user table no longer serves must be dropped"
    );
    assert!(
        cursor.next_plan().await.is_none(),
        "the stale remembered address must not reappear as a candidate"
    );
}
/// A cached User plan must be forgotten once the entry leaves.
#[test]
fn a_cached_user_plan_is_forgotten_when_the_entry_leaves() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.ips.lock() = None;
    let user_ip: IpAddr = "140.82.121.3".parse().unwrap();
    h.config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), vec![user_ip]);
            Ok(())
        })
        .unwrap();
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = user_ip;
    plan.source = IpSource::User;
    h.engine.remember_plan_arc(Arc::new(plan));
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_some(),
        "the plan must be served while the user table still offers the address"
    );

    h.config
        .mutate(|config| {
            config.user_ips.clear();
            Ok(())
        })
        .unwrap();
    assert!(
        h.engine.cached_plan("example.com", 443, true).is_none(),
        "a plan the user table no longer serves must be forgotten, not reused"
    );
    assert_eq!(
        h.engine.plan_cache_len(),
        0,
        "the forgotten plan must be removed from the cache"
    );
}
/// The catalog-update nudge never pushes the catalog ahead of user candidates.
#[tokio::test]
async fn skip_once_does_not_push_the_catalog_ahead_of_user_candidates() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let user_ip: IpAddr = "140.82.121.3".parse().unwrap();
    let remote_ip: IpAddr = "8.8.8.8".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![remote_ip]);
    h.config
        .mutate(|config| {
            config.user_ips.insert("example.com".into(), vec![user_ip]);
            Ok(())
        })
        .unwrap();
    h.cache.mark_skip_once(["example.com"]);
    h.prober.working.lock().insert(user_ip);
    h.prober.working.lock().insert(remote_ip);

    let outcome = h.engine.decide_https("example.com").await;
    assert_eq!(
        outcome.plan.expect("one of the two addresses must win").ip,
        user_ip,
        "the user's address must lead even while the skip-once hint is set"
    );
}
/// The rejection filter is source-blind: a black-listed address is out even
/// when the user typed it themselves.
#[tokio::test]
async fn rejected_user_addresses_are_filtered_like_every_other_source() {
    let h = harness(&["example.com"], RoutePolicy::direct());
    *h.remote.catalog.lock() = true;
    let rejected_user: IpAddr = "140.82.121.5".parse().unwrap();
    let live_remote: IpAddr = "8.8.8.8".parse().unwrap();
    *h.remote.ips.lock() = Some(vec![live_remote]);
    h.config
        .mutate(|config| {
            config
                .user_ips
                .insert("example.com".into(), vec![rejected_user]);
            Ok(())
        })
        .unwrap();
    h.engine.observations
        .ip_rejections
        .write()
        .entry("example.com".into())
        .or_default()
        .insert(rejected_user, Instant::now());

    let mut cursor = match h.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group route"),
    };
    let mut seen: Vec<(IpAddr, IpSource)> = Vec::new();
    while let Some(plan) = cursor.next_plan().await {
        seen.push((plan.ip, plan.source));
    }
    assert_eq!(
        seen,
        vec![(live_remote, IpSource::Remote)],
        "a rejected user address must be filtered exactly like the other sources"
    );
}
