//! Behavior freeze table.
//!
//! These rows are the contract a structural refactor must not change: for one
//! plan shape and one outcome, exactly which tables may be written. Every row
//! that a refactor needs to edit is a behavior change and must say so.
//!
//! `reason_for` takes names that `ConnectError::from_certificate` already
//! un-wrapped from rustls's `DnsName("…")` / `IpAddress(…)` debug form; passing
//! the wrapped strings here would freeze a state production never reaches.

use std::net::IpAddr;
use std::sync::Arc;

use crate::config::{EchSource, RoutePolicy, VerifyMode};
use crate::ip_tester::ConnectError;
use crate::strategy::{FailureReason, TlsMode};
use crate::util::network_id;

use crate::decision::score::IpOutcome;
use crate::decision::tests::common::*;
use crate::decision::*;

const NOTHING: Footprint = Footprint {
    name_retired: false,
    profile_retired_own: false,
    profile_retired_shared: false,
    address_failure: false,
};

/// What one failed attempt left behind.
#[derive(Debug, PartialEq, Eq)]
struct Footprint {
    name_retired: bool,
    profile_retired_own: bool,
    profile_retired_shared: bool,
    address_failure: bool,
}

fn failure_footprint(
    mode: TlsMode,
    verify: VerifyMode,
    ech_source: Option<EchSource>,
    reason: FailureReason,
) -> Footprint {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut plan = test_plan(mode, Some("www.bing.com"));
    plan.verify = verify;
    plan.ech_source = ech_source;
    cursor.note_failure(&plan, reason, "detail".into(), None);

    Footprint {
        name_retired: harness.engine.sni_rejected("example.com", Some("www.bing.com")),
        profile_retired_own: harness
            .engine
            .ech_profile_disabled("example.com", EchSource::Own),
        profile_retired_shared: harness
            .engine
            .ech_profile_disabled("example.com", EchSource::Shared),
        address_failure: harness.engine.ip_failures("example.com", ip) > 0,
    }
}

/// One failure blames exactly one layer. `NONE` rows prove the "transient"
/// failures touch nothing at all.
#[test]
fn a_failed_attempt_only_touches_its_own_layer() {
    use EchSource::{Own, Shared};
    use FailureReason::*;
    use TlsMode::{Direct, Ech, FakeSni};
    use VerifyMode::{Off, Real, Sni};

    let rows: &[(TlsMode, VerifyMode, Option<EchSource>, FailureReason, Footprint)] = &[
        // Transport: nobody is retired, the address is demoted.
        (
            Direct,
            Real,
            None,
            TcpTimeout,
            Footprint {
                address_failure: true,
                ..NOTHING
            },
        ),
        (
            FakeSni,
            Real,
            None,
            TcpRefused,
            Footprint {
                address_failure: true,
                ..NOTHING
            },
        ),
        (Direct, Real, None, TlsReset, NOTHING),
        (Direct, Real, None, TlsTimeout, NOTHING),
        (Direct, Real, None, TlsError, NOTHING),
        // The whole race hit its budget; neither the address nor a name is
        // condemned, so this one must also write nothing.
        (Direct, Real, None, RaceDeadline, NOTHING),
        // Name: only the origin's own certificate retires the name.
        (
            FakeSni,
            Real,
            None,
            CertInvalid,
            Footprint {
                name_retired: true,
                ..NOTHING
            },
        ),
        (FakeSni, Real, None, CertIntercepted, NOTHING),
        (
            FakeSni,
            Sni,
            None,
            CertInvalid,
            Footprint {
                name_retired: true,
                ..NOTHING
            },
        ),
        // `off` skips the name check, so it cannot produce a certificate error:
        // its failures are transport-level and retire nothing.
        (FakeSni, Off, None, TlsError, NOTHING),
        // Profile: only the dialled record is retired.
        (
            Ech,
            Real,
            Some(Shared),
            EchProfileMismatch,
            Footprint {
                profile_retired_shared: true,
                ..NOTHING
            },
        ),
        (
            Ech,
            Real,
            Some(Own),
            EchProfileMismatch,
            Footprint {
                profile_retired_own: true,
                ..NOTHING
            },
        ),
        (
            Ech,
            Real,
            Some(Shared),
            FailureReason::EchConfigRejected,
            Footprint {
                profile_retired_shared: true,
                ..NOTHING
            },
        ),
        (Ech, Real, Some(Shared), CertInvalid, NOTHING),
        (Ech, Real, Some(Shared), EchUnavailable, NOTHING),
        (Ech, Real, None, EchProfileMismatch, NOTHING),
        // An unattributable certificate has no name to blame in either mode.
        (FakeSni, Real, None, CertUnverifiable, NOTHING),
        (Ech, Real, Some(Shared), CertUnverifiable, NOTHING),
    ];

    for (mode, verify, source, reason, expected) in rows {
        assert_eq!(
            &failure_footprint(*mode, *verify, *source, *reason),
            expected,
            "{mode}/{verify:?}/{source:?}/{reason} wrote the wrong tables"
        );
    }
}

/// What one successful attempt left behind.
#[derive(Debug, PartialEq, Eq)]
struct Success {
    last_good_mode: Option<TlsMode>,
    plan_cached: bool,
    name_cached: bool,
    /// Name-level failures remaining for the address, after one was seeded.
    name_failures: u32,
}

fn success_footprint(mode: TlsMode, verify: VerifyMode, verified_tls: bool) -> Success {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ip: IpAddr = "1.1.1.1".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ip]);
    harness
        .engine
        .record_ip("example.com", ip, None, IpOutcome::NameFailed);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut plan = test_plan(mode, Some("www.bing.com"));
    plan.verify = verify;
    if verified_tls {
        cursor.note_success(Arc::new(plan), 5);
    } else {
        cursor.note_tunnel_success(Arc::new(plan), 5);
    }

    Success {
        last_good_mode: harness
            .cache
            .last_good("example.com", 7)
            .and_then(|entry| entry.mode),
        plan_cached: harness.engine.plan_cache_len() == 1,
        name_cached: harness
            .cache
            .sni("test", "example.com", &network_id())
            .is_some(),
        name_failures: harness.engine.ip_failures("example.com", ip),
    }
}

/// `ip + mode` is one observation: an unproven success may move nothing but the
/// address, and a TCP-only success proves even less.
#[test]
fn a_success_only_writes_what_it_proved() {
    use TlsMode::{Direct, Ech, FakeSni};
    use VerifyMode::{Off, Real, Sni};

    let rows: &[(TlsMode, VerifyMode, bool, Success)] = &[
        (
            Direct,
            Real,
            true,
            Success {
                last_good_mode: Some(Direct),
                plan_cached: true,
                name_cached: false,
                name_failures: 0,
            },
        ),
        (
            Ech,
            Real,
            true,
            Success {
                last_good_mode: Some(Ech),
                plan_cached: true,
                name_cached: false,
                name_failures: 0,
            },
        ),
        (
            FakeSni,
            Real,
            true,
            Success {
                last_good_mode: Some(FakeSni),
                plan_cached: true,
                name_cached: true,
                name_failures: 0,
            },
        ),
        // `sni` proves the chain accepted the fake name: a route, but not a name
        // worth leading with under `real`.
        (
            FakeSni,
            Sni,
            true,
            Success {
                last_good_mode: Some(FakeSni),
                plan_cached: true,
                name_cached: false,
                name_failures: 0,
            },
        ),
        // `off` proves nothing about the peer, so it may not name a route.
        (
            FakeSni,
            Off,
            true,
            Success {
                last_good_mode: None,
                plan_cached: true,
                name_cached: false,
                name_failures: 0,
            },
        ),
        // Raw CONNECT tunnel: only TCP answered, so the name-level failure stays
        // and no route is named. The plan cache still remembers the address that
        // answered, which is what the tunnel path reuses.
        (
            Direct,
            Real,
            false,
            Success {
                last_good_mode: None,
                plan_cached: true,
                name_cached: false,
                name_failures: 1,
            },
        ),
    ];

    for (mode, verify, verified_tls, expected) in rows {
        assert_eq!(
            &success_footprint(*mode, *verify, *verified_tls),
            expected,
            "{mode}/{verify:?}/tls={verified_tls} wrote the wrong tables"
        );
    }
}

/// A diagnostic is an observation, not routing: nothing may be named, ranked or
/// cached, in either direction.
#[tokio::test]
async fn a_diagnostic_writes_nothing() {
    use FailureReason::TcpTimeout;

    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let ok: IpAddr = "203.0.113.21".parse().unwrap();
    let dead: IpAddr = "203.0.113.22".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![ok, dead]);
    harness.prober.working.lock().insert(ok);
    harness.prober.dead_tcp.lock().insert(dead);

    let outcome = harness.engine.decide_https_for_ip("example.com", ok).await;
    assert!(outcome.plan.is_some());
    let failed = harness.engine.decide_https_for_ip("example.com", dead).await;
    assert_eq!(failed.diagnostics.error, Some(TcpTimeout));

    assert!(harness.cache.last_good("example.com", 7).is_none());
    assert_eq!(harness.engine.plan_cache_len(), 0);
    assert_eq!(harness.engine.ip_failures("example.com", ok), 0);
    assert_eq!(harness.engine.ip_failures("example.com", dead), 0);
    assert!(harness
        .cache
        .sni("test", "example.com", &network_id())
        .is_none());
}

/// Two v6 timeouts retire the family; a success revives it. Frozen here because
/// the counter is global, not per domain.
#[test]
fn the_v6_verdict_needs_two_timeouts() {
    let harness = harness(&["example.com"], RoutePolicy::direct());
    *harness.remote.catalog.lock() = true;
    let v6: IpAddr = "2607:f8b0:4005:16::a".parse().unwrap();
    *harness.remote.ips.lock() = Some(vec![v6]);
    let mut cursor = match harness.engine.route("example.com", 443, true) {
        Route::Group(cursor) => cursor,
        _ => panic!("expected a group cursor"),
    };
    let mut plan = test_plan(TlsMode::Direct, None);
    plan.ip = v6;
    cursor.note_failure(&plan, FailureReason::TcpTimeout, "timeout".into(), None);
    assert!(!harness.engine.ipv6_dead());
    cursor.note_failure(&plan, FailureReason::TcpTimeout, "timeout".into(), None);
    assert!(harness.engine.ipv6_dead());

    harness.engine.note_tunnel_success(&Arc::new(plan), 5);
    assert!(!harness.engine.ipv6_dead());
}

/// The certificate attribution table (§二). Names here are already normalized:
/// `reason_for` never sees the rustls debug wrapper.
#[test]
fn the_certificate_verdict_table_is_frozen() {
    fn verdict(
        domain: &str,
        mode: TlsMode,
        presented: &[&str],
        expected: Option<&str>,
    ) -> FailureReason {
        ConnectError::CertInvalid {
            detail: "not valid for name".into(),
            presented: presented.iter().map(|name| name.to_string()).collect(),
            expected: expected.map(str::to_string),
        }
        .reason_for(domain, mode)
    }

    use FailureReason::{CertIntercepted, CertInvalid, CertUnverifiable, EchProfileMismatch};
    use TlsMode::{Direct as D, Ech as E, FakeSni as S};

    let rows: &[(&str, TlsMode, &[&str], Option<&str>, FailureReason)] = &[
        // Related to the target: the origin answered, the name/cert is wrong.
        ("zh.wikipedia.org", S, &["*.wikipedia.org"], None, CertInvalid),
        ("zh.wikipedia.org", E, &["*.wikipedia.org"], None, CertInvalid),
        ("zh.wikipedia.org", D, &["wikipedia.org"], None, CertInvalid),
        (
            "zh.wikipedia.org",
            E,
            &["*.wikipedia.org"],
            Some("cloudflare-ech.com"),
            EchProfileMismatch,
        ),
        // ECH accepted, the origin's cert simply misses the requested name.
        (
            "www.example.com",
            E,
            &["example.com"],
            Some("www.example.com"),
            CertInvalid,
        ),
        // Unrelated: a third party answered. Nothing is retired.
        ("zh.wikipedia.org", S, &["*.wiikipedia.com"], None, CertIntercepted),
        ("zh.wikipedia.org", E, &["*.en-wp.com"], Some("cloudflare-ech.com"), CertIntercepted),
        ("www.bing.com", D, &["*.pixiv.net"], None, CertIntercepted),
        ("zh.wikipedia.org", S, &["DirectoryName"], None, CertIntercepted),
        // Address targets are only covered by the same literal.
        ("192.0.2.1", D, &["192.0.2.1"], None, CertInvalid),
        ("192.0.2.1", D, &["198.51.100.1"], None, CertIntercepted),
        ("1.2.3.4", D, &["2.3.4"], None, CertIntercepted),
        ("1.2.3.4", D, &["evil.1.2.3.4"], None, CertIntercepted),
        // No name to compare, so no evidence: neither the peer nor the profile
        // may be blamed, and `cert_unverifiable` retires nothing.
        ("zh.wikipedia.org", E, &[], Some("cloudflare-ech.com"), CertUnverifiable),
        ("zh.wikipedia.org", S, &[], None, CertUnverifiable),
        ("zh.wikipedia.org", E, &[], None, CertUnverifiable),
    ];

    for (domain, mode, presented, expected, want) in rows {
        assert_eq!(
            &verdict(domain, *mode, presented, *expected),
            want,
            "{domain}/{mode}/{presented:?}/expected={expected:?}"
        );
    }
}
