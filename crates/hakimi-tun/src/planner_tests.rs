use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use hakimi_core::decision::DecisionOutcome;
use hakimi_core::status::DomainDiagnostics;
use hakimi_core::strategy::FailureReason;

use super::planner::{
    build_doh_candidates, connect_reason, is_private_ip, should_doh, unmatched, with_original,
};

#[test]
fn a_connect_refusal_is_an_address_failure_not_a_tls_failure() {
    assert_eq!(
        connect_reason(&io::Error::from(io::ErrorKind::ConnectionRefused)),
        FailureReason::TcpRefused
    );
}

#[test]
fn a_connect_timeout_is_an_address_failure() {
    assert_eq!(
        connect_reason(&io::Error::from(io::ErrorKind::TimedOut)),
        FailureReason::TcpTimeout
    );
}

#[test]
fn a_public_domain_is_eligible_for_the_unmatched_doh_fallback() {
    assert!(should_doh("linux.do"));
    assert!(should_doh("example.com"));
    assert!(should_doh("sub.example.com."));
}

#[test]
fn google_owned_hosts_keep_the_system_gcc_path() {
    for name in [
        "play.googleapis.com",
        "content-autofill.googleapis.com",
        "android.clients.google.com",
        "dl.google.com",
        "r1---sn-4g5e6nz7.gvt1.com",
        "www.gstatic.com",
    ] {
        assert!(!should_doh(name), "{name} must keep the system DNS path");
    }
}

#[test]
fn local_and_single_label_names_skip_doh() {
    for name in [
        "localhost",
        "intranet",
        "router.lan",
        "nas.local",
        "foo.localhost",
        "app.internal",
        "hidden.onion",
        "192.168.1.1",
        "::1",
    ] {
        assert!(!should_doh(name), "{name} must not be sent to DoH");
    }
}

#[test]
fn doh_answers_stay_in_order_and_the_original_ip_is_the_last_fallback() {
    let original: SocketAddr = "9.9.9.9:443".parse().unwrap();
    let doh = vec![
        "1.1.1.1:443".parse().unwrap(),
        original,
        "2.2.2.2:443".parse().unwrap(),
        "1.1.1.1:443".parse().unwrap(),
    ];

    assert_eq!(
        with_original(doh, original),
        vec![
            "1.1.1.1:443".parse().unwrap(),
            "2.2.2.2:443".parse().unwrap(),
            original,
        ]
    );
}

#[test]
fn an_empty_doh_answer_still_keeps_the_original_ip() {
    let original: SocketAddr = "9.9.9.9:443".parse().unwrap();
    assert_eq!(with_original(Vec::new(), original), vec![original]);
}

#[test]
fn private_destinations_are_not_replaced_by_doh() {
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.10",
        "169.254.1.1",
        "::1",
        "fe80::1",
        "fd00::1",
    ] {
        assert!(
            is_private_ip(ip.parse().unwrap()),
            "{ip} must be kept private"
        );
    }
    for ip in ["1.1.1.1", "2606:4700:4700::1111"] {
        assert!(!is_private_ip(ip.parse().unwrap()), "{ip} is public");
    }
}

#[test]
fn only_a_domain_without_a_group_is_unmatched() {
    let no_group = DecisionOutcome {
        plan: None,
        diagnostics: Arc::new(DomainDiagnostics::checking(None, "linux.do", Vec::new(), 0)),
    };
    assert!(unmatched(&no_group));

    let disabled_group = DecisionOutcome {
        plan: None,
        diagnostics: Arc::new(DomainDiagnostics::checking(
            Some("probe".into()),
            "linux.do",
            Vec::new(),
            0,
        )),
    };
    assert!(!unmatched(&disabled_group));
}

#[test]
fn doh_answers_are_ipv4_first_capped_and_skip_private_addresses() {
    let ips = [
        "2606:4700:4700::1111",
        "10.0.0.1",
        "1.1.1.1",
        "2.2.2.2",
        "1.1.1.1",
        "3.3.3.3",
    ]
    .into_iter()
    .map(|ip| ip.parse().unwrap())
    .collect();

    assert_eq!(
        build_doh_candidates(ips, 443),
        vec![
            "1.1.1.1:443".parse().unwrap(),
            "2.2.2.2:443".parse().unwrap(),
        ]
    );
}
