//! Pick the upstream IP through hakimi-core's decision engine (Direct plans only).

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hakimi_core::decision::{ConnectPlan, DecisionEngine, DecisionOutcome, Route, RouteCursor};
use hakimi_core::strategy::{FailureReason, TlsMode};

const DOH_LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_DOH_CANDIDATES: usize = 2;

pub struct Target {
    pub cursor: RouteCursor,
    pub plan: Arc<ConnectPlan>,
    pub connect_to: SocketAddr,
}

pub enum Selection {
    Plan(Box<Target>),
    Direct,
    DohFallback,
}

/// `Plan` for a matched Direct route; `DohFallback` for a domain no group covers.
pub async fn select_target(engine: &Arc<DecisionEngine>, sni: &str, port: u16) -> Selection {
    let route = engine.route(sni, port, true);
    let mut cursor = match route {
        Route::Group(cursor) => *cursor,
        Route::Bypass(outcome) => {
            return if unmatched(&outcome) && should_doh(sni) {
                Selection::DohFallback
            } else {
                Selection::Direct
            };
        }
        Route::Blocked(_) => return Selection::Direct,
    };
    if cursor.restrict_to_direct().is_err() {
        return Selection::Direct;
    }
    prefetch_doh(engine, sni);
    let Some(plan) = cursor.next_plan().await else {
        return Selection::Direct;
    };
    if plan.mode != TlsMode::Direct {
        return Selection::Direct;
    }
    let connect_to = SocketAddr::new(plan.ip, plan.port);
    Selection::Plan(Box::new(Target {
        cursor,
        plan: Arc::new(plan),
        connect_to,
    }))
}

/// Warm the resolver's DoH cache while the first candidate is being dialled, so
/// the post-catalog fallback does not also pay the lookup RTT.
fn prefetch_doh(engine: &Arc<DecisionEngine>, sni: &str) {
    let resolver = engine.resolver.clone();
    let domain = sni.to_string();
    tokio::spawn(async move {
        let _ = resolver.doh_ips(&domain).await;
    });
}

/// DoH answers for an unmatched SNI, IPv4 first and capped; the caller appends
/// the original IP as the final fallback.
pub async fn doh_candidates(engine: &Arc<DecisionEngine>, sni: &str, port: u16) -> Vec<SocketAddr> {
    let lookup = tokio::time::timeout(DOH_LOOKUP_TIMEOUT, engine.resolver.doh_ips(sni)).await;
    match lookup {
        Ok(Ok(resolution)) => build_doh_candidates(resolution.ips, port),
        Ok(Err(error)) => {
            tracing::debug!(%sni, %error, "tun doh lookup failed");
            Vec::new()
        }
        Err(_) => {
            tracing::debug!(%sni, "tun doh lookup timed out");
            Vec::new()
        }
    }
}

pub(crate) fn build_doh_candidates(mut ips: Vec<IpAddr>, port: u16) -> Vec<SocketAddr> {
    ips.sort_by_key(|ip| ip.is_ipv6());
    let mut out = Vec::new();
    for ip in ips {
        if out.len() >= MAX_DOH_CANDIDATES {
            break;
        }
        if is_private_ip(ip) {
            continue;
        }
        let addr = SocketAddr::new(ip, port);
        if !out.contains(&addr) {
            out.push(addr);
        }
    }
    out
}

pub fn with_original(doh: Vec<SocketAddr>, original: SocketAddr) -> Vec<SocketAddr> {
    let mut out = Vec::new();
    for addr in doh {
        if addr != original && !out.contains(&addr) {
            out.push(addr);
        }
    }
    out.push(original);
    out
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            let head = v6.segments()[0];
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (head & 0xfe00) == 0xfc00
                || (head & 0xffc0) == 0xfe80
        }
    }
}

pub(crate) fn unmatched(outcome: &DecisionOutcome) -> bool {
    outcome.diagnostics.group.is_none()
}

pub fn should_doh(sni: &str) -> bool {
    let host = sni.trim_end_matches('.');
    if host.is_empty() || !host.contains('.') || host.parse::<IpAddr>().is_ok() {
        return false;
    }
    let lower = host.to_ascii_lowercase();
    const SKIP_SUFFIXES: [&str; 15] = [
        ".local",
        ".localhost",
        ".lan",
        ".home",
        ".internal",
        ".onion",
        ".google.com",
        ".google.com.hk",
        ".googleapis.com",
        ".googleusercontent.com",
        ".gstatic.com",
        ".gvt1.com",
        ".ggpht.com",
        ".googlevideo.com",
        ".youtube.com",
    ];
    !SKIP_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix))
}

pub fn note_failure(cursor: &mut RouteCursor, plan: &Arc<ConnectPlan>, reason: FailureReason) {
    cursor.forget_plan(plan);
    cursor.note_failure(plan, reason, "tun direct dial failed".into(), None);
}

/// TUN can only report address-level failures; everything else is a TCP timeout.
pub fn connect_reason(error: &std::io::Error) -> FailureReason {
    match error.kind() {
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => FailureReason::TcpTimeout,
        std::io::ErrorKind::ConnectionRefused => FailureReason::TcpRefused,
        std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::AddrNotAvailable => {
            FailureReason::TcpNoRoute
        }
        std::io::ErrorKind::HostUnreachable => FailureReason::TcpUnreachable,
        _ => FailureReason::TcpTimeout,
    }
}
