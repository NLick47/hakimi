use std::fmt;

use serde::{Deserialize, Serialize};

/// A concrete TLS mode chosen for one connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TlsMode {
    Direct,
    Ech,
    #[serde(rename = "sni")]
    FakeSni,
}

impl TlsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Ech => "ech",
            Self::FakeSni => "sni",
        }
    }
}

impl fmt::Display for TlsMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Where a candidate IP came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpSource {
    Cache,
    User,
    Remote,
    Doh,
    DohCache,
}

impl IpSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cache => "cache",
            Self::User => "user",
            Self::Remote => "remote",
            Self::Doh => "doh",
            Self::DohCache => "doh-cache",
        }
    }
}

impl fmt::Display for IpSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which DoH endpoint (or cache) produced an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DohSource {
    Primary,
    Fallback,
    Custom,
    /// An endpoint handed out by the remote DoH catalog: never user-specified,
    /// so diagnostics can tell "who chose this" apart.
    Catalog,
    Cache,
}

impl DohSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Primary => "primary",
            Self::Fallback => "fallback",
            Self::Custom => "custom",
            Self::Catalog => "catalog",
            Self::Cache => "cache",
        }
    }
}

impl fmt::Display for DohSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CacheStatus {
    Fresh,
    Stale,
    None,
}

impl fmt::Display for CacheStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Fresh => "fresh",
            Self::Stale => "stale",
            Self::None => "none",
        })
    }
}

/// Stable failure vocabulary from section 10.2 of the design document, plus a few
/// internal categories that are useful in the error page.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    DohFailed,
    DohFallback,
    RemoteCatalogUnavailable,
    RemoteIpRejected,
    /// The TCP handshake itself did not complete.
    TcpTimeout,
    /// TCP came up but the TLS handshake did not finish in time.
    TlsTimeout,
    /// The whole connection race hit its deadline while dials were still in
    /// flight. The address is not condemned: the DoH expansion or the race
    /// budget, not the peer, may be the slow part.
    RaceDeadline,
    /// The address could not be reached at the IP layer (the peer or a hop did not answer).
    TcpUnreachable,
    /// The local machine has no route or address for this family. This is a
    /// verdict about the local path, unlike a specific host being unreachable.
    TcpNoRoute,
    TlsReset,
    /// The origin's own certificate does not cover the requested name.
    CertInvalid,
    /// The certificate could not be attributed: expired, unknown issuer, or no
    /// subject name to compare. No evidence, so nothing may be retired.
    CertUnverifiable,
    /// A certificate naming unrelated hosts answered instead of the origin.
    CertIntercepted,
    /// The ECH profile's `public_name` is not covered by the certificate.
    EchProfileMismatch,
    /// The server rejected the ECH offer itself and handed back newer configs:
    /// evidence about the cached ECHConfig, not about this origin.
    EchConfigRejected,
    EchUnavailable,
    SniRejected,
    CaUntrusted,
    ProxyNotApplied,
    QuicBypass,
    UnsupportedWithoutProxy,
    NoCandidate,
    TcpRefused,
    TlsError,
    ConfigInvalid,
    Internal,
}

/// How loudly a failure may headline a total failure. It says nothing about the
/// layer the failure blames: that is `Retirement` (which record to drop) and
/// `is_ip_level` (whether the address is at fault).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Priority {
    /// An optional variant died; any other verdict explains the failure better.
    Low,
    /// A name or a route verdict.
    Medium,
    /// The path itself did not work: nothing was proven either way.
    High,
}

impl FailureReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DohFailed => "doh_failed",
            Self::DohFallback => "doh_fallback",
            Self::RemoteCatalogUnavailable => "remote_catalog_unavailable",
            Self::RemoteIpRejected => "remote_ip_rejected",
            Self::TcpTimeout => "tcp_timeout",
            Self::TlsTimeout => "tls_timeout",
            Self::RaceDeadline => "race_deadline",
            Self::TcpUnreachable => "tcp_unreachable",
            Self::TcpNoRoute => "tcp_no_route",
            Self::TlsReset => "tls_reset",
            Self::CertInvalid => "cert_invalid",
            Self::CertUnverifiable => "cert_unverifiable",
            Self::CertIntercepted => "cert_intercepted",
            Self::EchProfileMismatch => "ech_profile_mismatch",
            Self::EchConfigRejected => "ech_config_rejected",
            Self::EchUnavailable => "ech_unavailable",
            Self::SniRejected => "sni_rejected",
            Self::CaUntrusted => "ca_untrusted",
            Self::ProxyNotApplied => "proxy_not_applied",
            Self::QuicBypass => "quic_bypass",
            Self::UnsupportedWithoutProxy => "unsupported_without_proxy",
            Self::NoCandidate => "no_candidate",
            Self::TcpRefused => "tcp_refused",
            Self::TlsError => "tls_error",
            Self::ConfigInvalid => "config_invalid",
            Self::Internal => "internal",
        }
    }

    pub fn suggestion(self) -> &'static str {
        match self {
            Self::DohFailed => {
                "Check the network and the configured DoH endpoints, then refresh the DoH health check."
            }
            Self::DohFallback => {
                "The primary DoH failed and the fallback also failed; verify both endpoints or add a custom DoH."
            }
            Self::RemoteCatalogUnavailable => {
                "Refresh the remote IP catalog or check the catalog source/mirror configuration."
            }
            Self::RemoteIpRejected => {
                "The catalog contained no acceptable public IP for this domain; rely on DoH or update the catalog."
            }
            Self::TcpTimeout => {
                "The candidate IP did not answer within 2 seconds; check local connectivity or try another network."
            }
            Self::TlsTimeout => {
                "TCP reached the address but the TLS handshake stalled. The route and the IP are healthy; try another SNI/ECH strategy."
            }
            Self::RaceDeadline => {
                "The connection race hit its overall deadline before a candidate finished. Check DoH endpoint latency or raise the probe timeout."
            }
            Self::TcpUnreachable => {
                "The candidate address is unreachable at the IP layer (no route or network down). Pick another candidate."
            }
            Self::TcpNoRoute => {
                "The local machine has no route or address for this IP family. Check the interface, VPN or IPv6 setting."
            }
            Self::TlsReset => {
                "The TLS handshake was reset. This often means SNI filtering; try auto/ECH or a different IP."
            }
            Self::CertInvalid => {
                "The server certificate did not match the real domain. Do not disable verification; try direct or ECH."
            }
            Self::CertIntercepted => {
                "A third party answered with its own certificate instead of the origin. This is interception, not a property of the route; retry later."
            }
            Self::CertUnverifiable => {
                "The server's certificate could not be attributed (expired, unknown issuer, or no subject names). Nothing was retired; retry later or check the origin's certificate."
            }
            Self::EchProfileMismatch => {
                "This ECH profile's public name is not covered by the origin's certificate. The profile does not apply to this site."
            }
            Self::EchConfigRejected => {
                "The server rejected the cached ECHConfig; a fresh one will be fetched."
            }
            Self::EchUnavailable => {
                "No usable ECHConfig was found in the HTTPS RR. Use auto/SNI or lock a different strategy."
            }
            Self::SniRejected => {
                "The server did not accept any fake SNI. Use direct/ECH, or configure a working group SNI."
            }
            Self::CaUntrusted => {
                "Install or repair the hakimi local CA, then restart the browser."
            }
            Self::ProxyNotApplied => {
                "The system proxy/PAC setting was not applied. Re-apply it or check the OS proxy settings."
            }
            Self::QuicBypass => {
                "The browser may bypass the proxy over QUIC; disable QUIC in the browser if needed."
            }
            Self::UnsupportedWithoutProxy => {
                "This traffic cannot be accelerated without a proxy; enable system proxy/PAC."
            }
            Self::NoCandidate => {
                "No candidate IP was available. Check the remote catalog, DoH status and group configuration."
            }
            Self::TcpRefused => {
                "The candidate IP refused the TCP connection; try another candidate or network."
            }
            Self::TlsError => {
                "The TLS handshake failed. Inspect the diagnostics attempts for the failing candidate."
            }
            Self::ConfigInvalid => "Fix the group/catalog configuration and reload it.",
            Self::Internal => "Inspect the local log and export diagnostics.",
        }
    }

    /// Whether this failure condemns the address. Only a TCP-level failure
    /// proves the address dead: a certificate verdict means the address answered,
    /// so another name may still work.
    pub fn is_ip_level(self) -> bool {
        matches!(
            self,
            Self::TcpTimeout | Self::TcpUnreachable | Self::TcpNoRoute | Self::TcpRefused
        )
    }

    /// Listing every variant (no wildcard) makes a new failure a compile error
    /// until its headline priority is decided.
    pub(crate) fn priority(self) -> Priority {
        match self {
            Self::EchProfileMismatch | Self::EchConfigRejected | Self::EchUnavailable => {
                Priority::Low
            }
            Self::TcpTimeout
            | Self::TcpUnreachable
            | Self::TcpNoRoute
            | Self::TcpRefused
            | Self::TlsTimeout
            | Self::TlsReset
            | Self::TlsError
            | Self::RaceDeadline => Priority::High,
            // A certificate verdict is a name-level answer: it must never
            // outrank "nothing answered" in the headline.
            Self::CertInvalid
            | Self::CertUnverifiable
            | Self::CertIntercepted
            | Self::SniRejected
            | Self::CaUntrusted
            | Self::DohFailed
            | Self::DohFallback
            | Self::RemoteCatalogUnavailable
            | Self::RemoteIpRejected
            | Self::ProxyNotApplied
            | Self::QuicBypass
            | Self::UnsupportedWithoutProxy
            | Self::NoCandidate
            | Self::ConfigInvalid
            | Self::Internal => Priority::Medium,
        }
    }
}

impl fmt::Display for FailureReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serialized_names() {
        assert_eq!(serde_json::to_string(&TlsMode::FakeSni).unwrap(), "\"sni\"");
        assert_eq!(
            serde_json::to_string(&IpSource::DohCache).unwrap(),
            "\"doh-cache\""
        );
        assert_eq!(
            serde_json::to_string(&FailureReason::CertInvalid).unwrap(),
            "\"cert_invalid\""
        );
    }

    /// A certificate verdict is a name-level answer. It must never be able to
    /// headline a total failure over "nothing answered", or an operator ends up
    /// debugging a certificate that was never the problem.
    #[test]
    fn a_certificate_verdict_never_outranks_a_transport_failure() {
        for reason in [
            FailureReason::CertInvalid,
            FailureReason::CertUnverifiable,
            FailureReason::CertIntercepted,
            FailureReason::CaUntrusted,
            FailureReason::SniRejected,
        ] {
            assert_eq!(reason.priority(), Priority::Medium);
            assert!(!reason.is_ip_level());
        }
        for reason in [
            FailureReason::TcpTimeout,
            FailureReason::TcpUnreachable,
            FailureReason::TcpNoRoute,
            FailureReason::TcpRefused,
            FailureReason::TlsTimeout,
            FailureReason::TlsReset,
            FailureReason::TlsError,
            FailureReason::RaceDeadline,
        ] {
            assert_eq!(reason.priority(), Priority::High);
        }
        assert!(Priority::Low < Priority::Medium);
        assert!(Priority::Medium < Priority::High);
    }

    /// Only a TCP-level failure condemns the address. Widening this set would
    /// demote healthy addresses for a name-level answer.
    #[test]
    fn only_a_tcp_failure_condemns_the_address() {
        let condemned: Vec<FailureReason> = [
            FailureReason::DohFailed,
            FailureReason::DohFallback,
            FailureReason::RemoteCatalogUnavailable,
            FailureReason::RemoteIpRejected,
            FailureReason::TcpTimeout,
            FailureReason::TlsTimeout,
            FailureReason::RaceDeadline,
            FailureReason::TcpUnreachable,
            FailureReason::TcpNoRoute,
            FailureReason::TlsReset,
            FailureReason::CertInvalid,
            FailureReason::CertUnverifiable,
            FailureReason::CertIntercepted,
            FailureReason::EchProfileMismatch,
            FailureReason::EchUnavailable,
            FailureReason::SniRejected,
            FailureReason::CaUntrusted,
            FailureReason::ProxyNotApplied,
            FailureReason::QuicBypass,
            FailureReason::UnsupportedWithoutProxy,
            FailureReason::NoCandidate,
            FailureReason::TcpRefused,
            FailureReason::TlsError,
            FailureReason::ConfigInvalid,
            FailureReason::Internal,
        ]
        .into_iter()
        .filter(|reason| reason.is_ip_level())
        .collect();
        assert_eq!(
            condemned,
            vec![
                FailureReason::TcpTimeout,
                FailureReason::TcpUnreachable,
                FailureReason::TcpNoRoute,
                FailureReason::TcpRefused,
            ]
        );
    }
}
