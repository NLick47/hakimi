//! What one failed attempt retires.
//!
//! The table is exhaustive over `(mode, reason)`: a new failure reason or a new
//! TLS mode does not compile until its policy is decided here. No arm may be
//! merged into a wildcard.

use crate::strategy::{FailureReason, TlsMode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Retirement {
    Nothing,
    /// Lower the address' rank. Only a TCP-level failure proves the address dead.
    Address,
    /// Retire this fake-SNI name for the domain.
    Name,
    /// Retire the ECH profile that was dialled, for the domain.
    Profile,
}

impl Retirement {
    pub(crate) fn of(mode: TlsMode, reason: FailureReason) -> Self {
        use FailureReason::*;
        match reason {
            TcpTimeout | TcpUnreachable | TcpNoRoute | TcpRefused => Self::Address,
            CertInvalid => match mode {
                TlsMode::FakeSni => Self::Name,
                TlsMode::Direct | TlsMode::Ech => Self::Nothing,
            },
            EchProfileMismatch | EchConfigRejected => match mode {
                TlsMode::Ech => Self::Profile,
                TlsMode::Direct | TlsMode::FakeSni => Self::Nothing,
            },
            DohFailed | DohFallback | RemoteCatalogUnavailable => Self::Nothing,
            RemoteIpRejected | NoCandidate | ConfigInvalid | Internal => Self::Nothing,
            TlsTimeout | TlsReset | TlsError | RaceDeadline => Self::Nothing,
            CertUnverifiable | CertIntercepted | CaUntrusted => Self::Nothing,
            SniRejected | EchUnavailable | ProxyNotApplied => Self::Nothing,
            QuicBypass | UnsupportedWithoutProxy => Self::Nothing,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MODES: [TlsMode; 3] = [TlsMode::Direct, TlsMode::Ech, TlsMode::FakeSni];

    #[test]
    fn address_layer_failures_lower_the_rank_under_every_mode() {
        for mode in MODES {
            for reason in [
                FailureReason::TcpTimeout,
                FailureReason::TcpUnreachable,
                FailureReason::TcpNoRoute,
                FailureReason::TcpRefused,
            ] {
                assert_eq!(Retirement::of(mode, reason), Retirement::Address);
            }
        }
    }

    #[test]
    fn a_foreign_certificate_retires_the_masked_name_only() {
        assert_eq!(
            Retirement::of(TlsMode::FakeSni, FailureReason::CertInvalid),
            Retirement::Name
        );
        assert_eq!(
            Retirement::of(TlsMode::Direct, FailureReason::CertInvalid),
            Retirement::Nothing
        );
        assert_eq!(
            Retirement::of(TlsMode::Ech, FailureReason::CertInvalid),
            Retirement::Nothing
        );
    }

    #[test]
    fn a_profile_verdict_retires_the_ech_profile_only() {
        for reason in [
            FailureReason::EchProfileMismatch,
            FailureReason::EchConfigRejected,
        ] {
            assert_eq!(Retirement::of(TlsMode::Ech, reason), Retirement::Profile);
            assert_eq!(Retirement::of(TlsMode::Direct, reason), Retirement::Nothing);
            assert_eq!(
                Retirement::of(TlsMode::FakeSni, reason),
                Retirement::Nothing
            );
        }
    }

    #[test]
    fn transient_and_configuration_failures_retire_nothing() {
        for reason in [
            FailureReason::TlsTimeout,
            FailureReason::TlsReset,
            FailureReason::TlsError,
            FailureReason::RaceDeadline,
            FailureReason::CertUnverifiable,
            FailureReason::CertIntercepted,
            FailureReason::CaUntrusted,
            FailureReason::EchUnavailable,
            FailureReason::SniRejected,
            FailureReason::DohFailed,
            FailureReason::DohFallback,
            FailureReason::RemoteCatalogUnavailable,
            FailureReason::RemoteIpRejected,
            FailureReason::ProxyNotApplied,
            FailureReason::QuicBypass,
            FailureReason::UnsupportedWithoutProxy,
            FailureReason::NoCandidate,
            FailureReason::ConfigInvalid,
            FailureReason::Internal,
        ] {
            for mode in MODES {
                assert_eq!(Retirement::of(mode, reason), Retirement::Nothing);
            }
        }
    }
}
