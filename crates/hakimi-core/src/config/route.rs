//! Route attempts, their ordered policy, and the site verification mode.

use serde::{Deserialize, Serialize};

use crate::strategy::TlsMode;

/// Where the ECHConfigList for an ECH attempt may come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum EchSource {
    /// Only the domain's own HTTPS RR.
    Own,
    /// The domain's own HTTPS RR, then Cloudflare's shared `cloudflare-ech.com` config.
    #[default]
    Shared,
}

/// One ordered TLS attempt for a domain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum RouteAttempt {
    Direct,
    Ech {
        #[serde(default)]
        ech: EchSource,
    },
    Sni {
        /// Fake SNI hosts. Empty means the global `advanced.fakeSniCandidates` list.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        sni: Vec<String>,
    },
}

impl RouteAttempt {
    pub fn mode(&self) -> TlsMode {
        match self {
            Self::Direct => TlsMode::Direct,
            Self::Ech { .. } => TlsMode::Ech,
            Self::Sni { .. } => TlsMode::FakeSni,
        }
    }

    pub fn ech_source(&self) -> Option<EchSource> {
        match self {
            Self::Ech { ech } => Some(*ech),
            _ => None,
        }
    }

    pub fn sni_hosts(&self) -> Option<&[String]> {
        match self {
            Self::Sni { sni } => Some(sni),
            _ => None,
        }
    }
}

/// Ordered attempts for one domain. The engine never appends an implicit
/// fallback: what is listed here is exactly what will be tried.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RoutePolicy {
    pub attempts: Vec<RouteAttempt>,
}

impl RoutePolicy {
    pub fn new(attempts: Vec<RouteAttempt>) -> Self {
        Self { attempts }
    }

    pub fn auto() -> Self {
        Self::new(vec![
            RouteAttempt::Direct,
            RouteAttempt::Ech {
                ech: EchSource::Shared,
            },
            RouteAttempt::Sni { sni: Vec::new() },
        ])
    }

    pub fn direct() -> Self {
        Self::new(vec![RouteAttempt::Direct])
    }

    pub fn ech_shared() -> Self {
        Self::new(vec![
            RouteAttempt::Ech {
                ech: EchSource::Shared,
            },
            RouteAttempt::Direct,
        ])
    }

    pub fn sni(hosts: Vec<String>) -> Self {
        Self::new(vec![RouteAttempt::Sni { sni: hosts }, RouteAttempt::Direct])
    }

    pub fn contains_mode(&self, mode: TlsMode) -> bool {
        self.attempts.iter().any(|attempt| attempt.mode() == mode)
    }

    pub fn is_direct_only(&self) -> bool {
        self.attempts
            .iter()
            .all(|attempt| matches!(attempt, RouteAttempt::Direct))
    }
}

impl Default for RoutePolicy {
    fn default() -> Self {
        Self::auto()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum VerifyMode {
    #[default]
    Real,
    Sni,
    Off,
}

/// A domain pattern plus an optional override of the site's default route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainRule {
    pub pattern: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<RoutePolicy>,
}

impl DomainRule {
    pub fn new(pattern: impl Into<String>) -> Self {
        Self {
            pattern: pattern.into(),
            route: None,
        }
    }

    pub fn routed(pattern: impl Into<String>, route: RoutePolicy) -> Self {
        Self {
            pattern: pattern.into(),
            route: Some(route),
        }
    }
}
