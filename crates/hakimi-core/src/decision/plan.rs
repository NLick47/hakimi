use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::net::TcpStream;

use crate::config::VerifyMode;
use crate::ip_tester::{ConnectError, ProbeSuccess, TlsContext};
use crate::status::DomainDiagnostics;
use crate::strategy::{IpSource, TlsMode};

#[derive(Debug, Clone)]
pub struct ConnectPlan {
    pub domain: String,
    pub group_id: String,
    pub ip: IpAddr,
    pub port: u16,
    pub mode: TlsMode,
    /// Fake SNI used for upstream TLS. `None` means no SNI (or not applicable).
    pub sni: Option<String>,
    pub verify: VerifyMode,
    /// Raw ECHConfigList for `TlsMode::Ech`.
    pub ech_config: Option<Vec<u8>>,
    /// Which ECH profile produced `ech_config`; a failure is blamed on that one.
    pub ech_source: Option<crate::config::EchSource>,
    /// Whether this plan terminates TLS (false only for plaintext HTTP forwarding).
    pub tls: bool,
    /// Which candidate list produced this IP.
    pub source: IpSource,
    /// The group rule index `DomainMatcher` resolved at decision time. The
    /// success diagnostics read the configured modes with an index lookup
    /// instead of rescanning every rule of the group on each connection.
    /// `None` only for hand-built plans; consumers fall back to the scan.
    pub rule_index: Option<usize>,
}

impl ConnectPlan {
    /// `Off` proves nothing about the peer, so it is the one setting that cannot vouch for a route.
    pub fn is_verified(&self) -> bool {
        self.tls && !(self.mode == TlsMode::FakeSni && self.verify == VerifyMode::Off)
    }
    /// A key that tells two plans apart.
    ///
    /// The skip set is consulted once per generated plan, and formatting the
    /// whole plan into a string allocated on every call — twice per candidate,
    /// because a plan is inserted when it is skipped and removed when it is
    /// reached. Hashing the same fields answers the same question without
    /// the allocation.
    pub(super) fn identity(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.domain.hash(&mut hasher);
        self.port.hash(&mut hasher);
        self.tls.hash(&mut hasher);
        self.ip.hash(&mut hasher);
        self.mode.hash(&mut hasher);
        self.sni.as_deref().unwrap_or("").hash(&mut hasher);
        self.verify.hash(&mut hasher);
        self.ech_config.hash(&mut hasher);
        hasher.finish()
    }
}

#[derive(Debug, Clone)]
pub struct DecisionOutcome {
    /// Shared with the plan cache and with the followers of one discovery, so
    /// a winning plan is not deep-copied for every consumer.
    pub plan: Option<Arc<ConnectPlan>>,
    /// Shared with the status store so publishing a decision does not clone
    /// the attempts/suggestions vectors.
    pub diagnostics: Arc<DomainDiagnostics>,
}

/// Network prober abstraction so decision rules can be unit-tested without sockets.
#[async_trait]
pub trait Prober: Send + Sync {
    #[allow(clippy::too_many_arguments)]
    async fn probe_tls(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        timeout: Duration,
    ) -> std::result::Result<ProbeSuccess, ConnectError>;

    async fn probe_tcp(
        &self,
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> std::result::Result<u64, ConnectError>;
}

#[async_trait]
impl Prober for TlsContext {
    async fn probe_tls(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        timeout: Duration,
    ) -> std::result::Result<ProbeSuccess, ConnectError> {
        TlsContext::probe_with_verify(self, ip, port, domain, mode, sni, ech, verify, timeout)
            .await
    }

    async fn probe_tcp(
        &self,
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> std::result::Result<u64, ConnectError> {
        let started = Instant::now();
        let stream = tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::new(ip, port)))
            .await
            .map_err(|_| ConnectError::ProbeTimeout)??;
        drop(stream);
        Ok(started.elapsed().as_millis() as u64)
    }
}
