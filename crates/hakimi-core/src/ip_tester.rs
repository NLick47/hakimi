use std::collections::HashMap;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use parking_lot::RwLock;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientSessionMemoryCache, Resumption, WebPkiServerVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, EchConfigListBytes, ServerName, UnixTime};
use rustls::{
    ClientConfig, DigitallySignedStruct, PeerIncompatible, RootCertStore, SignatureScheme,
};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::config::VerifyMode;
use crate::strategy::{FailureReason, TlsMode};

pub const ALPN_H2: &[u8] = b"h2";
pub const ALPN_HTTP11: &[u8] = b"http/1.1";

/// Ceiling for the TCP leg when the caller already applies its own deadline.
const TCP_OPEN_TIMEOUT: Duration = Duration::from_secs(10);

/// Bounds for the TCP leg of one candidate. It only has to answer "is this
/// address reachable", so it gets a fraction of the candidate budget: a silent
/// address is retired before its whole SNI variant list is dialled.
const MIN_TCP_BUDGET: Duration = Duration::from_millis(500);
const MAX_TCP_BUDGET: Duration = Duration::from_secs(2);
/// A TCP handshake that consumed most of the budget still leaves the TLS leg
/// enough room to fail on its own terms instead of looking like a connect
/// timeout.
const MIN_TLS_BUDGET: Duration = Duration::from_millis(500);

/// Budget for the TCP leg of a candidate whose total budget is `timeout`.
///
/// Never above `timeout` itself: `ipTimeoutMs` is the total budget for one
/// candidate, and a floor larger than that would make a fast-fail
/// configuration slower than configured.
pub(crate) fn tcp_phase_budget(timeout: Duration) -> Duration {
    (timeout / 2)
        .clamp(MIN_TCP_BUDGET, MAX_TCP_BUDGET)
        .min(timeout)
}

/// Budget left for the TLS handshake after the TCP leg spent `elapsed`.
pub(crate) fn tls_phase_budget(timeout: Duration, elapsed: Duration) -> Duration {
    timeout
        .saturating_sub(elapsed)
        .max(MIN_TLS_BUDGET.min(timeout))
}

/// Shared TLS client state: roots, crypto provider and cached client configurations.
///
/// Building a `ClientConfig` rebuilds the ECH setup and the WebPKI verifier. More
/// importantly, a fresh config starts with an empty TLS session cache, which defeats
/// TLS 1.3 resumption for every new upstream connection. Configs are therefore cached by
/// (mode, ALPN, ECH config, fake SNI/real domain). Direct/ECH share a store; fake SNI keeps
/// a private store because its per-domain certificate verifier must not accept another
/// domain's resumed session.
pub struct TlsContext {
    provider: Arc<CryptoProvider>,
    roots: Arc<RootCertStore>,
    sessions: Arc<ClientSessionMemoryCache>,
    configs: RwLock<HashMap<String, Arc<ClientConfig>>>,
}

impl TlsContext {
    pub fn new() -> Result<Arc<Self>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        // Test hook: extra roots for a local harness (off by default).
        roots.add_parsable_certificates(crate::hooks::extra_roots());
        Ok(Arc::new(Self {
            provider,
            roots: Arc::new(roots),
            sessions: Arc::new(ClientSessionMemoryCache::new(2048)),
            configs: RwLock::new(HashMap::new()),
        }))
    }

    /// Probe a single candidate IP: TCP 443 + TLS handshake + certificate validation.
    /// No HTTP request is made; a Cloudflare 403 is irrelevant because we stop after TLS.
    #[allow(clippy::too_many_arguments)]
    pub async fn probe(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        timeout: Duration,
    ) -> Result<ProbeSuccess, ConnectError> {
        self.probe_with_verify(ip, port, domain, mode, sni, ech, VerifyMode::Real, timeout)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn probe_with_verify(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        timeout: Duration,
    ) -> Result<ProbeSuccess, ConnectError> {
        let started = Instant::now();
        let alpn = match self
            .dial(
                ip,
                port,
                domain,
                mode,
                sni,
                ech,
                verify,
                &[ALPN_H2, ALPN_HTTP11],
                timeout,
                true,
            )
            .await?
        {
            Dial::Tls(dialed) => dialed.alpn,
            Dial::Tcp { .. } => unreachable!("a probe always terminates TLS"),
        };
        Ok(ProbeSuccess {
            latency_ms: started.elapsed().as_millis() as u64,
            alpn,
        })
    }

    /// One dial, with the two legs timed and classified separately.
    ///
    /// Collapsing both into one deadline reported a filtered SNI as
    /// `tcp_timeout`: the address had answered, only the handshake stalled, and
    /// the operator was pointed at the wrong layer. Every dialer goes through
    /// here (probe and pooled connector), so the two cannot drift again.
    #[allow(clippy::too_many_arguments)]
    pub async fn dial(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        alpn: &[&[u8]],
        timeout: Duration,
        tls: bool,
    ) -> Result<Dial, ConnectError> {
        let started = Instant::now();
        let tcp = Self::open_tcp_with(ip, port, tcp_phase_budget(timeout)).await?;
        let tcp_ms = started.elapsed().as_millis() as u64;
        if !tls {
            tracing::debug!(ip = %ip, mode = %mode, tcp_ms, "dial connected");
            return Ok(Dial::Tcp {
                stream: tcp,
                tcp_ms,
            });
        }
        let stream = tokio::time::timeout(
            tls_phase_budget(timeout, started.elapsed()),
            self.handshake_alpn(tcp, domain, mode, sni, ech, verify, alpn),
        )
        .await
        .map_err(|_| ConnectError::TlsTimeout)??;
        let tls_ms = started.elapsed().as_millis() as u64 - tcp_ms;
        tracing::debug!(ip = %ip, mode = %mode, tcp_ms, tls_ms, "dial connected");
        let alpn = stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|protocol| protocol.to_vec());
        Ok(Dial::Tls(Box::new(DialedTls {
            stream,
            tcp_ms,
            tls_ms,
            alpn,
        })))
    }

    /// Establish an upstream TLS connection to a specific IP. The TLS SNI and certificate
    /// checks depend on `mode`:
    /// - `direct`: SNI = real domain, webpki verification of the real domain.
    /// - `ech`: SNI = real domain, ECH outer name from the config, webpki verification.
    /// - `sni`: SNI = candidate (or no SNI when empty), certificate still verified against
    ///   the real domain by [`RealDomainVerifier`].
    #[allow(clippy::too_many_arguments)]
    pub async fn connect(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        self.connect_with_verify(
            ip,
            port,
            domain,
            mode,
            sni,
            ech,
            VerifyMode::Real,
            &[ALPN_H2, ALPN_HTTP11],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn connect_with_verify(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        alpn: &[&[u8]],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        self.connect_alpn(ip, port, domain, mode, sni, ech, verify, alpn)
            .await
    }

    /// HTTP/1.1-only connection, required when forwarding WebSocket upgrades upstream.
    #[allow(clippy::too_many_arguments)]
    pub async fn connect_http1(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        self.connect_alpn(
            ip,
            port,
            domain,
            mode,
            sni,
            ech,
            VerifyMode::Real,
            &[ALPN_HTTP11],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn connect_alpn(
        &self,
        ip: IpAddr,
        port: u16,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        alpn: &[&[u8]],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        let tcp = Self::open_tcp_with(ip, port, TCP_OPEN_TIMEOUT).await?;
        self.handshake_alpn(tcp, domain, mode, sni, ech, verify, alpn)
            .await
    }

    /// Open the TCP leg on its own.
    ///
    /// The pooled race needs the two legs separately: the TCP result decides
    /// whether the address is reachable at all (and retires it when it is not),
    /// while the TLS result only judges the variant that was dialled. A stalled
    /// handshake on one fake SNI must not condemn the address.
    pub async fn open_tcp(
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, ConnectError> {
        Self::open_tcp_with(ip, port, timeout).await
    }

    async fn open_tcp_with(
        ip: IpAddr,
        port: u16,
        timeout: Duration,
    ) -> Result<TcpStream, ConnectError> {
        let stream = tokio::time::timeout(timeout, TcpStream::connect(SocketAddr::new(ip, port)))
            .await
            .map_err(|_| ConnectError::TcpTimeout)?
            .map_err(ConnectError::from_io)?;
        let _ = stream.set_nodelay(true);
        crate::util::apply_tcp_keepalive(&stream);
        Ok(stream)
    }

    /// Run the TLS handshake over an already connected socket.
    pub async fn handshake(
        &self,
        tcp: TcpStream,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        http1_only: bool,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        self.handshake_with_verify(tcp, domain, mode, sni, ech, VerifyMode::Real, http1_only)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn handshake_with_verify(
        &self,
        tcp: TcpStream,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        http1_only: bool,
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        let alpn: &[&[u8]] = if http1_only {
            &[ALPN_HTTP11]
        } else {
            &[ALPN_H2, ALPN_HTTP11]
        };
        self.handshake_alpn(tcp, domain, mode, sni, ech, verify, alpn)
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handshake_alpn(
        &self,
        tcp: TcpStream,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        alpn: &[&[u8]],
    ) -> Result<tokio_rustls::client::TlsStream<TcpStream>, ConnectError> {
        let config = self.client_config_with_alpn(domain, mode, sni, ech, verify, alpn)?;
        let server_name = match mode {
            TlsMode::Direct | TlsMode::Ech => dns_name(domain)?,
            TlsMode::FakeSni => match sni {
                Some(fake) if !fake.is_empty() => dns_name(fake)?,
                _ => ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into()),
            },
        };
        let connector = TlsConnector::from(config);
        connector
            .connect(server_name, tcp)
            .await
            .map_err(ConnectError::from_tls_io)
    }

    #[cfg(test)]
    fn client_config(
        &self,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
    ) -> Result<Arc<ClientConfig>, ConnectError> {
        self.client_config_with_alpn(
            domain,
            mode,
            sni,
            ech,
            VerifyMode::Real,
            &[ALPN_H2, ALPN_HTTP11],
        )
    }

    fn client_config_with_alpn(
        &self,
        domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        ech: Option<&[u8]>,
        verify: VerifyMode,
        alpn: &[&[u8]],
    ) -> Result<Arc<ClientConfig>, ConnectError> {
        let key = config_cache_key(domain, mode, sni, ech, verify, alpn);
        if let Some(config) = self.configs.read().get(&key) {
            return Ok(config.clone());
        }

        let provider = self.provider.clone();
        let base = ClientConfig::builder_with_provider(provider.clone());
        let mut config = match mode {
            TlsMode::Direct => base
                .with_safe_default_protocol_versions()
                .map_err(|error| ConnectError::Tls(error.to_string()))?
                .with_root_certificates(self.roots.clone())
                .with_no_client_auth(),
            TlsMode::Ech => {
                let ech = ech.ok_or_else(|| {
                    ConnectError::EchUnavailable("no ECHConfig was supplied".into())
                })?;
                let parsed = rustls::client::EchConfig::new(
                    EchConfigListBytes::from(ech),
                    rustls::crypto::aws_lc_rs::hpke::ALL_SUPPORTED_SUITES,
                )
                .map_err(|error| ConnectError::EchUnavailable(format!("{error:?}")))?;
                base.with_ech(rustls::client::EchMode::Enable(parsed))
                    .map_err(|error| ConnectError::EchUnavailable(format!("{error:?}")))?
                    .with_root_certificates(self.roots.clone())
                    .with_no_client_auth()
            }
            TlsMode::FakeSni => {
                let real = dns_name(domain)?;
                let inner =
                    WebPkiServerVerifier::builder_with_provider(self.roots.clone(), provider)
                        .build()
                        .map_err(|error| ConnectError::Tls(format!("{error:?}")))?;
                let verifier: Arc<dyn ServerCertVerifier> = match verify {
                    VerifyMode::Real => Arc::new(RealDomainVerifier {
                        inner,
                        real,
                        alt: None,
                    }),
                    VerifyMode::Sni => {
                        let alt = match sni {
                            Some(name) if !name.is_empty() => Some(dns_name(name)?),
                            _ => None,
                        };
                        Arc::new(RealDomainVerifier { inner, real, alt })
                    }
                    VerifyMode::Off => Arc::new(NoCertVerifier { inner }),
                };
                base.with_safe_default_protocol_versions()
                    .map_err(|error| ConnectError::Tls(error.to_string()))?
                    .dangerous()
                    .with_custom_certificate_verifier(verifier)
                    .with_no_client_auth()
            }
        };
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        // Sessions are keyed by the ServerName passed to the connector, so Direct/ECH
        // configs can share one store safely across domains. Fake SNI configs must not:
        // two real domains may present the same fake name, and a resumed session would
        // bypass the per-domain certificate check. Those keep a private store. Without
        // it, every new fake-SNI connection paid a full handshake even though the
        // public server offered TLS tickets.
        if mode != TlsMode::FakeSni {
            config.resumption = Resumption::store(self.sessions.clone());
        } else {
            config.resumption = Resumption::store(Arc::new(ClientSessionMemoryCache::new(64)));
        }
        let config = Arc::new(config);
        let mut configs = self.configs.write();
        if configs.len() > 512 {
            configs.retain(|_, entry| Arc::strong_count(entry) > 1);
        }
        configs.insert(key, config.clone());
        Ok(config)
    }
}

fn config_cache_key(
    domain: &str,
    mode: TlsMode,
    sni: Option<&str>,
    ech: Option<&[u8]>,
    verify: VerifyMode,
    alpn: &[&[u8]],
) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    alpn.hash(&mut hasher);
    ech.hash(&mut hasher);
    verify.hash(&mut hasher);
    let ech = hasher.finish();
    match mode {
        TlsMode::Direct => format!("direct|{}|{ech}", alpn_name(alpn)),
        TlsMode::Ech => format!("ech|{}|{ech}", alpn_name(alpn)),
        TlsMode::FakeSni => format!(
            "sni|{domain}|{}|{}|{ech}",
            sni.unwrap_or(""),
            alpn_name(alpn)
        ),
    }
}

fn alpn_name(alpn: &[&[u8]]) -> &'static str {
    if alpn.len() == 1 && alpn[0] == ALPN_HTTP11 {
        "h1"
    } else {
        "auto"
    }
}

/// What one dial produced. The TCP-only arm exists because the raw-CONNECT and
/// plaintext routes never terminate TLS in this process.
pub enum Dial {
    Tcp {
        stream: TcpStream,
        tcp_ms: u64,
    },
    /// Boxed: the TLS arm carries the whole rustls stream state and is always
    /// destructured immediately, so the indirection costs one allocation.
    Tls(Box<DialedTls>),
}

pub struct DialedTls {
    pub stream: tokio_rustls::client::TlsStream<TcpStream>,
    pub tcp_ms: u64,
    pub tls_ms: u64,
    pub alpn: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct ProbeSuccess {
    pub latency_ms: u64,
    pub alpn: Option<Vec<u8>>,
}

/// Certificate verifier that ignores the SNI name presented to the handshake and validates
/// the certificate against the real domain instead.
struct RealDomainVerifier {
    inner: Arc<WebPkiServerVerifier>,
    real: ServerName<'static>,
    alt: Option<ServerName<'static>>,
}

impl fmt::Debug for RealDomainVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RealDomainVerifier")
            .field("real", &self.real)
            .field("alt", &self.alt)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for RealDomainVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        match self.inner.verify_server_cert(
            end_entity,
            intermediates,
            &self.real,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(error) => match &self.alt {
                Some(alt) => self.inner.verify_server_cert(
                    end_entity,
                    intermediates,
                    alt,
                    ocsp_response,
                    now,
                ),
                None => Err(error),
            },
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

struct NoCertVerifier {
    inner: Arc<WebPkiServerVerifier>,
}

impl fmt::Debug for NoCertVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoCertVerifier").finish_non_exhaustive()
    }
}

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// rustls renders SAN entries as `DnsName("…")` / `IpAddress(…)`; the classifier
/// needs the bare name, not the debug wrapper.
fn presented_name(raw: &str) -> String {
    let raw = raw.trim();
    for prefix in ["DnsName(", "IpAddress(", "UniformResourceIdentifier("] {
        match raw
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(')'))
        {
            Some(inner) => return inner.trim_matches('"').to_string(),
            None => continue,
        }
    }
    raw.to_string()
}

fn dns_name(host: &str) -> Result<ServerName<'static>, ConnectError> {
    // The trailing root label is preserved: `host.` resolves to the same server while
    // a filter matching the bare name lets it through. rustls carries it verbatim, so
    // stripping it here would silently turn the only working spelling back into the
    // blocked one. Normalized config domains never end in a dot, so direct/ECH are
    // unaffected.
    ServerName::try_from(host.trim().to_ascii_lowercase())
        .map_err(|error| ConnectError::Name(error.to_string()))
}

/// What the peer's certificate proved about the name being dialled.
pub enum CertEvidence {
    /// No name to compare: an expired certificate, an unknown issuer, a leaf
    /// without SANs, or a malformed first SAN (webpki drops the whole replay).
    None,
    Names {
        presented: Vec<String>,
        expected: Option<String>,
    },
}

/// The §二 attribution table, as a type instead of a branch soup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CertVerdict {
    /// A third party answered with its own namespace: transient, retire nothing.
    Intercepted,
    /// The origin answered, and its certificate does not cover this name.
    NameUntrusted,
    /// The ECH profile's `public_name` is what failed.
    ProfileMismatch,
    /// No evidence either way: nothing may be retired.
    Unverifiable,
}

impl CertEvidence {
    pub fn verdict(&self, domain: &str, mode: TlsMode) -> CertVerdict {
        let Self::Names {
            presented,
            expected,
        } = self
        else {
            return CertVerdict::Unverifiable;
        };
        if !crate::decision::cert_belongs_to_origin(presented, domain) {
            return CertVerdict::Intercepted;
        }
        // A rejection makes rustls authenticate the profile's public name, so an
        // expected name other than the domain is the profile that failed.
        let domain = domain.trim_end_matches('.');
        if mode == TlsMode::Ech
            && expected
                .as_deref()
                .is_some_and(|name| !name.trim_end_matches('.').eq_ignore_ascii_case(domain))
        {
            return CertVerdict::ProfileMismatch;
        }
        CertVerdict::NameUntrusted
    }
}

impl CertVerdict {
    pub fn reason(self) -> FailureReason {
        match self {
            Self::Intercepted => FailureReason::CertIntercepted,
            Self::NameUntrusted => FailureReason::CertInvalid,
            Self::ProfileMismatch => FailureReason::EchProfileMismatch,
            Self::Unverifiable => FailureReason::CertUnverifiable,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConnectError {
    /// A whole-probe deadline expired around a bare TCP connect. The TLS
    /// probe splits its legs and reports [`Self::TcpTimeout`] or
    /// [`Self::TlsTimeout`] instead, so this is only produced by
    /// `Prober::probe_tcp`.
    #[error("connection or handshake timed out")]
    ProbeTimeout,
    #[error("TCP connection timed out")]
    TcpTimeout,
    #[error("TLS handshake timed out")]
    TlsTimeout,
    #[error("TCP connection refused")]
    TcpRefused,
    /// The local machine has no route or address for this family.
    #[error("no local route: {0}")]
    TcpNoRoute(String),
    #[error("TCP connection failed: {0}")]
    Tcp(String),
    #[error("TLS connection reset: {0}")]
    TlsReset(String),
    #[error("certificate is invalid for the real domain: {detail}")]
    CertInvalid {
        detail: String,
        presented: Vec<String>,
        /// The name rustls was authenticating; an ECH fallback uses the profile's.
        expected: Option<String>,
    },
    #[error("ECH unavailable: {0}")]
    EchUnavailable(String),
    /// The server rejected the ECH offer and the handshake completed against
    /// the public name. The profile does not apply to this origin.
    #[error("ECH profile rejected by the server: {0}")]
    EchRejected(String),
    #[error("invalid server name: {0}")]
    Name(String),
    #[error("TLS error: {0}")]
    Tls(String),
}

impl ConnectError {
    pub fn reason(&self) -> FailureReason {
        match self {
            // A whole-probe timeout covers TCP and TLS together; treat it as an
            // address-level answer, which is the conservative choice.
            Self::ProbeTimeout => FailureReason::TcpTimeout,
            Self::TcpTimeout => FailureReason::TcpTimeout,
            Self::TcpRefused => FailureReason::TcpRefused,
            Self::TcpNoRoute(_) => FailureReason::TcpNoRoute,
            Self::Tcp(_) => FailureReason::TcpUnreachable,
            Self::TlsTimeout => FailureReason::TlsTimeout,
            Self::TlsReset(_) => FailureReason::TlsReset,
            Self::CertInvalid { .. } => FailureReason::CertInvalid,
            Self::EchUnavailable(_) => FailureReason::EchUnavailable,
            Self::EchRejected(_) => FailureReason::EchConfigRejected,
            Self::Name(_) => FailureReason::TlsError,
            Self::Tls(_) => FailureReason::TlsError,
        }
    }

    pub fn detail(&self) -> String {
        self.to_string()
    }

    fn from_certificate(cert: &rustls::CertificateError) -> Self {
        let (presented, expected) = match cert {
            rustls::CertificateError::NotValidForNameContext {
                presented,
                expected,
            } => (
                presented.iter().map(|raw| presented_name(raw)).collect(),
                Some(expected.to_str().into_owned()),
            ),
            _ => (Vec::new(), None),
        };
        Self::CertInvalid {
            detail: cert.to_string(),
            presented,
            expected,
        }
    }

    /// The certificate evidence the handshake actually produced, before any
    /// policy is applied. Keeping the shape — instead of only a reason — is what
    /// lets a caller tell "the origin's certificate does not cover this name"
    /// from "there was nothing to compare".
    pub fn cert_evidence(&self) -> Option<CertEvidence> {
        let Self::CertInvalid {
            presented,
            expected,
            ..
        } = self
        else {
            return None;
        };
        Some(if presented.is_empty() {
            CertEvidence::None
        } else {
            CertEvidence::Names {
                presented: presented.clone(),
                expected: expected.clone(),
            }
        })
    }

    /// An ECH rejection and an interception both fail on a name the origin does serve.
    pub fn reason_for(&self, domain: &str, mode: TlsMode) -> FailureReason {
        match self.cert_evidence() {
            Some(evidence) => evidence.verdict(domain, mode).reason(),
            None => self.reason(),
        }
    }

    fn from_io(error: io::Error) -> Self {
        match error.kind() {
            io::ErrorKind::ConnectionRefused => Self::TcpRefused,
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => Self::TcpTimeout,
            io::ErrorKind::NetworkUnreachable | io::ErrorKind::AddrNotAvailable => {
                Self::TcpNoRoute(error.to_string())
            }
            _ => Self::Tcp(error.to_string()),
        }
    }

    fn from_tls_io(error: io::Error) -> Self {
        if let Some(source) = error.get_ref() {
            if let Some(rustls_error) = source.downcast_ref::<rustls::Error>() {
                return Self::from_rustls(rustls_error.clone());
            }
        }
        let text = error.to_string();
        let lower = text.to_ascii_lowercase();
        if matches!(
            error.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ) {
            // The socket was already connected, so this is a stalled handshake
            // rather than an unreachable address.
            return Self::TlsTimeout;
        }
        if error.kind() == io::ErrorKind::ConnectionRefused {
            return Self::TcpRefused;
        }
        if lower.contains("reset")
            || lower.contains("unexpected eof")
            || lower.contains("connection closed")
            || lower.contains("broken pipe")
        {
            Self::TlsReset(text)
        } else {
            Self::Tls(text)
        }
    }

    fn from_rustls(error: rustls::Error) -> Self {
        match &error {
            rustls::Error::InvalidCertificate(cert) => Self::from_certificate(cert),
            rustls::Error::InvalidEncryptedClientHello(inner) => {
                Self::EchUnavailable(format!("{inner:?}"))
            }
            // A server that rejects an ECH offer authenticates with the
            // profile's public name. If that certificate happens to cover it,
            // the handshake reaches the end and rustls reports the rejection
            // here instead of as a certificate error. It still blames the
            // profile, so it must retire that profile, not become a generic
            // TLS error that outranks every later verdict.
            rustls::Error::PeerIncompatible(
                PeerIncompatible::ServerRejectedEncryptedClientHello(_),
            ) => Self::EchRejected(error.to_string()),
            rustls::Error::AlertReceived(alert) => {
                let text = format!("{alert:?}").to_ascii_lowercase();
                if text.contains("reset") || text.contains("close") {
                    Self::TlsReset(error.to_string())
                } else {
                    Self::Tls(error.to_string())
                }
            }
            _ => {
                let text = error.to_string();
                let lower = text.to_ascii_lowercase();
                if lower.contains("reset") || lower.contains("unexpected eof") {
                    Self::TlsReset(text)
                } else {
                    Self::Tls(text)
                }
            }
        }
    }
}

impl From<io::Error> for ConnectError {
    fn from(error: io::Error) -> Self {
        Self::from_io(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_rejected_ech_offer_blames_the_dialled_profile() {
        let error = ConnectError::from_rustls(rustls::Error::PeerIncompatible(
            PeerIncompatible::ServerRejectedEncryptedClientHello(None),
        ));
        assert_eq!(error.reason(), FailureReason::EchConfigRejected);
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::EchConfigRejected
        );
    }

    /// No route to the family is a verdict about the local path; a specific
    /// host being unreachable is a verdict about that destination.
    #[test]
    fn only_a_local_no_route_error_condemns_the_stack() {
        let no_route = ConnectError::from_io(io::Error::from(io::ErrorKind::NetworkUnreachable));
        assert_eq!(no_route.reason(), FailureReason::TcpNoRoute);

        let no_address = ConnectError::from_io(io::Error::from(io::ErrorKind::AddrNotAvailable));
        assert_eq!(no_address.reason(), FailureReason::TcpNoRoute);

        let host = ConnectError::from_io(io::Error::from(io::ErrorKind::HostUnreachable));
        assert_eq!(host.reason(), FailureReason::TcpUnreachable);
    }

    fn cert_error(names: &[&str]) -> ConnectError {
        cert_error_expected(names, None)
    }

    fn cert_error_expected(names: &[&str], expected: Option<&str>) -> ConnectError {
        ConnectError::CertInvalid {
            detail: "not valid for name".into(),
            presented: names.iter().map(|name| name.to_string()).collect(),
            expected: expected.map(str::to_string),
        }
    }

    #[test]
    fn a_foreign_certificate_is_interception_under_every_mode() {
        let error = cert_error(&["*.en-wp.com", "*.wiikipedia.com"]);
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::FakeSni),
            FailureReason::CertIntercepted
        );
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::CertIntercepted
        );
    }

    #[test]
    fn the_origin_answering_for_another_name_is_a_profile_mismatch() {
        // The shape a rejected ECH offer produces: rustls authenticates the
        // profile's public name and the origin's own certificate cannot cover it.
        let error = cert_error_expected(
            &["*.wikipedia.org", "wikipedia.org"],
            Some("cloudflare-ech.com"),
        );
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::EchProfileMismatch
        );
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::FakeSni),
            FailureReason::CertInvalid
        );
    }

    /// ECH accepted, but the origin's certificate misses the requested name:
    /// the profile worked, so it must not be retired for an hour.
    #[test]
    fn an_origin_certificate_failure_is_not_an_ech_profile_mismatch() {
        let error = cert_error_expected(&["example.com"], Some("www.example.com"));
        assert_eq!(
            error.reason_for("www.example.com", TlsMode::Ech),
            FailureReason::CertInvalid
        );
    }

    /// A third party's certificate is not the profile's fault either.
    #[test]
    fn an_intercepted_ech_handshake_keeps_the_profile() {
        let error = cert_error_expected(&["*.en-wp.com"], Some("cloudflare-ech.com"));
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::CertIntercepted
        );
    }

    /// rustls renders SAN entries as `DnsName("…")` / `IpAddress(…)`. Comparing the
    /// raw debug strings against a bare domain made every certificate failure look
    /// like interception, which disabled both the name and the profile verdicts.
    fn real_cert_error(presented: &[&str], expected: &str) -> ConnectError {
        ConnectError::from_rustls(rustls::Error::InvalidCertificate(
            rustls::CertificateError::NotValidForNameContext {
                expected: ServerName::try_from(expected.to_string()).unwrap(),
                presented: presented.iter().map(|name| name.to_string()).collect(),
            },
        ))
    }

    #[test]
    fn the_origin_verdict_survives_the_rustls_debug_format() {
        let error = real_cert_error(&[r#"DnsName("*.wikipedia.org")"#], "zh.wikipedia.org");
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::FakeSni),
            FailureReason::CertInvalid,
            "an origin certificate must still retire the name"
        );
    }

    #[test]
    fn an_interception_verdict_survives_the_rustls_debug_format() {
        let error = real_cert_error(&[r#"DnsName("*.wiikipedia.com")"#], "zh.wikipedia.org");
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::FakeSni),
            FailureReason::CertIntercepted
        );
    }

    #[test]
    fn an_ech_profile_verdict_survives_the_rustls_debug_format() {
        let error = real_cert_error(&[r#"DnsName("*.wikipedia.org")"#], "cloudflare-ech.com");
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::EchProfileMismatch
        );
    }

    #[test]
    fn an_ip_san_survives_the_rustls_debug_format() {
        let error = real_cert_error(&["IpAddress(192.0.2.1)"], "192.0.2.1");
        assert_eq!(
            error.reason_for("192.0.2.1", TlsMode::Direct),
            FailureReason::CertInvalid
        );
    }

    /// With no presented names there is no evidence about the peer, so neither
    /// interception nor a profile verdict may be asserted.
    #[test]
    fn a_certificate_error_without_names_blames_neither_the_peer_nor_the_profile() {
        let error = ConnectError::CertInvalid {
            detail: "unknown issuer".into(),
            presented: Vec::new(),
            expected: None,
        };
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::FakeSni),
            FailureReason::CertUnverifiable,
            "no evidence retires nothing, including the name"
        );
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::CertUnverifiable
        );
    }

    /// A rejected ECH offer authenticates the profile's public name, so an empty
    /// `presented` list used to look exactly like a mismatch and retired the
    /// profile for an hour without a single name to compare.
    #[test]
    fn an_ech_rejection_without_presented_names_does_not_retire_the_profile() {
        let error = ConnectError::CertInvalid {
            detail: "the leaf has no SAN".into(),
            presented: Vec::new(),
            expected: Some("cloudflare-ech.com".into()),
        };
        assert_eq!(
            error.reason_for("zh.wikipedia.org", TlsMode::Ech),
            FailureReason::CertUnverifiable,
            "no presented name is no evidence for a profile verdict"
        );
    }

    #[test]
    fn empty_sni_uses_ip_server_name() {
        let name = ServerName::IpAddress(Ipv4Addr::UNSPECIFIED.into());
        assert!(matches!(name, ServerName::IpAddress(_)));
        assert_eq!(name.to_str(), "0.0.0.0");
    }

    #[test]
    fn context_builds_roots() {
        let context = TlsContext::new().unwrap();
        let config = context
            .client_config("github.com", TlsMode::Direct, None, None)
            .unwrap();
        assert_eq!(
            config.alpn_protocols,
            vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()]
        );
    }

    #[test]
    fn ech_without_config_is_reported() {
        let context = TlsContext::new().unwrap();
        let error = match context.client_config("pixiv.net", TlsMode::Ech, None, None) {
            Ok(_) => panic!("expected an error"),
            Err(error) => error,
        };
        assert_eq!(error.reason(), FailureReason::EchUnavailable);
    }

    #[test]
    fn fake_sni_keeps_the_trailing_root_label() {
        // 尾部根标签是绕过按字符串匹配的 SNI 过滤的唯一写法
        let name = dns_name("huggingface.co.").unwrap();
        assert_eq!(name.to_str(), "huggingface.co.");
    }

    /// A server that accepts the TCP handshake and then never speaks TLS. The
    /// address answered, so only this variant failed: reporting `tcp_timeout`
    /// here sent the operator looking at the network while the route itself was
    /// fine, and it told the race to retire a healthy address.
    #[tokio::test]
    async fn a_stalled_handshake_is_a_tls_timeout_not_an_unreachable_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let hold = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(5)).await;
            drop(stream);
        });

        let context = TlsContext::new().unwrap();
        let error = context
            .probe(
                address.ip(),
                address.port(),
                "example.com",
                TlsMode::Direct,
                None,
                None,
                Duration::from_millis(300),
            )
            .await
            .expect_err("a silent TLS server cannot produce a probe success");

        assert_eq!(
            error.reason(),
            FailureReason::TlsTimeout,
            "a stalled handshake must not condemn the address: {error}"
        );
        assert!(
            !error.reason().is_ip_level(),
            "the address is reachable, so it must stay available to other variants: {error}"
        );
        hold.abort();
    }

    /// The other half of the split: a refused TCP connect is a verdict about the
    /// address, so it must stay address-level.
    #[tokio::test]
    async fn a_refused_port_stays_an_address_level_failure() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let context = TlsContext::new().unwrap();
        let error = context
            .probe(
                address.ip(),
                address.port(),
                "example.com",
                TlsMode::Direct,
                None,
                None,
                Duration::from_millis(500),
            )
            .await
            .expect_err("no listener means no probe");

        assert_eq!(
            error.reason(),
            FailureReason::TcpRefused,
            "a closed port is an address verdict: {error}"
        );
        assert!(error.reason().is_ip_level());
    }

    #[test]
    fn fake_sni_client_hello_carries_the_trailing_root_label() {
        // vendor/rustls 保留尾部根标签；上游 rustls 会在这里把它裁掉，
        // 那样配置里的 `host.` 会悄悄变回被过滤的裸名字
        let context = TlsContext::new().unwrap();
        let config = context
            .client_config(
                "huggingface.co",
                TlsMode::FakeSni,
                Some("huggingface.co."),
                None,
            )
            .unwrap();
        let name = dns_name("huggingface.co.").unwrap();
        let mut conn = rustls::ClientConnection::new(config, name).unwrap();
        let mut hello: Vec<u8> = Vec::new();
        conn.write_tls(&mut hello).unwrap();
        assert!(
            hello.windows(15).any(|w| w == b"huggingface.co."),
            "SNI must keep the trailing root label"
        );
    }

    #[tokio::test]
    async fn verify_modes_decide_by_real_name_fake_sni_or_off() {
        use rcgen::{
            BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
            KeyUsagePurpose,
        };
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        use std::io::Write;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        let _root_guard = crate::hooks::extra_root_guard().await;
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let mut leaf_params = CertificateParams::new(vec!["fake.test".to_string()]).unwrap();
        leaf_params.is_ca = IsCa::NoCa;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = leaf_params.signed_by(&leaf_key, &ca_cert, &ca_key).unwrap();

        let root_file = tempfile::NamedTempFile::new().unwrap();
        root_file
            .as_file()
            .write_all(ca_cert.pem().as_bytes())
            .unwrap();
        std::env::set_var("HAKIMI_EXTRA_ROOT_CA", root_file.path());

        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf.der().clone(), ca_cert.der().clone()], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            for _ in 0..3 {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = acceptor.accept(stream).await;
                });
            }
        });

        let context = TlsContext::new().unwrap();
        let real = context
            .connect_with_verify(
                address.ip(),
                address.port(),
                "real.test",
                TlsMode::FakeSni,
                Some("fake.test"),
                None,
                VerifyMode::Real,
                &[ALPN_H2, ALPN_HTTP11],
            )
            .await;
        assert!(real.is_err(), "real-name verification must reject the cert");

        let sni = context
            .connect_with_verify(
                address.ip(),
                address.port(),
                "real.test",
                TlsMode::FakeSni,
                Some("fake.test"),
                None,
                VerifyMode::Sni,
                &[ALPN_H2, ALPN_HTTP11],
            )
            .await;
        assert!(sni.is_ok(), "fake-SNI verification must accept the cert");

        let off = context
            .connect_with_verify(
                address.ip(),
                address.port(),
                "real.test",
                TlsMode::FakeSni,
                Some("fake.test"),
                None,
                VerifyMode::Off,
                &[ALPN_H2, ALPN_HTTP11],
            )
            .await;
        assert!(off.is_ok(), "off must accept the local certificate");

        std::env::remove_var("HAKIMI_EXTRA_ROOT_CA");
        server_task.abort();
    }
}
