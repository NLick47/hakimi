//! Shared fakes and helpers for the decision-engine tests.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;

use crate::cache::CacheManager;
use crate::catalog::RemoteIpProvider;
use crate::config::{ConfigManager, DomainRule, GroupConfig, RoutePolicy, VerifyMode};
use crate::ip_tester::{ConnectError, ProbeSuccess};
use crate::paths::Paths;
use crate::resolver::{DohResolution, EchOutcome, IpResolver};
use crate::status::StatusStore;
use crate::strategy::{IpSource, TlsMode};
use anyhow::Result;

use crate::decision::*;

#[derive(Default)]
pub(super) struct FakeRemote {
    pub(super) ips: Mutex<Option<Vec<IpAddr>>>,
    pub(super) catalog: Mutex<bool>,
}
impl RemoteIpProvider for FakeRemote {
    fn remote_ips(&self, _domain: &str) -> Option<Arc<[IpAddr]>> {
        self.ips.lock().clone().map(Arc::from)
    }
    fn has_ip_catalog(&self) -> bool {
        *self.catalog.lock()
    }
}
#[derive(Default)]
pub(super) struct FakeResolver {
    pub(super) answers: Mutex<VecDeque<Result<DohResolution, String>>>,
    pub(super) uncached_answers: Mutex<VecDeque<Result<DohResolution, String>>>,
    pub(super) doh_calls: AtomicUsize,
    pub(super) uncached_calls: AtomicUsize,
    pub(super) ech_calls: AtomicUsize,
    pub(super) ech_config: Mutex<Option<Vec<u8>>>,
    /// What `borrowed_ech` answers; `None` means the borrow is unavailable.
    pub(super) borrowed_config: Mutex<Option<Vec<u8>>>,
    pub(super) borrowed_calls: AtomicUsize,
    /// Overrides the record the fake resolver claims; `None` means the own one.
    pub(super) ech_kind: Mutex<Option<crate::config::EchSource>>,
}
#[async_trait]
impl IpResolver for FakeResolver {
    async fn doh_ips(&self, _domain: &str) -> Result<DohResolution> {
        self.doh_calls.fetch_add(1, Ordering::SeqCst);
        match self.answers.lock().pop_front() {
            Some(Ok(answer)) => Ok(answer),
            Some(Err(error)) => Err(anyhow::anyhow!(error)),
            None => Err(anyhow::anyhow!("no answer queued")),
        }
    }

    async fn doh_ips_uncached(&self, _domain: &str) -> Result<DohResolution> {
        self.uncached_calls.fetch_add(1, Ordering::SeqCst);
        match self.uncached_answers.lock().pop_front() {
            Some(Ok(answer)) => Ok(answer),
            Some(Err(error)) => Err(anyhow::anyhow!(error)),
            None => Err(anyhow::anyhow!("no uncached answer queued")),
        }
    }

    async fn doh_ech_config(&self, _domain: &str, _allow_shared: bool) -> Result<EchOutcome> {
        self.ech_calls.fetch_add(1, Ordering::SeqCst);
        match self.ech_config.lock().clone() {
            Some(config) => Ok(EchOutcome {
                config,
                kind: self
                    .ech_kind
                    .lock()
                    .unwrap_or(crate::config::EchSource::Own),
                source: crate::strategy::DohSource::Cache,
                endpoint: None,
                stale: false,
            }),
            None => Err(anyhow::anyhow!("no ECH")),
        }
    }

    async fn borrowed_ech(&self) -> Result<EchOutcome> {
        self.borrowed_calls.fetch_add(1, Ordering::SeqCst);
        match self.borrowed_config.lock().clone() {
            Some(config) => Ok(EchOutcome {
                config,
                kind: crate::config::EchSource::Shared,
                source: crate::strategy::DohSource::Cache,
                endpoint: None,
                stale: false,
            }),
            None => Err(anyhow::anyhow!("no borrowed ECH profile")),
        }
    }
}
#[derive(Default)]
pub(super) struct FakeProber {
    pub(super) working: Mutex<HashSet<IpAddr>>,
    pub(super) working_fake_sni: Mutex<HashSet<(IpAddr, Option<String>)>>,
    /// Per-address handshake latency, `10` when absent.
    pub(super) latencies: Mutex<HashMap<IpAddr, u64>>,
    /// Addresses that never answer the TCP handshake.
    pub(super) dead_tcp: Mutex<HashSet<IpAddr>>,
    /// Variants whose TCP leg connects but whose handshake never completes.
    pub(super) stalled_tls: Mutex<Vec<(IpAddr, TlsMode)>>,
    pub(super) tcp_dead_names: Mutex<Vec<(IpAddr, Option<String>)>>,
    /// Variants that answer with a certificate which cannot cover the domain.
    pub(super) bad_cert: Mutex<Vec<(IpAddr, Option<String>)>>,
    pub(super) calls: Mutex<Vec<(IpAddr, TlsMode, Option<String>)>>,
    pub(super) tcp_calls: AtomicUsize,
}
#[async_trait]
impl Prober for FakeProber {
    async fn probe_tls(
        &self,
        ip: IpAddr,
        _port: u16,
        _domain: &str,
        mode: TlsMode,
        sni: Option<&str>,
        _ech: Option<&[u8]>,
        _verify: crate::config::VerifyMode,
        _timeout: Duration,
    ) -> std::result::Result<ProbeSuccess, ConnectError> {
        self.calls
            .lock()
            .push((ip, mode, sni.map(ToOwned::to_owned)));
        if self.dead_tcp.lock().contains(&ip)
            || self
                .tcp_dead_names
                .lock()
                .iter()
                .any(|(dead_ip, dead_sni)| *dead_ip == ip && dead_sni.as_deref() == sni)
        {
            return Err(ConnectError::TcpTimeout);
        }
        if self
            .stalled_tls
            .lock()
            .iter()
            .any(|(stalled_ip, stalled_mode)| *stalled_ip == ip && *stalled_mode == mode)
        {
            return Err(ConnectError::TlsTimeout);
        }
        if self
            .bad_cert
            .lock()
            .iter()
            .any(|(bad_ip, bad_sni)| *bad_ip == ip && bad_sni.as_deref() == sni)
        {
            return Err(ConnectError::CertInvalid {
                detail: "certificate does not cover the domain".into(),
                // The origin answered for a sibling name: that is evidence about
                // the name. An empty list means "no evidence" and retires nothing
                // (see `freeze.rs`), which is a different case on purpose.
                presented: vec!["other.example.com".into()],
                expected: Some("example.com".into()),
            });
        }
        let works = match mode {
            TlsMode::FakeSni => self
                .working_fake_sni
                .lock()
                .contains(&(ip, sni.map(ToOwned::to_owned))),
            _ => self.working.lock().contains(&ip),
        };
        if works {
            Ok(ProbeSuccess {
                latency_ms: self.latencies.lock().get(&ip).copied().unwrap_or(10),
                alpn: None,
            })
        } else {
            Err(ConnectError::TlsReset("blocked".into()))
        }
    }

    async fn probe_tcp(
        &self,
        ip: IpAddr,
        _port: u16,
        _timeout: Duration,
    ) -> std::result::Result<u64, ConnectError> {
        self.tcp_calls.fetch_add(1, Ordering::SeqCst);
        if self.working.lock().contains(&ip) {
            Ok(5)
        } else {
            Err(ConnectError::TcpRefused)
        }
    }
}
pub(super) struct Harness {
    pub(super) _dir: tempfile::TempDir,
    pub(super) config: Arc<ConfigManager>,
    pub(super) engine: Arc<DecisionEngine>,
    pub(super) cache: Arc<CacheManager>,
    pub(super) remote: Arc<FakeRemote>,
    pub(super) prober: Arc<FakeProber>,
    pub(super) resolver: Arc<FakeResolver>,
}
pub(super) fn harness(group_domains: &[&str], default_route: RoutePolicy) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    paths.ensure().unwrap();
    let config = Arc::new(ConfigManager::load_or_create(&paths).unwrap());
    config
        .upsert_group(GroupConfig {
            id: "test".into(),
            name: "Test".into(),
            domains: group_domains
                .iter()
                .map(|domain| DomainRule::new(*domain))
                .collect(),
            enabled: true,
            homepage: None,
            default_route,
            verify: VerifyMode::Real,
            hidden: false,
        })
        .unwrap();
    let cache = Arc::new(CacheManager::load(paths.state_file()).unwrap());
    let remote = Arc::new(FakeRemote::default());
    let prober = Arc::new(FakeProber::default());
    let resolver = Arc::new(FakeResolver::default());
    let status = Arc::new(StatusStore::new());
    let engine = DecisionEngine::new(
        config.clone(),
        cache.clone(),
        remote.clone(),
        resolver.clone(),
        prober.clone(),
        status,
    );
    Harness {
        _dir: dir,
        config,
        engine,
        cache,
        remote,
        prober,
        resolver,
    }
}
pub(super) fn test_plan(mode: TlsMode, sni: Option<&str>) -> ConnectPlan {
    ConnectPlan {
        domain: "example.com".into(),
        group_id: "test".into(),
        ip: "1.1.1.1".parse().unwrap(),
        port: 443,
        mode,
        sni: sni.map(ToOwned::to_owned),
        verify: Default::default(),
        ech_config: None,
        ech_source: None,
        tls: true,
        source: IpSource::Remote,
        rule_index: None,
    }
}
