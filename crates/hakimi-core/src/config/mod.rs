use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Serialize};

use crate::domain::{normalize_hostname, DomainMatcher, DomainPattern};
use crate::paths::Paths;
use crate::strategy::TlsMode;
use crate::user_ips::{canonicalize_entries, validate_entries, UserIpTable};
use crate::util::{atomic_write_json, decode_key_material, now, read_json};

mod migrate;
pub mod transfer;

pub use migrate::SCHEMA_VERSION;

pub const MAX_GROUPS: usize = 128;
pub const MAX_DOMAINS_PER_GROUP: usize = 512;
pub const MAX_TOTAL_DOMAINS: usize = 5000;
pub const MAX_CUSTOM_DOH: usize = 32;
pub const MAX_ROUTE_ATTEMPTS: usize = 8;
pub const MAX_SNI_HOSTS_PER_ATTEMPT: usize = 16;

/// Default remote IP catalog, shared by the desktop and Android builds.
pub const DEFAULT_CATALOG_IP: &str = "https://gitee.com/mom09/hakimi/raw/master/ips.json";

/// Default remote DoH catalog, shared by the desktop and Android builds.
pub const DEFAULT_CATALOG_DOH: &str = "https://gitee.com/mom09/hakimi/raw/master/doh.json";

/// Default source of the download mirror list, shared by every build.
pub const DEFAULT_MIRROR_SOURCE: &str = "https://gitee.com/mom09/hakimi/raw/master/mirrors.json";

/// Default source of the per-connection throttling list, shared by every build.

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AppConfig {
    pub doh: DohConfig,
    pub catalogs: CatalogSources,
    pub proxy: ProxyConfig,
    pub groups: Vec<GroupConfig>,
    /// Group id to its position in `groups`.
    ///
    /// Resolving a group used to scan the list, and the routing path resolves
    /// one per new connection. The index is rebuilt whenever the config is
    /// canonicalised, so it always describes the groups next to it.
    #[serde(skip)]
    pub(crate) group_index: HashMap<String, usize>,
    /// Monotonic local catalog revision. Incremented when accepted remote IP catalog content
    /// changes; cached IPs remember the revision that produced them.
    pub catalog_version: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub user_ips: BTreeMap<String, Vec<IpAddr>>,
    pub advanced: AdvancedConfig,
    pub log: LogConfig,
    /// Shape version of this file. Missing on old files (reads as 0);
    /// migrations bring it up to `SCHEMA_VERSION` on load.
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
}

fn default_schema_version() -> u32 {
    0
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            doh: DohConfig::default(),
            catalogs: CatalogSources::default(),
            proxy: ProxyConfig::default(),
            groups: default_groups(),
            group_index: HashMap::new(),
            catalog_version: 0,
            user_ips: BTreeMap::new(),
            advanced: AdvancedConfig::default(),
            log: LogConfig::default(),
            schema_version: migrate::SCHEMA_VERSION,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DohConfig {
    pub primary: String,
    pub fallback: String,
    pub custom: Vec<DohEndpoint>,
}

impl Default for DohConfig {
    fn default() -> Self {
        Self {
            primary: "https://doh.cleanbrowsing.org/doh/security-filter/".to_string(),
            fallback: "https://doh.applied-privacy.net/query".to_string(),
            custom: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DohEndpoint {
    pub name: String,
    pub url: String,
    pub bootstrap_ip: Option<IpAddr>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for DohEndpoint {
    fn default() -> Self {
        Self {
            name: String::new(),
            url: String::new(),
            bootstrap_ip: None,
            enabled: true,
        }
    }
}

impl DohEndpoint {
    pub fn display_name(&self) -> String {
        if !self.name.trim().is_empty() {
            return self.name.clone();
        }
        url::Url::parse(&self.url)
            .ok()
            .and_then(|url| url.host_str().map(ToOwned::to_owned))
            .unwrap_or_else(|| self.url.clone())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct CatalogSources {
    /// Primary remote IP catalog. Empty disables remote IP catalogs.
    pub ip: String,
    /// Primary remote DoH catalog. Empty disables the remote DoH catalog.
    pub doh: String,
    pub ip_mirrors: Vec<String>,
    pub doh_mirrors: Vec<String>,
    /// Optional Ed25519 public key (base64 or hex, 32 bytes). When set, catalog signatures
    /// are mandatory and a failing signature keeps the previous cache.
    pub signature_public_key: Option<String>,
    /// Optional signature URL. Defaults to `<catalog url>.sig`.
    pub signature_url: Option<String>,
    pub timeout_secs: u64,
}

impl Default for CatalogSources {
    fn default() -> Self {
        Self {
            ip: DEFAULT_CATALOG_IP.to_string(),
            doh: DEFAULT_CATALOG_DOH.to_string(),
            ip_mirrors: Vec::new(),
            doh_mirrors: Vec::new(),
            signature_public_key: None,
            signature_url: None,
            timeout_secs: 5,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    #[default]
    Pac,
    Http,
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ProxyConfig {
    pub mode: ProxyMode,
    pub port: u16,
    pub bind: IpAddr,
    /// Apply/restore the OS proxy setting when the runtime starts/stops.
    pub takeover: bool,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            mode: ProxyMode::Pac,
            port: 8443,
            bind: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            takeover: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct AdvancedConfig {
    /// Fake SNI candidates in order. An empty string means "send no SNI".
    pub fake_sni_candidates: Vec<String>,
    /// Maximum number of catalog/last-good candidates. If all of them fail,
    /// one DoH fallback wave may add up to the same number again.
    pub max_candidates_per_domain: usize,
    pub ip_timeout_ms: u64,
    pub last_good_days: i64,
    /// Concurrent startup warm-up connections. Higher values shorten cold start but generate
    /// more simultaneous DNS/TLS traffic.
    pub prewarm_concurrency: usize,
    /// How long a selected route (IP + TLS strategy) is reused for new upstream connections.
    /// Established pooled connections are reused independently of this value.
    pub plan_cache_secs: u64,
    /// Idle timeout for pooled upstream HTTP/1.1 and HTTP/2 connections.
    pub upstream_idle_secs: u64,
    /// Maximum idle HTTP/1.1 connections kept per authority. Image hosts in
    /// `http1Hosts` use at least `http1MaxConcurrent` instead, so a following
    /// image burst can reuse the connections it just opened.
    pub upstream_max_idle_per_host: usize,
    /// Host patterns forced to HTTP/1.1 upstream. Patterns use the same rules
    /// as group domains (`*.example.com`).
    pub http1_hosts: Vec<String>,
    /// Maximum concurrent upstream requests (and therefore connections) per `http1Hosts`
    /// authority. Too many simultaneous TLS connections make image loading worse.
    pub http1_max_concurrent: usize,
    /// Deadline for the upstream response headers. Covers only the header wait, never
    /// the streamed body. Guards against half-dead connections that accept the request
    /// but never answer.
    pub upstream_header_timeout_secs: u64,
    /// Ceiling on simultaneous new upstream handshakes (TCP+TLS+HTTP/2 setup).
    /// A page load fires many requests for one authority at once; capping the
    /// handshakes keeps a lossy path from dropping a burst of ClientHellos.
    pub max_handshake_concurrency: usize,
    /// Segmented downloads for large files (release assets, source archives)
    pub download: DownloadConfig,
    /// Local raw-TCP relay for clients that cannot use an HTTP proxy, such as
    /// `cloudflared`. Off by default: when disabled the runtime binds no port
    /// and spawns no task.
    pub relay: RelayConfig,
    /// Desktop launch behavior. The CLI ignores it and the Android build has
    /// its own launcher.
    pub startup: StartupConfig,
    /// Image requests rewritten onto another host (`base + path`). The first
    /// enabled rule whose hosts and path prefixes both match wins.
    pub image_relays: Vec<ImageRelayRule>,
}

/// One rewrite rule: requests for `hosts` go to `base` with the same path.
///
/// The mapped endpoint is expected to be a prefix-style relay (a Cloudflare
/// worker, a self-hosted gateway). Rules that need the path re-arranged are
/// deliberately out of scope: a template language would cost more than it
/// buys, and every relay that can be deployed today is prefix-style.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ImageRelayRule {
    /// Stable anchor the UI edits by; must be unique across rules.
    pub id: String,
    pub enabled: bool,
    /// Host patterns (`example.com`, `*.example.com`).
    pub hosts: Vec<String>,
    /// Path prefixes this rule applies to; empty means every path. Thumbnails
    /// and rendered sizes share the host with the original, so a relay that is
    /// only worth it for full-size art filters here.
    pub paths: Vec<String>,
    /// Prefix the path is appended to, e.g. `https://relay.example/pximg`.
    pub base: String,
    /// Sent as `Referer` when set; image CDNs check it.
    pub referer: Option<String>,
    /// Overrides the browser's `User-Agent` when set. Some relays gate on it.
    pub user_agent: Option<String>,
    /// Serve the origin URL when the relay errors or refuses.
    pub fallback_direct: bool,
    /// How long the relay may take to answer with headers before the request
    /// falls back. A body already streaming is never cut off.
    pub timeout_ms: u64,
}

impl ImageRelayRule {
    /// The relay the app ships with: full-size pixiv art and the previews the
    /// artwork page renders go through the project's Cloudflare worker;
    /// thumbnails stay on the origin, where their size does not justify the
    /// extra hop.
    ///
    /// It is a default, not a fixture: the toggle turns it off, editing any
    /// field writes a private copy to the config file, and a relay that stops
    /// answering falls back to the origin by itself.
    pub fn pixiv_default() -> Self {
        Self {
            id: "pixiv".to_string(),
            enabled: true,
            hosts: vec!["i.pximg.net".to_string()],
            paths: vec!["/img-original/".to_string(), "/img-master/".to_string()],
            base: "https://pic-relay.cyou/pximg".to_string(),
            referer: Some("https://www.pixiv.net/".to_string()),
            user_agent: Some("Piku/3.7.0".to_string()),
            fallback_direct: true,
            timeout_ms: 5_000,
        }
    }
}

impl Default for ImageRelayRule {
    fn default() -> Self {
        Self {
            id: String::new(),
            enabled: true,
            hosts: Vec::new(),
            paths: Vec::new(),
            base: String::new(),
            referer: None,
            user_agent: None,
            fallback_direct: true,
            timeout_ms: 5_000,
        }
    }
}

/// How the desktop app starts. The OS entry (Startup-folder shortcut,
/// LaunchAgent or XDG autostart file) always carries `--autostart`, so a login
/// launch is distinguishable from a double-click.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct StartupConfig {
    /// Register the app with the OS login items. The registration is
    /// rewritten on every launch, so moving the executable fixes the entry.
    pub auto_start: bool,
    /// Launch with only the tray icon: no window until the user asks for it.
    pub start_hidden: bool,
    /// Turn acceleration on as part of the launch. Off by default: taking
    /// over the system proxy stays an explicit choice unless opted in.
    pub auto_connect: bool,
}

impl Default for StartupConfig {
    fn default() -> Self {
        Self {
            auto_start: false,
            start_hidden: false,
            auto_connect: false,
        }
    }
}

/// Local raw-TCP relay settings.
///
/// Bytes are copied verbatim, so the client still performs (and validates) its
/// own TLS handshake against the real upstream. This exists because some
/// clients — `cloudflared` in particular — dial out directly, ignore
/// `HTTPS_PROXY`, and need a reachable edge address even when the system
/// resolver is broken.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct RelayConfig {
    pub enabled: bool,
    /// Local address the relay listens on. Required when `enabled`.
    pub listen: Option<SocketAddr>,
    /// Upstream `host:port`. The port defaults to 7844, the tunnel port.
    pub target: Option<String>,
    /// Explicit upstream addresses, tried in order before any lookup. Empty
    /// means "resolve `target`", which is the usual case for a hostname whose
    /// system-resolver answer is what is broken.
    pub candidates: Vec<IpAddr>,
    /// Resolve `target` over DoH before falling back to the system resolver.
    pub use_doh: bool,
}

impl Default for RelayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: None,
            target: None,
            candidates: Vec::new(),
            use_doh: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct DownloadConfig {
    pub enabled: bool,
    /// Responses below this size stay on one connection
    pub min_size_bytes: u64,
    /// Segment connections, clamped to 2..=12 at use
    pub segments: usize,
    /// Dynamic chunk size: a slow connection simply claims fewer chunks
    pub chunk_bytes: u64,
    /// A read with no progress for this long is abandoned and re-dialled
    pub stall_timeout_secs: u64,
    /// Process-wide segment connection cap, shared by concurrent downloads.
    /// Values below 4 are raised to 4 when the manager is built, and the cap is
    /// fixed for the lifetime of a running proxy.
    pub max_conns: usize,
    /// Remote JSON listing the mirror prefixes. Empty disables mirroring;
    /// a failed fetch falls back to the last good cache, then the built-in one.
    /// See [`crate::mirror`]
    pub mirror_source: String,
}

impl Default for DownloadConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            // below two chunk floors a split degenerates to one stream, so the
            // floor keeps the range probe off files that cannot be split
            min_size_bytes: 512 * 1024,
            // The engine tiers this ceiling by route and size: mirrors stay at
            // 6, small direct downloads at 8, large direct ones reach 12
            segments: 12,
            // Each chunk is one HTTP request. At 128 KiB a 10 MB asset paid
            // ~80 round trips, so on a 300–450 ms link the request latency
            // dominated and six connections could not fill the pipe. 512 KiB
            // keeps the progress granularity while cutting the request count
            // by four.
            chunk_bytes: 512 * 1024,
            stall_timeout_secs: 20,
            max_conns: 32,
            mirror_source: DEFAULT_MIRROR_SOURCE.to_string(),
        }
    }
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            // No empty candidate here: a ClientHello without SNI fails twice
            // over (GFW reset, plus a default certificate that cannot match
            // the target domain). Routes that benefit from it list it
            // explicitly, e.g. the ao3 group on Cloudflare's default zone.
            fake_sni_candidates: vec!["www.bing.com".to_string()],
            max_candidates_per_domain: 8,
            ip_timeout_ms: 2_000,
            last_good_days: 7,
            prewarm_concurrency: 8,
            plan_cache_secs: 600,
            // A lean background profile: idle connections are the biggest
            // per-connection cost, and the proxy sits idle most of the time.
            upstream_idle_secs: 120,
            upstream_max_idle_per_host: 8,
            http1_hosts: vec![
                "i.pximg.net".to_string(),
                "booth.pximg.net".to_string(),
                "s.pximg.net".to_string(),
                "*.githubassets.com".to_string(),
            ],
            http1_max_concurrent: 32,
            upstream_header_timeout_secs: 60,
            max_handshake_concurrency: 8,
            download: DownloadConfig::default(),
            relay: RelayConfig::default(),
            startup: StartupConfig::default(),
            image_relays: vec![ImageRelayRule::pixiv_default()],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct LogConfig {
    pub level: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
        }
    }
}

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
        /// Certificate verification for this masked-SNI attempt.
        ///
        /// It is a property of the attempt on purpose: `direct` and `ech` always
        /// verify against the real name, and a route without a masked attempt
        /// therefore cannot carry a meaningless verification mode.
        #[serde(default)]
        verify: VerifyMode,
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
            Self::Sni { sni, .. } => Some(sni),
            _ => None,
        }
    }

    /// The verification mode this attempt actually uses. `direct` and `ech`
    /// verify the real name and ignore the field entirely.
    pub fn verify(&self) -> VerifyMode {
        match self {
            Self::Sni { verify, .. } => *verify,
            Self::Direct | Self::Ech { .. } => VerifyMode::Real,
        }
    }

    pub fn sni_with_verify(sni: Vec<String>, verify: VerifyMode) -> Self {
        Self::Sni { sni, verify }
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

    /// The verification mode of the route's masked-SNI attempt.
    ///
    /// The editor exposes one selector per site, so every masked attempt of a
    /// route shares it. `None` means the route never masks the name, and the
    /// selector has nothing to write.
    pub fn masked_verify(&self) -> Option<VerifyMode> {
        self.attempts.iter().find_map(|attempt| match attempt {
            RouteAttempt::Sni { verify, .. } => Some(*verify),
            _ => None,
        })
    }

    /// Write the selector's value onto every masked-SNI attempt. Returns whether
    /// anything changed, so a no-op edit does not invalidate live routes.
    pub fn set_masked_verify(&mut self, verify: VerifyMode) -> bool {
        let mut changed = false;
        for attempt in &mut self.attempts {
            if let RouteAttempt::Sni { verify: slot, .. } = attempt {
                if *slot != verify {
                    *slot = verify;
                    changed = true;
                }
            }
        }
        changed
    }

    pub fn auto() -> Self {
        Self::new(vec![
            RouteAttempt::Direct,
            RouteAttempt::Ech {
                ech: EchSource::Shared,
            },
            RouteAttempt::Sni {
                sni: Vec::new(),
                verify: VerifyMode::Real,
            },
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
        Self::new(vec![
            RouteAttempt::Sni {
                sni: hosts,
                verify: VerifyMode::Real,
            },
            RouteAttempt::Direct,
        ])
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

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GroupConfig {
    pub id: String,
    pub name: String,
    pub domains: Vec<DomainRule>,
    pub enabled: bool,
    /// Canonical page opened by the UI's "visit" button. `None` falls back to
    /// the first exact routed domain, which is the right default for custom
    /// groups but not for presets such as Pixiv (bare `pixiv.net` is not the
    /// canonical `www.pixiv.net` host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Route used by domain rules without an explicit route.
    #[serde(default = "RoutePolicy::auto")]
    pub default_route: RoutePolicy,
    /// Implies `enabled: false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

impl GroupConfig {
    /// Write one verification mode onto every masked-SNI attempt the group owns:
    /// the default route and the explicit route of each rule.
    pub fn set_verify(&mut self, verify: VerifyMode) {
        let mut changed = self.default_route.set_masked_verify(verify);
        for rule in &mut self.domains {
            if let Some(route) = rule.route.as_mut() {
                changed |= route.set_masked_verify(verify);
            }
        }
        let _ = changed;
    }

    /// The verification mode the editor shows: the first masked attempt the
    /// group has, or `real` when it masks nothing.
    pub fn masked_verify(&self) -> VerifyMode {
        self.domains
            .iter()
            .filter_map(|rule| rule.route.as_ref())
            .chain(std::iter::once(&self.default_route))
            .find_map(RoutePolicy::masked_verify)
            .unwrap_or(VerifyMode::Real)
    }
}

impl Default for GroupConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            domains: Vec::new(),
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::auto(),
            hidden: false,
        }
    }
}

impl GroupConfig {
    /// First exact domain, used for startup checks and group status.
    pub fn primary_domain(&self) -> Option<&str> {
        self.domains
            .iter()
            .find(|rule| !rule.pattern.starts_with("*."))
            .map(|rule| rule.pattern.as_str())
    }

    /// First `limit` exact domains, skipping wildcards.
    pub fn probe_domains(&self, limit: usize) -> Vec<&str> {
        self.domains
            .iter()
            .filter(|rule| !rule.pattern.starts_with("*."))
            .take(limit)
            .map(|rule| rule.pattern.as_str())
            .collect()
    }

    pub fn exact_domains(&self) -> impl Iterator<Item = &str> {
        self.domains
            .iter()
            .filter(|rule| !rule.pattern.starts_with("*."))
            .map(|rule| rule.pattern.as_str())
    }

    /// GitHub's edge occasionally answers a valid TLS route with an abuse
    /// page for one address. Only the built-in GitHub group opts into
    /// dropping that candidate; every other site keeps the old behavior.
    pub fn recovers_blocked_ips(&self) -> bool {
        self.id == "github"
    }

    /// Whether an HTTP 403/451 on a non-Direct route is a verdict on the route
    /// mode. Only GitHub opts in: its edge returns block pages that make the
    /// current route unusable. Every other site treats 403/451 as content-level,
    /// because a Cloudflare challenge or WAF 403 must not blacklist the only
    /// route that passes network filtering.
    pub fn rejects_blocked_routes(&self) -> bool {
        self.id == "github"
    }

    pub fn patterns(&self) -> impl Iterator<Item = &str> {
        self.domains.iter().map(|rule| rule.pattern.as_str())
    }

    /// Resolve the route for an already-normalized host (lowercase, no root dot).
    ///
    /// Exact patterns win over wildcards; among wildcards the longest suffix
    /// wins. A rule without a route inherits `default_route`.
    pub fn route_for(&self, host: &str) -> &RoutePolicy {
        let host = host.trim_end_matches('.');
        let mut wildcard: Option<(usize, &DomainRule)> = None;
        for rule in &self.domains {
            if let Some(suffix) = rule.pattern.strip_prefix("*.") {
                if host_matches_suffix(host, suffix) {
                    let labels = suffix.bytes().filter(|byte| *byte == b'.').count() + 1;
                    if wildcard.is_none_or(|(best, _)| labels > best) {
                        wildcard = Some((labels, rule));
                    }
                }
            } else if host.eq_ignore_ascii_case(rule.pattern.as_str()) {
                return rule.route.as_ref().unwrap_or(&self.default_route);
            }
        }
        wildcard
            .map(|(_, rule)| rule.route.as_ref().unwrap_or(&self.default_route))
            .unwrap_or(&self.default_route)
    }

    pub fn domain(&self, pattern: &str) -> Option<&DomainRule> {
        self.domains
            .iter()
            .find(|rule| rule.pattern.eq_ignore_ascii_case(pattern))
    }

    /// Route for a rule index already resolved by [`DomainMatcher`].
    ///
    /// The matcher stores the rule index alongside the group id, so hot paths
    /// that already matched the host can select the per-domain route without
    /// scanning every rule in the group again.
    pub fn route_at(&self, rule_index: usize) -> &RoutePolicy {
        self.domains
            .get(rule_index)
            .and_then(|rule| rule.route.as_ref())
            .unwrap_or(&self.default_route)
    }

    pub fn route_modes(&self, host: &str) -> Vec<TlsMode> {
        self.route_modes_for(self.route_for(host))
    }

    /// The configured modes of the route selected by [`Self::route_at`].
    pub fn route_modes_at(&self, rule_index: usize) -> Vec<TlsMode> {
        self.route_modes_for(self.route_at(rule_index))
    }

    fn route_modes_for(&self, route: &RoutePolicy) -> Vec<TlsMode> {
        route.attempts.iter().map(RouteAttempt::mode).collect()
    }

    /// True when any route in this group may fall back to Cloudflare's shared
    /// ECH config. Startup uses this to prefetch it once per group.
    pub fn uses_shared_ech(&self) -> bool {
        let uses_shared = |route: &RoutePolicy| {
            route
                .attempts
                .iter()
                .any(|attempt| attempt.ech_source() == Some(EchSource::Shared))
        };
        uses_shared(&self.default_route)
            || self
                .domains
                .iter()
                .filter_map(|rule| rule.route.as_ref())
                .any(uses_shared)
    }
}

fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    let host = host.as_bytes();
    let suffix = suffix.as_bytes();
    host.len() > suffix.len()
        && host[host.len() - suffix.len() - 1] == b'.'
        && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// True when `pattern` already is exactly what [`DomainPattern::parse`] would
/// return, so canonicalizing it can be skipped without allocating. A pattern
/// this plain cannot be rewritten, only rejected — and rejecting is
/// [`AppConfig::validate`]'s job.
fn is_canonical_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.ends_with('.')
        && pattern.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'*')
        })
}

fn default_true() -> bool {
    true
}

pub fn default_groups() -> Vec<GroupConfig> {
    fn group(
        id: &str,
        name: &str,
        domains: Vec<DomainRule>,
        default_route: RoutePolicy,
        enabled: bool,
        homepage: &str,
    ) -> GroupConfig {
        GroupConfig {
            id: id.to_string(),
            name: name.to_string(),
            domains,
            enabled,
            homepage: Some(homepage.to_string()),
            default_route,
            hidden: false,
        }
    }

    let plain = |pattern: &str| DomainRule::new(pattern);
    let ech = |pattern: &str| DomainRule::routed(pattern, RoutePolicy::ech_shared());

    let mut groups = vec![
        group(
            "github",
            "GitHub",
            vec![
                plain("github.com"),
                plain("api.github.com"),
                // The default certificate on the shared GitHub edge does not
                // cover gist; api.github.com makes it serve the *.github.com
                // wildcard, which does.
                DomainRule::routed(
                    "gist.github.com",
                    RoutePolicy::sni(vec!["api.github.com".to_string()]),
                ),
                plain("codeload.github.com"),
                plain("raw.githubusercontent.com"),
                plain("*.githubusercontent.com"),
                plain("*.githubassets.com"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://github.com/",
        ),
        group(
            "pixiv",
            "Pixiv",
            vec![
                ech("pixiv.net"),
                ech("www.pixiv.net"),
                ech("*.pixiv.net"),
                plain("i.pximg.net"),
                plain("s.pximg.net"),
                plain("booth.pximg.net"),
                plain("*.pximg.net"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://www.pixiv.net/",
        ),
        group(
            "ao3",
            "AO3",
            vec![
                plain("archiveofourown.org"),
                plain("www.archiveofourown.org"),
                plain("*.archiveofourown.org"),
            ],
            RoutePolicy::sni(vec!["".to_string(), "archiveofourown.org.".to_string()]),
            true,
            "https://archiveofourown.org/",
        ),
        group(
            "eh",
            "E-Hentai",
            vec![
                plain("e-hentai.org"),
                // ExHentai only answers with a valid certificate through ECH;
                // plain direct or fake SNI fails certificate validation.
                ech("exhentai.org"),
                plain("*.e-hentai.org"),
                ech("*.exhentai.org"),
                plain("ehgt.org"),
                plain("*.ehgt.org"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://e-hentai.org/",
        ),
        group(
            "hitomi",
            "Hitomi",
            vec![
                plain("hitomi.la"),
                plain("*.hitomi.la"),
                plain("ltn.gold-usergeneratedcontent.net"),
                plain("*.gold-usergeneratedcontent.net"),
            ],
            RoutePolicy::auto(),
            true,
            "https://hitomi.la/",
        ),
        group(
            "hanime",
            "Hanime",
            vec![
                plain("hanime.tv"),
                plain("www.hanime.tv"),
                plain("*.hanime.tv"),
            ],
            RoutePolicy::auto(),
            true,
            "https://hanime.tv/",
        ),
        group(
            "steam",
            "Steam",
            vec![
                plain("store.steampowered.com"),
                plain("steamcommunity.com"),
                plain("*.steamcommunity.com"),
                plain("*.steampowered.com"),
                plain("*.steamstatic.com"),
                plain("steamcdn-a.akamaihd.net"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://store.steampowered.com/",
        ),
        group(
            "hf",
            "Hugging Face",
            vec![
                DomainRule::routed(
                    "huggingface.co",
                    RoutePolicy::sni(vec![
                        "huggingface.co.".to_string(),
                        "www.huggingface.co.".to_string(),
                    ]),
                ),
                DomainRule::routed(
                    "www.huggingface.co",
                    RoutePolicy::sni(vec![
                        "huggingface.co.".to_string(),
                        "www.huggingface.co.".to_string(),
                    ]),
                ),
                DomainRule::routed(
                    "*.huggingface.co",
                    RoutePolicy::sni(vec![
                        "huggingface.co.".to_string(),
                        "www.huggingface.co.".to_string(),
                    ]),
                ),
                DomainRule::routed("*.hf.co", RoutePolicy::direct()),
            ],
            RoutePolicy::sni(vec![
                "huggingface.co.".to_string(),
                "www.huggingface.co.".to_string(),
            ]),
            true,
            "https://huggingface.co/",
        ),
        group(
            "x-com",
            "X",
            vec![
                ech("twitter.com"),
                ech("x.com"),
                ech("*.x.com"),
                ech("t.co"),
                // The web app's entry bundle, styles and fonts live on
                // abs.twimg.com; without these the page never boots.
                // Fastly/Meta-fronted with no ECH RR: keep the auto default.
                plain("*.twimg.com"),
            ],
            RoutePolicy::auto(),
            true,
            "https://x.com/",
        ),
        group(
            "google",
            "Google",
            vec![
                DomainRule::routed(
                    "www.google.com",
                    RoutePolicy::sni(vec!["www.google.com.".to_string()]),
                ),
                DomainRule::routed(
                    "www.google.com.hk",
                    RoutePolicy::sni(vec!["www.google.com.hk.".to_string()]),
                ),
                DomainRule::routed(
                    "accounts.google.com",
                    RoutePolicy::sni(vec!["accounts.google.com.".to_string()]),
                ),
                plain("accounts.google.com.hk"),
            ],
            RoutePolicy::sni(vec![
                "www.google.com.".to_string(),
                "www.google.com.hk.".to_string(),
            ]),
            true,
            "https://www.google.com.hk/",
        ),
        group(
            "gmail",
            "Gmail",
            vec![
                DomainRule::routed(
                    "mail.google.com",
                    RoutePolicy::sni(vec!["mail.google.com.".to_string()]),
                ),
                plain("*.gstatic.com"),
                plain("*.googleusercontent.com"),
                plain("workspace.google.com"),
                plain("contacts.google.com"),
                plain("calendar.google.com"),
            ],
            RoutePolicy::sni(vec!["g.cn".to_string()]),
            true,
            "https://mail.google.com/",
        ),
        group(
            "chrome-web-store",
            "Chrome Web Store",
            vec![
                plain("chromewebstore.google.com"),
                plain("chrome.google.com"),
                // Extension downloads; the install button needs it.
                plain("clients2.google.com"),
                plain("clients6.google.com"),
            ],
            RoutePolicy::sni(vec!["g.cn".to_string()]),
            true,
            "https://chromewebstore.google.com/",
        ),
        group(
            "translate",
            "Google Translate",
            vec![
                plain("translate.google.com"),
                DomainRule::routed("translate.googleapis.com", RoutePolicy::direct()),
                DomainRule::routed("translate-pa.googleapis.com", RoutePolicy::direct()),
            ],
            RoutePolicy::sni(vec!["translate.google.com.".to_string()]),
            true,
            "https://translate.google.com/",
        ),
    ];
    // Fake SNI, so verification follows the SNI.
    for id in ["gmail", "chrome-web-store"] {
        if let Some(group) = groups.iter_mut().find(|group| group.id == id) {
            group.set_verify(VerifyMode::Sni);
        }
    }
    groups
}

impl AppConfig {
    /// Fold a group-level `verify` (the pre-`RouteAttempt::Sni { verify }` shape)
    /// into that group's masked-SNI attempts.
    ///
    /// It runs on the raw JSON because the typed model no longer has the field,
    /// which also means an old file cannot silently lose the setting: the caller
    /// deserializes what this returns. An explicit per-attempt value wins, since
    /// it can only come from a newer file. Returns whether anything changed so
    /// the caller can rewrite the file.
    pub fn adopt_legacy_verify(value: &mut serde_json::Value) -> bool {
        fn fold_route(route: &mut serde_json::Value, legacy: &serde_json::Value) -> bool {
            let Some(attempts) = route.get_mut("attempts").and_then(|a| a.as_array_mut()) else {
                return false;
            };
            let mut changed = false;
            for attempt in attempts {
                let Some(object) = attempt.as_object_mut() else {
                    continue;
                };
                if object.get("mode").and_then(|m| m.as_str()) != Some("sni") {
                    continue;
                }
                let explicit = object
                    .get("verify")
                    .and_then(|v| v.as_str())
                    .is_some_and(|mode| mode != "real");
                if explicit {
                    continue;
                }
                object.insert("verify".to_string(), legacy.clone());
                changed = true;
            }
            changed
        }

        let Some(groups) = value.get_mut("groups").and_then(|g| g.as_array_mut()) else {
            return false;
        };
        let mut changed = false;
        for group in groups {
            let Some(object) = group.as_object_mut() else {
                continue;
            };
            let Some(legacy) = object.remove("verify") else {
                continue;
            };
            changed = true;
            let Ok(mode) = serde_json::from_value::<VerifyMode>(legacy) else {
                continue;
            };
            let legacy = serde_json::to_value(mode).unwrap_or(serde_json::Value::Null);
            if let Some(route) = object.get_mut("defaultRoute") {
                fold_route(route, &legacy);
            }
            if let Some(rules) = object.get_mut("domains").and_then(|d| d.as_array_mut()) {
                for rule in rules {
                    if let Some(route) = rule.get_mut("route") {
                        fold_route(route, &legacy);
                    }
                }
            }
        }
        changed
    }

    /// Rewrite every domain rule to the canonical spelling the matcher already
    /// matches with (trim, lowercase, IDNA, no trailing root dot).
    ///
    /// [`Self::route_for`] compares the raw rule string while
    /// [`DomainMatcher`](crate::domain::DomainMatcher) normalizes it, so a rule
    /// typed as `Example.com.` is selected by the matcher and then silently
    /// ignored by the linear scan: `route_at(index)` and `route_for(host)` would
    /// disagree about the same host. Running this once when a config enters the
    /// process keeps both lookups on one spelling without paying for it on the
    /// routing path. A rule that does not parse is left untouched so
    /// [`Self::validate`] still reports it.
    fn canonicalize(&mut self) {
        for group in &mut self.groups {
            for rule in &mut group.domains {
                if is_canonical_pattern(&rule.pattern) {
                    continue;
                }
                if let Ok(pattern) = DomainPattern::parse(&rule.pattern) {
                    rule.pattern = pattern.as_str().to_owned();
                }
            }
        }
        for rule in &mut self.advanced.image_relays {
            // A trailing slash would turn the prefix into `//path`.
            rule.base = rule.base.trim().trim_end_matches('/').to_string();
            for host in &mut rule.hosts {
                if is_canonical_pattern(host) {
                    continue;
                }
                if let Ok(pattern) = DomainPattern::parse(host) {
                    *host = pattern.as_str().to_owned();
                }
            }
            for path in &mut rule.paths {
                let trimmed = path.trim();
                *path = if trimmed.starts_with('/') {
                    trimmed.to_string()
                } else {
                    format!("/{trimmed}")
                };
            }
        }
        canonicalize_entries(&mut self.user_ips);
        // Rebuild the group index. A duplicated id keeps the first group, the
        // same one a linear scan would have found.
        self.group_index =
            self.groups
                .iter()
                .enumerate()
                .fold(HashMap::new(), |mut index, (position, group)| {
                    index.entry(group.id.clone()).or_insert(position);
                    index
                });
    }

    /// Image relays are hand-editable, so every rule is checked here instead of
    /// failing later as a request that silently goes nowhere.
    fn validate_image_relays(&self) -> Result<()> {
        if self.advanced.image_relays.len() > 8 {
            bail!("advanced.imageRelays supports at most 8 rules");
        }
        let mut mapped: std::collections::HashMap<String, String> =
            std::collections::HashMap::new();
        let mut ids: std::collections::HashSet<String> = std::collections::HashSet::new();
        for rule in &self.advanced.image_relays {
            let id = rule.id.trim();
            if id.is_empty() {
                bail!("advanced.imageRelays entries need a non-empty id");
            }
            if !id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                bail!("advanced.imageRelays id `{id}` may only use letters, digits, `-` and `_`");
            }
            if !ids.insert(id.to_owned()) {
                bail!("advanced.imageRelays id `{id}` is used twice");
            }
            if rule.hosts.is_empty() {
                bail!("advanced.imageRelays.{id}.hosts must not be empty");
            }
            if rule.hosts.len() > 16 {
                bail!("advanced.imageRelays.{id}.hosts supports at most 16 entries");
            }
            for host in &rule.hosts {
                let pattern = DomainPattern::parse(host).with_context(|| {
                    format!("invalid advanced.imageRelays.{id}.hosts entry `{host}`")
                })?;
                if let Some(previous) = mapped.insert(pattern.as_str().to_owned(), id.to_owned()) {
                    bail!("host `{host}` is mapped by both `{previous}` and `{id}`");
                }
            }
            if !rule.enabled {
                // A rule that is off may be half-filled while the user edits it.
                continue;
            }
            if rule.paths.len() > 8 {
                bail!("advanced.imageRelays.{id}.paths supports at most 8 entries");
            }
            if !(500..=30_000).contains(&rule.timeout_ms) {
                bail!("advanced.imageRelays.{id}.timeoutMs must be between 500 and 30000");
            }
            let base = rule.base.trim().trim_end_matches('/');
            if base.is_empty() {
                bail!("advanced.imageRelays.{id}.base must not be empty");
            }
            let uri: http::Uri = base
                .parse()
                .with_context(|| format!("advanced.imageRelays.{id}.base is not a valid URL"))?;
            if uri.scheme_str() != Some("https") {
                bail!("advanced.imageRelays.{id}.base must use https");
            }
            if uri.query().is_some() {
                bail!("advanced.imageRelays.{id}.base must not carry a query");
            }
            let Some(target) = uri.host() else {
                bail!("advanced.imageRelays.{id}.base has no host");
            };
            for host in &rule.hosts {
                if crate::proxy::relay::matches_host(host, target) {
                    bail!("advanced.imageRelays.{id}.base points at a host the rule rewrites");
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        if self.proxy.port == 0 {
            bail!("proxy.port must not be 0");
        }
        if !self.proxy.bind.is_loopback() {
            bail!(
                "proxy.bind must be a loopback address ({} is not)",
                self.proxy.bind
            );
        }
        if !(1..=60).contains(&self.catalogs.timeout_secs) {
            bail!("catalogs.timeoutSecs must be between 1 and 60");
        }
        if !(1..=8).contains(&self.advanced.max_candidates_per_domain) {
            bail!("advanced.maxCandidatesPerDomain must be between 1 and 8");
        }
        if !(200..=10_000).contains(&self.advanced.ip_timeout_ms) {
            bail!("advanced.ipTimeoutMs must be between 200 and 10000");
        }
        if !(1..=30).contains(&self.advanced.last_good_days) {
            bail!("advanced.lastGoodDays must be between 1 and 30");
        }
        if !(1..=32).contains(&self.advanced.prewarm_concurrency) {
            bail!("advanced.prewarmConcurrency must be between 1 and 32");
        }
        if !(10..=86_400).contains(&self.advanced.plan_cache_secs) {
            bail!("advanced.planCacheSecs must be between 10 and 86400");
        }
        if !(10..=86_400).contains(&self.advanced.upstream_idle_secs) {
            bail!("advanced.upstreamIdleSecs must be between 10 and 86400");
        }
        if !(1..=128).contains(&self.advanced.upstream_max_idle_per_host) {
            bail!("advanced.upstreamMaxIdlePerHost must be between 1 and 128");
        }
        if self.advanced.http1_hosts.len() > 128 {
            bail!("advanced.http1Hosts supports at most 128 entries");
        }
        for pattern in &self.advanced.http1_hosts {
            DomainPattern::parse(pattern)
                .with_context(|| format!("invalid advanced.http1Hosts entry `{pattern}`"))?;
        }
        if !(1..=32).contains(&self.advanced.http1_max_concurrent) {
            bail!("advanced.http1MaxConcurrent must be between 1 and 32");
        }
        self.validate_image_relays()?;
        if !(5..=600).contains(&self.advanced.upstream_header_timeout_secs) {
            bail!("advanced.upstreamHeaderTimeoutSecs must be between 5 and 600");
        }
        if !(1..=32).contains(&self.advanced.max_handshake_concurrency) {
            bail!("advanced.maxHandshakeConcurrency must be between 1 and 32");
        }
        if self.advanced.fake_sni_candidates.len() > 16 {
            bail!("advanced.fakeSniCandidates supports at most 16 entries");
        }
        for candidate in &self.advanced.fake_sni_candidates {
            if !candidate.is_empty() {
                normalize_hostname(candidate)
                    .with_context(|| format!("invalid fake SNI candidate `{candidate}`"))?;
            }
        }
        if !self.advanced.download.mirror_source.trim().is_empty() {
            validate_catalog_url(
                &self.advanced.download.mirror_source,
                "advanced.download.mirrorSource",
            )?;
        }
        // Wide enough for existing hand-edited configs, narrow enough that a
        // typo cannot allocate an enormous semaphore or overflow the 32-bit
        // `usize` cast in the segment worker.
        if !(1..=1024).contains(&self.advanced.download.max_conns) {
            bail!("advanced.download.maxConns must be between 1 and 1024");
        }
        if !(1..=64).contains(&self.advanced.download.segments) {
            bail!("advanced.download.segments must be between 1 and 64");
        }
        if !(64 * 1024..=256 * 1024 * 1024).contains(&self.advanced.download.chunk_bytes) {
            bail!("advanced.download.chunkBytes must be between 65536 and 268435456");
        }
        if self.advanced.download.min_size_bytes > 1024 * 1024 * 1024 {
            bail!("advanced.download.minSizeBytes must not exceed 1073741824");
        }
        if !(1..=3600).contains(&self.advanced.download.stall_timeout_secs) {
            bail!("advanced.download.stallTimeoutSecs must be between 1 and 3600");
        }

        // A disabled relay is validated only for shape: a half-written entry
        // must not stop the proxy from starting, since nothing uses it.
        if self.advanced.relay.enabled {
            let listen = self
                .advanced
                .relay
                .listen
                .context("advanced.relay.listen is required when the relay is enabled")?;
            if !listen.ip().is_loopback() {
                bail!(
                    "advanced.relay.listen must be a loopback address ({} is not)",
                    listen.ip()
                );
            }
            if listen.port() == 0 {
                bail!("advanced.relay.listen must not use port 0");
            }
            if listen.port() == self.proxy.port && listen.ip() == self.proxy.bind {
                bail!("advanced.relay.listen must differ from the proxy address");
            }
            let target = self
                .advanced
                .relay
                .target
                .as_deref()
                .map(str::trim)
                .filter(|target| !target.is_empty())
                .context("advanced.relay.target is required when the relay is enabled")?;
            let (host, port) = crate::util::parse_authority(target, 7844)
                .with_context(|| format!("invalid advanced.relay.target `{target}`"))?;
            if host.is_empty() || port == 0 {
                bail!("invalid advanced.relay.target `{target}`");
            }
            if self.advanced.relay.candidates.len() > 64 {
                bail!("advanced.relay.candidates supports at most 64 entries");
            }
        }

        validate_doh_url(&self.doh.primary, "doh.primary")?;
        validate_doh_url(&self.doh.fallback, "doh.fallback")?;
        if self.doh.custom.len() > MAX_CUSTOM_DOH {
            bail!("at most {MAX_CUSTOM_DOH} custom DoH endpoints are supported");
        }
        let mut custom_urls = std::collections::HashSet::new();
        for endpoint in &self.doh.custom {
            validate_doh_url(&endpoint.url, "doh.custom[].url")?;
            if !custom_urls.insert(endpoint.url.trim().to_string()) {
                bail!("duplicate custom DoH URL `{}`", endpoint.url);
            }
            if endpoint.name.trim().is_empty() && endpoint.url.trim().is_empty() {
                bail!("custom DoH entry needs a name or URL");
            }
        }

        for (configured, label) in [
            (Some(self.catalogs.ip.as_str()), "catalogs.ip"),
            (Some(self.catalogs.doh.as_str()), "catalogs.doh"),
        ] {
            if let Some(url) = configured {
                if !url.trim().is_empty() {
                    validate_catalog_url(url, label)?;
                }
            }
        }
        for url in self
            .catalogs
            .ip_mirrors
            .iter()
            .chain(self.catalogs.doh_mirrors.iter())
        {
            validate_catalog_url(url, "catalogs mirrors")?;
        }
        if let Some(key) = &self.catalogs.signature_public_key {
            let bytes = decode_key_material(key)
                .context("catalogs.signaturePublicKey is not valid base64/hex")?;
            if bytes.len() != 32 {
                bail!(
                    "catalogs.signaturePublicKey must decode to 32 bytes (got {})",
                    bytes.len()
                );
            }
        }
        if let Some(url) = &self.catalogs.signature_url {
            validate_catalog_url(url, "catalogs.signatureUrl")?;
        }

        if self.groups.len() > MAX_GROUPS {
            bail!("at most {MAX_GROUPS} groups are supported");
        }
        let mut ids = std::collections::HashSet::new();
        let mut total_domains = 0usize;
        for group in &self.groups {
            validate_group_id(&group.id)?;
            if !ids.insert(group.id.clone()) {
                bail!("duplicate group id `{}`", group.id);
            }
            if group.name.trim().is_empty() {
                bail!("group `{}` has an empty name", group.id);
            }
            if let Some(homepage) = &group.homepage {
                let raw = homepage.trim();
                if !raw.is_empty() {
                    let parsed = url::Url::parse(raw)
                        .with_context(|| format!("group `{}` homepage is not a URL", group.id))?;
                    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                        bail!(
                            "group `{}` homepage must be an absolute http(s) URL",
                            group.id
                        );
                    }
                }
            }
            if group.domains.is_empty() {
                bail!("group `{}` has no domains", group.id);
            }
            if group.domains.len() > MAX_DOMAINS_PER_GROUP {
                bail!(
                    "group `{}` has more than {MAX_DOMAINS_PER_GROUP} domains",
                    group.id
                );
            }
            if !group
                .domains
                .iter()
                .any(|rule| !rule.pattern.starts_with("*."))
            {
                bail!(
                    "group `{}` needs at least one exact domain to act as its primary domain",
                    group.id
                );
            }
            validate_route(
                &group.default_route,
                &format!("group `{}` defaultRoute", group.id),
            )?;
            let mut patterns = std::collections::HashSet::new();
            for rule in &group.domains {
                let pattern = DomainPattern::parse(&rule.pattern)
                    .with_context(|| format!("group `{}`", group.id))?;
                if !patterns.insert(pattern.as_str().to_string()) {
                    bail!(
                        "group `{}` contains duplicate domain `{}`",
                        group.id,
                        rule.pattern
                    );
                }
                if let Some(route) = &rule.route {
                    validate_route(
                        route,
                        &format!("group `{}` domain `{}`", group.id, rule.pattern),
                    )?;
                }
            }
            total_domains += group.domains.len();
        }
        if total_domains > MAX_TOTAL_DOMAINS {
            bail!("more than {MAX_TOTAL_DOMAINS} domains across all groups");
        }

        validate_entries(&self.user_ips, crate::hooks::allow_private_catalog_ips())?;

        if !matches!(
            self.log.level.to_ascii_lowercase().as_str(),
            "trace" | "debug" | "info" | "warn" | "error" | "off"
        ) {
            bail!("log.level must be one of trace/debug/info/warn/error/off");
        }
        Ok(())
    }

    pub fn matcher(&self) -> Result<DomainMatcher> {
        DomainMatcher::from_groups(&self.groups)
    }

    pub fn group(&self, id: &str) -> Option<&GroupConfig> {
        if let Some(index) = self.group_index_of(id) {
            return self.groups.get(index);
        }
        self.groups.iter().find(|group| group.id == id)
    }

    /// The position of the group with this id in [`Self::groups`].
    pub fn group_index_of(&self, id: &str) -> Option<usize> {
        let index = *self.group_index.get(id)?;
        // The index is rebuilt together with the groups, so a mismatch can
        // only come from a caller that renamed a group in place. Checking the
        // id keeps the lookup correct without giving up the constant time.
        self.groups
            .get(index)
            .filter(|group| group.id == id)
            .map(|_| index)
    }

    pub fn group_mut(&mut self, id: &str) -> Option<&mut GroupConfig> {
        self.groups.iter_mut().find(|group| group.id == id)
    }

    pub fn enabled_groups(&self) -> impl Iterator<Item = &GroupConfig> {
        self.groups.iter().filter(|group| group.enabled)
    }
}

fn validate_route(route: &RoutePolicy, label: &str) -> Result<()> {
    if route.attempts.is_empty() {
        bail!("{label} needs at least one attempt");
    }
    if route.attempts.len() > MAX_ROUTE_ATTEMPTS {
        bail!("{label} supports at most {MAX_ROUTE_ATTEMPTS} attempts");
    }
    for (index, attempt) in route.attempts.iter().enumerate() {
        if let RouteAttempt::Sni { sni, .. } = attempt {
            if sni.len() > MAX_SNI_HOSTS_PER_ATTEMPT {
                bail!(
                    "{label} attempt {} supports at most {MAX_SNI_HOSTS_PER_ATTEMPT} SNI hosts",
                    index + 1
                );
            }
            for host in sni {
                if !host.trim().is_empty() {
                    normalize_hostname(host).with_context(|| {
                        format!(
                            "{label} attempt {} has an invalid SNI host `{host}`",
                            index + 1
                        )
                    })?;
                }
            }
        }
    }
    Ok(())
}

pub fn validate_group_id(id: &str) -> Result<()> {
    if id.is_empty() || id.len() > 64 {
        bail!("group id must be between 1 and 64 characters");
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        bail!("group id `{id}` may only contain ASCII letters, digits, `-` and `_`");
    }
    Ok(())
}

pub fn validate_doh_url(raw: &str, label: &str) -> Result<()> {
    let url = url::Url::parse(raw.trim()).with_context(|| format!("{label} is not a URL"))?;
    if url.scheme() != "https" {
        bail!("{label} must use HTTPS (got `{}`)", url.scheme());
    }
    if url.host_str().is_none() {
        bail!("{label} has no host");
    }
    if !url.username().is_empty() || url.password().is_some() {
        bail!("{label} must not contain credentials");
    }
    Ok(())
}

pub fn validate_catalog_url(raw: &str, label: &str) -> Result<()> {
    let url = url::Url::parse(raw.trim()).with_context(|| format!("{label} is not a URL"))?;
    if url.scheme() != "https" && url.scheme() != "http" {
        bail!("{label} must use HTTP or HTTPS (got `{}`)", url.scheme());
    }
    if url.host_str().is_none() {
        bail!("{label} has no host");
    }
    Ok(())
}

/// Thread-safe configuration holder that keeps the derived domain matcher in sync.
pub struct ConfigManager {
    path: PathBuf,
    inner: RwLock<Inner>,
    /// Serializes the read-modify-write of a mutation. Kept separate from
    /// `inner` so the disk write — the expensive part — does not block
    /// readers: every new connection takes `inner.read()`, and holding the
    /// write lock across a `sync_all` stalled all of them for the whole flush.
    write_gate: Mutex<()>,
    revision: AtomicU64,
    /// Publishes every new revision, so watchers (the PAC script rebuilder)
    /// react to a mutation at once instead of polling.
    revision_watch: tokio::sync::watch::Sender<u64>,
}

struct Inner {
    /// Shared immutably: `snapshot()` hands out an `Arc`, so the hot path
    /// (every new connection) never deep-clones the whole configuration.
    config: Arc<AppConfig>,
    matcher: Arc<DomainMatcher>,
    user_table: Arc<UserIpTable>,
}

pub struct RoutingSnapshot {
    pub config: Arc<AppConfig>,
    pub matcher: Arc<DomainMatcher>,
    pub user_ips: Arc<UserIpTable>,
}

/// One entry of a fake-SNI candidate list, normalized the way the dialer wants
/// it: trimmed, lowercase, and `None` for "send no SNI".
pub(crate) fn normalize_sni_candidate(raw: &str) -> Option<String> {
    let value = raw.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_ascii_lowercase())
    }
}

/// The fake-SNI ladder dialled for a route that uses the global candidate list.
///
/// Three names cover the three filter classes; a fourth repeats one of them and
/// costs another handshake for nothing:
///
/// - **no SNI** — servers that serve the real certificate without one;
/// - **`<domain>.`** — name filters that match the bare name exactly; the
///   trailing root label resolves to the same server (the Hugging Face case);
/// - **the configured name** — a normal-looking name that passes SNI filters.
///
/// This is the only definition of the ladder: the cursor generates from it and
/// [`cached_plan`](crate::decision::DecisionEngine::cached_plan) accepts a
/// learned route through [`global_sni_allowed`], so the two cannot disagree
/// about which name a route may dial. The dialer still caps one sweep at three
/// names, so a longer configured list only widens the acceptance check.
pub fn global_sni_ladder(domain: &str, configured: &[String]) -> Vec<Option<String>> {
    let mut out = vec![None, Some(format!("{}.", domain.to_ascii_lowercase()))];
    for candidate in configured {
        let candidate = normalize_sni_candidate(candidate);
        if !out.contains(&candidate) {
            out.push(candidate);
        }
    }
    out
}

/// Whether `sni` is a name [`global_sni_ladder`] would dial for `domain`.
pub fn global_sni_allowed(domain: &str, sni: Option<&str>, configured: &[String]) -> bool {
    let normalized = sni.map(|value| value.trim().to_ascii_lowercase());
    global_sni_ladder(domain, configured)
        .into_iter()
        .any(|candidate| candidate == normalized)
}

/// A shipped group is re-added on load, so a removal would undo itself.
pub fn is_builtin_group(id: &str) -> bool {
    default_groups().iter().any(|group| group.id == id)
}

/// A shipped group's definition belongs to the build, so it is replaced
/// wholesale; only `enabled` and `hidden` carry over.
fn merge_missing_builtin_groups(config: &mut AppConfig) {
    for mut shipped in default_groups() {
        match config
            .groups
            .iter_mut()
            .find(|group| group.id == shipped.id)
        {
            None => config.groups.push(shipped),
            Some(group) => {
                shipped.hidden = group.hidden;
                shipped.enabled = group.enabled && !group.hidden;
                *group = shipped;
            }
        }
    }
}

/// The persisted file keeps only values the user changed, so new defaults
/// reach existing installs.
fn sanitized_persisted_value(config: &AppConfig) -> serde_json::Value {
    let mut value = serde_json::to_value(config).unwrap_or(serde_json::Value::Null);
    let defaults =
        serde_json::to_value(AdvancedConfig::default()).unwrap_or(serde_json::Value::Null);
    let shipped: std::collections::HashMap<String, serde_json::Value> =
        serde_json::to_value(default_groups())
            .ok()
            .and_then(|value| value.as_array().cloned())
            .map(|groups| {
                groups
                    .into_iter()
                    .filter_map(|group| {
                        let id = group.get("id")?.as_str()?.to_string();
                        Some((id, group))
                    })
                    .collect()
            })
            .unwrap_or_default();
    if let Some(object) = value.as_object_mut() {
        if let Some(groups) = object
            .get_mut("groups")
            .and_then(|value| value.as_array_mut())
        {
            groups.retain(|group| {
                let id = group.get("id").and_then(|value| value.as_str());
                match id.and_then(|id| shipped.get(id)) {
                    Some(default) => default != group,
                    None => true,
                }
            });
        }
        if let Some(advanced) = object.get_mut("advanced").and_then(|v| v.as_object_mut()) {
            advanced.retain(|key, current| defaults.get(key) != Some(current));
        }
        if object
            .get("advanced")
            .and_then(|v| v.as_object())
            .is_some_and(|advanced| advanced.is_empty())
        {
            object.remove("advanced");
        }
    }
    value
}

impl ConfigManager {
    pub fn load_or_create(paths: &Paths) -> Result<Self> {
        paths.ensure()?;
        let path = paths.config_file();
        let config = if path.exists() {
            match Self::read_config(&path) {
                Ok(config) => config,
                Err(error) => {
                    // The schema changed while the app is still unreleased. Keep
                    // the old file for inspection instead of refusing to start.
                    // If the backup cannot be made we must NOT fall through and
                    // overwrite the user's file with defaults: that would
                    // silently discard every customised setting.
                    let backup = path.with_file_name(format!(
                        "config.invalid-{}.json",
                        now().format("%Y%m%d-%H%M%S")
                    ));
                    std::fs::rename(&path, &backup).with_context(|| {
                        format!(
                            "could not back up the unreadable config to {}; \
                             leaving the original in place so it can be recovered",
                            backup.display()
                        )
                    })?;
                    tracing::warn!(
                        error = %error,
                        backup = %backup.display(),
                        "config.json does not match this build; regenerating defaults"
                    );
                    let config = AppConfig::default();
                    atomic_write_json(&path, &sanitized_persisted_value(&config))?;
                    config
                }
            }
        } else {
            let config = AppConfig::default();
            atomic_write_json(&path, &sanitized_persisted_value(&config))?;
            config
        };
        Self::new(path, config)
    }

    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let config = Self::read_config(&path)?;
        Self::new(path, config)
    }

    /// Read a config file, applying the migrations that live outside the typed
    /// model (a removed field cannot be migrated after deserialization).
    fn read_config(path: &std::path::Path) -> Result<AppConfig> {
        let mut value: serde_json::Value = read_json(path)?;
        if AppConfig::adopt_legacy_verify(&mut value) {
            tracing::warn!(
                path = %path.display(),
                "config: folded the group-level `verify` into the masked-SNI attempts"
            );
        }
        serde_json::from_value(value).with_context(|| format!("parsing {}", path.display()))
    }

    fn new(path: PathBuf, mut config: AppConfig) -> Result<Self> {
        let applied = migrate::run_migrations(&mut config);
        merge_missing_builtin_groups(&mut config);
        config.canonicalize();
        config.validate()?;
        // Compare raw JSON: the deserialized config differs on every start
        // because `serde(default)` fills in what the file left out.
        let persisted = sanitized_persisted_value(&config);
        let on_disk = std::fs::read_to_string(&path)
            .ok()
            .and_then(|text| serde_json::from_str::<serde_json::Value>(&text).ok());
        if on_disk.as_ref() != Some(&persisted) || !applied.is_empty() {
            if let Err(error) = atomic_write_json(&path, &persisted) {
                tracing::warn!(
                    error = %error,
                    path = %path.display(),
                    "config could not be written back after load"
                );
            }
        }
        let matcher = Arc::new(config.matcher()?);
        let user_table = Arc::new(UserIpTable::new(&config.user_ips));
        Ok(Self {
            path,
            inner: RwLock::new(Inner {
                config: Arc::new(config),
                matcher,
                user_table,
            }),
            write_gate: Mutex::new(()),
            revision: AtomicU64::new(1),
            revision_watch: tokio::sync::watch::channel(1).0,
        })
    }

    /// Monotonically increases on every mutation, so pollers can skip
    /// re-reading the configuration when nothing changed.
    pub fn revision(&self) -> u64 {
        self.revision.load(Ordering::Relaxed)
    }

    /// Fires whenever [`Self::revision`] increases.
    pub fn revision_watch(&self) -> tokio::sync::watch::Receiver<u64> {
        self.revision_watch.subscribe()
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn snapshot(&self) -> Arc<AppConfig> {
        Arc::clone(&self.inner.read().config)
    }

    /// Snapshot the config together with the revision that describes it.
    /// Reading both while holding the inner lock prevents a poller from
    /// caching an old domain set under a newer revision.
    pub fn snapshot_with_revision(&self) -> (Arc<AppConfig>, u64) {
        let inner = self.inner.read();
        (
            Arc::clone(&inner.config),
            self.revision.load(Ordering::Relaxed),
        )
    }

    pub fn matcher(&self) -> Arc<DomainMatcher> {
        Arc::clone(&self.inner.read().matcher)
    }

    pub fn user_ips(&self) -> Arc<UserIpTable> {
        Arc::clone(&self.inner.read().user_table)
    }

    /// Snapshot the routing inputs under one read lock. Routing needs all
    /// three on every cold connection; taking the lock twice is unnecessary.
    pub fn routing_snapshot(&self) -> RoutingSnapshot {
        let inner = self.inner.read();
        RoutingSnapshot {
            config: Arc::clone(&inner.config),
            matcher: Arc::clone(&inner.matcher),
            user_ips: Arc::clone(&inner.user_table),
        }
    }

    pub fn update(&self, mut config: AppConfig) -> Result<()> {
        config.canonicalize();
        config.validate()?;
        let matcher = Arc::new(config.matcher()?);
        let user_table = Arc::new(UserIpTable::new(&config.user_ips));
        // One writer at a time, so disk order and memory order agree. Readers
        // are not gated: they keep using the previous snapshot until the swap.
        let _gate = self.write_gate.lock();
        // Disk first: a failed write leaves memory untouched, exactly as before.
        atomic_write_json(&self.path, &sanitized_persisted_value(&config))?;
        let mut guard = self.inner.write();
        guard.config = Arc::new(config);
        guard.matcher = matcher;
        guard.user_table = user_table;
        // Publish the revision while the new config is still write-locked, so
        // `snapshot_with_revision` can never pair a new config with an old
        // revision (or vice versa).
        self.revision.fetch_add(1, Ordering::Relaxed);
        self.revision_watch
            .send_replace(self.revision.load(Ordering::Relaxed));
        drop(guard);
        Ok(())
    }

    pub fn mutate<F>(&self, f: F) -> Result<AppConfig>
    where
        F: FnOnce(&mut AppConfig) -> Result<()>,
    {
        // Snapshot-modify-overwrite must be serialized as a whole, or two
        // concurrent writers lose each other's changes. The gate — not the
        // RwLock — provides that: the closure and the disk write below run
        // without blocking readers. The closure must not call back into
        // ConfigManager (the gate is not reentrant).
        let _gate = self.write_gate.lock();
        let mut config = (*self.inner.read().config).clone();
        f(&mut config)?;
        config.canonicalize();
        config.validate()?;
        let matcher = Arc::new(config.matcher()?);
        let user_table = Arc::new(UserIpTable::new(&config.user_ips));
        atomic_write_json(&self.path, &sanitized_persisted_value(&config))?;
        {
            let mut guard = self.inner.write();
            guard.config = Arc::new(config.clone());
            guard.matcher = matcher;
            guard.user_table = user_table;
            self.revision.fetch_add(1, Ordering::Relaxed);
            self.revision_watch
                .send_replace(self.revision.load(Ordering::Relaxed));
        }
        Ok(config)
    }

    pub fn set_group_enabled(&self, id: &str, enabled: bool) -> Result<AppConfig> {
        self.mutate(|config| {
            let group = config
                .group_mut(id)
                .with_context(|| format!("unknown group `{id}`"))?;
            group.enabled = enabled;
            Ok(())
        })
    }

    /// Enabling a site clears `hidden`; desktop keeps its own hide/unhide behaviour.
    pub fn set_group_enabled_visible(&self, id: &str, enabled: bool) -> Result<AppConfig> {
        self.mutate(|config| {
            let group = config
                .group_mut(id)
                .with_context(|| format!("unknown group `{id}`"))?;
            group.enabled = enabled;
            if enabled {
                group.hidden = false;
            }
            Ok(())
        })
    }

    /// Hiding implies disabling; unhiding leaves the site disabled.
    pub fn set_group_hidden(&self, id: &str, hidden: bool) -> Result<AppConfig> {
        self.mutate(|config| {
            let group = config
                .group_mut(id)
                .with_context(|| format!("unknown group `{id}`"))?;
            group.hidden = hidden;
            if hidden {
                group.enabled = false;
            }
            Ok(())
        })
    }

    pub fn set_group_default_route(&self, id: &str, route: RoutePolicy) -> Result<AppConfig> {
        self.mutate(|config| {
            let group = config
                .group_mut(id)
                .with_context(|| format!("unknown group `{id}`"))?;
            group.default_route = route;
            Ok(())
        })
    }

    pub fn upsert_group(&self, group: GroupConfig) -> Result<AppConfig> {
        self.mutate(|config| {
            match config.group_mut(&group.id) {
                Some(existing) => *existing = group,
                None => config.groups.push(group),
            }
            Ok(())
        })
    }

    pub fn remove_group(&self, id: &str) -> Result<AppConfig> {
        // The load merge re-adds this id, so success would undo itself.
        if is_builtin_group(id) {
            bail!("builtin group `{id}` cannot be removed; disable it instead");
        }
        self.mutate(|config| {
            let before = config.groups.len();
            config.groups.retain(|group| group.id != id);
            if config.groups.len() == before {
                bail!("unknown group `{id}`");
            }
            Ok(())
        })
    }

    pub fn set_catalog_version(&self, version: u64) -> Result<AppConfig> {
        self.mutate(|config| {
            config.catalog_version = version;
            Ok(())
        })
    }

    pub fn add_custom_doh(&self, endpoint: DohEndpoint) -> Result<AppConfig> {
        self.mutate(|config| {
            config.doh.custom.push(endpoint);
            Ok(())
        })
    }

    pub fn remove_custom_doh(&self, url: &str) -> Result<AppConfig> {
        self.mutate(|config| {
            let before = config.doh.custom.len();
            config.doh.custom.retain(|entry| entry.url != url);
            if config.doh.custom.len() == before {
                bail!("unknown custom DoH URL `{url}`");
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An old file keeps its setting: the group-level mode moves onto every
    /// masked attempt of that group.
    #[test]
    fn the_legacy_group_verify_is_folded_into_the_masked_attempts() {
        let mut value = serde_json::json!({
            "groups": [{
                "id": "custom",
                "name": "Custom",
                "enabled": true,
                "verify": "off",
                "defaultRoute": {"attempts": [
                    {"mode": "sni", "sni": ["www.bing.com"]},
                    {"mode": "direct"},
                ]},
                "domains": [{
                    "pattern": "example.test",
                    "route": {"attempts": [{"mode": "sni", "sni": []}]},
                }],
            }]
        });
        assert!(AppConfig::adopt_legacy_verify(&mut value));
        let group = &value["groups"][0];
        assert!(group.get("verify").is_none(), "the legacy key is gone");
        assert_eq!(group["defaultRoute"]["attempts"][0]["verify"], "off");
        assert_eq!(group["domains"][0]["route"]["attempts"][0]["verify"], "off");

        let config: AppConfig = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(
            config.group("custom").unwrap().masked_verify(),
            VerifyMode::Off
        );
        assert!(
            !AppConfig::adopt_legacy_verify(&mut value),
            "the fold is idempotent"
        );
    }

    #[test]
    fn an_explicit_attempt_verify_wins_over_the_legacy_group_one() {
        let mut value = serde_json::json!({
            "groups": [{
                "id": "custom",
                "verify": "off",
                "defaultRoute": {"attempts": [{"mode": "sni", "verify": "sni"}]},
            }]
        });
        assert!(AppConfig::adopt_legacy_verify(&mut value));
        assert_eq!(value["groups"][0]["defaultRoute"]["attempts"][0]["verify"], "sni");
    }

    #[test]
    fn a_legacy_verify_without_a_masked_attempt_is_dropped() {
        let mut value = serde_json::json!({
            "groups": [{
                "id": "custom",
                "verify": "off",
                "defaultRoute": {"attempts": [{"mode": "direct"}]},
            }]
        });
        assert!(AppConfig::adopt_legacy_verify(&mut value));
        assert!(value["groups"][0].get("verify").is_none());
        assert_eq!(value["groups"][0]["defaultRoute"]["attempts"][0]["mode"], "direct");
        assert!(value["groups"][0]["defaultRoute"]["attempts"][0]
            .get("verify")
            .is_none());
    }

    /// The load path really applies it, and rewrites the file without the key.
    #[test]
    fn loading_an_old_file_folds_the_verify_and_rewrites_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.json");
        std::fs::write(
            &path,
            serde_json::json!({
                "schemaVersion": 7,
                "groups": [{
                    "id": "custom",
                    "name": "Custom",
                    "enabled": true,
                    "verify": "sni",
                    "domains": [{"pattern": "example.test"}],
                    "defaultRoute": {"attempts": [{"mode": "sni", "sni": []}]},
                }],
            })
            .to_string(),
        )
        .unwrap();
        let manager = ConfigManager::load(&path).unwrap();
        let group = manager.snapshot().group("custom").cloned().unwrap();
        assert_eq!(group.masked_verify(), VerifyMode::Sni);

        let on_disk: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        let stored = on_disk["groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|group| group["id"] == "custom")
            .unwrap();
        assert!(stored.get("verify").is_none(), "the legacy key must not be rewritten");
        assert_eq!(stored["defaultRoute"]["attempts"][0]["verify"], "sni");
    }

    /// The verification mode is a property of the masked attempt, so a route
    /// that never masks the name cannot carry one.
    #[test]
    fn the_verify_mode_belongs_to_the_masked_attempt() {
        let mut direct = RoutePolicy::direct();
        assert_eq!(direct.masked_verify(), None);
        assert!(!direct.set_masked_verify(VerifyMode::Off));

        let mut auto = RoutePolicy::auto();
        assert_eq!(auto.masked_verify(), Some(VerifyMode::Real));
        assert!(auto.set_masked_verify(VerifyMode::Off));
        assert_eq!(auto.masked_verify(), Some(VerifyMode::Off));
        let plain = serde_json::to_value(&direct).unwrap();
        assert!(plain.to_string().find("verify").is_none());
        let masked = serde_json::to_value(&auto).unwrap().to_string();
        assert!(masked.contains(r#""verify":"off""#), "{masked}");

        let mut group = GroupConfig {
            id: "g".into(),
            default_route: auto,
            ..GroupConfig::default()
        };
        group.set_verify(VerifyMode::Real);
        assert_eq!(group.masked_verify(), VerifyMode::Real);
    }

    #[test]
    fn the_group_index_points_at_the_same_group_as_a_scan() {
        let mut config = AppConfig::default();
        config.canonicalize();
        for (position, group) in config.groups.iter().enumerate() {
            let index = config
                .group_index_of(&group.id)
                .unwrap_or_else(|| panic!("group {} is missing from the index", group.id));
            assert_eq!(index, position);
            assert_eq!(config.group(&group.id).unwrap().id, group.id);
        }
        assert!(config.group_index_of("no-such-group").is_none());
    }

    #[test]
    fn the_group_index_follows_a_renamed_group() {
        let mut config = AppConfig::default();
        config.canonicalize();
        let position = config
            .groups
            .iter()
            .position(|group| group.id == "pixiv")
            .expect("the default config has a pixiv group");
        let original = config.groups[position].id.clone();
        // A caller that renames a group in place leaves the index pointing at
        // the old name; the lookup must not hand out the wrong group.
        config.groups[position].id = "renamed".into();
        assert!(config.group_index_of(&original).is_none());
        assert!(config.group(&original).is_none());
        // The renamed group is still reachable by its new name after the
        // index is rebuilt.
        config.canonicalize();
        assert!(config.group("renamed").is_some());
    }

    #[test]
    fn the_group_index_keeps_the_first_group_of_a_duplicated_id() {
        let mut config = AppConfig::default();
        config.canonicalize();
        let first = config.group_index_of("pixiv").unwrap();
        // A second group with the same id must not shadow the first one: a
        // linear scan would have found the first.
        config.groups.push(GroupConfig {
            id: "pixiv".into(),
            name: "duplicate".into(),
            domains: Vec::new(),
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::direct(),
            hidden: false,
        });
        config.canonicalize();
        assert_eq!(config.group_index_of("pixiv").unwrap(), first);
    }

    #[test]
    #[ignore = "micro benchmark"]
    fn bench_group_lookup() {
        use std::hint::black_box;

        let mut config = AppConfig::default();
        config.canonicalize();
        // The last group: a scan has to walk the whole list to find it.
        let id = config.groups[config.groups.len() - 1].id.clone();

        crate::bench::measure("config.group.scan", 1_000_000, || {
            black_box(config.groups.iter().find(|group| group.id == id));
        });
        crate::bench::measure("config.group.index.lookup", 1_000_000, || {
            black_box(config.group(&id));
        });

        // The config allows far more groups than the defaults ship. The scan
        // grows with the list, the index does not.
        let mut wide = AppConfig::default();
        wide.canonicalize();
        while wide.groups.len() < MAX_GROUPS {
            let index = wide.groups.len();
            wide.groups.push(GroupConfig {
                id: format!("extra-{index}"),
                name: format!("extra {index}"),
                domains: Vec::new(),
                enabled: true,
                homepage: None,
                default_route: RoutePolicy::direct(),
                hidden: false,
            });
        }
        wide.canonicalize();
        let wide_id = wide.groups[wide.groups.len() - 1].id.clone();
        crate::bench::measure("config.group.scan.128", 200_000, || {
            black_box(wide.groups.iter().find(|group| group.id == wide_id));
        });
        crate::bench::measure("config.group.index.lookup.128", 200_000, || {
            black_box(wide.group(&wide_id));
        });
    }

    #[test]
    fn defaults_validate_and_match_document() {
        let config = AppConfig::default();
        config.validate().unwrap();
        assert_eq!(config.groups.len(), 13);
        let x = config.group("x-com").unwrap();
        assert!(x.enabled);
        assert!(x.domains.iter().any(|rule| rule.pattern == "*.twimg.com"));
        // Cloudflare-fronted X hosts use the shared ECH config; Fastly/Meta
        // twimg hosts have no ECH and stay on the auto default.
        for host in ["twitter.com", "x.com", "api.x.com", "t.co"] {
            assert_eq!(
                x.route_for(host).attempts[0].mode(),
                TlsMode::Ech,
                "{host} must lead with ECH"
            );
        }
        assert_eq!(
            x.route_for("abs.twimg.com").attempts[0].mode(),
            TlsMode::Direct,
            "twimg has no ECH and keeps the auto ladder"
        );
        let translate = config.group("translate").unwrap();
        assert!(translate.enabled);
        assert!(translate
            .domains
            .iter()
            .any(|rule| rule.pattern == "translate.google.com"));
        for host in ["translate.googleapis.com", "translate-pa.googleapis.com"] {
            assert_eq!(
                translate.domain(host).unwrap().route,
                Some(RoutePolicy::direct()),
                "Chrome's built-in translation endpoints stay direct"
            );
        }
        let eh = config.group("eh").unwrap();
        assert!(eh.enabled);
        assert!(config.groups.iter().all(|group| group.enabled));
        assert!(config.group("poipiku").is_none());
        // The adult sites ship enabled with their own CDN domains.
        let hitomi = config.group("hitomi").unwrap();
        assert!(hitomi.enabled);
        assert!(hitomi
            .domains
            .iter()
            .any(|rule| rule.pattern == "*.gold-usergeneratedcontent.net"));
        assert!(config
            .group("hanime")
            .unwrap()
            .domains
            .iter()
            .any(|rule| rule.pattern == "*.hanime.tv"));
        assert_eq!(
            config.group("pixiv").unwrap().homepage.as_deref(),
            Some("https://www.pixiv.net/")
        );
        assert!(config.groups.iter().all(|group| group
            .homepage
            .as_deref()
            .is_some_and(|url| url.starts_with("https://"))));
        assert!(config
            .group("pixiv")
            .unwrap()
            .domains
            .iter()
            .any(|rule| rule.pattern == "s.pximg.net"));
        assert!(config
            .advanced
            .http1_hosts
            .iter()
            .any(|pattern| pattern == "i.pximg.net"));
        assert!(config
            .advanced
            .http1_hosts
            .iter()
            .any(|pattern| pattern == "s.pximg.net"));
        assert!(config
            .advanced
            .http1_hosts
            .iter()
            .any(|pattern| pattern == "*.githubassets.com"));
        assert_eq!(
            config.group("github").unwrap().primary_domain(),
            Some("github.com")
        );
        assert_eq!(
            config.group("pixiv").unwrap().probe_domains(3),
            vec!["pixiv.net", "www.pixiv.net", "i.pximg.net"]
        );
        // Hugging Face: the apex needs the trailing root label to survive the
        // SNI filter, while the download edges under `*.hf.co` are untouched
        // and must stay on a direct route so downloads need no CA.
        let hf = config.group("hf").unwrap();
        assert!(hf.enabled);
        assert_eq!(
            hf.route_for("huggingface.co"),
            &RoutePolicy::sni(vec![
                "huggingface.co.".to_string(),
                "www.huggingface.co.".to_string()
            ])
        );
        assert_eq!(hf.route_for("us.aws.cdn.hf.co"), &RoutePolicy::direct());
        let matcher = config.matcher().unwrap();
        assert_eq!(
            matcher.match_host("raw.githubusercontent.com"),
            Some("github")
        );
        assert_eq!(matcher.match_host("i.pximg.net"), Some("pixiv"));
        // Every Hugging Face download edge is a `*.hf.co` subdomain; the bare
        // apex is never fetched, so it stays out of the group.
        assert_eq!(matcher.match_host("hf.co"), None);
        assert_eq!(matcher.match_host("us.aws.cdn.hf.co"), Some("hf"));
    }

    #[test]
    fn route_at_matches_route_for_for_exact_wildcard_and_default_rules() {
        let default_route = RoutePolicy::sni(Vec::new());
        let group = GroupConfig {
            id: "test".into(),
            name: "Test".into(),
            domains: vec![
                DomainRule::new("exact.example"),
                DomainRule::routed("*.wild.example", RoutePolicy::direct()),
                DomainRule::routed("www.wild.example", RoutePolicy::ech_shared()),
                DomainRule::routed("other.example", RoutePolicy::direct()),
            ],
            enabled: true,
            homepage: None,
            default_route: default_route.clone(),
            hidden: false,
        };
        let config = AppConfig {
            groups: vec![group.clone()],
            ..AppConfig::default()
        };
        let matcher = config.matcher().unwrap();
        for host in [
            "exact.example",
            "a.wild.example",
            "www.wild.example",
            "other.example",
            "unmatched.example",
        ] {
            let Some((_, rule_index)) = matcher.match_entry_normalized(host) else {
                continue;
            };
            assert_eq!(
                group.route_at(rule_index),
                group.route_for(host),
                "the matcher's rule index must select the same route as the linear scan for {host}"
            );
            assert_eq!(
                group.route_modes_at(rule_index),
                group.route_modes(host),
                "the indexed mode list must match the scanned list for {host}"
            );
        }
        assert_eq!(
            group.route_at(group.domains.len()),
            &default_route,
            "an out-of-range index must fall back to the default route"
        );
    }

    /// The matcher normalizes a pattern (trim, lowercase, IDNA, no trailing
    /// root dot) while `route_for` compares the raw string, so a rule typed by
    /// hand with a trailing dot would be selected by the matcher and then
    /// ignored by the linear scan. `validate()` only checks the *normalized*
    /// pattern for duplicates, so such a config.json does load. Going through
    /// the manager is the point: it is the only supported way into a running
    /// instance, and it is what canonicalizes what it reads.
    #[test]
    fn hand_written_patterns_are_canonicalized_so_both_route_lookups_agree() {
        let default_route = RoutePolicy::sni(Vec::new());
        let config = AppConfig {
            groups: vec![GroupConfig {
                id: "test".into(),
                name: "Test".into(),
                domains: vec![
                    DomainRule::routed("Trailing.Example.", RoutePolicy::direct()),
                    DomainRule::routed("  spaced.example  ", RoutePolicy::ech_shared()),
                    DomainRule::routed("*.wild.example.", RoutePolicy::direct()),
                    DomainRule::new("plain.example"),
                ],
                enabled: true,
                homepage: None,
                default_route: default_route.clone(),
                hidden: false,
            }],
            ..AppConfig::default()
        };
        let dir = tempfile::tempdir().unwrap();
        let manager = ConfigManager::new(dir.path().join("config.json"), config).unwrap();
        let config = manager.snapshot();
        let group = config.group("test").unwrap();
        assert_eq!(group.domains[0].pattern, "trailing.example");
        assert_eq!(group.domains[1].pattern, "spaced.example");
        assert_eq!(group.domains[2].pattern, "*.wild.example");
        assert_eq!(group.domains[3].pattern, "plain.example");

        let matcher = manager.matcher();
        for host in [
            "trailing.example",
            "spaced.example",
            "a.wild.example",
            "plain.example",
            "unmatched.example",
        ] {
            let Some((group_id, rule_index)) = matcher.match_entry_normalized(host) else {
                continue;
            };
            assert_eq!(group_id, "test");
            assert_eq!(
                group.route_at(rule_index),
                group.route_for(host),
                "the indexed route must equal the scanned route for {host} (rule {rule_index}: \
                 {:?})",
                group.domains[rule_index].pattern
            );
            assert_eq!(
                group.route_modes_at(rule_index),
                group.route_modes(host),
                "the indexed mode list must equal the scanned list for {host}"
            );
        }
        assert_eq!(
            group.route_for("trailing.example"),
            &RoutePolicy::direct(),
            "the hand-written rule must keep the route the user gave it"
        );
    }

    #[test]
    fn mutations_publish_the_revision_watch() {
        let dir = tempfile::tempdir().unwrap();
        let manager =
            ConfigManager::new(dir.path().join("config.json"), AppConfig::default()).unwrap();
        let mut watch = manager.revision_watch();
        assert!(!watch.has_changed().unwrap());
        manager
            .set_group_enabled("github", false)
            .expect("the built-in group exists");
        assert!(
            watch.has_changed().unwrap(),
            "a mutation must wake the watchers at once"
        );
    }

    /// Canonicalizing must not swallow a bad pattern: `validate` still has to
    /// reject it with the same error as before.
    #[test]
    fn canonicalizing_leaves_invalid_patterns_for_validate_to_reject() {
        let mut config = AppConfig {
            groups: vec![GroupConfig {
                id: "test".into(),
                name: "Test".into(),
                domains: vec![DomainRule::new("bad..example")],
                enabled: true,
                homepage: None,
                default_route: RoutePolicy::direct(),
                hidden: false,
            }],
            ..AppConfig::default()
        };
        config.canonicalize();
        assert_eq!(config.groups[0].domains[0].pattern, "bad..example");
        assert!(config.validate().is_err());
    }

    #[test]
    fn per_domain_routes_select_ech_fake_sni_or_direct() {
        let config = AppConfig::default();
        let pixiv = config.group("pixiv").unwrap();
        assert_eq!(
            pixiv.route_for("www.pixiv.net").attempts[0].mode(),
            TlsMode::Ech
        );
        assert_eq!(
            pixiv.route_for("pixiv.net").attempts[0].mode(),
            TlsMode::Ech
        );
        // pximg hosts inherit the site's fake-SNI default.
        assert_eq!(
            pixiv.route_for("i.pximg.net").attempts[0].mode(),
            TlsMode::FakeSni
        );
        assert_eq!(
            pixiv.route_for("s.pximg.net").attempts[0].mode(),
            TlsMode::FakeSni
        );
        // Exact rules beat the broader wildcard.
        assert_eq!(
            pixiv.route_for("accounts.pixiv.net").attempts[0].mode(),
            TlsMode::Ech
        );
        let ao3 = config.group("ao3").unwrap();
        assert_eq!(
            ao3.route_for("archiveofourown.org").attempts[0].mode(),
            TlsMode::FakeSni
        );
        let eh = config.group("eh").unwrap();
        assert_eq!(
            eh.route_for("e-hentai.org").attempts[0].mode(),
            TlsMode::FakeSni
        );
        assert_eq!(
            eh.route_for("exhentai.org").attempts[0].mode(),
            TlsMode::Ech
        );
        assert_eq!(
            eh.route_for("www.exhentai.org").attempts[0].mode(),
            TlsMode::Ech
        );
        let github = config.group("github").unwrap();
        assert_eq!(
            github.route_for("raw.githubusercontent.com").attempts[0].mode(),
            TlsMode::FakeSni
        );
        // gist needs the api.github.com SNI to receive a certificate that
        // covers gist.github.com.
        assert_eq!(
            github.route_for("gist.github.com").attempts[0],
            RouteAttempt::Sni {
                sni: vec!["api.github.com".to_string()],
                verify: VerifyMode::Real,
            }
        );
        // Hosts that answer directly start with a direct attempt so the
        // common case does not pay for a failed fake-SNI handshake.
        for id in ["hitomi", "hanime"] {
            assert_eq!(
                config.group(id).unwrap().default_route.attempts[0].mode(),
                TlsMode::Direct,
                "{id} should prefer direct"
            );
        }
        let steam = config.group("steam").unwrap();
        assert_eq!(
            steam.route_for("store.steampowered.com").attempts[0].mode(),
            TlsMode::FakeSni
        );
        assert_eq!(
            steam.route_for("steamcommunity.com").attempts[0].mode(),
            TlsMode::FakeSni
        );
    }

    #[test]
    fn only_github_recovers_blocked_ips() {
        let config = AppConfig::default();
        assert!(config.group("github").unwrap().recovers_blocked_ips());
        for id in ["pixiv", "ao3", "eh", "hitomi", "hanime", "steam"] {
            assert!(
                !config.group(id).unwrap().recovers_blocked_ips(),
                "{id} must keep the normal warm-up behavior"
            );
        }
    }

    #[test]
    fn only_github_rejects_blocked_routes() {
        let config = AppConfig::default();
        assert!(config.group("github").unwrap().rejects_blocked_routes());
        for id in [
            "pixiv", "ao3", "eh", "hitomi", "hanime", "steam", "hf",
        ] {
            assert!(
                !config.group(id).unwrap().rejects_blocked_routes(),
                "{id} must treat 403/451 as a content-level response"
            );
        }
        let custom = GroupConfig {
            id: "custom".into(),
            ..GroupConfig::default()
        };
        assert!(!custom.rejects_blocked_routes());
    }

    /// The relay is opt-in. A default config must not carry a listener, and a
    /// half-written relay block must not stop the proxy from starting.
    #[test]
    fn the_relay_is_off_by_default_and_tolerates_a_partial_entry() {
        let config = AppConfig::default();
        assert!(!config.advanced.relay.enabled);
        assert!(config.advanced.relay.listen.is_none());
        assert!(config.advanced.relay.target.is_none());
        // Enabled but empty: validation must reject it.
        let mut enabled = AppConfig::default();
        enabled.advanced.relay.enabled = true;
        assert!(enabled.validate().is_err());
        // Disabled with garbage: still valid, because nothing uses the fields.
        let mut disabled = AppConfig::default();
        disabled.advanced.relay.target = Some("not a host:port".to_string());
        disabled.advanced.relay.listen = Some("0.0.0.0:7844".parse().unwrap());
        assert!(disabled.validate().is_ok());
    }

    /// An enabled relay has to point somewhere reachable and must not collide
    /// with the proxy listener.
    #[test]
    fn an_enabled_relay_is_validated() {
        let mut config = AppConfig::default();
        config.advanced.relay.enabled = true;
        config.advanced.relay.listen = Some("127.0.0.1:7844".parse().unwrap());
        config.advanced.relay.target = Some("region1.v2.argotunnel.com:7844".to_string());
        assert!(config.validate().is_ok());

        // A non-loopback bind would expose an open relay to the LAN.
        config.advanced.relay.listen = Some("0.0.0.0:7844".parse().unwrap());
        assert!(config.validate().is_err());

        config.advanced.relay.listen = Some("127.0.0.1:7844".parse().unwrap());
        // The default proxy port is 8443, so this collides only if moved.
        config.proxy.port = 7844;
        assert!(config.validate().is_err());

        config.proxy.port = 8443;
        config.advanced.relay.target = Some("   ".to_string());
        assert!(config.validate().is_err());
    }

    fn image_relay(base: &str) -> ImageRelayRule {
        ImageRelayRule {
            id: "pixiv".into(),
            hosts: vec!["i.pximg.net".into()],
            base: base.into(),
            referer: Some("https://www.pixiv.net/".into()),
            ..ImageRelayRule::default()
        }
    }

    #[test]
    fn a_fresh_install_ships_the_pixiv_relay_without_persisting_it() {
        let config = AppConfig::default();
        assert!(config.validate().is_ok());
        let rule = config
            .advanced
            .image_relays
            .first()
            .expect("the shipping default");
        assert!(rule.enabled, "it is prefilled so it works without setup");
        assert_eq!(rule.hosts, vec!["i.pximg.net".to_string()]);
        assert_eq!(
            rule.paths,
            vec!["/img-original/".to_string(), "/img-master/".to_string()],
            "originals and the page previews are relayed, thumbnails are not"
        );
        assert_eq!(rule.base, ImageRelayRule::pixiv_default().base);
        assert!(
            rule.fallback_direct,
            "a dead relay must not blank the image"
        );

        // Defaults are re-applied on load, so they never reach the file: an
        // install that never touches this card keeps a config without it.
        let persisted = sanitized_persisted_value(&config);
        assert!(persisted
            .get("advanced")
            .and_then(|advanced| advanced.get("imageRelays"))
            .is_none());
    }

    #[test]
    fn an_image_relay_is_validated_before_it_ships() {
        let mut config = AppConfig::default();
        config.advanced.image_relays = vec![image_relay("https://relay.example/pximg")];
        assert!(config.validate().is_ok());

        // Plain http would put the relay's bytes (and the Referer) on the wire.
        config.advanced.image_relays = vec![image_relay("http://relay.example/pximg")];
        assert!(config.validate().is_err());

        config.advanced.image_relays = vec![image_relay("https://relay.example/pximg?x=1")];
        assert!(config.validate().is_err());

        // A rule that rewrites onto its own host would loop the prefix back.
        config.advanced.image_relays = vec![image_relay("https://i.pximg.net/pximg")];
        assert!(config.validate().is_err());

        // Off may stay half-filled while the user edits it.
        let mut disabled = image_relay("");
        disabled.enabled = false;
        config.advanced.image_relays = vec![disabled];
        assert!(config.validate().is_ok());
    }

    #[test]
    fn two_rules_cannot_claim_the_same_host() {
        let mut config = AppConfig::default();
        let mut second = image_relay("https://other.example/pximg");
        second.id = "pixiv-2".into();
        config.advanced.image_relays = vec![image_relay("https://relay.example/pximg"), second];
        assert!(config.validate().is_err());

        let mut duplicate_id = image_relay("https://other.example/pximg");
        duplicate_id.hosts = vec!["s.pximg.net".into()];
        config.advanced.image_relays =
            vec![image_relay("https://relay.example/pximg"), duplicate_id];
        assert!(config.validate().is_err());
    }

    #[test]
    fn a_hand_written_image_relay_gets_the_documented_defaults() {
        let advanced: AdvancedConfig = serde_json::from_str(
            r#"{"imageRelays":[{"id":"pixiv","hosts":["i.pximg.net"],
                "base":"https://relay.example/pximg/"}]}"#,
        )
        .expect("hand-written rules must parse");
        let rule = &advanced.image_relays[0];
        assert!(
            rule.enabled,
            "a rule that exists is on unless it says otherwise"
        );
        assert!(
            rule.fallback_direct,
            "falling back is what keeps images loading"
        );
        assert!(rule.referer.is_none());

        let mut config = AppConfig::default();
        config.advanced.image_relays = vec![rule.clone()];
        config.canonicalize();
        assert_eq!(
            config.advanced.image_relays[0].base, "https://relay.example/pximg",
            "a trailing slash would produce `//path`"
        );
    }

    /// One rung per filter class, and no duplicates. The ladder is also what
    /// the plan cache validates against, so the two must be the same list.
    #[test]
    fn the_global_sni_ladder_covers_each_class_exactly_once() {
        let configured = vec!["www.bing.com".to_string()];
        assert_eq!(
            global_sni_ladder("Example.COM", &configured),
            vec![
                None,
                Some("example.com.".to_string()),
                Some("www.bing.com".to_string())
            ]
        );

        // An empty configured entry is the same rung as "no SNI", and the
        // domain's own root-dot name must not appear twice either.
        let reduplicated = vec![
            String::new(),
            "example.com.".to_string(),
            "WWW.Bing.COM".to_string(),
            "www.bing.com".to_string(),
        ];
        assert_eq!(
            global_sni_ladder("example.com", &reduplicated),
            vec![
                None,
                Some("example.com.".to_string()),
                Some("www.bing.com".to_string())
            ]
        );

        for (sni, expected) in [
            (None, true),
            (Some("example.com."), true),
            (Some("www.bing.com"), true),
            (Some("WWW.BING.COM"), true),
            (Some("www.baidu.com"), false),
            (Some("example.com"), false),
        ] {
            assert_eq!(
                global_sni_allowed("example.com", sni, &configured),
                expected,
                "{sni:?} must {} be part of the ladder",
                if expected { "" } else { "not" }
            );
        }
    }

    #[test]
    fn route_policy_roundtrips_as_attempts() {
        let route = RoutePolicy::new(vec![
            RouteAttempt::Ech {
                ech: EchSource::Shared,
            },
            RouteAttempt::Sni {
                sni: vec!["www.baidu.com".into()],
                verify: VerifyMode::Real,
            },
            RouteAttempt::Direct,
        ]);
        let text = serde_json::to_string(&route).unwrap();
        assert!(text.contains(r#""mode":"ech""#));
        assert!(text.contains(r#""ech":"shared""#));
        let decoded: RoutePolicy = serde_json::from_str(&text).unwrap();
        assert_eq!(decoded, route);
    }

    #[test]
    fn incompatible_config_is_backed_up_and_regenerated() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"old","domains":["old.example"],"strategy":"auto"}]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        assert!(manager.snapshot().group("old").is_none());
        assert!(manager.snapshot().group("pixiv").is_some());
        let backups: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("config.invalid-")
            })
            .collect();
        assert_eq!(
            backups.len(),
            1,
            "the old config must be kept for inspection"
        );
    }

    #[test]
    fn missing_builtin_groups_are_merged_into_existing_installs() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        // A pre-upgrade config: only github, without the hf group added later.
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"github","name":"GitHub","enabled":true,"domains":[{"pattern":"github.com"}]}]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        let snapshot = manager.snapshot();
        assert!(
            snapshot.group("hf").is_some(),
            "new builtin sites must reach existing installs without clearing data"
        );
        assert!(snapshot.group("pixiv").is_some());
        let github = snapshot.group("github").unwrap();
        assert!(github
            .domains
            .iter()
            .any(|rule| rule.pattern == "github.com"));
        assert!(github
            .domains
            .iter()
            .any(|rule| rule.pattern == "api.github.com"));
    }

    #[test]
    fn builtin_groups_are_replaced_by_the_shipped_definition() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[
                {"id":"hf","name":"Hugging Face","enabled":false,"domains":[{"pattern":"huggingface.co"},{"pattern":"extra.example"}]},
                {"id":"github","name":"GitHub","enabled":true,"domains":[{"pattern":"github.com"}]}
            ]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        let snapshot = manager.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(!hf.enabled, "the user's switch must survive the upgrade");
        assert!(
            !hf.domains
                .iter()
                .any(|rule| rule.pattern == "extra.example"),
            "a builtin's domain list comes from the shipped definition"
        );
        assert!(hf
            .domains
            .iter()
            .any(|rule| rule.pattern == "huggingface.co"));
        let shipped = default_groups()
            .into_iter()
            .find(|group| group.id == "hf")
            .unwrap();
        assert_eq!(hf.domains, shipped.domains);
        assert_eq!(hf.name, shipped.name);
        assert_eq!(hf.default_route, shipped.default_route);
        assert_eq!(hf.masked_verify(), shipped.masked_verify());
    }

    #[test]
    fn an_empty_groups_list_gets_every_builtin_back() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(paths.config_file(), br#"{"groups":[]}"#).unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        assert_eq!(manager.snapshot().groups.len(), default_groups().len());
    }

    #[test]
    fn persisted_file_drops_builtin_groups_that_match_defaults() {
        let mut config = AppConfig::default();
        // The user disabled hf: this entry has to be persisted.
        if let Some(hf) = config.groups.iter_mut().find(|group| group.id == "hf") {
            hf.enabled = false;
        }
        let value = sanitized_persisted_value(&config);
        let groups = value.get("groups").and_then(|v| v.as_array()).unwrap();
        let ids: Vec<&str> = groups
            .iter()
            .filter_map(|group| group.get("id").and_then(|v| v.as_str()))
            .collect();
        assert!(
            !ids.contains(&"github"),
            "default-identical groups stay out of the file so future defaults propagate"
        );
        assert!(ids.contains(&"hf"), "user-modified groups are persisted");
    }

    #[test]
    fn hidden_builtin_group_is_persisted_and_survives_a_reload() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        manager.set_group_hidden("hf", true).unwrap();
        let snapshot = manager.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(hf.hidden);
        assert!(!hf.enabled, "hiding implies disabling");

        let reloaded = ConfigManager::load_or_create(&paths).unwrap();
        let snapshot = reloaded.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(
            hf.hidden,
            "the builtin merge must not resurrect a hidden group"
        );
        assert!(!hf.enabled);
    }

    #[test]
    fn enabling_a_hidden_site_clears_hidden() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        manager.set_group_hidden("hf", true).unwrap();
        assert!(manager.snapshot().group("hf").unwrap().hidden);

        manager.set_group_enabled_visible("hf", true).unwrap();
        let snapshot = manager.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(hf.enabled);
        assert!(!hf.hidden, "an enabled site must not stay hidden");

        let reloaded = ConfigManager::load_or_create(&paths).unwrap();
        let snapshot = reloaded.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(hf.enabled && !hf.hidden);
    }

    #[test]
    fn unhidden_builtin_group_stays_persisted_as_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        manager.set_group_hidden("hf", true).unwrap();
        manager.set_group_hidden("hf", false).unwrap();
        let snapshot = manager.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(!hf.hidden);
        assert!(!hf.enabled);

        let value = sanitized_persisted_value(&snapshot);
        let groups = value.get("groups").and_then(|v| v.as_array()).unwrap();
        let ids: Vec<&str> = groups
            .iter()
            .filter_map(|group| group.get("id").and_then(|v| v.as_str()))
            .collect();
        assert!(ids.contains(&"hf"), "the user-disabled state is persisted");

        manager.set_group_enabled("hf", true).unwrap();
        let value = sanitized_persisted_value(&manager.snapshot());
        let groups = value.get("groups").and_then(|v| v.as_array()).unwrap();
        let ids: Vec<&str> = groups
            .iter()
            .filter_map(|group| group.get("id").and_then(|v| v.as_str()))
            .collect();
        assert!(!ids.contains(&"hf"));
    }

    #[test]
    fn unhiding_keeps_the_group_disabled() {
        let mut config = AppConfig::default();
        if let Some(hf) = config.groups.iter_mut().find(|group| group.id == "hf") {
            hf.enabled = true;
        }
        let paths = Paths::new(tempfile::tempdir().unwrap().path());
        std::fs::create_dir_all(paths.config_file().parent().unwrap()).unwrap();
        std::fs::write(paths.config_file(), serde_json::to_vec(&config).unwrap()).unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        manager.set_group_hidden("hf", true).unwrap();
        manager.set_group_hidden("hf", false).unwrap();
        let snapshot = manager.snapshot();
        let hf = snapshot.group("hf").unwrap();
        assert!(!hf.hidden);
        assert!(
            !hf.enabled,
            "unhiding must not silently re-enable a proxied site"
        );
    }

    #[test]
    fn old_config_without_hidden_field_still_loads() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"github","name":"GitHub","enabled":true,"domains":[{"pattern":"github.com"}]}]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        assert!(manager.snapshot().group("github").is_some());
        assert!(!manager.snapshot().group("github").unwrap().hidden);
    }

    #[test]
    fn set_group_hidden_rejects_unknown_groups() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        let manager = ConfigManager::load_or_create(&paths).unwrap();
        assert!(manager.set_group_hidden("nope", true).is_err());
    }

    #[test]
    fn a_user_group_under_a_shipped_id_is_taken_over() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"gmail","name":"Mine","enabled":false,
                "domains":[{"pattern":"mail.google.com"}]}]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        let gmail = manager.snapshot().group("gmail").cloned().unwrap();
        assert!(!gmail.enabled, "the user's switch is carried over");
        assert_eq!(
            gmail.domains,
            default_groups()
                .into_iter()
                .find(|group| group.id == "gmail")
                .unwrap()
                .domains
        );
    }

    #[test]
    fn a_user_group_is_untouched_and_removable() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"mine","name":"Mine","enabled":true,
                "domains":[{"pattern":"mine.example"}]}]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        let mine = manager.snapshot().group("mine").cloned().unwrap();
        assert_eq!(mine.domains.len(), 1);
        manager.remove_group("mine").unwrap();
        let reloaded = ConfigManager::load_or_create(&paths).unwrap();
        assert!(reloaded.snapshot().group("mine").is_none());
    }

    #[test]
    fn a_user_group_is_written_to_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let manager = ConfigManager::load_or_create(&paths).unwrap();
        manager
            .upsert_group(GroupConfig {
                id: "mine".into(),
                name: "Mine".into(),
                domains: vec![DomainRule::new("mine.example")],
                ..Default::default()
            })
            .unwrap();

        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = parsed["groups"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|group| group.get("id").and_then(|id| id.as_str()))
            .collect();
        assert!(ids.contains(&"mine"), "a user group must be persisted");
    }

    #[test]
    fn only_a_changed_shipped_group_reaches_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let manager = ConfigManager::load_or_create(&paths).unwrap();
        manager.set_group_enabled("hf", false).unwrap();

        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        let ids: Vec<&str> = parsed["groups"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|group| group.get("id").and_then(|id| id.as_str()))
            .collect();
        assert!(ids.contains(&"hf"), "the user's switch must be persisted");
        assert!(
            !ids.contains(&"github"),
            "an untouched shipped group stays out of the file"
        );
    }

    #[test]
    fn an_upgrade_writes_the_merged_definition_back() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"hf","name":"Old Name","enabled":false,
                "domains":[{"pattern":"stale.example"}]}]}"#,
        )
        .unwrap();

        let manager = ConfigManager::load_or_create(&paths).unwrap();
        assert_eq!(manager.snapshot().group("hf").unwrap().name, "Hugging Face");

        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(
            !text.contains("Old Name") && !text.contains("stale.example"),
            "the file still carries the pre-upgrade definition: {text}"
        );
        assert!(
            text.contains("\"enabled\": false") || text.contains("\"enabled\":false"),
            "the user's switch must still be recorded"
        );
    }

    #[test]
    fn a_start_that_changes_nothing_leaves_the_file_alone() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        std::fs::create_dir_all(dir.path()).unwrap();
        std::fs::write(
            paths.config_file(),
            br#"{"groups":[{"id":"hf","name":"Hugging Face","enabled":false,
                "domains":[{"pattern":"huggingface.co"}]}]}"#,
        )
        .unwrap();
        let _first = ConfigManager::load_or_create(&paths).unwrap();
        drop(_first);

        let stamp = |path: &std::path::Path| {
            std::fs::metadata(path)
                .and_then(|meta| meta.modified())
                .unwrap()
        };
        let before = stamp(&paths.config_file());
        std::thread::sleep(std::time::Duration::from_millis(20));
        let _second = ConfigManager::load_or_create(&paths).unwrap();
        assert_eq!(
            before,
            stamp(&paths.config_file()),
            "a no-op start must not rewrite the config"
        );
    }

    #[test]
    fn rejects_external_bind() {
        let mut config = AppConfig::default();
        config.proxy.bind = "0.0.0.0".parse().unwrap();
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_duplicate_groups() {
        let mut config = AppConfig::default();
        let mut duplicate = config.groups[0].clone();
        duplicate.domains = vec![DomainRule::new("example.com")];
        config.groups.push(duplicate);
        assert!(config.validate().is_err());
    }

    /// Number of groups in the shipped defaults, derived instead of hard-coded
    /// so adding a site does not break unrelated tests.
    fn config_defaults() -> usize {
        AppConfig::default().groups.len()
    }

    #[test]
    fn config_roundtrip_uses_camel_case() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let manager = ConfigManager::load_or_create(&paths).unwrap();
        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(text.contains("\"catalogVersion\""));
        assert!(!text.contains("\"maxCandidatesPerDomain\""));
        assert!(!text.contains("\"advanced\""));
        let manager2 = ConfigManager::load(paths.config_file()).unwrap();
        assert_eq!(manager2.snapshot().groups.len(), config_defaults());
        manager.set_group_enabled("eh", false).unwrap();
        assert!(manager2.snapshot().group("eh").unwrap().enabled); // other holders are not auto-reloaded
        let manager3 = ConfigManager::load(paths.config_file()).unwrap();
        assert!(!manager3.snapshot().group("eh").unwrap().enabled);
    }

    /// The startup section is desktop-only and opt-in: an absent section
    /// means every switch is off, and a non-default value survives a reload.
    #[test]
    fn startup_settings_are_opt_in_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let manager = ConfigManager::load_or_create(&paths).unwrap();
        assert!(!manager.snapshot().advanced.startup.auto_start);
        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(!text.contains("\"startup\""));

        manager
            .mutate(|config| {
                config.advanced.startup.auto_start = true;
                config.advanced.startup.start_hidden = true;
                Ok(())
            })
            .unwrap();
        let reloaded = ConfigManager::load(paths.config_file()).unwrap();
        let startup = &reloaded.snapshot().advanced.startup;
        assert!(startup.auto_start && startup.start_hidden);
        assert!(!startup.auto_connect);
        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(text.contains("\"autoStart\""), "{text}");
    }

    #[test]
    fn legacy_materialized_http1_hosts_adopt_new_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let mut legacy = AppConfig::default();
        legacy.schema_version = 0;
        legacy.advanced.http1_hosts = vec![
            "*.pximg.net".to_string(),
            "img.poipiku.com".to_string(),
            "cdn.poipiku.com".to_string(),
        ];
        std::fs::write(paths.config_file(), serde_json::to_string(&legacy).unwrap()).unwrap();

        let manager = ConfigManager::load(paths.config_file()).unwrap();
        assert_eq!(
            manager.snapshot().advanced.http1_hosts,
            AdvancedConfig::default().http1_hosts
        );
        // default fields disappear once the file is written again
        manager.update(manager.snapshot().as_ref().clone()).unwrap();
        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(!text.contains("http1Hosts"));
    }

    /// A file that customized any download field materialized the whole
    /// `download` object, the old 128 KiB chunk size included. Loading it must
    /// adopt the new 512 KiB default and drop the stale value from disk.
    #[test]
    fn a_materialized_old_chunk_default_adopts_the_new_one() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let mut legacy = AppConfig::default();
        legacy.schema_version = 4;
        legacy.advanced.download.chunk_bytes = 128 * 1024;
        std::fs::write(paths.config_file(), serde_json::to_string(&legacy).unwrap()).unwrap();

        let manager = ConfigManager::load(paths.config_file()).unwrap();
        assert_eq!(
            manager.snapshot().advanced.download.chunk_bytes,
            DownloadConfig::default().chunk_bytes
        );
        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(!text.contains("131072"), "{text}");
    }

    #[test]
    fn default_http1_hosts_cover_the_measured_cdns() {
        let config = AppConfig::default();
        let matcher = crate::domain::DomainMatcher::from_patterns(
            config
                .advanced
                .http1_hosts
                .iter()
                .map(|pattern| ("http1", pattern.as_str())),
        )
        .unwrap();

        for host in [
            "s.pximg.net",
            "i.pximg.net",
            "booth.pximg.net",
            "github.githubassets.com",
            "assets.githubassets.com",
        ] {
            assert!(
                matcher.match_normalized(host).is_some(),
                "{host} must use the h1 pool"
            );
        }
        for host in ["github.com", "api.github.com", "raw.githubusercontent.com"] {
            assert!(
                matcher.match_normalized(host).is_none(),
                "{host} must stay on h2"
            );
        }
    }

    #[test]
    fn customized_http1_hosts_survive_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let mut custom = AppConfig::default();
        custom.advanced.http1_hosts =
            vec!["i.pximg.net".to_string(), "origin.example.net".to_string()];
        std::fs::write(paths.config_file(), serde_json::to_string(&custom).unwrap()).unwrap();

        let manager = ConfigManager::load(paths.config_file()).unwrap();
        assert_eq!(
            manager.snapshot().advanced.http1_hosts,
            vec!["i.pximg.net".to_string(), "origin.example.net".to_string()]
        );
        manager.update(manager.snapshot().as_ref().clone()).unwrap();
        let text = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(text.contains("\"http1Hosts\""));
    }

    #[test]
    fn rejects_invalid_domains() {
        let mut config = AppConfig::default();
        config.groups[0]
            .domains
            .push(DomainRule::new("bad domain.com"));
        assert!(config.validate().is_err());
    }

    #[test]
    fn rejects_non_http_homepages() {
        let mut config = AppConfig::default();
        config.groups[0].homepage = Some("file:///etc/passwd".into());
        assert!(config.validate().is_err());
        config.groups[0].homepage = Some("https://example.com/".into());
        assert!(config.validate().is_ok());
    }

    #[test]
    fn default_pixiv_group_covers_login_subdomains() {
        let config = AppConfig::default();
        let matcher = config.matcher().unwrap();
        assert_eq!(matcher.match_host("accounts.pixiv.net"), Some("pixiv"));
        assert_eq!(matcher.match_host("oauth.secure.pixiv.net"), Some("pixiv"));
        assert_eq!(matcher.match_host("app-api.pixiv.net"), Some("pixiv"));
    }

    #[test]
    fn a_failed_backup_never_overwrites_a_corrupt_config() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure().unwrap();
        let corrupt = b"{ this is not valid json";
        std::fs::write(paths.config_file(), corrupt).unwrap();

        // Force the backup `rename` to fail while keeping the parent writable:
        // pre-create directories at the timestamped backup names. The old code
        // swallowed the rename error and then overwrote the user's file with
        // defaults, losing every customised setting. Creating a small window of
        // names covers a second boundary during the test.
        let base = now();
        for offset in -2i64..=2 {
            let stamp = (base + chrono::Duration::seconds(offset)).format("%Y%m%d-%H%M%S");
            let _ = std::fs::create_dir(paths.root().join(format!("config.invalid-{stamp}.json")));
        }

        let result = ConfigManager::load_or_create(&paths);
        assert!(
            result.is_err(),
            "a failed backup must be reported, not silently recovered"
        );
        assert_eq!(
            std::fs::read(paths.config_file()).unwrap(),
            corrupt,
            "the original config must be left untouched for manual recovery"
        );
    }

    fn user_ips_manager() -> (tempfile::TempDir, Paths, ConfigManager) {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure().unwrap();
        let manager = ConfigManager::load_or_create(&paths).unwrap();
        (dir, paths, manager)
    }

    fn sample_user_ips() -> BTreeMap<String, Vec<IpAddr>> {
        BTreeMap::from([(
            "github.com".to_string(),
            vec![
                IpAddr::V4(std::net::Ipv4Addr::new(140, 82, 121, 3)),
                IpAddr::V4(std::net::Ipv4Addr::new(140, 82, 121, 4)),
            ],
        )])
    }

    #[test]
    fn user_ips_persist_across_a_reload() {
        let (_dir, paths, manager) = user_ips_manager();
        manager
            .mutate(|config| {
                config.user_ips = sample_user_ips();
                Ok(())
            })
            .unwrap();

        let on_disk = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(on_disk.contains("\"userIps\""), "{on_disk}");

        let reloaded = ConfigManager::load_or_create(&paths).unwrap();
        assert_eq!(reloaded.snapshot().user_ips, sample_user_ips());
        let table = reloaded.user_ips();
        assert_eq!(table.host_count(), 1);
        assert!(table.lookup_normalized("github.com").is_some());
    }

    #[test]
    fn an_empty_user_table_writes_nothing_to_disk() {
        let (_dir, paths, _manager) = user_ips_manager();
        let on_disk = std::fs::read_to_string(paths.config_file()).unwrap();
        assert!(!on_disk.contains("userIps"), "{on_disk}");
    }

    #[test]
    fn the_user_table_is_shared_across_reads_and_rebuilt_on_mutation() {
        let (_dir, _paths, manager) = user_ips_manager();
        let first = manager.user_ips();
        let second = manager.user_ips();
        assert!(
            Arc::ptr_eq(&first, &second),
            "reads must hand out the same table, not rebuild it"
        );

        manager
            .mutate(|config| {
                config.user_ips = sample_user_ips();
                Ok(())
            })
            .unwrap();
        let third = manager.user_ips();
        assert!(!Arc::ptr_eq(&first, &third));
        assert!(third.lookup_normalized("github.com").is_some());
    }

    #[test]
    fn a_catalog_version_write_keeps_user_ips() {
        let (_dir, _paths, manager) = user_ips_manager();
        manager
            .mutate(|config| {
                config.user_ips = sample_user_ips();
                Ok(())
            })
            .unwrap();
        manager.set_catalog_version(7).unwrap();

        assert_eq!(manager.snapshot().user_ips, sample_user_ips());
        assert_eq!(manager.snapshot().catalog_version, 7);
        assert!(manager.user_ips().lookup_normalized("github.com").is_some());
    }

    #[test]
    fn update_swaps_the_user_table_too() {
        let (_dir, _paths, manager) = user_ips_manager();
        let mut next = manager.snapshot().as_ref().clone();
        next.user_ips = sample_user_ips();
        manager.update(next).unwrap();

        let table = manager.user_ips();
        assert!(table.lookup_normalized("github.com").is_some());
        assert_eq!(manager.snapshot().user_ips, sample_user_ips());
    }

    #[test]
    fn a_hand_edited_user_table_that_fails_validation_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        paths.ensure().unwrap();
        std::fs::write(
            paths.config_file(),
            r#"{"userIps":{"lab.local":["127.0.0.1"]}}"#,
        )
        .unwrap();
        let result = ConfigManager::load_or_create(&paths);
        let error = result.err().expect("non-routable user IPs must not load");
        assert!(error.to_string().contains("non-routable"), "{error}");
    }
}
