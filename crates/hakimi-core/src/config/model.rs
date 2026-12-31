//! The serde model: every persisted configuration struct and its defaults.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddr};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::domain::{DomainMatcher, DomainPattern};
use crate::user_ips::canonicalize_entries;

use super::groups::GroupConfig;
use super::groups::{default_groups, is_canonical_pattern};
use super::migrate;
use super::{DEFAULT_CATALOG_DOH, DEFAULT_CATALOG_IP, DEFAULT_MIRROR_SOURCE};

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
            primary: "https://edge.1molchuan.top/linuxdo".to_string(),
            fallback: "https://doh.cleanbrowsing.org/doh/security-filter/".to_string(),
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
    /// Maximum candidates in the first, quality-ranked wave. The remaining
    /// manual, last-good and catalog addresses get one extra wave, and DoH may
    /// add up to the same number again.
    pub max_candidates_per_domain: usize,
    pub ip_timeout_ms: u64,
    pub last_good_days: i64,
    pub prewarm_enabled: bool,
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
    /// Experimental Android TUN decoy-SNI shape (rootless low-TTL retransmission).
    pub tun_decoy_sni: bool,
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
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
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
            prewarm_enabled: false,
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
            tun_decoy_sni: false,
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

impl AppConfig {
    pub(super) fn canonicalize(&mut self) {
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

fn default_true() -> bool {
    true
}
