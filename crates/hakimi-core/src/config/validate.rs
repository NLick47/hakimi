//! Validation for every hand-editable field.

use anyhow::{bail, Context, Result};

use crate::domain::{normalize_hostname, DomainPattern};
use crate::user_ips::validate_entries;
use crate::util::decode_key_material;

use super::model::AppConfig;
use super::route::{RouteAttempt, RoutePolicy};
use super::{
    MAX_CUSTOM_DOH, MAX_DOMAINS_PER_GROUP, MAX_GROUPS, MAX_ROUTE_ATTEMPTS,
    MAX_SNI_HOSTS_PER_ATTEMPT, MAX_TOTAL_DOMAINS,
};

impl AppConfig {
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
                if crate::domain::matches_host(host, target) {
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
                if !host.trim().is_empty()
                    && !host.trim().eq_ignore_ascii_case(super::SNI_SELF_ROOT_DOT)
                {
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
