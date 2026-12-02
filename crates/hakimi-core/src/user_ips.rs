//! The user-maintained IP table: hosts the user vouched for, ranked ahead of
//! the remote catalog's entries for the same name.
//!
//! The table lives in `AppConfig.user_ips`, is rebuilt into this indexed form
//! on every config mutation, and travels inside [`crate::config::RoutingSnapshot`]
//! as an `Arc` so the routing path never rebuilds or deep-copies it per
//! connection. The remote catalog is never suppressed by an entry here — user
//! candidates are ordered first and the catalog's own addresses keep racing
//! behind them; the catalog as a whole stays switchable through the existing
//! `catalogs.ip` source setting.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};

use crate::catalog::ip::{is_origin_under_cdn, MAX_IPS_ENTRIES, MAX_IPS_PER_DOMAIN, ORIGIN_UNDER_CDN_SUFFIX};
use crate::domain::{normalize_hostname, DomainMatcher, DomainPattern};
use crate::util::is_public_ip;

/// Mirrors the remote catalog's per-domain cap.
pub const MAX_USER_IPS_PER_HOST: usize = MAX_IPS_PER_DOMAIN;

/// Mirrors the remote catalog's total cap: a personal table can grow to the
/// same scale the shipped catalog may reach.
pub const MAX_USER_IPS_ENTRIES: usize = MAX_IPS_ENTRIES;

/// Indexed view of `AppConfig.user_ips`.
#[derive(Debug, Clone, Default)]
pub struct UserIpTable {
    /// Canonical pattern -> ordered candidate IPs. Shared as `Arc` slices so
    /// a new connection clones the pointer instead of the list.
    entries: BTreeMap<String, Arc<[IpAddr]>>,
    /// `suffix -> full wildcard key` for every `*.` entry, mirroring the
    /// catalog: matching walks the host's label boundaries, so a cold
    /// connection does not scan unrelated wildcard entries.
    wildcards: HashMap<String, String>,
    /// Sum of every host's IP list.
    ip_count: usize,
}

impl UserIpTable {
    /// Indexes an already-canonicalized map. Validation guarantees the keys
    /// parse and the lists are non-empty, so this cannot fail.
    pub fn new(source: &BTreeMap<String, Vec<IpAddr>>) -> Self {
        let entries: BTreeMap<String, Arc<[IpAddr]>> = source
            .iter()
            .map(|(host, ips)| (host.clone(), Arc::from(ips.as_slice())))
            .collect();
        let wildcards: HashMap<String, String> = entries
            .keys()
            .filter_map(|key| {
                key.strip_prefix("*.")
                    .map(|suffix| (suffix.to_string(), key.clone()))
            })
            .collect();
        let ip_count = entries.values().map(|ips| ips.len()).sum();
        Self {
            entries,
            wildcards,
            ip_count,
        }
    }

    pub fn host_count(&self) -> usize {
        self.entries.len()
    }

    pub fn ip_count(&self) -> usize {
        self.ip_count
    }

    pub fn entries(&self) -> &BTreeMap<String, Arc<[IpAddr]>> {
        &self.entries
    }

    /// Lookup for callers that pass a raw host (diagnostics, probe).
    pub fn lookup(&self, domain: &str) -> Option<&Arc<[IpAddr]>> {
        let host = normalize_hostname(domain).ok()?;
        self.lookup_normalized(&host)
    }

    /// Lookup for callers that already normalized the host (the route cursor
    /// does this once per connection).
    pub fn lookup_normalized(&self, host: &str) -> Option<&Arc<[IpAddr]>> {
        if let Some(ips) = self.entries.get(host) {
            return Some(ips);
        }
        if self.wildcards.is_empty() {
            return None;
        }
        for (index, byte) in host.bytes().enumerate() {
            if byte == b'.' {
                if let Some(key) = self.wildcards.get(&host[index + 1..]) {
                    // An origin host under a CDN wildcard must not receive the
                    // CDN's edge addresses, exactly like the remote catalog's
                    // wildcard entries; the resolver owns those names.
                    if ORIGIN_UNDER_CDN_SUFFIX
                        .iter()
                        .any(|suffix| is_origin_under_cdn(host, suffix))
                    {
                        return None;
                    }
                    return self.entries.get(key);
                }
            }
        }
        None
    }
}

/// One `host -> ips` line pair the text parser accepted.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedEntry {
    pub host: String,
    pub ips: Vec<IpAddr>,
    /// Tokens that looked like addresses but did not parse.
    pub dropped: usize,
}

/// The tolerant result of parsing shared text: good entries plus the raw
/// lines that could not be read, so a UI can preview before applying.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParsedUserIps {
    pub entries: Vec<ParsedEntry>,
    pub invalid: Vec<String>,
}

/// Parses the shared one-entry-per-line text: `host ip1, ip2`, `#` comments.
/// Tolerant by design — import shows a preview, so bad lines are reported
/// instead of failing the whole batch.
pub fn parse_text(text: &str) -> ParsedUserIps {
    let mut parsed = ParsedUserIps::default();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut tokens = line.split_whitespace();
        let Some(host_raw) = tokens.next() else {
            continue;
        };
        let rest = tokens.collect::<Vec<_>>().join(" ");
        let Ok(pattern) = DomainPattern::parse(host_raw) else {
            parsed.invalid.push(line.to_string());
            continue;
        };
        let mut ips = Vec::new();
        let mut dropped = 0usize;
        for token in rest.split([',', '，', ';', '；', ' ']).filter(|t| !t.is_empty()) {
            match token.parse::<IpAddr>() {
                Ok(ip) => ips.push(ip),
                Err(_) => dropped += 1,
            }
        }
        if ips.is_empty() {
            parsed.invalid.push(line.to_string());
            continue;
        }
        dedup_ips(&mut ips);
        parsed.entries.push(ParsedEntry {
            host: pattern.as_str().to_string(),
            ips,
            dropped,
        });
    }
    parsed
}

/// Serializes the shared text, one entry per line. The output round-trips
/// through [`parse_text`] into the same entries.
pub fn to_text(source: &BTreeMap<String, Vec<IpAddr>>) -> String {
    let mut out = String::new();
    for (host, ips) in source {
        let list = ips
            .iter()
            .map(|ip| ip.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("{host} {list}\n"));
    }
    out
}

/// Which site group a table key belongs to, derived from the config's own
/// domain matcher — one source of truth, so no UI keeps a second copy of the
/// grouping. A wildcard key probes one synthetic subdomain, because the
/// matcher matches hosts, not patterns.
pub fn site_group_for(key: &str, matcher: &DomainMatcher) -> Option<String> {
    if let Some(group) = matcher.match_host(key) {
        return Some(group.to_string());
    }
    let suffix = key.strip_prefix("*.")?;
    matcher
        .match_host(&format!("www.{suffix}"))
        .map(str::to_string)
}

/// The SNI a probe may dial for a table key. A wildcard key is not a legal
/// SNI (`rustls` rejects the `*` label), so one synthetic subdomain stands in
/// for the whole list — the same trick `site_group_for` uses for grouping.
pub fn probe_host_for(key: &str) -> String {
    let key = key.trim();
    match key.strip_prefix("*.") {
        Some(suffix) if !suffix.is_empty() => format!("www.{suffix}"),
        _ => key.to_string(),
    }
}

/// Why a host should not carry substitute addresses, if it should not.
///
/// The googlevideo case: an `rrN---sn-xxx` name belongs to one edge, so the
/// same addresses serve it fine at TLS level and 404 at application level —
/// the failure class no candidate race can catch. Both UIs surface this
/// before the user commits the entry.
pub fn warn_for(host: &str) -> Option<&'static str> {
    // The fake-SNI ladder dials `domain.` too, so a trailing root label must
    // not hide the suffix.
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host == "googlevideo.com" || host.ends_with(".googlevideo.com") {
        return Some(
            "节点唯一域名：这类域名的 IP 属于单一边缘节点，替换会导致 404 类故障",
        );
    }
    None
}

/// Normalizes keys, merges hosts that normalize to the same pattern, and
/// deduplicates each list preserving the user's order (order is candidate
/// priority within the host).
pub fn canonicalize_entries(entries: &mut BTreeMap<String, Vec<IpAddr>>) {
    let mut merged: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for (host, ips) in entries.iter_mut() {
        dedup_ips(ips);
        // A key that does not parse stays untouched under its original name,
        // the same way group domains do, so `validate` reports it instead of
        // the table quietly losing the user's entry.
        let canonical = DomainPattern::parse(host)
            .map(|pattern| pattern.as_str().to_string())
            .unwrap_or_else(|_| host.clone());
        let list = merged.entry(canonical).or_default();
        for ip in ips.iter().copied() {
            if !list.contains(&ip) {
                list.push(ip);
            }
        }
    }
    *entries = merged;
}

/// The bounds and address rules every entry must satisfy. Called from
/// `AppConfig::validate` with the private-address hook's value, so a
/// hand-edited config fails the same way the editors' writes do. The flag is
/// a parameter, not an env read, so tests can exercise both sides without
/// process-global state.
pub fn validate_entries(
    entries: &BTreeMap<String, Vec<IpAddr>>,
    allow_private: bool,
) -> Result<()> {
    if entries.len() > MAX_USER_IPS_ENTRIES {
        bail!("at most {MAX_USER_IPS_ENTRIES} user IP hosts are supported");
    }
    let mut total = 0usize;
    for (host, ips) in entries {
        DomainPattern::parse(host)
            .with_context(|| format!("user IP host `{host}` is not a valid domain pattern"))?;
        if ips.is_empty() {
            bail!("user IP host `{host}` has no addresses");
        }
        if ips.len() > MAX_USER_IPS_PER_HOST {
            bail!("user IP host `{host}` supports at most {MAX_USER_IPS_PER_HOST} addresses");
        }
        for ip in ips {
            if !allow_private && !is_public_ip(*ip) {
                bail!("user IP host `{host}` carries the non-routable address {ip}");
            }
        }
        total += ips.len();
    }
    if total > MAX_USER_IPS_ENTRIES {
        bail!("at most {MAX_USER_IPS_ENTRIES} user IP addresses are supported in total");
    }
    Ok(())
}

fn dedup_ips(ips: &mut Vec<IpAddr>) {
    let mut seen = std::collections::HashSet::new();
    ips.retain(|ip| seen.insert(*ip));
}

#[cfg(test)]
mod tests;
