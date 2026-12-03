use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use serde::Serialize;

use crate::catalog::ip::{
    is_origin_under_cdn, MAX_IPS_ENTRIES, MAX_IPS_PER_DOMAIN, ORIGIN_UNDER_CDN_SUFFIX,
};
use crate::domain::{host_from_url, normalize_hostname, DomainMatcher, DomainPattern};
use crate::util::is_public_ip;

pub const MAX_USER_IPS_PER_HOST: usize = MAX_IPS_PER_DOMAIN;

pub const MAX_USER_IPS_ENTRIES: usize = MAX_IPS_ENTRIES;

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserIpView {
    pub host: String,
    pub ips: Vec<String>,
    pub count: usize,
    pub group: Option<String>,
    pub site: Option<String>,
    pub routed: bool,
    pub warn: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UserIpListView {
    pub hosts: Vec<UserIpView>,
    pub host_count: usize,
    pub ip_count: usize,
}

#[derive(Debug, Clone, Default)]
pub struct UserIpTable {
    entries: BTreeMap<String, Arc<[IpAddr]>>,
    wildcards: HashMap<String, String>,
    ip_count: usize,
}

impl UserIpTable {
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

    pub fn view(&self, matcher: &DomainMatcher) -> UserIpListView {
        let hosts: Vec<UserIpView> = self
            .entries
            .iter()
            .map(|(host, ips)| {
                let group = site_group_for(host, matcher);
                UserIpView {
                    host: host.clone(),
                    ips: ips.iter().map(ToString::to_string).collect(),
                    count: ips.len(),
                    routed: group.is_some(),
                    group,
                    site: None,
                    warn: warn_for(host).map(str::to_string),
                }
            })
            .collect();
        UserIpListView {
            host_count: hosts.len(),
            ip_count: self.ip_count,
            hosts,
        }
    }

    pub fn lookup(&self, domain: &str) -> Option<&Arc<[IpAddr]>> {
        let host = normalize_hostname(domain).ok()?;
        self.lookup_normalized(&host)
    }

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

#[derive(Debug, Clone, PartialEq)]
pub struct ParsedEntry {
    pub host: String,
    pub ips: Vec<IpAddr>,
    pub dropped: usize,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct ParsedUserIps {
    pub entries: Vec<ParsedEntry>,
    pub invalid: Vec<String>,
}


/// Token-level result for the editor's IP textarea.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ParsedIpTokens {
    pub ips: Vec<String>,
    pub ignored: usize,
    pub duplicate: usize,
}

/// Split the IP textarea with the same separators as `parse_text`, but keep
/// the verdict counts the editor needs for its save summary.
pub fn parse_ip_tokens(text: &str) -> ParsedIpTokens {
    let mut ips = Vec::new();
    let mut ignored = 0usize;
    let mut duplicate = 0usize;
    let mut seen = HashSet::new();
    for token in text
        .split(|c: char| c.is_whitespace() || matches!(c, ',' | '，' | ';' | '；'))
        .filter(|token| !token.is_empty())
    {
        match token.parse::<IpAddr>() {
            Ok(ip) if seen.insert(ip) => ips.push(ip.to_string()),
            Ok(_) => duplicate += 1,
            Err(_) => ignored += 1,
        }
    }
    ParsedIpTokens {
        ips,
        ignored,
        duplicate,
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreviewEntry {
    pub host: String,
    pub ips: Vec<String>,
    pub count: usize,
    pub dropped: usize,
    pub is_new: bool,
    pub warn: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportPreview {
    pub entries: Vec<ImportPreviewEntry>,
    pub invalid: Vec<String>,
    pub dropped_count: usize,
    pub new_count: usize,
    pub replace_count: usize,
    pub total_after: usize,
    pub over_limit: bool,
}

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
        for token in rest
            .split([',', '，', ';', '；', ' '])
            .filter(|t| !t.is_empty())
        {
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

pub fn site_group_for(key: &str, matcher: &DomainMatcher) -> Option<String> {
    if let Some(group) = matcher.match_host(key) {
        return Some(group.to_string());
    }
    let suffix = key.strip_prefix("*.")?;
    matcher
        .match_host(&format!("www.{suffix}"))
        .map(str::to_string)
}

pub fn probe_host_for(key: &str) -> String {
    let key = key.trim();
    match key.strip_prefix("*.") {
        Some(suffix) if !suffix.is_empty() => format!("www.{suffix}"),
        _ => key.to_string(),
    }
}

pub fn warn_for(host: &str) -> Option<&'static str> {
    let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if host == "googlevideo.com" || host.ends_with(".googlevideo.com") {
        return Some("节点唯一域名，不能替换 IP");
    }
    None
}

/// Canonical host pattern for the manual-IP editor.
///
/// Accepts a host, `*.` wildcard or a pasted `http(s)://` URL. The UI uses
/// this result only to show and compare the key; persistence still validates
/// the same pattern again through `validate_entries`.
pub fn normalize_host(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("host is empty");
    }
    let mut host = match host_from_url(raw) {
        Some(host) => host.to_string(),
        None if raw.contains("://") => bail!("invalid URL"),
        None => raw.to_string(),
    }
    .to_ascii_lowercase();
    if !raw.contains("://") {
        host = host
            .split(['/', '?', '#'])
            .next()
            .unwrap_or("")
            .to_string();
        if host.matches(':').count() == 1 {
            host = host.split(':').next().unwrap_or("").to_string();
        }
    }
    let host = host.trim_end_matches('.');
    if host.is_empty() {
        bail!("host is empty");
    }
    DomainPattern::parse(host).map(|pattern| pattern.as_str().to_string())
}

pub fn canonicalize_entries(entries: &mut BTreeMap<String, Vec<IpAddr>>) {
    let mut merged: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    for (host, ips) in entries.iter_mut() {
        dedup_ips(ips);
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
