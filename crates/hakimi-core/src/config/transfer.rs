use std::collections::HashSet;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use super::migrate::run_migrations;
use super::{
    is_builtin_group, AdvancedConfig, AppConfig, CatalogSources, DohConfig, DownloadConfig,
    GroupConfig, ImageRelayRule, SCHEMA_VERSION,
};
use crate::util::now_rfc3339;

pub const FORMAT: &str = "hakimi-config";
pub const FORMAT_VERSION: u32 = 1;
pub const MAX_BUNDLE_BYTES: usize = 1024 * 1024;

// Injected by the Android shell at startup; not user config.
pub const PROBE_GROUP_ID: &str = "echtest";

/// Sites a bundle carries. `All` and `Ids(&[])` are deliberately different.
#[derive(Debug, Clone, Copy)]
pub enum SiteScope<'a> {
    All,
    Ids(&'a [String]),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct SiteBundle {
    pub format: String,
    pub version: u32,
    pub schema_version: u32,
    pub app_version: String,
    pub exported_at: String,
    pub source: String,
    pub sites: Vec<GroupConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<PortableNetwork>,
}

impl Default for SiteBundle {
    fn default() -> Self {
        Self {
            // Empty on purpose: a random JSON object must not deserialize as a
            // bundle just because it lacks a `format` key.
            format: String::new(),
            version: 0,
            schema_version: SCHEMA_VERSION,
            app_version: String::new(),
            exported_at: String::new(),
            source: String::new(),
            sites: Vec::new(),
            network: None,
        }
    }
}

// Machine-local `startup`/`relay` are absent by construction, so there is no
// field-name list to keep in sync when the text is written.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PortableNetwork {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doh: Option<DohConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalogs: Option<CatalogSources>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub advanced: Option<PortableAdvanced>,
}

impl PortableNetwork {
    fn any(&self) -> bool {
        self.doh.is_some() || self.catalogs.is_some() || self.advanced.is_some()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PortableAdvanced {
    pub fake_sni_candidates: Vec<String>,
    pub max_candidates_per_domain: usize,
    pub ip_timeout_ms: u64,
    pub last_good_days: i64,
    pub prewarm_enabled: bool,
    pub prewarm_concurrency: usize,
    pub plan_cache_secs: u64,
    pub upstream_idle_secs: u64,
    pub upstream_max_idle_per_host: usize,
    pub http1_hosts: Vec<String>,
    pub http1_max_concurrent: usize,
    pub upstream_header_timeout_secs: u64,
    pub download: DownloadConfig,
    pub image_relays: Vec<ImageRelayRule>,
}

impl Default for PortableAdvanced {
    fn default() -> Self {
        Self::from_config(&AdvancedConfig::default())
    }
}

impl PortableAdvanced {
    fn from_config(config: &AdvancedConfig) -> Self {
        Self {
            fake_sni_candidates: config.fake_sni_candidates.clone(),
            max_candidates_per_domain: config.max_candidates_per_domain,
            ip_timeout_ms: config.ip_timeout_ms,
            last_good_days: config.last_good_days,
            prewarm_enabled: config.prewarm_enabled,
            prewarm_concurrency: config.prewarm_concurrency,
            plan_cache_secs: config.plan_cache_secs,
            upstream_idle_secs: config.upstream_idle_secs,
            upstream_max_idle_per_host: config.upstream_max_idle_per_host,
            http1_hosts: config.http1_hosts.clone(),
            http1_max_concurrent: config.http1_max_concurrent,
            upstream_header_timeout_secs: config.upstream_header_timeout_secs,
            download: config.download.clone(),
            image_relays: config.image_relays.clone(),
        }
    }

    fn apply_to(&self, config: &mut AdvancedConfig) {
        config.fake_sni_candidates = self.fake_sni_candidates.clone();
        config.max_candidates_per_domain = self.max_candidates_per_domain;
        config.ip_timeout_ms = self.ip_timeout_ms;
        config.last_good_days = self.last_good_days;
        config.prewarm_enabled = self.prewarm_enabled;
        config.prewarm_concurrency = self.prewarm_concurrency;
        config.plan_cache_secs = self.plan_cache_secs;
        config.upstream_idle_secs = self.upstream_idle_secs;
        config.upstream_max_idle_per_host = self.upstream_max_idle_per_host;
        config.http1_hosts = self.http1_hosts.clone();
        config.http1_max_concurrent = self.http1_max_concurrent;
        config.upstream_header_timeout_secs = self.upstream_header_timeout_secs;
        config.download = self.download.clone();
        config.image_relays = self.image_relays.clone();
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportSummary {
    pub added: usize,
    pub updated: usize,
    pub network: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup: Option<String>,
}

impl SiteBundle {
    pub fn export(config: &AppConfig, scope: SiteScope<'_>, include_network: bool) -> Self {
        let sites = config
            .groups
            .iter()
            .filter(|group| !is_builtin_group(&group.id) && group.id != PROBE_GROUP_ID)
            .filter(|group| match scope {
                SiteScope::All => true,
                SiteScope::Ids(ids) => ids.iter().any(|id| id == &group.id),
            })
            .cloned()
            .collect();
        Self {
            format: FORMAT.to_string(),
            version: FORMAT_VERSION,
            schema_version: SCHEMA_VERSION,
            app_version: env!("CARGO_PKG_VERSION").to_string(),
            exported_at: now_rfc3339(),
            source: std::env::consts::OS.to_string(),
            sites,
            network: include_network.then(|| PortableNetwork {
                doh: Some(config.doh.clone()),
                catalogs: Some(config.catalogs.clone()),
                advanced: Some(PortableAdvanced::from_config(&config.advanced)),
            }),
        }
    }

    pub fn to_text(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_BUNDLE_BYTES {
            bail!("配置文本过大（{} 字节）", text.len());
        }
        let bundle: Self = serde_json::from_str(text).context("解析配置文本失败")?;
        if bundle.format != FORMAT {
            bail!("不是 hakimi 的配置文本");
        }
        if bundle.version != FORMAT_VERSION {
            bail!(
                "配置文本版本不受支持（文本版本 {}，本机支持 {FORMAT_VERSION}）",
                bundle.version
            );
        }
        if bundle.schema_version > SCHEMA_VERSION {
            bail!(
                "配置文本来自更新版本的 hakimi（配置格式 {}，本机 {SCHEMA_VERSION}）",
                bundle.schema_version
            );
        }
        Ok(bundle)
    }

    // Sites are upserted by id; unmentioned local sites survive.
    pub fn apply(&self, local: &AppConfig) -> Result<(AppConfig, ImportSummary)> {
        if self.sites.is_empty() && !self.network.as_ref().is_some_and(PortableNetwork::any) {
            bail!("文本里没有站点或网络设置");
        }
        let (sites, network) = self.migrated();
        let network = network.filter(PortableNetwork::any);
        let mut next = local.clone();
        let mut seen = HashSet::new();
        let mut added = 0;
        let mut updated = 0;
        for site in &sites {
            let id = site.id.trim();
            if id.is_empty() {
                bail!("站点 id 不能为空");
            }
            if is_builtin_group(id) {
                bail!("站点 `{id}` 是内置站点，不能导入");
            }
            if id == PROBE_GROUP_ID {
                bail!("站点 `{id}` 是保留的探针站点");
            }
            if !seen.insert(id.to_string()) {
                bail!("文本里有重复站点 `{id}`");
            }
            let mut site = site.clone();
            site.id = id.to_string();
            if site.hidden {
                site.enabled = false;
            }
            match next.groups.iter_mut().find(|group| group.id == site.id) {
                Some(existing) => {
                    *existing = site;
                    updated += 1;
                }
                None => {
                    next.groups.push(site);
                    added += 1;
                }
            }
        }
        if let Some(network) = &network {
            if let Some(doh) = &network.doh {
                next.doh = doh.clone();
            }
            if let Some(catalogs) = &network.catalogs {
                next.catalogs = catalogs.clone();
            }
            if let Some(advanced) = &network.advanced {
                advanced.apply_to(&mut next.advanced);
            }
        }
        next.canonicalize();
        next.validate()?;
        Ok((
            next,
            ImportSummary {
                added,
                updated,
                network: network.is_some(),
                backup: None,
            },
        ))
    }

    // Migrations work on a whole AppConfig, so wrap everything the text
    // carries in one. Sites and network sections go through the same table.
    fn migrated(&self) -> (Vec<GroupConfig>, Option<PortableNetwork>) {
        if self.schema_version >= SCHEMA_VERSION {
            return (self.sites.clone(), self.network.clone());
        }
        let mut config = AppConfig {
            schema_version: self.schema_version,
            groups: self.sites.clone(),
            ..AppConfig::default()
        };
        if let Some(network) = &self.network {
            if let Some(doh) = &network.doh {
                config.doh = doh.clone();
            }
            if let Some(catalogs) = &network.catalogs {
                config.catalogs = catalogs.clone();
            }
            if let Some(advanced) = &network.advanced {
                advanced.apply_to(&mut config.advanced);
            }
        }
        run_migrations(&mut config);
        let network = self.network.as_ref().map(|source| PortableNetwork {
            doh: source.doh.as_ref().map(|_| config.doh.clone()),
            catalogs: source.catalogs.as_ref().map(|_| config.catalogs.clone()),
            advanced: source
                .advanced
                .as_ref()
                .map(|_| PortableAdvanced::from_config(&config.advanced)),
        });
        (config.groups, network)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DohEndpoint, DomainRule, ImageRelayRule, ProxyMode, RoutePolicy};
    use crate::paths::Paths;
    use serde_json::json;

    fn custom(id: &str, domain: &str) -> GroupConfig {
        GroupConfig {
            id: id.to_string(),
            name: id.to_uppercase(),
            domains: vec![DomainRule::new(domain)],
            ..GroupConfig::default()
        }
    }

    fn config_with_custom() -> AppConfig {
        let mut config = AppConfig::default();
        config.groups.push(custom("mine", "mine.example"));
        let mut hidden = custom("hidden-site", "hidden.example");
        hidden.hidden = true;
        hidden.enabled = false;
        config.groups.push(hidden);
        config
    }

    fn custom_ids(bundle: &SiteBundle) -> Vec<&str> {
        bundle.sites.iter().map(|site| site.id.as_str()).collect()
    }

    #[test]
    fn the_text_format_is_stable_across_versions() {
        assert_eq!(FORMAT, "hakimi-config");
        assert_eq!(FORMAT_VERSION, 1);
        let text = SiteBundle::export(&config_with_custom(), SiteScope::All, true)
            .to_text()
            .unwrap();
        for key in [
            "\"format\"",
            "\"version\"",
            "\"schemaVersion\"",
            "\"exportedAt\"",
            "\"source\"",
            "\"sites\"",
            "\"network\"",
        ] {
            assert!(text.contains(key), "missing {key}");
        }
    }

    #[test]
    fn an_export_carries_only_user_sites() {
        let bundle = SiteBundle::export(&config_with_custom(), SiteScope::All, false);
        assert_eq!(custom_ids(&bundle), vec!["mine", "hidden-site"]);
        assert!(bundle.network.is_none());
        assert!(bundle.sites.iter().all(|site| !is_builtin_group(&site.id)));
    }

    #[test]
    fn the_probe_group_never_leaves_the_device() {
        let mut config = AppConfig::default();
        config.groups.push(custom(PROBE_GROUP_ID, "probe.example"));
        let bundle = SiteBundle::export(&config, SiteScope::All, false);
        assert!(bundle.sites.is_empty());
    }

    #[test]
    fn selection_filters_in_config_order() {
        let bundle = SiteBundle::export(
            &config_with_custom(),
            SiteScope::Ids(&["hidden-site".to_string(), "mine".to_string()]),
            false,
        );
        assert_eq!(custom_ids(&bundle), vec!["mine", "hidden-site"]);
    }

    #[test]
    fn selecting_one_site_excludes_the_others() {
        let bundle = SiteBundle::export(
            &config_with_custom(),
            SiteScope::Ids(&["mine".to_string()]),
            false,
        );
        assert_eq!(custom_ids(&bundle), vec!["mine"]);
    }

    #[test]
    fn the_text_never_carries_machine_sections() {
        let mut config = config_with_custom();
        config.advanced.startup.auto_start = true;
        config.advanced.relay.enabled = true;
        let text = SiteBundle::export(&config, SiteScope::All, true)
            .to_text()
            .unwrap();
        assert!(text.contains("\"network\""));
        assert!(text.contains("\"advanced\""));
        for local in [
            "\"proxy\"",
            "catalogVersion",
            "autoStart",
            "\"relay\"",
            "\"log\"",
        ] {
            assert!(!text.contains(local), "{local} leaked into the text");
        }
    }

    #[test]
    fn importing_merges_sites_and_keeps_local_ones() {
        let source = config_with_custom();
        let text = SiteBundle::export(&source, SiteScope::All, true)
            .to_text()
            .unwrap();

        let mut local = AppConfig::default();
        local.groups.push(custom("local-only", "local.example"));
        local.proxy.port = 9443;
        local.advanced.startup.auto_start = true;
        local.advanced.relay.enabled = true;
        local.advanced.relay.listen = Some("127.0.0.1:7844".parse().unwrap());
        local.advanced.relay.target = Some("tunnel.example:7844".to_string());

        let bundle = SiteBundle::parse(&text).unwrap();
        let (next, summary) = bundle.apply(&local).unwrap();
        assert_eq!(summary.added, 2);
        assert_eq!(summary.updated, 0);
        assert!(summary.network);

        assert!(
            next.group("local-only").is_some(),
            "a local-only site must survive"
        );
        assert!(next.group("mine").is_some());
        assert_eq!(next.proxy.port, 9443, "the proxy section stays local");
        assert!(
            next.advanced.startup.auto_start,
            "startup stays local even though the text was built from a config that had it on"
        );
        assert!(next.advanced.relay.enabled, "relay stays local");
        assert_eq!(
            next.doh, source.doh,
            "network settings travel with the text"
        );
        next.validate().unwrap();
    }

    #[test]
    fn every_portable_field_survives_the_round_trip() {
        let mut source = AppConfig::default();
        source.doh.primary = "https://doh-one.example/query".to_string();
        source.doh.fallback = "https://doh-two.example/query".to_string();
        source.doh.custom = vec![DohEndpoint {
            name: "Custom".to_string(),
            url: "https://doh-three.example/query".to_string(),
            bootstrap_ip: Some("1.1.1.1".parse().unwrap()),
            enabled: false,
        }];
        source.catalogs.ip = "https://catalog.example/ips.json".to_string();
        source.catalogs.doh = "https://catalog.example/doh.json".to_string();
        source.catalogs.ip_mirrors = vec!["https://mirror-one.example/ips.json".to_string()];
        source.catalogs.doh_mirrors = vec!["https://mirror-two.example/doh.json".to_string()];
        source.catalogs.signature_public_key = Some("aa".repeat(32));
        source.catalogs.signature_url = Some("https://catalog.example/ips.sig".to_string());
        source.catalogs.timeout_secs = 7;
        source.advanced.fake_sni_candidates = vec!["front.example".to_string()];
        source.advanced.max_candidates_per_domain = 5;
        source.advanced.ip_timeout_ms = 1500;
        source.advanced.last_good_days = 3;
        source.advanced.prewarm_concurrency = 4;
        source.advanced.plan_cache_secs = 300;
        source.advanced.upstream_idle_secs = 60;
        source.advanced.upstream_max_idle_per_host = 4;
        source.advanced.http1_hosts = vec!["assets.example".to_string()];
        source.advanced.http1_max_concurrent = 8;
        source.advanced.upstream_header_timeout_secs = 30;
        source.advanced.download.segments = 8;
        source.advanced.download.chunk_bytes = 256 * 1024;
        source.advanced.download.min_size_bytes = 1024 * 1024;
        source.advanced.download.max_conns = 16;
        source.advanced.download.stall_timeout_secs = 10;
        source.advanced.download.mirror_source = "https://mirror.example/list.json".to_string();
        source.advanced.image_relays = vec![ImageRelayRule {
            id: "relay".to_string(),
            enabled: true,
            hosts: vec!["img.example".to_string()],
            paths: vec!["/orig/".to_string()],
            base: "https://relay.example/prefix".to_string(),
            referer: Some("https://site.example/".to_string()),
            user_agent: Some("Agent/1.0".to_string()),
            fallback_direct: true,
            timeout_ms: 3000,
        }];
        let mut site = GroupConfig {
            id: "custom".to_string(),
            name: "Custom".to_string(),
            domains: vec![
                DomainRule::new("custom.example"),
                DomainRule::routed("api.custom.example", RoutePolicy::direct()),
            ],
            homepage: Some("https://custom.example/".to_string()),
            default_route: RoutePolicy::sni(vec!["front.example".to_string()]),
            ..GroupConfig::default()
        };
        site.enabled = true;
        source.groups.push(site);

        let mut local = AppConfig::default();
        local.groups.push(custom("local-only", "local.example"));
        local.proxy.port = 9443;
        local.proxy.mode = ProxyMode::Http;
        local.advanced.startup.auto_start = true;
        local.advanced.startup.start_hidden = true;
        local.advanced.relay.enabled = true;
        local.advanced.relay.listen = Some("127.0.0.1:7844".parse().unwrap());
        local.advanced.relay.target = Some("tunnel.example:7844".to_string());
        local.log.level = "debug".to_string();
        local.catalog_version = 42;

        let text = SiteBundle::export(&source, SiteScope::All, true)
            .to_text()
            .unwrap();
        let (next, summary) = SiteBundle::parse(&text).unwrap().apply(&local).unwrap();
        assert!(summary.network);
        assert_eq!(summary.added, 1);

        assert_eq!(next.doh, source.doh);
        assert_eq!(next.catalogs, source.catalogs);
        let mut expected = source.advanced.clone();
        expected.startup = local.advanced.startup.clone();
        expected.relay = local.advanced.relay.clone();
        assert_eq!(next.advanced, expected);
        assert_eq!(next.group("custom"), source.group("custom"));
        assert_eq!(next.group("local-only"), local.group("local-only"));
        assert_eq!(next.proxy, local.proxy);
        assert_eq!(next.log, local.log);
        assert_eq!(next.catalog_version, 42);
        next.validate().unwrap();
    }

    #[test]
    fn a_site_with_the_same_id_is_replaced() {
        let mut source = AppConfig::default();
        source.groups.push(custom("mine", "new.example"));
        let text = SiteBundle::export(&source, SiteScope::All, false)
            .to_text()
            .unwrap();

        let mut local = AppConfig::default();
        local.groups.push(custom("mine", "old.example"));
        let (next, summary) = SiteBundle::parse(&text).unwrap().apply(&local).unwrap();
        assert_eq!(summary.added, 0);
        assert_eq!(summary.updated, 1);
        let group = next.group("mine").unwrap();
        assert_eq!(group.domains[0].pattern, "new.example");
        assert_eq!(
            next.groups
                .iter()
                .filter(|group| group.id == "mine")
                .count(),
            1,
            "the upsert must not append a duplicate"
        );
    }

    #[test]
    fn builtin_ids_are_rejected() {
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "sites": [{
                "id": "github",
                "name": "GitHub",
                "domains": [{"pattern": "github.com"}]
            }]
        })
        .to_string();
        let error = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap_err();
        assert!(format!("{error:#}").contains("内置"), "{error:#}");
    }

    #[test]
    fn the_probe_group_cannot_be_imported() {
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "sites": [{
                "id": PROBE_GROUP_ID,
                "name": "probe",
                "domains": [{"pattern": "probe.example"}]
            }]
        })
        .to_string();
        let error = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap_err();
        assert!(format!("{error:#}").contains("探针"), "{error:#}");
    }

    #[test]
    fn duplicate_ids_are_rejected() {
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "sites": [
                {"id": "mine", "name": "A", "domains": [{"pattern": "a.example"}]},
                {"id": "mine", "name": "B", "domains": [{"pattern": "b.example"}]}
            ]
        })
        .to_string();
        let error = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap_err();
        assert!(format!("{error:#}").contains("重复"), "{error:#}");
    }

    #[test]
    fn a_newer_text_is_rejected() {
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "schemaVersion": SCHEMA_VERSION + 1,
            "sites": []
        })
        .to_string();
        let error = SiteBundle::parse(&text).unwrap_err();
        assert!(format!("{error:#}").contains("更新版本"), "{error:#}");
    }

    #[test]
    fn a_random_json_is_rejected() {
        let error = SiteBundle::parse("{\"hello\":1}").unwrap_err();
        assert!(format!("{error:#}").contains("不是 hakimi"), "{error:#}");
    }

    #[test]
    fn a_wrong_format_is_rejected() {
        let text = json!({"format": "other", "version": FORMAT_VERSION, "sites": []}).to_string();
        let error = SiteBundle::parse(&text).unwrap_err();
        assert!(format!("{error:#}").contains("不是 hakimi"), "{error:#}");
    }

    #[test]
    fn a_newer_text_version_is_rejected() {
        let text =
            json!({"format": FORMAT, "version": FORMAT_VERSION + 1, "sites": []}).to_string();
        let error = SiteBundle::parse(&text).unwrap_err();
        assert!(format!("{error:#}").contains("文本版本"), "{error:#}");
    }

    #[test]
    fn an_oversized_text_is_rejected() {
        let text = "x".repeat(MAX_BUNDLE_BYTES + 1);
        let error = SiteBundle::parse(&text).unwrap_err();
        assert!(format!("{error:#}").contains("过大"), "{error:#}");
    }

    #[test]
    fn a_text_at_the_size_limit_is_not_cut_off() {
        assert_eq!(MAX_BUNDLE_BYTES, 1024 * 1024);
        let text = "x".repeat(MAX_BUNDLE_BYTES);
        let error = SiteBundle::parse(&text).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("解析配置文本失败"), "{message}");
    }

    #[test]
    fn an_empty_bundle_is_rejected() {
        let text = json!({"format": FORMAT, "version": FORMAT_VERSION, "sites": []}).to_string();
        let error = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap_err();
        assert!(format!("{error:#}").contains("没有站点"), "{error:#}");
    }

    #[test]
    fn a_hidden_site_arrives_disabled() {
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "sites": [{
                "id": "mine", "name": "Mine", "hidden": true, "enabled": true,
                "domains": [{"pattern": "mine.example"}]
            }]
        })
        .to_string();
        let (next, _) = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap();
        let group = next.group("mine").unwrap();
        assert!(group.hidden);
        assert!(!group.enabled, "hidden implies disabled");
    }

    #[test]
    fn an_old_network_section_is_migrated() {
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "schemaVersion": 4,
            "network": {
                "doh": {
                    "primary": "https://old.example/doh",
                    "fallback": "https://doh.applied-privacy.net/query",
                    "custom": []
                },
                "advanced": { "download": { "chunkBytes": 128 * 1024 } }
            }
        })
        .to_string();
        let (next, summary) = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap();
        assert!(summary.network);
        assert_eq!(
            next.doh.primary, "https://old.example/doh",
            "migration must keep the values the text carries"
        );
        assert_eq!(
            next.advanced.download.chunk_bytes,
            512 * 1024,
            "the 128 KiB default folds onto the current one"
        );
    }

    #[test]
    fn a_network_only_text_is_applied_without_touching_sites() {
        let mut source = AppConfig::default();
        source.doh.primary = "https://dns.example/doh".to_string();
        let text = SiteBundle::export(&source, SiteScope::All, true)
            .to_text()
            .unwrap();
        let (next, summary) = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap();
        assert_eq!(summary.added + summary.updated, 0);
        assert_eq!(next.doh.primary, "https://dns.example/doh");
    }

    #[test]
    fn a_partial_network_section_leaves_the_other_sections_alone() {
        let mut local = AppConfig::default();
        local.catalogs.ip = "https://local.example/ips.json".to_string();
        local.advanced.http1_max_concurrent = 16;
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "network": {
                "doh": {
                    "primary": "https://dns.example/doh",
                    "fallback": "https://doh.applied-privacy.net/query",
                    "custom": []
                }
            }
        })
        .to_string();
        let (next, summary) = SiteBundle::parse(&text).unwrap().apply(&local).unwrap();
        assert!(summary.network);
        assert_eq!(next.doh.primary, "https://dns.example/doh");
        assert_eq!(next.catalogs, local.catalogs);
        assert_eq!(next.advanced, local.advanced);
    }

    #[test]
    fn an_empty_network_section_counts_as_no_network() {
        let text = json!({"format": FORMAT, "version": FORMAT_VERSION, "network": {}}).to_string();
        let error = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap_err();
        assert!(format!("{error:#}").contains("没有站点"), "{error:#}");
    }

    #[test]
    fn a_catalogs_only_network_section_is_applied() {
        let local = AppConfig::default();
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "network": { "catalogs": { "ip": "https://catalog.example/ips.json" } }
        })
        .to_string();
        let (next, summary) = SiteBundle::parse(&text).unwrap().apply(&local).unwrap();
        assert!(summary.network);
        assert_eq!(next.catalogs.ip, "https://catalog.example/ips.json");
        assert_eq!(next.doh, local.doh);
        assert_eq!(next.advanced, local.advanced);
    }

    #[test]
    fn an_advanced_only_network_section_is_applied() {
        let local = AppConfig::default();
        let text = json!({
            "format": FORMAT,
            "version": FORMAT_VERSION,
            "network": { "advanced": { "download": { "maxConns": 8 } } }
        })
        .to_string();
        let (next, summary) = SiteBundle::parse(&text).unwrap().apply(&local).unwrap();
        assert!(summary.network);
        assert_eq!(next.advanced.download.max_conns, 8);
        assert_eq!(next.doh, local.doh);
        assert_eq!(next.catalogs, local.catalogs);
    }

    #[test]
    fn the_import_survives_a_reload_from_disk() {
        let source = config_with_custom();
        let text = SiteBundle::export(&source, SiteScope::All, true)
            .to_text()
            .unwrap();
        let (next, _) = SiteBundle::parse(&text)
            .unwrap()
            .apply(&AppConfig::default())
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let paths = Paths::new(dir.path());
        let manager = crate::config::ConfigManager::load_or_create(&paths).unwrap();
        manager.update(next).unwrap();
        let reloaded = crate::config::ConfigManager::load(paths.config_file()).unwrap();
        // Reload re-appends shipped groups, so compare by id.
        let by_id = |config: &AppConfig| {
            config
                .groups
                .iter()
                .map(|group| (group.id.clone(), group.clone()))
                .collect::<std::collections::HashMap<_, _>>()
        };
        let (before, after) = (manager.snapshot(), reloaded.snapshot());
        assert_eq!(by_id(&before), by_id(&after));
        assert_eq!(before.doh, after.doh);
        assert_eq!(before.catalogs, after.catalogs);
        assert_eq!(before.advanced, after.advanced);
        assert!(after.group("mine").is_some());
    }
}
