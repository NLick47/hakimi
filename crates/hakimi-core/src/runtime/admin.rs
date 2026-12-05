//! Configuration commands: every edit that changes what the runtime serves.

use super::*;

impl HakimiRuntime {
    /// The download mirror list, for status output and manual refresh.
    pub fn mirrors(&self) -> &Arc<crate::mirror::MirrorList> {
        &self.mirrors
    }
    /// Fetch the remote mirror list. An empty source means mirroring is off.
    pub async fn refresh_mirrors(&self) -> Result<usize> {
        let source = self
            .config
            .snapshot()
            .advanced
            .download
            .mirror_source
            .clone();
        if source.trim().is_empty() {
            return Ok(0);
        }
        self.mirrors.refresh(&source).await
    }
    /// Push the configured host list into the pool so an edit applies to the
    /// next request instead of the next restart.
    fn apply_http1_hosts(&self) {
        let hosts = self.config.snapshot().advanced.http1_hosts.clone();
        self.upstream.set_http1_hosts(&hosts);
    }
    /// Replace the HTTP/1.1 host list and apply it to the running pool.
    /// A direct config write would leave the pool on the old matcher.
    pub fn set_http1_hosts(&self, hosts: Vec<String>) -> Result<()> {
        let mut next = self.config.snapshot().as_ref().clone();
        next.advanced.http1_hosts = hosts;
        self.update_config(next)
    }
    /// Wake the background mirror refresh task. Hosts that mutate the config
    /// through [`ConfigManager`] (instead of [`Self::update_config`]) call this
    /// after a source change so the new list is fetched now.
    pub fn request_mirror_refresh(&self) {
        self.mirror_refresh.notify_one();
    }
    pub async fn refresh_catalogs(&self, force: bool) -> Vec<Result<RefreshReport>> {
        let config = self.config.snapshot();
        let mut results = Vec::new();
        if !config.catalogs.ip.trim().is_empty() || !config.catalogs.ip_mirrors.is_empty() {
            results.push(self.catalogs.refresh_ip(force).await);
        }
        if !config.catalogs.doh.trim().is_empty() || !config.catalogs.doh_mirrors.is_empty() {
            results.push(self.catalogs.refresh_doh(force).await);
        }
        results
    }
    pub async fn refresh_catalog(&self, kind: &str, force: bool) -> Result<RefreshReport> {
        match kind {
            "ip" => self.catalogs.refresh_ip(force).await,
            "doh" => self.catalogs.refresh_doh(force).await,
            other => anyhow::bail!("unknown catalog kind `{other}` (expected ip or doh)"),
        }
    }
    pub async fn ca_status(&self) -> CaStatus {
        self.ca.status()
    }
    pub async fn doh_health(&self) -> Vec<crate::resolver::DohHealth> {
        self.resolver.health_check().await
    }
    pub fn ca_install(&self) -> Result<CaStatus> {
        self.ca.install()
    }
    pub fn ca_uninstall(&self) -> Result<CaStatus> {
        self.ca.uninstall()
    }
    pub fn ca_repair(&self) -> Result<CaStatus> {
        self.ca.repair()
    }
    pub fn ca_regenerate(&self) -> Result<CaStatus> {
        self.ca.regenerate()
    }
    pub fn set_group_enabled(&self, id: &str, enabled: bool) -> Result<AppConfig> {
        let saved = self.config.set_group_enabled(id, enabled)?;
        self.apply_route_change();
        Ok(saved)
    }
    pub fn set_group_enabled_visible(&self, id: &str, enabled: bool) -> Result<AppConfig> {
        let saved = self.config.set_group_enabled_visible(id, enabled)?;
        self.apply_route_change();
        Ok(saved)
    }
    pub fn set_group_hidden(&self, id: &str, hidden: bool) -> Result<AppConfig> {
        let saved = self.config.set_group_hidden(id, hidden)?;
        // Hiding disables the group, so it changes the route just like a switch.
        self.apply_route_change();
        Ok(saved)
    }
    pub fn set_group_default_route(&self, id: &str, route: RoutePolicy) -> Result<AppConfig> {
        let saved = self.config.set_group_default_route(id, route)?;
        self.apply_route_change();
        Ok(saved)
    }
    pub fn upsert_group(&self, group: GroupConfig) -> Result<AppConfig> {
        let saved = self.config.upsert_group(group)?;
        self.apply_route_change();
        Ok(saved)
    }
    fn apply_route_change(&self) {
        self.engine.forget_route_observations();
        self.upstream.retire_pools();
    }
    pub fn remove_group(&self, id: &str) -> Result<AppConfig> {
        let saved = self.config.remove_group(id)?;
        self.apply_route_change();
        Ok(saved)
    }
    pub fn user_ips_view(&self) -> user_ips::UserIpListView {
        let snapshot = self.config.routing_snapshot();
        let mut view = snapshot.user_ips.view(&snapshot.matcher);
        for host in &mut view.hosts {
            if let Some(group_id) = &host.group {
                if let Some(group) = snapshot.config.group(group_id) {
                    host.site = Some(group.name.clone());
                    host.routed = group.enabled && !group.hidden;
                }
            }
        }
        view
    }
    pub fn user_ips_json(&self) -> serde_json::Value {
        serde_json::to_value(self.user_ips_view()).unwrap_or(serde_json::Value::Null)
    }
    /// Concrete hostname used to probe an address for `host`.
    ///
    /// A wildcard key cannot be dialled; prefer a real hostname the site
    /// already routes below that suffix instead of the synthetic `www.`.
    fn user_ip_probe_host(&self, host: &str) -> String {
        let normalized = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let Some(suffix) = normalized.strip_prefix("*.") else {
            return normalized;
        };
        let fallback = format!("www.{suffix}");
        if suffix.is_empty() {
            return fallback;
        }
        let config = self.config.snapshot();
        for group in &config.groups {
            if !group.enabled || group.hidden {
                continue;
            }
            for rule in &group.domains {
                let candidate = rule.pattern.trim_end_matches('.');
                if candidate.is_empty() || candidate.contains('*') {
                    continue;
                }
                if !candidate.ends_with(&format!(".{suffix}")) {
                    continue;
                }
                if crate::catalog::ip::ORIGIN_UNDER_CDN_SUFFIX
                    .iter()
                    .any(|cdn| crate::catalog::ip::is_origin_under_cdn(candidate, cdn))
                {
                    continue;
                }
                return candidate.to_string();
            }
        }
        fallback
    }
    pub fn set_user_ip(&self, host: &str, ips: Vec<IpAddr>) -> Result<()> {
        self.config.mutate(|config| {
            config.user_ips.insert(host.to_string(), ips);
            Ok(())
        })?;
        Ok(())
    }
    /// Upsert one host's addresses, moving the entry when the domain was
    /// renamed in the editor. The removal and insert share one config write,
    /// so a failed validation cannot leave the old entry half-deleted.
    pub fn save_user_ip(&self, original: Option<&str>, host: &str, ips: Vec<IpAddr>) -> Result<()> {
        self.config.mutate(|config| {
            if let Some(original) = original.filter(|original| *original != host) {
                config.user_ips.remove(original);
            }
            config.user_ips.insert(host.to_string(), ips);
            Ok(())
        })?;
        Ok(())
    }
    pub fn remove_user_ip(&self, host: &str) -> Result<()> {
        self.config.mutate(|config| {
            config.user_ips.remove(host);
            Ok(())
        })?;
        Ok(())
    }
    pub fn import_user_ips_preview(&self, text: &str) -> user_ips::ImportPreview {
        self.import_user_ips_preview_for(text, false)
    }
    /// Preview an import against the mode the user selected. `replace_all`
    /// must be applied here: checking the end-state against the current table
    /// reports "over limit" for a full replacement that would actually fit.
    pub fn import_user_ips_preview_for(
        &self,
        text: &str,
        replace_all: bool,
    ) -> user_ips::ImportPreview {
        let parsed = user_ips::parse_text(text);
        let existing = &self.config.snapshot().user_ips;
        let mut folded: std::collections::BTreeMap<String, user_ips::ParsedEntry> =
            std::collections::BTreeMap::new();
        for entry in parsed.entries {
            match folded.get_mut(&entry.host) {
                Some(current) => {
                    current.ips = entry.ips;
                    current.dropped += entry.dropped;
                }
                None => {
                    folded.insert(entry.host.clone(), entry);
                }
            }
        }
        let mut new_count = 0usize;
        let mut replace_count = 0usize;
        let mut dropped_count = 0usize;
        let mut total_after: usize = if replace_all {
            0
        } else {
            existing.values().map(|ips| ips.len()).sum()
        };
        for entry in folded.values() {
            if existing.contains_key(&entry.host) {
                replace_count += 1;
                if !replace_all {
                    total_after -= existing[&entry.host].len();
                }
            } else {
                new_count += 1;
            }
            total_after += entry.ips.len();
            dropped_count += entry.dropped;
        }
        let entries: Vec<user_ips::ImportPreviewEntry> = folded
            .values()
            .map(|entry| user_ips::ImportPreviewEntry {
                host: entry.host.clone(),
                ips: entry.ips.iter().map(ToString::to_string).collect(),
                count: entry.ips.len(),
                dropped: entry.dropped,
                is_new: !existing.contains_key(&entry.host),
                warn: user_ips::warn_for(&entry.host).map(str::to_string),
            })
            .collect();
        let over_host = folded
            .values()
            .any(|entry| entry.ips.len() > user_ips::MAX_USER_IPS_PER_HOST);
        user_ips::ImportPreview {
            entries,
            invalid: parsed.invalid,
            dropped_count,
            new_count,
            replace_count,
            total_after,
            over_limit: over_host || total_after > user_ips::MAX_USER_IPS_ENTRIES,
        }
    }
    pub fn import_user_ips_preview_json(&self, text: &str) -> serde_json::Value {
        serde_json::to_value(self.import_user_ips_preview(text)).unwrap_or(serde_json::Value::Null)
    }
    pub fn apply_imported_user_ips(&self, text: &str, replace_all: bool) -> Result<usize> {
        let parsed = user_ips::parse_text(text);
        if parsed.entries.is_empty() {
            bail!("no importable entries");
        }
        if !parsed.invalid.is_empty() {
            bail!("{} line(s) could not be parsed", parsed.invalid.len());
        }
        self.config.mutate(|config| {
            if replace_all {
                config.user_ips.clear();
            }
            for entry in &parsed.entries {
                config
                    .user_ips
                    .insert(entry.host.clone(), entry.ips.clone());
            }
            Ok(())
        })?;
        Ok(parsed.entries.len())
    }
    pub fn export_user_ips_text(&self) -> String {
        user_ips::to_text(&self.config.snapshot().user_ips)
    }
    /// Probe one address through the domain's configured route rules.
    ///
    /// The probe reuses the decision engine with a single forced candidate, so
    /// the attempted Direct/ECH/fake-SNI modes and the group's verification
    /// match real traffic. Diagnostic path only; the proxy never calls this.
    pub async fn probe_user_ip(&self, host: &str, ip: IpAddr) -> serde_json::Value {
        let domain = self.user_ip_probe_host(host);
        let outcome = self.engine.decide_https_for_ip(&domain, ip).await;
        let diagnostics = &*outcome.diagnostics;
        let won = outcome
            .plan
            .as_deref()
            .map(|plan| plan.mode.as_str())
            .or_else(|| diagnostics.strategy.map(|mode| mode.as_str()));
        let ok = outcome.plan.is_some();
        let latency_ms = diagnostics.latency_ms.or_else(|| {
            diagnostics
                .attempts
                .last()
                .and_then(|attempt| attempt.latency_ms)
        });
        let reason = if ok {
            None
        } else {
            Some(
                diagnostics
                    .error
                    .map(|reason| reason.as_str())
                    .unwrap_or("not_routed"),
            )
        };
        tracing::info!(
            group = %diagnostics.group.as_deref().unwrap_or("-"),
            domain = %domain,
            ip = %ip,
            ok,
            mode = %won.unwrap_or("-"),
            sni = %outcome
                .plan
                .as_deref()
                .and_then(|plan| plan.sni.as_deref())
                .unwrap_or("-"),
            latency_ms = latency_ms.unwrap_or_default(),
            reason = %reason.unwrap_or("-"),
            "manual ip probe"
        );
        json!({
            "ok": ok,
            "latencyMs": latency_ms,
            "reason": reason,
            "detail": diagnostics.detail,
            "strategy": won,
            "ip": diagnostics.ip.map(|value| value.to_string()),
            "sni": outcome.plan.as_deref().and_then(|plan| plan.sni.clone()),
        })
    }
    pub fn update_config(&self, config: AppConfig) -> Result<()> {
        let current = self.config.snapshot();
        if self.is_started() {
            if current.proxy != config.proxy {
                anyhow::bail!(
                    "proxy bind/port/mode/takeover changes require a restart; stop the runtime first"
                );
            }
            if current.advanced.upstream_idle_secs != config.advanced.upstream_idle_secs
                || current.advanced.upstream_max_idle_per_host
                    != config.advanced.upstream_max_idle_per_host
                || current.advanced.http1_max_concurrent != config.advanced.http1_max_concurrent
                // `DownloadManager` builds its connection semaphore once, at
                // construction. Accepting a new cap here would report success
                // while the old one keeps running.
                || current.advanced.download.max_conns != config.advanced.download.max_conns
            {
                anyhow::bail!(
                    "upstream pool and download connection limits require a restart; stop the runtime first"
                );
            }
            // `http1_hosts` is deliberately absent from that list: the pool
            // swaps its matcher in place, so an edited list applies to the next
            // request and keeps every warm connection. It is the one setting in
            // this section a user is expected to change while the proxy runs.
        }
        // Record which sections changed: settings edits are a common source of
        // "it stopped working" reports, and the diff points straight at cause.
        let sections: Vec<&str> = [
            ("groups", current.groups != config.groups),
            ("doh", current.doh != config.doh),
            ("catalogs", current.catalogs != config.catalogs),
            ("advanced", current.advanced != config.advanced),
        ]
        .into_iter()
        .filter(|(_, changed)| *changed)
        .map(|(name, _)| name)
        .collect();
        if !sections.is_empty() {
            tracing::info!(sections = ?sections, "configuration updated");
        }
        // A new source (or the first enable) must take effect now, not after
        // the six-hour refresh tick.
        let mirror_source_changed =
            current.advanced.download.mirror_source != config.advanced.download.mirror_source;
        let http1_hosts_changed = current.advanced.http1_hosts != config.advanced.http1_hosts;
        // A pooled socket carries the route it was dialled with, so only edits
        // that can change that route need `apply_route_change`. Renaming a site
        // or editing its homepage only changes what the UI shows: forgetting
        // every plan and retiring every pool for those would drop all warm
        // connections on a cosmetic edit.
        //
        // `name` and `homepage` are therefore deliberately absent here. The
        // remaining fields are exactly the ones a route decision reads: the
        // id, the domain rules (patterns and their per-rule routes), the
        // enabled/hidden gates, the default route and the site-level
        // certificate verification mode.
        fn route_shape(group: &crate::config::GroupConfig) -> impl PartialEq + '_ {
            (
                group.id.as_str(),
                &group.domains,
                group.enabled,
                group.hidden,
                &group.default_route,
                group.verify,
            )
        }
        let groups_route_changed = current.groups.len() != config.groups.len()
            || current
                .groups
                .iter()
                .zip(config.groups.iter())
                .any(|(before, after)| route_shape(before) != route_shape(after));
        let result = self.config.update(config);
        if result.is_ok() {
            if groups_route_changed {
                self.apply_route_change();
            } else {
                self.engine.clear_route_rejections();
            }
            if mirror_source_changed {
                self.mirror_refresh.notify_one();
            }
            if http1_hosts_changed {
                // Apply an edited host list to the running pool: the list is
                // the user's own, so an edit should not need a restart.
                self.apply_http1_hosts();
            }
        }
        result
    }
    pub fn export_diagnostics(&self) -> Result<PathBuf> {
        // The export carries every known domain; the polled snapshot only the
        // ones the UI shows.  The status holds DoH endpoint URLs, which can
        // have a token in their path, so the bundle gets the same redaction as
        // the config.
        let mut status = logging::redact_config_value(self.status_provider.snapshot_json_full());
        status["config"] = logging::redact_config_value(self.config_json());
        logging::export_diagnostics(&self.paths, status)
    }
    pub fn export_sites(
        &self,
        scope: crate::config::transfer::SiteScope<'_>,
        include_network: bool,
    ) -> Result<String> {
        let config = self.config.snapshot();
        crate::config::transfer::SiteBundle::export(&config, scope, include_network).to_text()
    }
    pub fn import_sites(&self, text: &str) -> Result<crate::config::transfer::ImportSummary> {
        let bundle = crate::config::transfer::SiteBundle::parse(text)?;
        let (next, mut summary) = bundle.apply(&self.config.snapshot())?;
        let backup = self.backup_before_import();
        if let Err(error) = self.update_config(next) {
            if let Some(path) = &backup {
                if let Err(remove_error) = std::fs::remove_file(path) {
                    tracing::warn!(
                        error = %remove_error,
                        path = %path,
                        "could not remove the unused backup after a failed import"
                    );
                }
            }
            return Err(error);
        }
        summary.backup = backup;
        Ok(summary)
    }
    fn backup_before_import(&self) -> Option<String> {
        let path = self.paths.config_file();
        if !path.exists() {
            return None;
        }
        let stamp = now().format("%Y%m%d-%H%M%S%.3f").to_string();
        let mut target = path.with_file_name(format!("config.before-import-{stamp}.json"));
        let mut suffix = 1;
        while target.exists() {
            target = path.with_file_name(format!("config.before-import-{stamp}-{suffix}.json"));
            suffix += 1;
        }
        match std::fs::copy(&path, &target) {
            Ok(_) => Some(target.display().to_string()),
            Err(error) => {
                tracing::warn!(
                    error = %error,
                    target = %target.display(),
                    "could not back up the config before import"
                );
                None
            }
        }
    }
}
