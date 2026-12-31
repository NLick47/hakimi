//! The thread-safe configuration holder and its snapshot surface.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use parking_lot::{Mutex, RwLock};

use crate::domain::DomainMatcher;
use crate::paths::Paths;
use crate::user_ips::UserIpTable;
use crate::util::{atomic_write_json, now, read_json};

use super::groups::GroupConfig;
use super::groups::{default_groups, is_builtin_group, merge_missing_builtin_groups};
use super::migrate;
use super::model::{AdvancedConfig, AppConfig, DohEndpoint};
use super::route::RoutePolicy;
use super::SNI_SELF_ROOT_DOT;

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

pub(super) fn carries_per_attempt_verify(value: &serde_json::Value) -> bool {
    let Some(groups) = value.get("groups").and_then(|groups| groups.as_array()) else {
        return false;
    };
    groups.iter().any(|group| {
        let rules = group.get("domains").and_then(|rules| rules.as_array());
        group
            .get("defaultRoute")
            .into_iter()
            .chain(
                rules
                    .into_iter()
                    .flatten()
                    .filter_map(|rule| rule.get("route")),
            )
            .any(|route| {
                route
                    .get("attempts")
                    .and_then(|attempts| attempts.as_array())
                    .is_some_and(|attempts| {
                        attempts
                            .iter()
                            .any(|attempt| attempt.get("verify").is_some())
                    })
            })
    })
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

pub(crate) fn resolve_sni_candidate(raw: &str, domain: &str) -> Option<String> {
    if raw.trim().eq_ignore_ascii_case(SNI_SELF_ROOT_DOT) {
        Some(format!("{}.", domain.trim_end_matches('.').to_ascii_lowercase()))
    } else {
        normalize_sni_candidate(raw)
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

/// The persisted file keeps only values the user changed, so new defaults
/// reach existing installs.
pub(crate) fn sanitized_persisted_value(config: &AppConfig) -> serde_json::Value {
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

    /// Read and parse a config file. Shape changes that the typed model can no
    /// longer express are handled by `migrate`, which runs after parsing.
    fn read_config(path: &std::path::Path) -> Result<AppConfig> {
        let value: serde_json::Value = read_json(path)?;
        if carries_per_attempt_verify(&value) {
            tracing::warn!(
                "per-attempt `verify` is not supported; the site-level `verify` applies"
            );
        }
        serde_json::from_value(value).with_context(|| format!("parsing {}", path.display()))
    }

    pub(super) fn new(path: PathBuf, mut config: AppConfig) -> Result<Self> {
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
