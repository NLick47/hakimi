use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{bail, Context, Result};
use hakimi_core::config::{EchSource, RouteAttempt, RoutePolicy, VerifyMode};
use hakimi_core::domain::{host_from_url, normalize_hostname, DomainPattern};
use hakimi_core::mirror::MirrorStatus;
use hakimi_core::resolver::EffectiveEndpoint;
use serde_json::Value;

use crate::ui_state::{apply_settle, SettlePhase, BAD_COLOR, IDLE_COLOR, OK_COLOR, SLOW_COLOR};

pub(crate) fn text(value: &Value, key: &str) -> String {
    match value.get(key) {
        Some(Value::String(text)) => text.clone(),
        Some(Value::Bool(flag)) => flag.to_string(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

// Plain-data snapshots cross the thread boundary; Slint types are built on the UI thread.

#[derive(Clone, PartialEq)]
pub(crate) struct DomainData {
    pub(crate) host: String,
    pub(crate) status: String,
    pub(crate) status_hex: &'static str,
    pub(crate) latency: String,
    pub(crate) route: String,
}

#[derive(Clone, PartialEq)]
pub(crate) struct SiteData {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) initial: String,
    pub(crate) icon_key: String,
    pub(crate) tile_hex: &'static str,
    pub(crate) summary: String,
    pub(crate) summary_hex: &'static str,
    pub(crate) enabled: bool,
    pub(crate) hidden: bool,
    pub(crate) shipped: bool,
    pub(crate) open: bool,
    pub(crate) first: bool,
    pub(crate) url: String,
    pub(crate) domains: Vec<DomainData>,
}

/// UI preset index: 0 auto, 1 direct, 2 ECH, 3 SNI, 4 custom.
pub(crate) fn route_preset_index(route: &RoutePolicy) -> i32 {
    if route == &RoutePolicy::auto() {
        0
    } else if route == &RoutePolicy::direct() {
        1
    } else if route == &RoutePolicy::ech_shared() {
        2
    } else if matches!(
        route.attempts.as_slice(),
        [RouteAttempt::Sni { .. }] | [RouteAttempt::Sni { .. }, RouteAttempt::Direct]
    ) {
        3
    } else {
        4
    }
}

pub(crate) fn verify_preset_index(mode: VerifyMode) -> i32 {
    match mode {
        VerifyMode::Real => 0,
        VerifyMode::Sni => 1,
        VerifyMode::Off => 2,
    }
}

pub(crate) fn verify_from_preset(index: i32) -> VerifyMode {
    match index {
        1 => VerifyMode::Sni,
        2 => VerifyMode::Off,
        _ => VerifyMode::Real,
    }
}

pub(crate) fn route_from_preset(index: i32) -> Option<RoutePolicy> {
    match index {
        0 => Some(RoutePolicy::auto()),
        1 => Some(RoutePolicy::direct()),
        2 => Some(RoutePolicy::ech_shared()),
        3 => Some(RoutePolicy::sni(Vec::new())),
        _ => None,
    }
}

/// Compact, round-trippable route syntax used by the site editor.
///
/// Examples: `auto`, `direct`, `ech+direct`, `ech:own`, `sni:www.baidu.com+direct`.
pub(crate) fn format_route(route: &RoutePolicy) -> String {
    if route == &RoutePolicy::auto() {
        return "auto".into();
    }
    route
        .attempts
        .iter()
        .map(|attempt| match attempt {
            RouteAttempt::Direct => "direct".to_string(),
            RouteAttempt::Ech {
                ech: EchSource::Own,
            } => "ech:own".to_string(),
            RouteAttempt::Ech {
                ech: EchSource::Shared,
            } => "ech".to_string(),
            RouteAttempt::Sni { sni, .. } if sni.is_empty() => "sni".to_string(),
            RouteAttempt::Sni { sni, .. } => format!("sni:{}", sni.join(",")),
        })
        .collect::<Vec<_>>()
        .join("+")
}

pub(crate) fn parse_route(spec: &str) -> Result<RoutePolicy> {
    let spec = spec.trim();
    if spec.is_empty() {
        bail!("线路不能为空");
    }
    if spec.eq_ignore_ascii_case("auto") {
        return Ok(RoutePolicy::auto());
    }
    let mut attempts = Vec::new();
    for part in spec.split('+') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let attempt = if part.eq_ignore_ascii_case("direct") {
            RouteAttempt::Direct
        } else if part.eq_ignore_ascii_case("ech") || part.eq_ignore_ascii_case("ech:shared") {
            RouteAttempt::Ech {
                ech: EchSource::Shared,
            }
        } else if part.eq_ignore_ascii_case("ech:own") {
            RouteAttempt::Ech {
                ech: EchSource::Own,
            }
        } else if part.eq_ignore_ascii_case("sni") {
            RouteAttempt::Sni {
                sni: Vec::new(),
                verify: VerifyMode::Real,
            }
        } else if let Some(hosts) = part.strip_prefix("sni:") {
            let hosts = hosts
                .split(',')
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .map(|host| {
                    normalize_hostname(host)
                        .with_context(|| format!("SNI 主机 {host} 格式不正确"))
                        .map(|host| host.to_ascii_lowercase())
                })
                .collect::<Result<Vec<_>>>()?;
            RouteAttempt::Sni {
                sni: hosts,
                verify: VerifyMode::Real,
            }
        } else {
            bail!("无法识别的线路 `{part}`");
        };
        attempts.push(attempt);
    }
    if attempts.is_empty() {
        bail!("线路不能为空");
    }
    Ok(RoutePolicy::new(attempts))
}

/// Normalize one host from a manual entry or pasted URL.
pub(crate) fn normalize_domain_host(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        bail!("域名不能为空");
    }
    let mut host = match host_from_url(raw) {
        Some(host) => host.to_string(),
        None if raw.contains("://") => bail!("网址 {raw} 无效，请填写域名或 http(s) 网址"),
        None => raw.to_string(),
    }
    .to_ascii_lowercase();
    if !raw.contains("://") {
        host = host
            .split('/')
            .next()
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("")
            .to_string();
        if host.matches(':').count() == 1 {
            host = host.split(':').next().unwrap_or("").to_string();
        }
    }
    let host = host.trim_end_matches('.').to_string();
    if host.is_empty() {
        bail!("域名不能为空");
    }
    DomainPattern::parse(&host).with_context(|| format!("域名 {host} 无效"))?;
    Ok(host)
}

/// A shipped group cannot be edited or removed.
pub(crate) fn is_shipped(site: &SiteData) -> bool {
    site.shipped
}

/// Muted brand-ish tiles for groups without a real favicon.
const TILE_PALETTE: [&str; 8] = [
    "#5B7A9D", "#4E9E6F", "#C2913A", "#B0685E", "#7D6B9E", "#3F8C8C", "#96693F", "#8A6A8A",
];

pub(crate) fn tile_color(id: &str) -> &'static str {
    let hash: usize = id.bytes().map(|b| b as usize).sum();
    TILE_PALETTE[hash % TILE_PALETTE.len()]
}

/// Domain status as (word, color hex, latency text) from a diagnostics record.
pub(crate) fn domain_status(
    state: &str,
    latency_ms: Option<u64>,
    group_enabled: bool,
) -> (String, &'static str, String) {
    if !group_enabled {
        return ("未选择".into(), IDLE_COLOR, "—".into());
    }
    match state {
        "failed" => ("超时".into(), BAD_COLOR, "—".into()),
        "checking" => ("检测中".into(), IDLE_COLOR, "…".into()),
        "normal" | "direct" => match latency_ms {
            Some(ms) if ms > 150 => ("较慢".into(), SLOW_COLOR, format!("{ms} ms")),
            Some(ms) => ("正常".into(), OK_COLOR, format!("{ms} ms")),
            None => ("正常".into(), OK_COLOR, "—".into()),
        },
        _ => ("—".into(), IDLE_COLOR, "—".into()),
    }
}

/// The active route as one compact line: address, where it came from, mode.
fn route_detail(record: &Value) -> Option<String> {
    let ip = text(record, "ip");
    if ip.is_empty() {
        return None;
    }
    // A failed route is not the one in use. Showing its address here would
    // read as a live connection next to a 超时 status.
    if matches!(text(record, "state").as_str(), "failed" | "checking") {
        return None;
    }
    let source = match text(record, "ipSource").as_str() {
        "remote" => "目录",
        "user" => "用户",
        "cache" => "缓存",
        "doh" => "DoH",
        "doh-cache" => "DoH 缓存",
        _ => "",
    };
    // Direct is a route property, so it belongs on the route line, not in the
    // speed column — that column reports the measured latency.
    let strategy = match text(record, "strategy").as_str() {
        "sni" => "SNI",
        "ech" => "ECH",
        "direct" => "直连",
        _ => "",
    };
    Some(
        [ip.as_str(), source, strategy]
            .into_iter()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" · "),
    )
}

/// Status tones for the sidebar status card. The host counts, the window
/// colours: one place to keep the four values in sync with the Slint side.
pub(crate) const TONE_NEUTRAL: i32 = 0;
pub(crate) const TONE_OK: i32 = 1;
pub(crate) const TONE_DEGRADED: i32 = 2;
pub(crate) const TONE_BROKEN: i32 = 3;

/// One address row in the expanded status card: a short name, a detail line
/// (host or the last error) and the tone-coloured verdict. `key` identifies
/// the row to the keyed list; labels can repeat (two same-named endpoints).
#[derive(Clone, PartialEq)]
pub(crate) struct NetEntry {
    pub(crate) key: String,
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) value: String,
    pub(crate) tone: i32,
}

/// The two rows of the sidebar status card plus their address details.
#[derive(Clone, PartialEq)]
pub(crate) struct NetStatus {
    pub(crate) doh: String,
    pub(crate) doh_tone: i32,
    pub(crate) mirror: String,
    pub(crate) mirror_tone: i32,
    pub(crate) doh_entries: Vec<NetEntry>,
    pub(crate) mirror_entries: Vec<NetEntry>,
}

fn short(text: String) -> String {
    text.chars().take(72).collect()
}

#[derive(Clone, PartialEq)]
pub(crate) struct DohObservation {
    pub(crate) url: String,
    pub(crate) healthy: bool,
    /// False for a synthesized entry: the endpoint is configured but nothing
    /// has observed it yet, which reads "未检测" instead of a fake verdict.
    pub(crate) observed: bool,
    pub(crate) latency_ms: Option<u64>,
    pub(crate) last_error: Option<String>,
}

/// An endpoint with no observation yet is "未检测", not a failure. A failed
/// one shows the error instead of its URL.
pub(crate) fn doh_entries(
    endpoints: &[EffectiveEndpoint],
    health: &[DohObservation],
) -> Vec<NetEntry> {
    if endpoints.is_empty() {
        return vec![NetEntry {
            key: "unconfigured".into(),
            label: "未配置 DoH".into(),
            detail: "在设置中填写加密 DNS 地址".into(),
            value: "—".into(),
            tone: TONE_BROKEN,
        }];
    }
    endpoints
        .iter()
        .map(|endpoint| {
            let label = if endpoint.name.trim().is_empty() {
                endpoint.source.as_str().to_string()
            } else {
                endpoint.name.clone()
            };
            let host = host_from_url(&endpoint.url)
                .unwrap_or(&endpoint.url)
                .to_string();
            let (detail, value, tone) = match health.iter().find(|row| row.url == endpoint.url) {
                None => (host.clone(), "未检测".to_string(), TONE_NEUTRAL),
                Some(row) if !row.observed => (host.clone(), "未检测".to_string(), TONE_NEUTRAL),
                Some(row) if row.healthy => (
                    host.clone(),
                    row.latency_ms
                        .map_or_else(|| "正常".to_string(), |ms| format!("{ms} ms")),
                    TONE_OK,
                ),
                Some(row) => (
                    row.last_error.clone().unwrap_or(host),
                    "失败".to_string(),
                    TONE_BROKEN,
                ),
            };
            NetEntry {
                key: endpoint.url.clone(),
                label,
                detail: short(detail),
                value,
                tone,
            }
        })
        .collect()
}

/// The empty source is a switch, not a broken mirror list.
pub(crate) fn mirror_entries(enabled: bool, status: &[MirrorStatus]) -> Vec<NetEntry> {
    if !enabled {
        return vec![NetEntry {
            key: "disabled".into(),
            label: "镜像未开启".into(),
            detail: "在设置中填写目录来源后启用".into(),
            value: "已关闭".into(),
            tone: TONE_NEUTRAL,
        }];
    }
    if status.is_empty() {
        return vec![NetEntry {
            key: "fetching".into(),
            label: "镜像列表".into(),
            detail: "正在获取远程目录".into(),
            value: "更新中".into(),
            tone: TONE_NEUTRAL,
        }];
    }
    status
        .iter()
        .map(|row| {
            let (value, tone) = if row.cooldown_secs == 0 {
                ("可用".to_string(), TONE_OK)
            } else {
                (
                    format!(
                        "冷却 {}:{:02}",
                        row.cooldown_secs / 60,
                        row.cooldown_secs % 60
                    ),
                    if row.failures >= 3 {
                        TONE_BROKEN
                    } else {
                        TONE_DEGRADED
                    },
                )
            };
            NetEntry {
                key: row.prefix.clone(),
                label: host_from_url(&row.prefix)
                    .unwrap_or(&row.prefix)
                    .to_string(),
                detail: short(row.prefix.clone()),
                value,
                tone,
            }
        })
        .collect()
}

/// DoH endpoints as `healthy/total 可用`. An endpoint nobody has observed yet
/// is neither a pass nor a failure, so a partially observed resolver stays
/// neutral instead of flashing red the moment the window opens.
pub(crate) fn doh_summary(total: usize, observed: usize, healthy: usize) -> (String, i32) {
    if total == 0 {
        return ("未配置".into(), TONE_BROKEN);
    }
    if observed == 0 {
        return ("未检测".into(), TONE_NEUTRAL);
    }
    let value = format!("{healthy}/{total} 可用");
    if observed < total {
        // The rest have not been observed yet: a partial count is not a verdict.
        return (value, TONE_NEUTRAL);
    }
    if healthy == total {
        (value, TONE_OK)
    } else if healthy == 0 {
        (value, TONE_BROKEN)
    } else {
        (value, TONE_DEGRADED)
    }
}

/// Mirror prefixes as `usable/total 可用`. The source doubles as the switch:
/// an empty `mirrorSource` means the feature is off, not broken.
pub(crate) fn mirror_summary(enabled: bool, total: usize, usable: usize) -> (String, i32) {
    if !enabled {
        return ("已关闭".into(), TONE_NEUTRAL);
    }
    if total == 0 {
        return ("更新中".into(), TONE_NEUTRAL);
    }
    let value = format!("{usable}/{total} 可用");
    if usable == total {
        (value, TONE_OK)
    } else if usable == 0 {
        (value, TONE_BROKEN)
    } else {
        (value, TONE_DEGRADED)
    }
}

/// Builds the raw per-site rows from the status/config JSON. Summaries here
/// are the live values, before the settle/hysteresis pass.
pub(crate) fn build_sites(
    status: &Value,
    config: &Value,
    expanded: &HashSet<String>,
) -> (Vec<SiteData>, usize) {
    let mut diagnostics: HashMap<String, &Value> = HashMap::new();
    if let Some(domains) = status.get("domains").and_then(Value::as_array) {
        for record in domains {
            let host = text(record, "domain");
            if !host.is_empty() {
                diagnostics.insert(host, record);
            }
        }
    }

    let mut sites: Vec<SiteData> = Vec::new();
    let mut selected = 0usize;

    if let Some(groups) = config.get("groups").and_then(Value::as_array) {
        for group in groups {
            let id = text(group, "id");
            let name = text(group, "name");
            let enabled = group
                .get("enabled")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let hidden = group
                .get("hidden")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let shipped = hakimi_core::config::is_builtin_group(&id);
            if enabled {
                selected += 1;
            }

            let patterns: Vec<String> = group
                .get("domains")
                .and_then(Value::as_array)
                .map(|list| {
                    list.iter()
                        .filter_map(|value| {
                            let pattern = text(value, "pattern");
                            (!pattern.is_empty()).then_some(pattern)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let domains_config: Vec<String> = patterns
                .iter()
                .filter(|pattern| !pattern.starts_with("*."))
                .take(12)
                .cloned()
                .collect();

            let mut rows: Vec<DomainData> = Vec::new();
            let mut slow = 0usize;
            let mut bad = 0usize;
            let mut checking = 0usize;
            let mut tested = 0usize;
            for host in &domains_config {
                let record = diagnostics.get(host);
                let (word, word_hex, latency) = match record {
                    Some(record) if enabled => {
                        let state = text(record, "state");
                        if state == "paused" || state == "disabled" {
                            // A routing bypass is not a health result.
                            domain_status("", None, enabled)
                        } else {
                            tested += 1;
                            let latency_ms = record.get("latencyMs").and_then(Value::as_u64);
                            // Health is an observation, not a function of the
                            // global switch: a paused app still knows its sites.
                            match state.as_str() {
                                "failed" => bad += 1,
                                "checking" => checking += 1,
                                "normal" | "direct"
                                    if latency_ms.map(|ms| ms > 150).unwrap_or(false) =>
                                {
                                    slow += 1
                                }
                                _ => {}
                            }
                            domain_status(&state, latency_ms, enabled)
                        }
                    }
                    _ => domain_status("", None, enabled),
                };
                let route = if enabled {
                    record
                        .and_then(|record| route_detail(record))
                        .unwrap_or_else(|| "—".into())
                } else {
                    "—".into()
                };
                rows.push(DomainData {
                    host: host.clone(),
                    status: word,
                    status_hex: word_hex,
                    latency,
                    route,
                });
            }

            let count = domains_config.len();
            let (summary, summary_hex) = if !enabled {
                (format!("{count} 个域名 · 未选择"), IDLE_COLOR)
            } else if bad > 0 {
                let text = match (bad == count, slow) {
                    (true, _) => format!("{count} 个域名 · 全部超时"),
                    (false, 0) => format!("{count} 个域名 · {bad} 个超时"),
                    (false, n) => format!("{count} 个域名 · {bad} 个超时 · {n} 个较慢"),
                };
                (text, BAD_COLOR)
            } else if slow > 0 {
                let text = if slow == count {
                    format!("{count} 个域名 · 全部较慢")
                } else {
                    format!("{count} 个域名 · {slow} 个较慢")
                };
                (text, SLOW_COLOR)
            } else if checking > 0 {
                (format!("{count} 个域名 · 检测中"), IDLE_COLOR)
            } else if tested == 0 {
                (format!("{count} 个域名 · 待检测"), IDLE_COLOR)
            } else {
                (format!("{count} 个域名 · 全部正常"), OK_COLOR)
            };

            let primary = domains_config
                .first()
                .cloned()
                .or_else(|| {
                    patterns
                        .iter()
                        .find_map(|pattern| pattern.strip_prefix("*.").map(ToOwned::to_owned))
                })
                .unwrap_or_else(|| "example.com".into());

            let initial = name.chars().next().map(String::from).unwrap_or_default();
            let id_key = id.clone();
            let tile_hex = tile_color(&id);
            let icon_key = icon_key_for(&id);
            // The preset/catalog owns the canonical landing page; custom groups
            // fall back to their first exact routed domain.
            let homepage = group
                .get("homepage")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|url| {
                    let lower = url.to_ascii_lowercase();
                    lower.starts_with("https://") || lower.starts_with("http://")
                })
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("https://{primary}/"));

            sites.push(SiteData {
                icon_key,
                id,
                name,
                initial,
                tile_hex,
                summary,
                summary_hex,
                enabled,
                hidden,
                shipped,
                open: expanded.contains(&id_key),
                first: false,
                url: homepage,
                domains: rows,
            });
        }
    }

    // Mark the first row so the list skips its top separator.
    for (index, site) in sites.iter_mut().enumerate() {
        site.first = index == 0;
    }

    (sites, selected)
}

/// Applies the display hysteresis and derives the subtitle. Takes the raw rows
/// by value so an unchanged refresh tick can clone the cached rows and reuse
/// the expensive part (the status snapshot) without re-reading it.
pub(crate) fn finish_snapshot(
    mut sites: Vec<SiteData>,
    selected: usize,
    master_running: bool,
    starting: bool,
    settle: Option<SettlePhase>,
) -> (Vec<SiteData>, String) {
    // Probing makes the raw summaries flap between 超时/较慢 while the engine
    // hunts for a working IP. With hysteresis a summary is only shown once it
    // has been stable for a moment; before that a fresh site holds on 测速中.
    if let Some(phase) = settle {
        apply_settle(&mut sites, phase);
    }
    let failed_sites = sites
        .iter()
        .filter(|site| site.enabled && site.summary.contains("超时"))
        .count();

    let all_untested = sites
        .iter()
        .filter(|site| site.enabled)
        .all(|site| site.domains.iter().all(|domain| domain.status == "—"));
    let subtitle = if selected == 0 {
        "未选择站点，勾选后即可加速".to_string()
    } else if matches!(settle, Some(SettlePhase::Sweeping)) {
        let total: usize = sites
            .iter()
            .filter(|site| site.enabled)
            .map(|site| site.domains.len())
            .sum();
        let pending = sites
            .iter()
            .filter(|site| site.enabled)
            .flat_map(|site| &site.domains)
            .filter(|domain| domain.status == "检测中")
            .count();
        if pending == 0 {
            format!("正在检测 {total} 个域名 · 结果会自动更新")
        } else {
            format!("正在检测 {pending}/{total} 个域名 · 结果会自动更新")
        }
    } else if all_untested {
        // Selection never starts a test: point at the explicit action instead
        // of leaving "待检测" unexplained.
        format!("已选择 {selected} 个站点 · 点击检测选中获取健康状态")
    } else if failed_sites > 0 {
        if starting || master_running {
            format!("正在加速 {selected} 个站点 · {failed_sites} 个异常")
        } else {
            format!("已选择 {selected} 个站点 · {failed_sites} 个异常 · 加速已暂停")
        }
    } else if starting || master_running {
        format!("正在加速 {selected} 个站点")
    } else {
        format!("已选择 {selected} 个站点 · 加速已暂停")
    };

    (sites, subtitle)
}

/// Convenience wrapper used by tests and the offscreen `--shot` renderer.
#[cfg(any(debug_assertions, feature = "dev-shot", test))]
#[allow(dead_code)]
pub(crate) fn build_snapshot(
    status: &Value,
    config: &Value,
    expanded: &HashSet<String>,
    master_running: bool,
    starting: bool,
    settle: Option<SettlePhase>,
) -> (Vec<SiteData>, String) {
    let (sites, selected) = build_sites(status, config, expanded);
    finish_snapshot(sites, selected, master_running, starting, settle)
}

/// Lifecycle of a manual 测速 sweep. The flags are read by the refresh path
/// (`phase`) and written by the sweep task; owning them in one place keeps the
/// display policy inputs explicit instead of ambient.
#[derive(Default)]
pub(crate) struct SweepState {
    pub(crate) running: AtomicBool,
    pub(crate) commit_once: AtomicBool,
}

impl SweepState {
    pub(crate) fn phase(&self) -> SettlePhase {
        if self.running.load(Ordering::SeqCst) {
            SettlePhase::Sweeping
        } else if self.commit_once.swap(false, Ordering::SeqCst) {
            SettlePhase::Commit
        } else {
            SettlePhase::Tracking
        }
    }
}

/// Bundled site logos, matched against a group id. Exact ids and `<key>-…`
/// slugs count; a bare `contains` would hand the E-Hentai logo to any domain
/// that happens to have "eh" in the middle of its slug.
pub(crate) const SITE_ICONS: [&str; 16] = [
    "google",
    "gmail",
    "chrome-web-store",
    "translate",
    "pixiv",
    "hitomi",
    "booth",
    "steam",
    "github",
    "ao3",
    "eh",
    "hanime",
    "nhentai",
    "hf",
    "huggingface",
    "x",
];

pub(crate) fn icon_key_for(id: &str) -> String {
    SITE_ICONS
        .iter()
        .copied()
        .find(|key| {
            let key = *key;
            id.eq_ignore_ascii_case(key)
                || id
                    .strip_prefix(key)
                    .is_some_and(|rest| rest.starts_with('-'))
        })
        .map(|key| key.to_string())
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserIpProbe {
    /// A background test is in flight; `ok` is not meaningful yet.
    pub pending: bool,
    pub ok: bool,
    pub latency_ms: Option<u64>,
    pub reason: Option<String>,
    pub strategy: Option<String>,
}

fn route_label(strategy: &str) -> &str {
    match strategy {
        "direct" => "直连",
        "ech" => "ECH",
        "sni" => "伪装 SNI",
        other => other,
    }
}

impl UserIpProbe {
    pub fn verdict_label(&self) -> String {
        if self.pending {
            return "测试中…".to_string();
        }
        if self.ok {
            let mut label = "可用".to_string();
            if let Some(strategy) = &self.strategy {
                label.push_str(&format!(" · {}", route_label(strategy)));
            }
            if let Some(ms) = self.latency_ms {
                label.push_str(&format!(" · {ms}ms"));
            }
            return label;
        }
        let reason = self.reason.as_deref().unwrap_or("error");
        match reason {
            "tcp_timeout" | "tls_timeout" => "超时".to_string(),
            "tcp_refused" => "拒绝".to_string(),
            "tcp_unreachable" => "不可达".to_string(),
            "tls_reset" => "重置".to_string(),
            "cert_invalid" => "证书不符".to_string(),
            "cert_unverifiable" => "证书无法判定".to_string(),
            "cert_intercepted" => "证书被劫持".to_string(),
            "ech_profile_mismatch" => "ECH 配置不适用".to_string(),
            "not_routed" => "未启用线路".to_string(),
            other => other.to_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserIpEntry {
    pub host: String,
    pub ips: Vec<(String, Option<UserIpProbe>)>,
    pub working: usize,
    pub failed: usize,
    pub pending: usize,
    /// Addresses whose inline delete is waiting for the second click.
    pub armed_ips: HashSet<String>,
    pub group: Option<String>,
    pub site: Option<String>,
    pub routed: bool,
    pub warn: Option<String>,
    pub open: bool,
    pub armed: bool,
    /// First visible row; the grouped list draws a divider above every
    /// subsequent entry instead of around each one.
    pub first: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserIpGroup {
    /// Stable group key: the site name, or empty for unrouted entries.
    pub key: String,
    /// Display name, with `未分组` for entries that no site owns.
    pub site: String,
    pub open: bool,
    pub working: usize,
    pub failed: usize,
    pub pending: usize,
    pub entries: Vec<UserIpEntry>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct UserIpDomain {
    pub pattern: String,
    pub site: String,
    /// The picker prints the site name once per group instead of repeating it
    /// on every domain row.
    pub show_site: bool,
}
