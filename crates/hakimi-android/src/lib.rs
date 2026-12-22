//! Minimal JNI shell used by the Android probe app.
//!
//! It starts the shared core as a local HTTP proxy (without touching any OS
//! proxy settings). The Android app points the system/global proxy at
//! `127.0.0.1:8443` for the probe.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Context, Result};
use hakimi_core::config::transfer::{SiteScope, PROBE_GROUP_ID};
use hakimi_core::config::{AppConfig, DomainRule, GroupConfig, ProxyMode, RoutePolicy, VerifyMode};
use hakimi_core::runtime::HakimiRuntime;
use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jint, jstring, JNI_FALSE, JNI_TRUE};
use jni::JNIEnv;
use parking_lot::Mutex;

struct Host {
    runtime: Arc<HakimiRuntime>,
    tokio: tokio::runtime::Runtime,
}

/// At most one TUN session per process; it only borrows a tokio Handle.
static TUN: Mutex<Option<hakimi_tun::TunSession>> = Mutex::new(None);

/// Kept behind an `Arc` so long-running operations (probe sweeps, catalog
/// refreshes) can release the mutex before blocking on the runtime. Holding
/// the global lock across a sweep would stall every status poll in the UI.
static HOST: Mutex<Option<Arc<Host>>> = Mutex::new(None);
static LAST_ERROR: Mutex<Option<String>> = Mutex::new(None);
/// Serializes one-time runtime construction. `Bootstrap.init` is synchronized
/// on the Java side, but the JNI entry point stays safe on its own.
static INIT_LOCK: Mutex<()> = Mutex::new(());
/// Serializes start/stop so a late stop from an old service instance cannot
/// race a start from the new one.
static LIFECYCLE_LOCK: Mutex<()> = Mutex::new(());

fn set_error(message: impl Into<String>) {
    *LAST_ERROR.lock() = Some(message.into());
}

fn clear_error() {
    *LAST_ERROR.lock() = None;
}

fn initialize(data_dir: &str) -> Result<()> {
    let _guard = INIT_LOCK.lock();
    if HOST.lock().is_some() {
        return Ok(());
    }

    let runtime =
        HakimiRuntime::new(Some(PathBuf::from(data_dir))).context("creating the hakimi runtime")?;

    // The probe exposes a plain HTTP proxy; the Android shell points its
    // global proxy at it. Never touch the (nonexistent) Android system proxy
    // takeover path.
    let mut config = runtime.config().snapshot().as_ref().clone();
    config.proxy.mode = ProxyMode::Http;
    // Keep the port chosen in the UI across process restarts. Only the
    // platform-owned fields are forced: Android has no PAC/system-proxy
    // takeover path of its own, and the listener must stay on loopback.
    if config.proxy.port == 0 {
        config.proxy.port = 8443;
    }
    config.proxy.bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    config.proxy.takeover = false;
    // An enabled hidden site is invalid on Android; make it ordinary.
    for group in &mut config.groups {
        if group.hidden && group.enabled {
            group.hidden = false;
        }
    }
    // Probe-only group: Cloudflare publishes ECHConfig for this host, so a
    // successful ECH handshake proves the Android build's ECH path end to end.
    // Idempotent: the group is persisted to config.json after the first start.
    if !config.groups.iter().any(|group| group.id == PROBE_GROUP_ID) {
        config.groups.push(GroupConfig {
            id: PROBE_GROUP_ID.to_string(),
            name: "ECH Test".to_string(),
            domains: vec![DomainRule::new("crypto.cloudflare.com")],
            enabled: true,
            homepage: Some("https://crypto.cloudflare.com/cdn-cgi/trace".to_string()),
            default_route: RoutePolicy::ech_shared(),
            verify: VerifyMode::Real,
            hidden: false,
        });
    }
    runtime
        .update_config(config)
        .context("configuring the local probe proxy")?;

    let workers = std::thread::available_parallelism()
        .map(|count| count.get().clamp(2, 4))
        .unwrap_or(2);
    let tokio = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .context("building the tokio runtime")?;

    *HOST.lock() = Some(Arc::new(Host { runtime, tokio }));
    Ok(())
}

fn host() -> Result<Arc<Host>> {
    HOST.lock()
        .clone()
        .context("nativeInit has not been called")
}

fn start_proxy() -> Result<()> {
    let _guard = LIFECYCLE_LOCK.lock();
    let host = host()?;
    host.tokio.block_on(host.runtime.start())
}

fn stop_proxy() {
    clear_error();
    let _guard = LIFECYCLE_LOCK.lock();
    let host = HOST.lock().clone();
    if let Some(host) = host {
        // A failed stop must reach the Java side; swallowing it leaves the
        // supervisor believing the service ended cleanly.
        if let Err(error) = host.tokio.block_on(host.runtime.stop()) {
            set_error(format!("{error:#}"));
        }
    }
}

fn proxy_running() -> bool {
    match host() {
        Ok(host) => host.runtime.is_proxy_running(),
        Err(_) => false,
    }
}

fn status_json() -> String {
    match host() {
        Ok(host) => {
            let mut status = host.runtime.status_json();
            if let Some(object) = status.as_object_mut() {
                // The forwarder's counters live in hakimi-tun; merging them
                // here keeps one status payload for the whole app.
                object.insert(
                    "tun".into(),
                    serde_json::to_value(hakimi_tun::TunStats::global().snapshot())
                        .unwrap_or(serde_json::Value::Null),
                );
            }
            serde_json::to_string(&status)
                .unwrap_or_else(|error| format!("{{\"error\":\"{error}\"}}"))
        }
        Err(_) => "{\"error\":\"not initialized\"}".to_string(),
    }
}

fn config_json() -> String {
    match host() {
        Ok(host) => serde_json::to_string(&host.runtime.config_json())
            .unwrap_or_else(|error| format!("{{\"error\":\"{error}\"}}")),
        Err(_) => "{\"error\":\"not initialized\"}".to_string(),
    }
}

/// Built-in remote endpoints, exposed so the UI can offer a one-tap reset and
/// restore the default mirror list after it was switched off.
fn default_catalog_urls() -> String {
    serde_json::json!({
        "ip": hakimi_core::config::DEFAULT_CATALOG_IP,
        "doh": hakimi_core::config::DEFAULT_CATALOG_DOH,
        "mirror": hakimi_core::config::DEFAULT_MIRROR_SOURCE,
    })
    .to_string()
}

/// The shipped rule, so the UI can rebuild it without copying the defaults.
fn default_image_relay() -> String {
    serde_json::to_string(&hakimi_core::config::ImageRelayRule::pixiv_default()).unwrap_or_default()
}

fn apply_config(raw: &str) -> Result<()> {
    let host = host()?;
    let value: serde_json::Value = serde_json::from_str(raw).context("parsing config JSON")?;
    let config: AppConfig = serde_json::from_value(value).context("parsing config JSON")?;
    host.runtime.update_config(config)
}

fn set_group_enabled(id: &str, enabled: bool) -> Result<()> {
    host()?.runtime.set_group_enabled_visible(id, enabled)?;
    Ok(())
}

fn upsert_group(raw: &str) -> Result<()> {
    let host = host()?;
    let value: serde_json::Value = serde_json::from_str(raw).context("parsing group JSON")?;
    let mut group: GroupConfig = serde_json::from_value(value).context("parsing group JSON")?;
    // The editor omits `hidden`; keep it unless the site is enabled.
    if group.enabled {
        group.hidden = false;
    } else if let Some(existing) = host.runtime.config().snapshot().group(&group.id) {
        group.hidden = existing.hidden;
    }
    host.runtime.upsert_group(group)?;
    Ok(())
}

fn remove_group(id: &str) -> Result<()> {
    host()?.runtime.remove_group(id)?;
    Ok(())
}

fn export_sites(ids: &str, include_network: bool) -> Result<String> {
    let host = host()?;
    let selected: Vec<String> = ids
        .split(',')
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    // Empty ids means no sites; the UI sends every id when it wants them all.
    host.runtime
        .export_sites(SiteScope::Ids(&selected), include_network)
}

fn import_sites(raw: &str) -> Result<String> {
    let host = host()?;
    let summary = host.runtime.import_sites(raw)?;
    serde_json::to_string(&summary).context("serializing the import summary")
}

fn user_ips_json() -> String {
    match host() {
        Ok(host) => host.runtime.user_ips_json().to_string(),
        Err(_) => "{\"error\":\"not initialized\"}".to_string(),
    }
}

fn set_user_ip(raw: &str) -> Result<()> {
    let host = host()?;
    let payload: serde_json::Value = serde_json::from_str(raw).context("parsing user IP JSON")?;
    let name = payload
        .get("host")
        .and_then(|value| value.as_str())
        .context("missing host")?
        .to_string();
    let original = payload
        .get("original")
        .and_then(|value| value.as_str())
        .map(str::to_string);
    let mut ips = Vec::new();
    if let Some(list) = payload.get("ips").and_then(|value| value.as_array()) {
        for value in list {
            let raw = value.as_str().context("ip must be a string")?;
            ips.push(
                raw.parse::<IpAddr>()
                    .with_context(|| format!("invalid address `{raw}`"))?,
            );
        }
    }
    host.runtime.save_user_ip(original.as_deref(), &name, ips)
}

fn apply_imported_user_ips(raw: &str) -> String {
    let payload: serde_json::Value = match serde_json::from_str(raw) {
        Ok(value) => value,
        Err(error) => {
            return serde_json::json!({
                "ok": false,
                "error": format!("parsing JSON: {error}"),
            })
            .to_string()
        }
    };
    let text = payload
        .get("text")
        .and_then(|value| value.as_str())
        .unwrap_or("");
    let replace = payload
        .get("replace")
        .and_then(|value| value.as_bool())
        .unwrap_or(false);
    match host() {
        Ok(host) => match host.runtime.apply_imported_user_ips(text, replace) {
            Ok(count) => serde_json::json!({"ok": true, "count": count}).to_string(),
            Err(error) => serde_json::json!({
                "ok": false,
                "error": format!("{error:#}"),
            })
            .to_string(),
        },
        Err(_) => serde_json::json!({"ok": false, "error": "not initialized"}).to_string(),
    }
}

fn probe_user_ip(host_name: &str, ip: &str) -> String {
    match host() {
        Ok(host) => {
            let Ok(parsed) = ip.parse::<IpAddr>() else {
                return serde_json::json!({
                    "ok": false,
                    "reason": "invalid",
                    "detail": format!("invalid address {ip}"),
                })
                .to_string();
            };
            host.tokio
                .block_on(host.runtime.probe_user_ip(host_name, parsed))
                .to_string()
        }
        Err(_) => "{\"error\":\"not initialized\"}".to_string(),
    }
}

fn ca_pem() -> String {
    match host() {
        Ok(host) => {
            std::fs::read_to_string(host.runtime.paths().ca_cert_file()).unwrap_or_default()
        }
        Err(_) => String::new(),
    }
}

fn log_path() -> String {
    match host() {
        Ok(host) => host.runtime.paths().log_file().display().to_string(),
        Err(_) => String::new(),
    }
}

fn diagnose(domain: &str) -> String {
    match host() {
        Ok(host) => {
            let diagnostics = host.tokio.block_on(host.runtime.diagnose(domain));
            serde_json::to_string(&diagnostics)
                .unwrap_or_else(|error| format!("{{\"error\":\"{error}\"}}"))
        }
        Err(_) => "{\"error\":\"not initialized\"}".to_string(),
    }
}

fn probe_sweep() -> Result<()> {
    let host = host()?;
    host.tokio.block_on(host.runtime.clone().probe_sweep());
    Ok(())
}

fn refresh_catalogs(force: bool) -> String {
    let Ok(host) = host() else {
        return "[]".to_string();
    };
    let results = host.tokio.block_on(host.runtime.refresh_catalogs(force));
    let items: Vec<serde_json::Value> = results
        .into_iter()
        .map(|result| match result {
            Ok(report) => serde_json::json!({ "ok": true, "report": report }),
            Err(error) => serde_json::json!({ "ok": false, "error": format!("{error:#}") }),
        })
        .collect();
    serde_json::to_string(&items).unwrap_or_else(|_| "[]".to_string())
}

fn export_diagnostics() -> Result<String> {
    let path = host()?.runtime.export_diagnostics()?;
    Ok(path.display().to_string())
}

fn set_ca_trusted(trusted: bool) {
    hakimi_core::ca::set_android_ca_trusted(trusted);
    let host = HOST.lock().clone();
    if let Some(host) = host {
        host.runtime.ca().invalidate_status();
    }
}

fn shutdown() {
    stop_proxy();
    *HOST.lock() = None;
}

fn new_string(env: &mut JNIEnv, value: impl AsRef<str>) -> jstring {
    match env.new_string(value.as_ref()) {
        Ok(value) => value.into_raw(),
        Err(_) => std::ptr::null_mut(),
    }
}

fn read_jstring(env: &mut JNIEnv, value: &JString) -> Result<String> {
    env.get_string(value)
        .map(|value| value.to_string_lossy().into_owned())
        .map_err(|error| anyhow::anyhow!("reading Java string: {error}"))
}

/// Boolean-returning JNI entry point helper: catches panics and records the
/// error for `lastError()`.
fn bool_entry(mut env: JNIEnv, action: impl FnOnce(&mut JNIEnv) -> Result<()>) -> jboolean {
    clear_error();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| action(&mut env)));
    match result {
        Ok(Ok(())) => JNI_TRUE,
        Ok(Err(error)) => {
            set_error(format!("{error:#}"));
            JNI_FALSE
        }
        Err(_) => {
            set_error("native panic");
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_init(
    env: JNIEnv,
    _class: JClass,
    data_dir: JString,
) -> jboolean {
    bool_entry(env, |env| {
        let data_dir = read_jstring(env, &data_dir)?;
        initialize(&data_dir)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_startProxy(
    env: JNIEnv,
    _class: JClass,
) -> jboolean {
    bool_entry(env, |_env| start_proxy())
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_stopProxy(_env: JNIEnv, _class: JClass) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(stop_proxy));
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_isProxyRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    if std::panic::catch_unwind(proxy_running).unwrap_or(false) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_shutdown(_env: JNIEnv, _class: JClass) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(shutdown));
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_status(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(status_json))
        .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

/// Version baked into the native library. Unlike `status`, this works before
/// the runtime is initialized, so the settings page can always show it.
#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_version(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    new_string(&mut env, hakimi_core::VERSION.to_string())
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_caPem(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(ca_pem)).unwrap_or_default();
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_logPath(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value =
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(log_path)).unwrap_or_default();
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_setCaTrusted(
    _env: JNIEnv,
    _class: JClass,
    trusted: jboolean,
) {
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        set_ca_trusted(trusted != JNI_FALSE)
    }));
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_diagnose(
    mut env: JNIEnv,
    _class: JClass,
    domain: JString,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let domain = read_jstring(&mut env, &domain).unwrap_or_default();
        if domain.is_empty() {
            "{\"error\":\"empty domain\"}".to_string()
        } else {
            diagnose(&domain)
        }
    }))
    .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_config(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(config_json))
        .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_defaultCatalogUrls(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(default_catalog_urls))
        .unwrap_or_else(|_| "{}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_defaultImageRelay(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = std::panic::catch_unwind(default_image_relay).unwrap_or_default();
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_applyConfig(
    env: JNIEnv,
    _class: JClass,
    json: JString,
) -> jboolean {
    bool_entry(env, |env| {
        let json = read_jstring(env, &json)?;
        apply_config(&json)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_setGroupEnabled(
    env: JNIEnv,
    _class: JClass,
    id: JString,
    enabled: jboolean,
) -> jboolean {
    bool_entry(env, |env| {
        let id = read_jstring(env, &id)?;
        set_group_enabled(&id, enabled != JNI_FALSE)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_upsertGroup(
    env: JNIEnv,
    _class: JClass,
    json: JString,
) -> jboolean {
    bool_entry(env, |env| {
        let json = read_jstring(env, &json)?;
        upsert_group(&json)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_removeGroup(
    env: JNIEnv,
    _class: JClass,
    id: JString,
) -> jboolean {
    bool_entry(env, |env| {
        let id = read_jstring(env, &id)?;
        remove_group(&id)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_exportSites(
    mut env: JNIEnv,
    _class: JClass,
    ids: JString,
    network: jboolean,
) -> jstring {
    clear_error();
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let ids = match read_jstring(&mut env, &ids) {
            Ok(ids) => ids,
            Err(error) => {
                set_error(format!("{error:#}"));
                return String::new();
            }
        };
        export_sites(&ids, network != JNI_FALSE).unwrap_or_else(|error| {
            set_error(format!("{error:#}"));
            String::new()
        })
    }))
    .unwrap_or_else(|_| {
        set_error("native panic");
        String::new()
    });
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_importSites(
    mut env: JNIEnv,
    _class: JClass,
    raw: JString,
) -> jstring {
    clear_error();
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let raw = read_jstring(&mut env, &raw).unwrap_or_default();
        import_sites(&raw).unwrap_or_else(|error| {
            set_error(format!("{error:#}"));
            String::new()
        })
    }))
    .unwrap_or_else(|_| {
        set_error("native panic");
        String::new()
    });
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_userIps(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(user_ips_json))
        .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_maxUserIpsPerHost(
    _env: JNIEnv,
    _class: JClass,
) -> jint {
    hakimi_core::user_ips::MAX_USER_IPS_PER_HOST as jint
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_normalizeUserIpHost(
    mut env: JNIEnv,
    _class: JClass,
    raw: JString,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let raw = read_jstring(&mut env, &raw).unwrap_or_default();
        hakimi_core::user_ips::normalize_host(&raw).unwrap_or_default()
    }))
    .unwrap_or_default();
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_parseUserIpTokens(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let text = read_jstring(&mut env, &text).unwrap_or_default();
        serde_json::to_string(&hakimi_core::user_ips::parse_ip_tokens(&text))
            .unwrap_or_else(|_| "{\"ips\":[],\"ignored\":0,\"duplicate\":0}".to_string())
    }))
    .unwrap_or_else(|_| "{\"ips\":[],\"ignored\":0,\"duplicate\":0}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_upsertUserIp(
    env: JNIEnv,
    _class: JClass,
    json: JString,
) -> jboolean {
    bool_entry(env, |env| {
        let json = read_jstring(env, &json)?;
        set_user_ip(&json)
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_removeUserIp(
    env: JNIEnv,
    _class: JClass,
    name: JString,
) -> jboolean {
    bool_entry(env, |env| {
        let name = read_jstring(env, &name)?;
        host()?.runtime.remove_user_ip(&name)?;
        Ok(())
    })
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_importUserIps(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let text = read_jstring(&mut env, &text).unwrap_or_default();
        match host() {
            Ok(host) => host.runtime.import_user_ips_preview_json(&text).to_string(),
            Err(_) => "{\"error\":\"not initialized\"}".to_string(),
        }
    }))
    .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_previewUserIps(
    mut env: JNIEnv,
    _class: JClass,
    text: JString,
    replace: jboolean,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let text = read_jstring(&mut env, &text).unwrap_or_default();
        match host() {
            Ok(host) => serde_json::to_string(
                &host
                    .runtime
                    .import_user_ips_preview_for(&text, replace != JNI_FALSE),
            )
            .unwrap_or_else(|_| "{\"error\":\"preview failed\"}".to_string()),
            Err(_) => "{\"error\":\"not initialized\"}".to_string(),
        }
    }))
    .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_applyUserIps(
    mut env: JNIEnv,
    _class: JClass,
    json: JString,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let json = read_jstring(&mut env, &json).unwrap_or_default();
        apply_imported_user_ips(&json)
    }))
    .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_probeUserIp(
    mut env: JNIEnv,
    _class: JClass,
    host: JString,
    ip: JString,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let host_name = read_jstring(&mut env, &host).unwrap_or_default();
        let ip = read_jstring(&mut env, &ip).unwrap_or_default();
        if host_name.is_empty() || ip.is_empty() {
            "{\"error\":\"empty argument\"}".to_string()
        } else {
            probe_user_ip(&host_name, &ip)
        }
    }))
    .unwrap_or_else(|_| "{\"error\":\"native panic\"}".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_probeSweep(
    env: JNIEnv,
    _class: JClass,
) -> jboolean {
    bool_entry(env, |_env| probe_sweep())
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_refreshCatalogs(
    mut env: JNIEnv,
    _class: JClass,
    force: jboolean,
) -> jstring {
    let value = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        refresh_catalogs(force != JNI_FALSE)
    }))
    .unwrap_or_else(|_| "[]".to_string());
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_exportDiagnostics(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    // Same entry contract as bool_entry: start from a clean last_error so it
    // only ever reflects the most recent command.
    clear_error();
    let value = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(export_diagnostics)) {
        Ok(Ok(path)) => path,
        Ok(Err(error)) => {
            set_error(format!("{error:#}"));
            String::new()
        }
        Err(_) => {
            set_error("native panic");
            String::new()
        }
    };
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_lastError(
    mut env: JNIEnv,
    _class: JClass,
) -> jstring {
    let value = LAST_ERROR.lock().clone().unwrap_or_default();
    new_string(&mut env, value)
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_startTun(
    _env: JNIEnv,
    _class: JClass,
    fd: jint,
) -> jboolean {
    clear_error();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        if fd < 0 {
            anyhow::bail!("invalid TUN fd");
        }
        let host = host()?;
        // TUN has no HTTP listener, but it still needs the boot sequence
        // (catalog refresh, DoH health, warm-up) and the network-change
        // detector that `runtime.start()` would otherwise spawn.
        let runtime = std::sync::Arc::clone(&host.runtime);
        // The proxy start/stop owns the same background half, so the two must
        // not overlap: a late TUN stop would strip it from a proxy still starting.
        let _lifecycle = LIFECYCLE_LOCK.lock();
        let stale = {
            let mut tun = TUN.lock();
            match tun.as_ref() {
                Some(session) if session.running() => {
                    anyhow::bail!("TUN session already running")
                }
                Some(_) => tun.take(),
                None => None,
            }
        };
        drop(stale);
        {
            let _runtime = host.tokio.enter();
            runtime.start_background();
        }
        let handle = host.tokio.handle().clone();
        let engine = host.runtime.engine();
        let session = match hakimi_tun::TunSession::start(fd, handle, engine) {
            Ok(session) => session,
            Err(error) => {
                // Nobody owns the background half when the session never came up.
                host.tokio.block_on(runtime.stop_background());
                return Err(error).context("starting TUN forwarding");
            }
        };
        *TUN.lock() = Some(session);
        Ok::<_, anyhow::Error>(())
    }));
    match result {
        Ok(Ok(())) => JNI_TRUE,
        Ok(Err(error)) => {
            set_error(format!("{error:#}"));
            JNI_FALSE
        }
        Err(_) => {
            set_error("native panic");
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_stopTun(_env: JNIEnv, _class: JClass) {
    clear_error();
    // Drop joins the TUN thread; keep it off the UI thread to avoid an ANR.
    let session = TUN.lock().take();
    if let Some(session) = session {
        std::thread::spawn(move || {
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                drop(session);
            }));
            // The TUN start owns the background half (no HTTP listener), so
            // its stop has to end it too unless a newer session already took over.
            if let Ok(host) = host() {
                let _lifecycle = LIFECYCLE_LOCK.lock();
                let no_session = TUN.lock().is_none();
                if no_session {
                    host.tokio.block_on(host.runtime.stop_background());
                }
            }
        });
    }
}

#[no_mangle]
pub extern "system" fn Java_com_hakimi_probe_Native_isTunRunning(
    _env: JNIEnv,
    _class: JClass,
) -> jboolean {
    match TUN.lock().as_ref().map(|session| session.running()) {
        Some(true) => JNI_TRUE,
        _ => JNI_FALSE,
    }
}
