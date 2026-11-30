use hakimi_core::config::transfer::SiteScope;
use hakimi_core::config::{DomainRule, GroupConfig};
use hakimi_core::runtime::HakimiRuntime;

fn group(id: &str, name: &str, domain: &str) -> GroupConfig {
    GroupConfig {
        id: id.to_string(),
        name: name.to_string(),
        domains: vec![DomainRule::new(domain)],
        enabled: true,
        ..GroupConfig::default()
    }
}

#[test]
fn a_site_text_round_trips_through_the_runtime_and_leaves_a_backup() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

    runtime
        .upsert_group(group("alpha", "Alpha", "alpha.example"))
        .unwrap();
    let ids = vec!["alpha".to_string()];
    let text = runtime.export_sites(SiteScope::Ids(&ids), false).unwrap();
    assert!(text.contains("alpha.example"));
    assert!(
        !text.contains("\"github\""),
        "built-in sites must not be exported"
    );

    runtime
        .upsert_group(group("local", "Local", "local.example"))
        .unwrap();
    let summary = runtime.import_sites(&text).unwrap();
    assert_eq!(summary.added, 0);
    assert_eq!(summary.updated, 1);
    let backup = summary.backup.expect("the import must leave a backup");
    assert!(std::path::Path::new(&backup).exists());

    let config = runtime.config().snapshot();
    assert!(config.group("alpha").is_some());
    assert!(config.group("local").is_some(), "a local-only site must survive");
    let on_disk = std::fs::read_to_string(runtime.paths().config_file()).unwrap();
    assert!(on_disk.contains("\"alpha\""));
    assert!(on_disk.contains("\"local\""));
}

#[test]
fn exporting_no_sites_still_carries_network() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
    runtime
        .upsert_group(group("alpha", "Alpha", "alpha.example"))
        .unwrap();

    let text = runtime.export_sites(SiteScope::Ids(&[]), true).unwrap();
    assert!(
        !text.contains("alpha.example"),
        "an empty id list must mean no sites, not all sites"
    );
    assert!(text.contains("\"network\""));
}

#[test]
fn importing_network_settings_rewrites_doh_on_disk() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();

    let text = r#"{
        "format": "hakimi-config",
        "version": 1,
        "network": {
            "doh": {
                "primary": "https://dns.example/doh",
                "fallback": "https://doh.applied-privacy.net/query",
                "custom": []
            }
        }
    }"#;
    let summary = runtime.import_sites(text).unwrap();
    assert!(summary.network);
    assert_eq!(summary.added + summary.updated, 0);
    assert_eq!(
        runtime.config().snapshot().doh.primary,
        "https://dns.example/doh"
    );
    let on_disk = std::fs::read_to_string(runtime.paths().config_file()).unwrap();
    assert!(on_disk.contains("dns.example/doh"));
}

#[test]
fn a_refused_import_leaves_the_config_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
    let before = runtime.config().snapshot().groups.clone();

    let text = r#"{
        "format": "hakimi-config",
        "version": 1,
        "sites": [{
            "id": "github",
            "name": "GitHub",
            "domains": [{ "pattern": "github.com" }]
        }]
    }"#;
    assert!(runtime.import_sites(text).is_err());
    assert_eq!(runtime.config().snapshot().groups, before);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_only_setting_is_refused_while_the_proxy_runs() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    runtime
        .config()
        .mutate(|config| {
            config.proxy.port = port;
            Ok(())
        })
        .unwrap();

    runtime.start_without_takeover().await.unwrap();
    let text = r#"{
        "format": "hakimi-config",
        "version": 1,
        "network": { "advanced": { "download": { "maxConns": 64 } } }
    }"#;
    let error = runtime.import_sites(text).unwrap_err();
    assert!(format!("{error:#}").contains("restart"), "{error:#}");
    assert_eq!(runtime.config().snapshot().advanced.download.max_conns, 32);
    let backups: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("config.before-import-")
        })
        .collect();
    assert!(backups.is_empty(), "a refused import must not leave a backup");
    runtime.stop().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_live_import_of_a_non_restart_setting_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = HakimiRuntime::new(Some(dir.path().to_path_buf())).unwrap();
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    runtime
        .config()
        .mutate(|config| {
            config.proxy.port = port;
            Ok(())
        })
        .unwrap();

    runtime.start_without_takeover().await.unwrap();
    let text = r#"{
        "format": "hakimi-config",
        "version": 1,
        "network": {
            "doh": {
                "primary": "https://dns.example/doh",
                "fallback": "https://doh.applied-privacy.net/query",
                "custom": []
            }
        }
    }"#;
    let summary = runtime.import_sites(text).unwrap();
    assert!(summary.network);
    assert_eq!(
        runtime.config().snapshot().doh.primary,
        "https://dns.example/doh"
    );
    runtime.stop().await.unwrap();
}
