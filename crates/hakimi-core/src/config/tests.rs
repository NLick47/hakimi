use super::manager::sanitized_persisted_value;
use super::*;

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::paths::Paths;
use crate::strategy::TlsMode;
use crate::util::now;

/// Verification is one mode per site: it is a group field, never an attribute
/// of a single attempt or route.
#[test]
fn verify_is_a_group_field() {
    let direct = RoutePolicy::direct();
    let auto = RoutePolicy::auto();
    let plain = serde_json::to_string(&direct).unwrap();
    let masked = serde_json::to_string(&auto).unwrap();
    assert!(!plain.contains("verify"));
    assert!(
        !masked.contains("verify"),
        "attempts never carry verify: {masked}"
    );

    let group = GroupConfig {
        id: "g".into(),
        default_route: auto,
        verify: VerifyMode::Off,
        ..GroupConfig::default()
    };
    let stored = serde_json::to_value(&group).unwrap();
    assert_eq!(stored["verify"], "off");
}

/// 0.1.18 is the last released shape: one verification mode per site, stored
/// on the group, never on an attempt. A file from that release must keep the
/// setting it shipped with.
#[test]
fn a_config_from_the_released_shape_keeps_its_site_verify() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(
        &path,
        serde_json::json!({
            "schemaVersion": 7,
            "groups": [{
                "id": "custom",
                "name": "Custom",
                "enabled": true,
                "verify": "sni",
                "defaultRoute": {"attempts": [
                    {"mode": "direct"},
                    {"mode": "sni", "sni": ["www.bing.com"]},
                ]},
                "domains": [{"pattern": "example.test"}],
            }],
        })
        .to_string(),
    )
    .unwrap();

    let manager = ConfigManager::load(&path).unwrap();
    let group = manager.snapshot().group("custom").cloned().unwrap();
    assert_eq!(group.verify, VerifyMode::Sni);
    assert_eq!(group.domains.len(), 1);
}

/// A file written by the unreleased per-attempt shape still parses: the key is
/// simply not part of the model any more. It must not take the rest of the
/// group down with it.
#[test]
fn the_unreleased_per_attempt_verify_key_is_tolerated_and_ignored() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.json");
    std::fs::write(
        &path,
        serde_json::json!({
            "schemaVersion": 7,
            "groups": [{
                "id": "custom",
                "name": "Custom",
                "enabled": true,
                "defaultRoute": {"attempts": [
                    {"mode": "sni", "sni": ["www.bing.com"], "verify": "off"},
                ]},
                "domains": [{"pattern": "example.test"}],
            }],
        })
        .to_string(),
    )
    .unwrap();

    let manager = ConfigManager::load(&path).unwrap();
    let group = manager.snapshot().group("custom").cloned().unwrap();
    assert_eq!(group.verify, VerifyMode::Real, "the site default applies");
    assert_eq!(group.domains.len(), 1);
    assert_eq!(group.default_route.attempts.len(), 1);
}

#[test]
fn the_dropped_per_attempt_verify_key_is_reported() {
    let released = serde_json::json!({
        "groups": [{
            "defaultRoute": {"attempts": [{"mode": "sni", "sni": ["www.bing.com"]}]},
            "domains": [{"pattern": "example.test"}],
        }],
    });
    assert!(!super::manager::carries_per_attempt_verify(&released));

    let mut in_default_route = released.clone();
    in_default_route["groups"][0]["defaultRoute"]["attempts"][0]["verify"] = "off".into();
    assert!(super::manager::carries_per_attempt_verify(
        &in_default_route
    ));

    let mut in_rule = released.clone();
    in_rule["groups"][0]["domains"][0]["route"] = serde_json::json!({
        "attempts": [{"mode": "sni", "sni": [], "verify": "off"}],
    });
    assert!(super::manager::carries_per_attempt_verify(&in_rule));
}

#[test]
fn the_group_index_points_at_the_same_group_as_a_scan() {
    let mut config = AppConfig::default();
    config.canonicalize();
    for (position, group) in config.groups.iter().enumerate() {
        let index = config
            .group_index_of(&group.id)
            .unwrap_or_else(|| panic!("group {} is missing from the index", group.id));
        assert_eq!(index, position);
        assert_eq!(config.group(&group.id).unwrap().id, group.id);
    }
    assert!(config.group_index_of("no-such-group").is_none());
}

#[test]
fn the_group_index_follows_a_renamed_group() {
    let mut config = AppConfig::default();
    config.canonicalize();
    let position = config
        .groups
        .iter()
        .position(|group| group.id == "pixiv")
        .expect("the default config has a pixiv group");
    let original = config.groups[position].id.clone();
    // A caller that renames a group in place leaves the index pointing at
    // the old name; the lookup must not hand out the wrong group.
    config.groups[position].id = "renamed".into();
    assert!(config.group_index_of(&original).is_none());
    assert!(config.group(&original).is_none());
    // The renamed group is still reachable by its new name after the
    // index is rebuilt.
    config.canonicalize();
    assert!(config.group("renamed").is_some());
}

#[test]
fn the_group_index_keeps_the_first_group_of_a_duplicated_id() {
    let mut config = AppConfig::default();
    config.canonicalize();
    let first = config.group_index_of("pixiv").unwrap();
    // A second group with the same id must not shadow the first one: a
    // linear scan would have found the first.
    config.groups.push(GroupConfig {
        id: "pixiv".into(),
        name: "duplicate".into(),
        domains: Vec::new(),
        enabled: true,
        homepage: None,
        default_route: RoutePolicy::direct(),
        verify: VerifyMode::Real,
        hidden: false,
    });
    config.canonicalize();
    assert_eq!(config.group_index_of("pixiv").unwrap(), first);
}

#[test]
#[ignore = "micro benchmark"]
fn bench_group_lookup() {
    use std::hint::black_box;

    let mut config = AppConfig::default();
    config.canonicalize();
    // The last group: a scan has to walk the whole list to find it.
    let id = config.groups[config.groups.len() - 1].id.clone();

    crate::bench::measure("config.group.scan", 1_000_000, || {
        black_box(config.groups.iter().find(|group| group.id == id));
    });
    crate::bench::measure("config.group.index.lookup", 1_000_000, || {
        black_box(config.group(&id));
    });

    // The config allows far more groups than the defaults ship. The scan
    // grows with the list, the index does not.
    let mut wide = AppConfig::default();
    wide.canonicalize();
    while wide.groups.len() < MAX_GROUPS {
        let index = wide.groups.len();
        wide.groups.push(GroupConfig {
            id: format!("extra-{index}"),
            name: format!("extra {index}"),
            domains: Vec::new(),
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::direct(),
            verify: VerifyMode::Real,
            hidden: false,
        });
    }
    wide.canonicalize();
    let wide_id = wide.groups[wide.groups.len() - 1].id.clone();
    crate::bench::measure("config.group.scan.128", 200_000, || {
        black_box(wide.groups.iter().find(|group| group.id == wide_id));
    });
    crate::bench::measure("config.group.index.lookup.128", 200_000, || {
        black_box(wide.group(&wide_id));
    });
}

#[test]
fn defaults_validate_and_match_document() {
    let config = AppConfig::default();
    config.validate().unwrap();
    assert_eq!(config.groups.len(), 13);
    let x = config.group("x-com").unwrap();
    assert!(x.enabled);
    assert!(x.domains.iter().any(|rule| rule.pattern == "*.twimg.com"));
    // Cloudflare-fronted X hosts use the shared ECH config; Fastly/Meta
    // twimg hosts have no ECH and stay on the auto default.
    for host in ["twitter.com", "x.com", "api.x.com", "t.co"] {
        assert_eq!(
            x.route_for(host).attempts[0].mode(),
            TlsMode::Ech,
            "{host} must lead with ECH"
        );
    }
    assert_eq!(
        x.route_for("abs.twimg.com").attempts[0].mode(),
        TlsMode::Direct,
        "twimg has no ECH and keeps the auto ladder"
    );
    let translate = config.group("translate").unwrap();
    assert!(translate.enabled);
    assert!(translate
        .domains
        .iter()
        .any(|rule| rule.pattern == "translate.google.com"));
    for host in ["translate.googleapis.com", "translate-pa.googleapis.com"] {
        assert_eq!(
            translate.domain(host).unwrap().route,
            Some(RoutePolicy::direct()),
            "Chrome's built-in translation endpoints stay direct"
        );
    }
    let eh = config.group("eh").unwrap();
    assert!(eh.enabled);
    assert!(
        config.groups.iter().all(|group| group.enabled),
        "every shipped group starts enabled"
    );
    assert!(config.group("poipiku").is_none());
    let google = config.group("google").unwrap();
    assert_eq!(
        config.matcher().unwrap().match_host("myaccount.google.com"),
        Some("google")
    );
    assert_eq!(
        google.route_for("myaccount.google.com"),
        &RoutePolicy::sni(vec!["accounts.google.com.".to_string()]),
        "account pages share the accounts.google.com SNI route"
    );
    assert_eq!(
        config.matcher().unwrap().match_host("waa-pa.clients6.google.com"),
        Some("google")
    );
    assert_eq!(
        google.route_for("waa-pa.clients6.google.com"),
        &RoutePolicy::sni(vec!["waa-pa.clients6.google.com.".to_string()]),
        "the WAA endpoint needs its own SNI for the matching certificate"
    );
    let gmail = config.group("gmail").unwrap();
    assert_eq!(
        config.matcher().unwrap().match_host("lh3.google.com"),
        Some("gmail")
    );
    assert_eq!(
        gmail.route_for("lh3.google.com"),
        &RoutePolicy::sni(vec!["g.cn".to_string()]),
        "Google Photos image host inherits Gmail's SNI route"
    );
    let reddit = config.group("reddit");
    assert!(reddit.is_none(), "reddit is no longer shipped");
    // The adult sites ship enabled with their own CDN domains.
    let hitomi = config.group("hitomi").unwrap();
    assert!(hitomi.enabled);
    assert!(hitomi
        .domains
        .iter()
        .any(|rule| rule.pattern == "*.gold-usergeneratedcontent.net"));
    assert!(config
        .group("hanime")
        .unwrap()
        .domains
        .iter()
        .any(|rule| rule.pattern == "*.hanime.tv"));
    assert_eq!(
        config.group("pixiv").unwrap().homepage.as_deref(),
        Some("https://www.pixiv.net/")
    );
    assert!(config.groups.iter().all(|group| group
        .homepage
        .as_deref()
        .is_some_and(|url| url.starts_with("https://"))));
    assert!(config
        .group("pixiv")
        .unwrap()
        .domains
        .iter()
        .any(|rule| rule.pattern == "s.pximg.net"));
    assert!(config
        .advanced
        .http1_hosts
        .iter()
        .any(|pattern| pattern == "i.pximg.net"));
    assert!(config
        .advanced
        .http1_hosts
        .iter()
        .any(|pattern| pattern == "s.pximg.net"));
    assert!(config
        .advanced
        .http1_hosts
        .iter()
        .any(|pattern| pattern == "*.githubassets.com"));
    assert_eq!(
        config.group("github").unwrap().primary_domain(),
        Some("github.com")
    );
    assert_eq!(
        config.group("pixiv").unwrap().probe_domains(3),
        vec!["pixiv.net", "www.pixiv.net", "i.pximg.net"]
    );
    // Hugging Face: the apex needs the trailing root label to survive the
    // SNI filter, while the download edges under `*.hf.co` are untouched
    // and must stay on a direct route so downloads need no CA.
    let hf = config.group("hf").unwrap();
    assert!(hf.enabled);
    assert_eq!(
        hf.route_for("huggingface.co"),
        &RoutePolicy::sni(vec![
            "huggingface.co.".to_string(),
            "www.huggingface.co.".to_string()
        ])
    );
    assert_eq!(hf.route_for("us.aws.cdn.hf.co"), &RoutePolicy::direct());
    let matcher = config.matcher().unwrap();
    assert_eq!(
        matcher.match_host("raw.githubusercontent.com"),
        Some("github")
    );
    assert_eq!(matcher.match_host("i.pximg.net"), Some("pixiv"));
    // Every Hugging Face download edge is a `*.hf.co` subdomain; the bare
    // apex is never fetched, so it stays out of the group.
    assert_eq!(matcher.match_host("hf.co"), None);
    assert_eq!(matcher.match_host("us.aws.cdn.hf.co"), Some("hf"));
}

#[test]
fn route_at_matches_route_for_for_exact_wildcard_and_default_rules() {
    let default_route = RoutePolicy::sni(Vec::new());
    let group = GroupConfig {
        id: "test".into(),
        name: "Test".into(),
        domains: vec![
            DomainRule::new("exact.example"),
            DomainRule::routed("*.wild.example", RoutePolicy::direct()),
            DomainRule::routed("www.wild.example", RoutePolicy::ech_shared()),
            DomainRule::routed("other.example", RoutePolicy::direct()),
        ],
        enabled: true,
        homepage: None,
        default_route: default_route.clone(),
        verify: VerifyMode::Real,
        hidden: false,
    };
    let config = AppConfig {
        groups: vec![group.clone()],
        ..AppConfig::default()
    };
    let matcher = config.matcher().unwrap();
    for host in [
        "exact.example",
        "a.wild.example",
        "www.wild.example",
        "other.example",
        "unmatched.example",
    ] {
        let Some((_, rule_index)) = matcher.match_entry_normalized(host) else {
            continue;
        };
        assert_eq!(
            group.route_at(rule_index),
            group.route_for(host),
            "the matcher's rule index must select the same route as the linear scan for {host}"
        );
        assert_eq!(
            group.route_modes_at(rule_index),
            group.route_modes(host),
            "the indexed mode list must match the scanned list for {host}"
        );
    }
    assert_eq!(
        group.route_at(group.domains.len()),
        &default_route,
        "an out-of-range index must fall back to the default route"
    );
}

/// The matcher normalizes a pattern (trim, lowercase, IDNA, no trailing
/// root dot) while `route_for` compares the raw string, so a rule typed by
/// hand with a trailing dot would be selected by the matcher and then
/// ignored by the linear scan. `validate()` only checks the *normalized*
/// pattern for duplicates, so such a config.json does load. Going through
/// the manager is the point: it is the only supported way into a running
/// instance, and it is what canonicalizes what it reads.
#[test]
fn hand_written_patterns_are_canonicalized_so_both_route_lookups_agree() {
    let default_route = RoutePolicy::sni(Vec::new());
    let config = AppConfig {
        groups: vec![GroupConfig {
            id: "test".into(),
            name: "Test".into(),
            domains: vec![
                DomainRule::routed("Trailing.Example.", RoutePolicy::direct()),
                DomainRule::routed("  spaced.example  ", RoutePolicy::ech_shared()),
                DomainRule::routed("*.wild.example.", RoutePolicy::direct()),
                DomainRule::new("plain.example"),
            ],
            enabled: true,
            homepage: None,
            default_route: default_route.clone(),
            verify: VerifyMode::Real,
            hidden: false,
        }],
        ..AppConfig::default()
    };
    let dir = tempfile::tempdir().unwrap();
    let manager = ConfigManager::new(dir.path().join("config.json"), config).unwrap();
    let config = manager.snapshot();
    let group = config.group("test").unwrap();
    assert_eq!(group.domains[0].pattern, "trailing.example");
    assert_eq!(group.domains[1].pattern, "spaced.example");
    assert_eq!(group.domains[2].pattern, "*.wild.example");
    assert_eq!(group.domains[3].pattern, "plain.example");

    let matcher = manager.matcher();
    for host in [
        "trailing.example",
        "spaced.example",
        "a.wild.example",
        "plain.example",
        "unmatched.example",
    ] {
        let Some((group_id, rule_index)) = matcher.match_entry_normalized(host) else {
            continue;
        };
        assert_eq!(group_id, "test");
        assert_eq!(
            group.route_at(rule_index),
            group.route_for(host),
            "the indexed route must equal the scanned route for {host} (rule {rule_index}: \
             {:?})",
            group.domains[rule_index].pattern
        );
        assert_eq!(
            group.route_modes_at(rule_index),
            group.route_modes(host),
            "the indexed mode list must equal the scanned list for {host}"
        );
    }
    assert_eq!(
        group.route_for("trailing.example"),
        &RoutePolicy::direct(),
        "the hand-written rule must keep the route the user gave it"
    );
}

#[test]
fn mutations_publish_the_revision_watch() {
    let dir = tempfile::tempdir().unwrap();
    let manager = ConfigManager::new(dir.path().join("config.json"), AppConfig::default()).unwrap();
    let watch = manager.revision_watch();
    assert!(!watch.has_changed().unwrap());
    manager
        .set_group_enabled("github", false)
        .expect("the built-in group exists");
    assert!(
        watch.has_changed().unwrap(),
        "a mutation must wake the watchers at once"
    );
}

/// Canonicalizing must not swallow a bad pattern: `validate` still has to
/// reject it with the same error as before.
#[test]
fn canonicalizing_leaves_invalid_patterns_for_validate_to_reject() {
    let mut config = AppConfig {
        groups: vec![GroupConfig {
            id: "test".into(),
            name: "Test".into(),
            domains: vec![DomainRule::new("bad..example")],
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::direct(),
            verify: VerifyMode::Real,
            hidden: false,
        }],
        ..AppConfig::default()
    };
    config.canonicalize();
    assert_eq!(config.groups[0].domains[0].pattern, "bad..example");
    assert!(config.validate().is_err());
}

#[test]
fn per_domain_routes_select_ech_fake_sni_or_direct() {
    let config = AppConfig::default();
    let pixiv = config.group("pixiv").unwrap();
    assert_eq!(
        pixiv.route_for("www.pixiv.net").attempts[0].mode(),
        TlsMode::Ech
    );
    assert_eq!(
        pixiv.route_for("pixiv.net").attempts[0].mode(),
        TlsMode::Ech
    );
    // pximg hosts inherit the site's fake-SNI default.
    assert_eq!(
        pixiv.route_for("i.pximg.net").attempts[0].mode(),
        TlsMode::FakeSni
    );
    assert_eq!(
        pixiv.route_for("s.pximg.net").attempts[0].mode(),
        TlsMode::FakeSni
    );
    // Exact rules beat the broader wildcard.
    assert_eq!(
        pixiv.route_for("accounts.pixiv.net").attempts[0].mode(),
        TlsMode::Ech
    );
    let ao3 = config.group("ao3").unwrap();
    assert_eq!(
        ao3.route_for("archiveofourown.org").attempts[0].mode(),
        TlsMode::FakeSni
    );
    let eh = config.group("eh").unwrap();
    assert_eq!(
        eh.route_for("e-hentai.org").attempts[0].mode(),
        TlsMode::FakeSni
    );
    assert_eq!(
        eh.route_for("exhentai.org").attempts[0].mode(),
        TlsMode::Ech
    );
    assert_eq!(
        eh.route_for("www.exhentai.org").attempts[0].mode(),
        TlsMode::Ech
    );
    let github = config.group("github").unwrap();
    assert_eq!(
        github.route_for("raw.githubusercontent.com").attempts[0].mode(),
        TlsMode::FakeSni
    );
    // gist needs the api.github.com SNI to receive a certificate that
    // covers gist.github.com.
    assert_eq!(
        github.route_for("gist.github.com").attempts[0],
        RouteAttempt::Sni {
            sni: vec!["api.github.com".to_string()],
        }
    );
    // Hosts that answer directly start with a direct attempt so the
    // common case does not pay for a failed fake-SNI handshake.
    for id in ["hitomi", "hanime"] {
        assert_eq!(
            config.group(id).unwrap().default_route.attempts[0].mode(),
            TlsMode::Direct,
            "{id} should prefer direct"
        );
    }
    let steam = config.group("steam").unwrap();
    assert_eq!(
        steam.route_for("store.steampowered.com").attempts[0].mode(),
        TlsMode::FakeSni
    );
    assert_eq!(
        steam.route_for("steamcommunity.com").attempts[0].mode(),
        TlsMode::FakeSni
    );
}

#[test]
fn only_github_recovers_blocked_ips() {
    let config = AppConfig::default();
    assert!(config.group("github").unwrap().recovers_blocked_ips());
    for id in ["pixiv", "ao3", "eh", "hitomi", "hanime", "steam"] {
        assert!(
            !config.group(id).unwrap().recovers_blocked_ips(),
            "{id} must keep the normal warm-up behavior"
        );
    }
}

#[test]
fn only_github_rejects_blocked_routes() {
    let config = AppConfig::default();
    assert!(config.group("github").unwrap().rejects_blocked_routes());
    for id in ["pixiv", "ao3", "eh", "hitomi", "hanime", "steam", "hf"] {
        assert!(
            !config.group(id).unwrap().rejects_blocked_routes(),
            "{id} must treat 403/451 as a content-level response"
        );
    }
    let custom = GroupConfig {
        id: "custom".into(),
        ..GroupConfig::default()
    };
    assert!(!custom.rejects_blocked_routes());
}

/// The relay is opt-in. A default config must not carry a listener, and a
/// half-written relay block must not stop the proxy from starting.
#[test]
fn the_relay_is_off_by_default_and_tolerates_a_partial_entry() {
    let config = AppConfig::default();
    assert!(!config.advanced.relay.enabled);
    assert!(config.advanced.relay.listen.is_none());
    assert!(config.advanced.relay.target.is_none());
    // Enabled but empty: validation must reject it.
    let mut enabled = AppConfig::default();
    enabled.advanced.relay.enabled = true;
    assert!(enabled.validate().is_err());
    // Disabled with garbage: still valid, because nothing uses the fields.
    let mut disabled = AppConfig::default();
    disabled.advanced.relay.target = Some("not a host:port".to_string());
    disabled.advanced.relay.listen = Some("0.0.0.0:7844".parse().unwrap());
    assert!(disabled.validate().is_ok());
}

/// An enabled relay has to point somewhere reachable and must not collide
/// with the proxy listener.
#[test]
fn an_enabled_relay_is_validated() {
    let mut config = AppConfig::default();
    config.advanced.relay.enabled = true;
    config.advanced.relay.listen = Some("127.0.0.1:7844".parse().unwrap());
    config.advanced.relay.target = Some("region1.v2.argotunnel.com:7844".to_string());
    assert!(config.validate().is_ok());

    // A non-loopback bind would expose an open relay to the LAN.
    config.advanced.relay.listen = Some("0.0.0.0:7844".parse().unwrap());
    assert!(config.validate().is_err());

    config.advanced.relay.listen = Some("127.0.0.1:7844".parse().unwrap());
    // The default proxy port is 8443, so this collides only if moved.
    config.proxy.port = 7844;
    assert!(config.validate().is_err());

    config.proxy.port = 8443;
    config.advanced.relay.target = Some("   ".to_string());
    assert!(config.validate().is_err());
}

fn image_relay(base: &str) -> ImageRelayRule {
    ImageRelayRule {
        id: "pixiv".into(),
        hosts: vec!["i.pximg.net".into()],
        base: base.into(),
        referer: Some("https://www.pixiv.net/".into()),
        ..ImageRelayRule::default()
    }
}

#[test]
fn a_fresh_install_ships_the_pixiv_relay_without_persisting_it() {
    let config = AppConfig::default();
    assert!(config.validate().is_ok());
    let rule = config
        .advanced
        .image_relays
        .first()
        .expect("the shipping default");
    assert!(rule.enabled, "it is prefilled so it works without setup");
    assert_eq!(rule.hosts, vec!["i.pximg.net".to_string()]);
    assert_eq!(
        rule.paths,
        vec!["/img-original/".to_string(), "/img-master/".to_string()],
        "originals and the page previews are relayed, thumbnails are not"
    );
    assert_eq!(rule.base, ImageRelayRule::pixiv_default().base);
    assert!(
        rule.fallback_direct,
        "a dead relay must not blank the image"
    );

    // Defaults are re-applied on load, so they never reach the file: an
    // install that never touches this card keeps a config without it.
    let persisted = sanitized_persisted_value(&config);
    assert!(persisted
        .get("advanced")
        .and_then(|advanced| advanced.get("imageRelays"))
        .is_none());
}

#[test]
fn an_image_relay_is_validated_before_it_ships() {
    let mut config = AppConfig::default();
    config.advanced.image_relays = vec![image_relay("https://relay.example/pximg")];
    assert!(config.validate().is_ok());

    // Plain http would put the relay's bytes (and the Referer) on the wire.
    config.advanced.image_relays = vec![image_relay("http://relay.example/pximg")];
    assert!(config.validate().is_err());

    config.advanced.image_relays = vec![image_relay("https://relay.example/pximg?x=1")];
    assert!(config.validate().is_err());

    // A rule that rewrites onto its own host would loop the prefix back.
    config.advanced.image_relays = vec![image_relay("https://i.pximg.net/pximg")];
    assert!(config.validate().is_err());

    // Off may stay half-filled while the user edits it.
    let mut disabled = image_relay("");
    disabled.enabled = false;
    config.advanced.image_relays = vec![disabled];
    assert!(config.validate().is_ok());
}

#[test]
fn two_rules_cannot_claim_the_same_host() {
    let mut config = AppConfig::default();
    let mut second = image_relay("https://other.example/pximg");
    second.id = "pixiv-2".into();
    config.advanced.image_relays = vec![image_relay("https://relay.example/pximg"), second];
    assert!(config.validate().is_err());

    let mut duplicate_id = image_relay("https://other.example/pximg");
    duplicate_id.hosts = vec!["s.pximg.net".into()];
    config.advanced.image_relays = vec![image_relay("https://relay.example/pximg"), duplicate_id];
    assert!(config.validate().is_err());
}

#[test]
fn a_hand_written_image_relay_gets_the_documented_defaults() {
    let advanced: AdvancedConfig = serde_json::from_str(
        r#"{"imageRelays":[{"id":"pixiv","hosts":["i.pximg.net"],
            "base":"https://relay.example/pximg/"}]}"#,
    )
    .expect("hand-written rules must parse");
    let rule = &advanced.image_relays[0];
    assert!(
        rule.enabled,
        "a rule that exists is on unless it says otherwise"
    );
    assert!(
        rule.fallback_direct,
        "falling back is what keeps images loading"
    );
    assert!(rule.referer.is_none());

    let mut config = AppConfig::default();
    config.advanced.image_relays = vec![rule.clone()];
    config.canonicalize();
    assert_eq!(
        config.advanced.image_relays[0].base, "https://relay.example/pximg",
        "a trailing slash would produce `//path`"
    );
}

/// One rung per filter class, and no duplicates. The ladder is also what
/// the plan cache validates against, so the two must be the same list.
#[test]
fn the_global_sni_ladder_covers_each_class_exactly_once() {
    let configured = vec!["www.bing.com".to_string()];
    assert_eq!(
        global_sni_ladder("Example.COM", &configured),
        vec![
            None,
            Some("example.com.".to_string()),
            Some("www.bing.com".to_string())
        ]
    );

    // An empty configured entry is the same rung as "no SNI", and the
    // domain's own root-dot name must not appear twice either.
    let reduplicated = vec![
        String::new(),
        "example.com.".to_string(),
        "WWW.Bing.COM".to_string(),
        "www.bing.com".to_string(),
    ];
    assert_eq!(
        global_sni_ladder("example.com", &reduplicated),
        vec![
            None,
            Some("example.com.".to_string()),
            Some("www.bing.com".to_string())
        ]
    );

    for (sni, expected) in [
        (None, true),
        (Some("example.com."), true),
        (Some("www.bing.com"), true),
        (Some("WWW.BING.COM"), true),
        (Some("www.baidu.com"), false),
        (Some("example.com"), false),
    ] {
        assert_eq!(
            global_sni_allowed("example.com", sni, &configured),
            expected,
            "{sni:?} must {} be part of the ladder",
            if expected { "" } else { "not" }
        );
    }
}

#[test]
fn route_policy_roundtrips_as_attempts() {
    let route = RoutePolicy::new(vec![
        RouteAttempt::Ech {
            ech: EchSource::Shared,
        },
        RouteAttempt::Sni {
            sni: vec!["www.baidu.com".into()],
        },
        RouteAttempt::Direct,
    ]);
    let text = serde_json::to_string(&route).unwrap();
    assert!(text.contains(r#""mode":"ech""#));
    assert!(text.contains(r#""ech":"shared""#));
    let decoded: RoutePolicy = serde_json::from_str(&text).unwrap();
    assert_eq!(decoded, route);
}

#[test]
fn incompatible_config_is_backed_up_and_regenerated() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"old","domains":["old.example"],"strategy":"auto"}]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    assert!(manager.snapshot().group("old").is_none());
    assert!(manager.snapshot().group("pixiv").is_some());
    let backups: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("config.invalid-")
        })
        .collect();
    assert_eq!(
        backups.len(),
        1,
        "the old config must be kept for inspection"
    );
}

#[test]
fn missing_builtin_groups_are_merged_into_existing_installs() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    // A pre-upgrade config: only github, without the hf group added later.
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"github","name":"GitHub","enabled":true,"domains":[{"pattern":"github.com"}]}]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    let snapshot = manager.snapshot();
    assert!(
        snapshot.group("hf").is_some(),
        "new builtin sites must reach existing installs without clearing data"
    );
    assert!(snapshot.group("pixiv").is_some());
    let github = snapshot.group("github").unwrap();
    assert!(github
        .domains
        .iter()
        .any(|rule| rule.pattern == "github.com"));
    assert!(github
        .domains
        .iter()
        .any(|rule| rule.pattern == "api.github.com"));
}

#[test]
fn builtin_groups_are_replaced_by_the_shipped_definition() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[
            {"id":"hf","name":"Hugging Face","enabled":false,"domains":[{"pattern":"huggingface.co"},{"pattern":"extra.example"}]},
            {"id":"github","name":"GitHub","enabled":true,"domains":[{"pattern":"github.com"}]}
        ]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    let snapshot = manager.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(!hf.enabled, "the user's switch must survive the upgrade");
    assert!(
        !hf.domains
            .iter()
            .any(|rule| rule.pattern == "extra.example"),
        "a builtin's domain list comes from the shipped definition"
    );
    assert!(hf
        .domains
        .iter()
        .any(|rule| rule.pattern == "huggingface.co"));
    let shipped = default_groups()
        .into_iter()
        .find(|group| group.id == "hf")
        .unwrap();
    assert_eq!(hf.domains, shipped.domains);
    assert_eq!(hf.name, shipped.name);
    assert_eq!(hf.default_route, shipped.default_route);
    assert_eq!(hf.verify, shipped.verify);
}

#[test]
fn an_empty_groups_list_gets_every_builtin_back() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(paths.config_file(), br#"{"groups":[]}"#).unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    assert_eq!(manager.snapshot().groups.len(), default_groups().len());
}

#[test]
fn persisted_file_drops_builtin_groups_that_match_defaults() {
    let mut config = AppConfig::default();
    // The user disabled hf: this entry has to be persisted.
    if let Some(hf) = config.groups.iter_mut().find(|group| group.id == "hf") {
        hf.enabled = false;
    }
    let value = sanitized_persisted_value(&config);
    let groups = value.get("groups").and_then(|v| v.as_array()).unwrap();
    let ids: Vec<&str> = groups
        .iter()
        .filter_map(|group| group.get("id").and_then(|v| v.as_str()))
        .collect();
    assert!(
        !ids.contains(&"github"),
        "default-identical groups stay out of the file so future defaults propagate"
    );
    assert!(ids.contains(&"hf"), "user-modified groups are persisted");
}

#[test]
fn hidden_builtin_group_is_persisted_and_survives_a_reload() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    manager.set_group_hidden("hf", true).unwrap();
    let snapshot = manager.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(hf.hidden);
    assert!(!hf.enabled, "hiding implies disabling");

    let reloaded = ConfigManager::load_or_create(&paths).unwrap();
    let snapshot = reloaded.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(
        hf.hidden,
        "the builtin merge must not resurrect a hidden group"
    );
    assert!(!hf.enabled);
}

#[test]
fn enabling_a_hidden_site_clears_hidden() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    manager.set_group_hidden("hf", true).unwrap();
    assert!(manager.snapshot().group("hf").unwrap().hidden);

    manager.set_group_enabled_visible("hf", true).unwrap();
    let snapshot = manager.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(hf.enabled);
    assert!(!hf.hidden, "an enabled site must not stay hidden");

    let reloaded = ConfigManager::load_or_create(&paths).unwrap();
    let snapshot = reloaded.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(hf.enabled && !hf.hidden);
}

#[test]
fn unhidden_builtin_group_stays_persisted_as_disabled() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    manager.set_group_hidden("hf", true).unwrap();
    manager.set_group_hidden("hf", false).unwrap();
    let snapshot = manager.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(!hf.hidden);
    assert!(!hf.enabled);

    let value = sanitized_persisted_value(&snapshot);
    let groups = value.get("groups").and_then(|v| v.as_array()).unwrap();
    let ids: Vec<&str> = groups
        .iter()
        .filter_map(|group| group.get("id").and_then(|v| v.as_str()))
        .collect();
    assert!(ids.contains(&"hf"), "the user-disabled state is persisted");

    manager.set_group_enabled("hf", true).unwrap();
    let value = sanitized_persisted_value(&manager.snapshot());
    let groups = value.get("groups").and_then(|v| v.as_array()).unwrap();
    let ids: Vec<&str> = groups
        .iter()
        .filter_map(|group| group.get("id").and_then(|v| v.as_str()))
        .collect();
    assert!(!ids.contains(&"hf"));
}

#[test]
fn unhiding_keeps_the_group_disabled() {
    let mut config = AppConfig::default();
    if let Some(hf) = config.groups.iter_mut().find(|group| group.id == "hf") {
        hf.enabled = true;
    }
    let paths = Paths::new(tempfile::tempdir().unwrap().path());
    std::fs::create_dir_all(paths.config_file().parent().unwrap()).unwrap();
    std::fs::write(paths.config_file(), serde_json::to_vec(&config).unwrap()).unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    manager.set_group_hidden("hf", true).unwrap();
    manager.set_group_hidden("hf", false).unwrap();
    let snapshot = manager.snapshot();
    let hf = snapshot.group("hf").unwrap();
    assert!(!hf.hidden);
    assert!(
        !hf.enabled,
        "unhiding must not silently re-enable a proxied site"
    );
}

#[test]
fn tun_decoy_sni_defaults_off_and_round_trips() {
    let legacy: AppConfig = serde_json::from_str("{}").unwrap();
    assert!(!legacy.advanced.tun_decoy_sni);

    let mut config = AppConfig::default();
    config.advanced.tun_decoy_sni = true;
    let json = serde_json::to_string(&config).unwrap();
    let parsed: AppConfig = serde_json::from_str(&json).unwrap();
    assert!(parsed.advanced.tun_decoy_sni);
}

#[test]
fn old_config_without_hidden_field_still_loads() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"github","name":"GitHub","enabled":true,"domains":[{"pattern":"github.com"}]}]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    assert!(manager.snapshot().group("github").is_some());
    assert!(!manager.snapshot().group("github").unwrap().hidden);
}

#[test]
fn set_group_hidden_rejects_unknown_groups() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    let manager = ConfigManager::load_or_create(&paths).unwrap();
    assert!(manager.set_group_hidden("nope", true).is_err());
}

#[test]
fn a_user_group_under_a_shipped_id_is_taken_over() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"gmail","name":"Mine","enabled":false,
            "domains":[{"pattern":"mail.google.com"}]}]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    let gmail = manager.snapshot().group("gmail").cloned().unwrap();
    assert!(!gmail.enabled, "the user's switch is carried over");
    assert_eq!(
        gmail.domains,
        default_groups()
            .into_iter()
            .find(|group| group.id == "gmail")
            .unwrap()
            .domains
    );
}

#[test]
fn a_user_group_is_untouched_and_removable() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"mine","name":"Mine","enabled":true,
            "domains":[{"pattern":"mine.example"}]}]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    let mine = manager.snapshot().group("mine").cloned().unwrap();
    assert_eq!(mine.domains.len(), 1);
    manager.remove_group("mine").unwrap();
    let reloaded = ConfigManager::load_or_create(&paths).unwrap();
    assert!(reloaded.snapshot().group("mine").is_none());
}

#[test]
fn a_user_group_is_written_to_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let manager = ConfigManager::load_or_create(&paths).unwrap();
    manager
        .upsert_group(GroupConfig {
            id: "mine".into(),
            name: "Mine".into(),
            domains: vec![DomainRule::new("mine.example")],
            ..Default::default()
        })
        .unwrap();

    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    let ids: Vec<&str> = parsed["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|group| group.get("id").and_then(|id| id.as_str()))
        .collect();
    assert!(ids.contains(&"mine"), "a user group must be persisted");
}

#[test]
fn only_a_changed_shipped_group_reaches_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let manager = ConfigManager::load_or_create(&paths).unwrap();
    manager.set_group_enabled("hf", false).unwrap();

    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
    let ids: Vec<&str> = parsed["groups"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|group| group.get("id").and_then(|id| id.as_str()))
        .collect();
    assert!(ids.contains(&"hf"), "the user's switch must be persisted");
    assert!(
        !ids.contains(&"github"),
        "an untouched shipped group stays out of the file"
    );
}

#[test]
fn an_upgrade_writes_the_merged_definition_back() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"hf","name":"Old Name","enabled":false,
            "domains":[{"pattern":"stale.example"}]}]}"#,
    )
    .unwrap();

    let manager = ConfigManager::load_or_create(&paths).unwrap();
    assert_eq!(manager.snapshot().group("hf").unwrap().name, "Hugging Face");

    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(
        !text.contains("Old Name") && !text.contains("stale.example"),
        "the file still carries the pre-upgrade definition: {text}"
    );
    assert!(
        text.contains("\"enabled\": false") || text.contains("\"enabled\":false"),
        "the user's switch must still be recorded"
    );
}

#[test]
fn a_start_that_changes_nothing_leaves_the_file_alone() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    std::fs::create_dir_all(dir.path()).unwrap();
    std::fs::write(
        paths.config_file(),
        br#"{"groups":[{"id":"hf","name":"Hugging Face","enabled":false,
            "domains":[{"pattern":"huggingface.co"}]}]}"#,
    )
    .unwrap();
    let _first = ConfigManager::load_or_create(&paths).unwrap();
    drop(_first);

    let stamp = |path: &std::path::Path| {
        std::fs::metadata(path)
            .and_then(|meta| meta.modified())
            .unwrap()
    };
    let before = stamp(&paths.config_file());
    std::thread::sleep(std::time::Duration::from_millis(20));
    let _second = ConfigManager::load_or_create(&paths).unwrap();
    assert_eq!(
        before,
        stamp(&paths.config_file()),
        "a no-op start must not rewrite the config"
    );
}

#[test]
fn rejects_external_bind() {
    let mut config = AppConfig::default();
    config.proxy.bind = "0.0.0.0".parse().unwrap();
    assert!(config.validate().is_err());
}

#[test]
fn rejects_duplicate_groups() {
    let mut config = AppConfig::default();
    let mut duplicate = config.groups[0].clone();
    duplicate.domains = vec![DomainRule::new("example.com")];
    config.groups.push(duplicate);
    assert!(config.validate().is_err());
}

/// Number of groups in the shipped defaults, derived instead of hard-coded
/// so adding a site does not break unrelated tests.
fn config_defaults() -> usize {
    AppConfig::default().groups.len()
}

#[test]
fn config_roundtrip_uses_camel_case() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let manager = ConfigManager::load_or_create(&paths).unwrap();
    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(text.contains("\"catalogVersion\""));
    assert!(!text.contains("\"maxCandidatesPerDomain\""));
    assert!(!text.contains("\"advanced\""));
    let manager2 = ConfigManager::load(paths.config_file()).unwrap();
    assert_eq!(manager2.snapshot().groups.len(), config_defaults());
    manager.set_group_enabled("eh", false).unwrap();
    assert!(manager2.snapshot().group("eh").unwrap().enabled); // other holders are not auto-reloaded
    let manager3 = ConfigManager::load(paths.config_file()).unwrap();
    assert!(!manager3.snapshot().group("eh").unwrap().enabled);
}

/// The startup section is desktop-only and opt-in: an absent section
/// means every switch is off, and a non-default value survives a reload.
#[test]
fn startup_settings_are_opt_in_and_persist() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let manager = ConfigManager::load_or_create(&paths).unwrap();
    assert!(!manager.snapshot().advanced.startup.auto_start);
    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(!text.contains("\"startup\""));

    manager
        .mutate(|config| {
            config.advanced.startup.auto_start = true;
            config.advanced.startup.start_hidden = true;
            Ok(())
        })
        .unwrap();
    let reloaded = ConfigManager::load(paths.config_file()).unwrap();
    let startup = &reloaded.snapshot().advanced.startup;
    assert!(startup.auto_start && startup.start_hidden);
    assert!(!startup.auto_connect);
    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(text.contains("\"autoStart\""), "{text}");
}

#[test]
fn legacy_materialized_http1_hosts_adopt_new_defaults() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let mut legacy = AppConfig::default();
    legacy.schema_version = 0;
    legacy.advanced.http1_hosts = vec![
        "*.pximg.net".to_string(),
        "img.poipiku.com".to_string(),
        "cdn.poipiku.com".to_string(),
    ];
    std::fs::write(paths.config_file(), serde_json::to_string(&legacy).unwrap()).unwrap();

    let manager = ConfigManager::load(paths.config_file()).unwrap();
    assert_eq!(
        manager.snapshot().advanced.http1_hosts,
        AdvancedConfig::default().http1_hosts
    );
    // default fields disappear once the file is written again
    manager.update(manager.snapshot().as_ref().clone()).unwrap();
    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(!text.contains("http1Hosts"));
}

/// A file that customized any download field materialized the whole
/// `download` object, the old 128 KiB chunk size included. Loading it must
/// adopt the new 512 KiB default and drop the stale value from disk.
#[test]
fn a_materialized_old_chunk_default_adopts_the_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let mut legacy = AppConfig::default();
    legacy.schema_version = 4;
    legacy.advanced.download.chunk_bytes = 128 * 1024;
    std::fs::write(paths.config_file(), serde_json::to_string(&legacy).unwrap()).unwrap();

    let manager = ConfigManager::load(paths.config_file()).unwrap();
    assert_eq!(
        manager.snapshot().advanced.download.chunk_bytes,
        DownloadConfig::default().chunk_bytes
    );
    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(!text.contains("131072"), "{text}");
}

#[test]
fn default_http1_hosts_cover_the_measured_cdns() {
    let config = AppConfig::default();
    let matcher = crate::domain::DomainMatcher::from_patterns(
        config
            .advanced
            .http1_hosts
            .iter()
            .map(|pattern| ("http1", pattern.as_str())),
    )
    .unwrap();

    for host in [
        "s.pximg.net",
        "i.pximg.net",
        "booth.pximg.net",
        "github.githubassets.com",
        "assets.githubassets.com",
    ] {
        assert!(
            matcher.match_normalized(host).is_some(),
            "{host} must use the h1 pool"
        );
    }
    for host in ["github.com", "api.github.com", "raw.githubusercontent.com"] {
        assert!(
            matcher.match_normalized(host).is_none(),
            "{host} must stay on h2"
        );
    }
}

#[test]
fn customized_http1_hosts_survive_upgrade() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    let mut custom = AppConfig::default();
    custom.advanced.http1_hosts = vec!["i.pximg.net".to_string(), "origin.example.net".to_string()];
    std::fs::write(paths.config_file(), serde_json::to_string(&custom).unwrap()).unwrap();

    let manager = ConfigManager::load(paths.config_file()).unwrap();
    assert_eq!(
        manager.snapshot().advanced.http1_hosts,
        vec!["i.pximg.net".to_string(), "origin.example.net".to_string()]
    );
    manager.update(manager.snapshot().as_ref().clone()).unwrap();
    let text = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(text.contains("\"http1Hosts\""));
}

#[test]
fn rejects_invalid_domains() {
    let mut config = AppConfig::default();
    config.groups[0]
        .domains
        .push(DomainRule::new("bad domain.com"));
    assert!(config.validate().is_err());
}

#[test]
fn rejects_non_http_homepages() {
    let mut config = AppConfig::default();
    config.groups[0].homepage = Some("file:///etc/passwd".into());
    assert!(config.validate().is_err());
    config.groups[0].homepage = Some("https://example.com/".into());
    assert!(config.validate().is_ok());
}

#[test]
fn default_pixiv_group_covers_login_subdomains() {
    let config = AppConfig::default();
    let matcher = config.matcher().unwrap();
    assert_eq!(matcher.match_host("accounts.pixiv.net"), Some("pixiv"));
    assert_eq!(matcher.match_host("oauth.secure.pixiv.net"), Some("pixiv"));
    assert_eq!(matcher.match_host("app-api.pixiv.net"), Some("pixiv"));
}

#[test]
fn a_failed_backup_never_overwrites_a_corrupt_config() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    paths.ensure().unwrap();
    let corrupt = b"{ this is not valid json";
    std::fs::write(paths.config_file(), corrupt).unwrap();

    // Force the backup `rename` to fail while keeping the parent writable:
    // pre-create directories at the timestamped backup names. The old code
    // swallowed the rename error and then overwrote the user's file with
    // defaults, losing every customised setting. Creating a small window of
    // names covers a second boundary during the test.
    let base = now();
    for offset in -2i64..=2 {
        let stamp = (base + chrono::Duration::seconds(offset)).format("%Y%m%d-%H%M%S");
        let _ = std::fs::create_dir(paths.root().join(format!("config.invalid-{stamp}.json")));
    }

    let result = ConfigManager::load_or_create(&paths);
    assert!(
        result.is_err(),
        "a failed backup must be reported, not silently recovered"
    );
    assert_eq!(
        std::fs::read(paths.config_file()).unwrap(),
        corrupt,
        "the original config must be left untouched for manual recovery"
    );
}

fn user_ips_manager() -> (tempfile::TempDir, Paths, ConfigManager) {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    paths.ensure().unwrap();
    let manager = ConfigManager::load_or_create(&paths).unwrap();
    (dir, paths, manager)
}

fn sample_user_ips() -> BTreeMap<String, Vec<IpAddr>> {
    BTreeMap::from([(
        "github.com".to_string(),
        vec![
            IpAddr::V4(std::net::Ipv4Addr::new(140, 82, 121, 3)),
            IpAddr::V4(std::net::Ipv4Addr::new(140, 82, 121, 4)),
        ],
    )])
}

#[test]
fn user_ips_persist_across_a_reload() {
    let (_dir, paths, manager) = user_ips_manager();
    manager
        .mutate(|config| {
            config.user_ips = sample_user_ips();
            Ok(())
        })
        .unwrap();

    let on_disk = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(on_disk.contains("\"userIps\""), "{on_disk}");

    let reloaded = ConfigManager::load_or_create(&paths).unwrap();
    assert_eq!(reloaded.snapshot().user_ips, sample_user_ips());
    let table = reloaded.user_ips();
    assert_eq!(table.host_count(), 1);
    assert!(table.lookup_normalized("github.com").is_some());
}

#[test]
fn an_empty_user_table_writes_nothing_to_disk() {
    let (_dir, paths, _manager) = user_ips_manager();
    let on_disk = std::fs::read_to_string(paths.config_file()).unwrap();
    assert!(!on_disk.contains("userIps"), "{on_disk}");
}

#[test]
fn the_user_table_is_shared_across_reads_and_rebuilt_on_mutation() {
    let (_dir, _paths, manager) = user_ips_manager();
    let first = manager.user_ips();
    let second = manager.user_ips();
    assert!(
        Arc::ptr_eq(&first, &second),
        "reads must hand out the same table, not rebuild it"
    );

    manager
        .mutate(|config| {
            config.user_ips = sample_user_ips();
            Ok(())
        })
        .unwrap();
    let third = manager.user_ips();
    assert!(!Arc::ptr_eq(&first, &third));
    assert!(third.lookup_normalized("github.com").is_some());
}

#[test]
fn a_catalog_version_write_keeps_user_ips() {
    let (_dir, _paths, manager) = user_ips_manager();
    manager
        .mutate(|config| {
            config.user_ips = sample_user_ips();
            Ok(())
        })
        .unwrap();
    manager.set_catalog_version(7).unwrap();

    assert_eq!(manager.snapshot().user_ips, sample_user_ips());
    assert_eq!(manager.snapshot().catalog_version, 7);
    assert!(manager.user_ips().lookup_normalized("github.com").is_some());
}

#[test]
fn update_swaps_the_user_table_too() {
    let (_dir, _paths, manager) = user_ips_manager();
    let mut next = manager.snapshot().as_ref().clone();
    next.user_ips = sample_user_ips();
    manager.update(next).unwrap();

    let table = manager.user_ips();
    assert!(table.lookup_normalized("github.com").is_some());
    assert_eq!(manager.snapshot().user_ips, sample_user_ips());
}

#[test]
fn a_hand_edited_user_table_that_fails_validation_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let paths = Paths::new(dir.path());
    paths.ensure().unwrap();
    std::fs::write(
        paths.config_file(),
        r#"{"userIps":{"lab.local":["127.0.0.1"]}}"#,
    )
    .unwrap();
    let result = ConfigManager::load_or_create(&paths);
    let error = result.err().expect("non-routable user IPs must not load");
    assert!(error.to_string().contains("non-routable"), "{error}");
}
