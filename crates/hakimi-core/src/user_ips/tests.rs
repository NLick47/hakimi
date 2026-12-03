use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

use super::*;

fn ip(octets: [u8; 4]) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(octets))
}

#[test]
fn parse_text_reads_comments_and_all_separators() {
    let text = "# 从桌面复制\n\
                github.com 140.82.121.3, 140.82.121.4\n\
                *.pximg.net 210.140.139.131;210.140.139.132\n\
                e-hentai.org 104.20.135.22 104.20.135.23，104.20.135.24\n";
    let parsed = parse_text(text);
    assert_eq!(parsed.invalid, Vec::<String>::new());
    assert_eq!(parsed.entries.len(), 3);
    assert_eq!(parsed.entries[0].host, "github.com");
    assert_eq!(parsed.entries[0].ips.len(), 2);
    assert_eq!(parsed.entries[0].dropped, 0);
    assert_eq!(parsed.entries[1].host, "*.pximg.net");
    assert_eq!(parsed.entries[1].ips.len(), 2);
    assert_eq!(parsed.entries[2].host, "e-hentai.org");
    assert_eq!(parsed.entries[2].ips.len(), 3);
}

#[test]
fn parse_text_normalizes_and_deduplicates_hosts_and_ips() {
    let parsed = parse_text("Example.COM. 1.1.1.1, 1.1.1.1, 1.1.1.2\n");
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.entries[0].host, "example.com");
    assert_eq!(
        parsed.entries[0].ips,
        vec![ip([1, 1, 1, 1]), ip([1, 1, 1, 2])]
    );
}

#[test]
fn parse_text_reports_bad_lines_and_dropped_tokens() {
    let parsed = parse_text("not a host line\nexample.com not-an-ip\nexample.org 1.1.1.1 junk\n");
    assert_eq!(parsed.invalid.len(), 2);
    assert!(parsed
        .invalid
        .contains(&"example.com not-an-ip".to_string()));
    let good = parsed
        .entries
        .iter()
        .find(|entry| entry.host == "example.org")
        .expect("the valid entry survives beside the broken ones");
    assert_eq!(good.ips, vec![ip([1, 1, 1, 1])]);
    assert_eq!(good.dropped, 1);
}

#[test]
fn parse_text_rejects_wildcards_in_the_middle() {
    let parsed = parse_text("a.*.example.com 1.1.1.1\n");
    assert_eq!(parsed.entries.len(), 0);
    assert_eq!(parsed.invalid.len(), 1);
}

#[test]
fn to_text_round_trips_through_parse_text() {
    let mut source = BTreeMap::new();
    source.insert(
        "github.com".to_string(),
        vec![ip([140, 82, 121, 3]), ip([140, 82, 121, 4])],
    );
    source.insert("*.pximg.net".to_string(), vec![ip([210, 140, 139, 131])]);
    let text = to_text(&source);
    let parsed = parse_text(&text);
    assert_eq!(parsed.invalid.len(), 0);
    let rebuilt: BTreeMap<String, Vec<IpAddr>> = parsed
        .entries
        .into_iter()
        .map(|entry| (entry.host, entry.ips))
        .collect();
    assert_eq!(rebuilt, source);
}

#[test]
fn probe_host_maps_wildcards_to_a_representative_subdomain() {
    assert_eq!(probe_host_for("*.pximg.net"), "www.pximg.net");
    assert_eq!(probe_host_for("github.com"), "github.com");
    assert_eq!(
        probe_host_for("*.githubusercontent.com"),
        "www.githubusercontent.com"
    );
    assert!(!probe_host_for("*.pximg.net").contains('*'));
}

#[test]
fn warn_for_flags_every_googlevideo_shape_but_not_others() {
    assert!(warn_for("googlevideo.com").is_some());
    assert!(warn_for("rr3---sn-o097znzd.googlevideo.com").is_some());
    assert!(warn_for("*.googlevideo.com").is_some());
    assert!(warn_for("rr3---sn-o097znzd.googlevideo.com.").is_some());
    assert!(warn_for("www.youtube.com").is_none());
    assert!(warn_for("notgooglevideo.com").is_none());
}

#[test]
fn validate_entries_enforces_per_host_and_total_caps() {
    let mut entries = BTreeMap::new();
    entries.insert(
        "github.com".to_string(),
        (0..17).map(|n| ip([140, 82, 0, n as u8])).collect(),
    );
    assert!(validate_entries(&entries, false).is_err());

    entries.insert(
        "github.com".to_string(),
        (0..16).map(|n| ip([140, 82, 0, n as u8])).collect(),
    );
    assert!(validate_entries(&entries, false).is_ok());
}

#[test]
fn validate_entries_enforces_the_total_host_cap() {
    let entries: BTreeMap<String, Vec<IpAddr>> = (0..=MAX_USER_IPS_ENTRIES)
        .map(|n| (format!("host{n}.example.com"), vec![ip([1, 1, 1, 1])]))
        .collect();
    assert_eq!(entries.len(), MAX_USER_IPS_ENTRIES + 1);
    assert!(validate_entries(&entries, false).is_err());

    let at_cap: BTreeMap<String, Vec<IpAddr>> = (0..MAX_USER_IPS_ENTRIES)
        .map(|n| (format!("host{n}.example.com"), vec![ip([1, 1, 1, 1])]))
        .collect();
    assert!(validate_entries(&at_cap, false).is_ok());
}

#[test]
fn validate_entries_enforces_the_total_address_cap() {
    let entries: BTreeMap<String, Vec<IpAddr>> = (0..MAX_USER_IPS_ENTRIES / MAX_USER_IPS_PER_HOST
        + 1)
        .map(|n| {
            (
                format!("host{n}.example.com"),
                (0..MAX_USER_IPS_PER_HOST as u32)
                    .map(|m| ip([140 + (m % 2) as u8, 82, n as u8, m as u8]))
                    .collect(),
            )
        })
        .collect();
    assert!(validate_entries(&entries, false).is_err());
}

#[test]
fn validate_entries_rejects_non_routable_addresses_unless_allowed() {
    let mut entries = BTreeMap::new();
    entries.insert("lab.local".to_string(), vec![ip([127, 0, 0, 1])]);
    let error = validate_entries(&entries, false).unwrap_err().to_string();
    assert!(error.contains("non-routable"), "{error}");
    assert!(validate_entries(&entries, true).is_ok());
}

#[test]
fn validate_entries_rejects_unparsable_and_empty_hosts() {
    let mut entries = BTreeMap::new();
    entries.insert("*.local".to_string(), vec![ip([1, 1, 1, 1])]);
    assert!(validate_entries(&entries, false).is_err());

    entries.clear();
    entries.insert("example.com".to_string(), Vec::new());
    assert!(validate_entries(&entries, false).is_err());
}

#[test]
fn canonicalize_entries_keeps_unparsable_keys_for_validate() {
    let mut entries = BTreeMap::new();
    entries.insert("a.*.bad".to_string(), vec![ip([1, 1, 1, 1])]);
    canonicalize_entries(&mut entries);
    assert!(
        entries.contains_key("a.*.bad"),
        "an unparsable key must survive canonicalization for validate to report"
    );
}

#[test]
fn canonicalize_entries_merges_aliases_and_preserves_order() {
    let mut entries = BTreeMap::new();
    entries.insert(
        "Example.COM.".to_string(),
        vec![ip([1, 1, 1, 1]), ip([1, 1, 1, 2])],
    );
    entries.insert(
        "example.com".to_string(),
        vec![ip([1, 1, 1, 2]), ip([1, 1, 1, 3])],
    );
    canonicalize_entries(&mut entries);
    assert_eq!(entries.len(), 1);
    let ips = &entries["example.com"];
    assert_eq!(
        ips,
        &vec![ip([1, 1, 1, 1]), ip([1, 1, 1, 2]), ip([1, 1, 1, 3])]
    );
}

#[test]
fn lookup_hits_exact_before_wildcard() {
    let mut source = BTreeMap::new();
    source.insert("*.github.com".to_string(), vec![ip([140, 82, 0, 1])]);
    source.insert("api.github.com".to_string(), vec![ip([140, 82, 112, 6])]);
    let table = UserIpTable::new(&source);

    assert_eq!(
        table.lookup_normalized("api.github.com").map(|ips| ips[0]),
        Some(ip([140, 82, 112, 6]))
    );
    assert_eq!(
        table.lookup_normalized("gist.github.com").map(|ips| ips[0]),
        Some(ip([140, 82, 0, 1]))
    );
    assert!(table.lookup_normalized("github.com").is_none());
    assert!(table.lookup("github.com").is_none());
}

#[test]
fn lookup_walks_the_most_specific_suffix_first() {
    let mut source = BTreeMap::new();
    source.insert("*.example.com".to_string(), vec![ip([1, 1, 1, 1])]);
    source.insert("*.b.example.com".to_string(), vec![ip([2, 2, 2, 2])]);
    let table = UserIpTable::new(&source);

    assert_eq!(
        table.lookup_normalized("a.b.example.com").map(|ips| ips[0]),
        Some(ip([2, 2, 2, 2]))
    );
    assert_eq!(
        table.lookup_normalized("c.example.com").map(|ips| ips[0]),
        Some(ip([1, 1, 1, 1]))
    );
}

#[test]
fn origin_hosts_do_not_inherit_user_wildcards() {
    let mut source = BTreeMap::new();
    source.insert(
        "*.githubusercontent.com".to_string(),
        vec![ip([185, 199, 108, 133])],
    );
    let table = UserIpTable::new(&source);

    assert!(table
        .lookup_normalized("media.githubusercontent.com")
        .is_some());
    assert!(table
        .lookup_normalized("objects-origin.githubusercontent.com")
        .is_none());
}

#[test]
fn table_counts_mirror_the_source() {
    let mut source = BTreeMap::new();
    source.insert(
        "github.com".to_string(),
        vec![ip([1, 1, 1, 1]), ip([1, 1, 1, 2])],
    );
    source.insert("*.pximg.net".to_string(), vec![ip([2, 2, 2, 2])]);
    let table = UserIpTable::new(&source);
    assert_eq!(table.host_count(), 2);
    assert_eq!(table.ip_count(), 3);
    assert_eq!(table.entries().len(), 2);
}

#[test]
fn normalize_host_accepts_urls_wildcards_and_root_dots() {
    assert_eq!(normalize_host("https://GitHub.com/a/b?q=1").unwrap(), "github.com");
    assert_eq!(normalize_host("Example.COM.").unwrap(), "example.com");
    assert_eq!(normalize_host("*.Example.COM").unwrap(), "*.example.com");
    assert_eq!(normalize_host("github.com:443").unwrap(), "github.com");
    assert!(normalize_host("https://").is_err());
    assert!(normalize_host("a.*.example.com").is_err());
}

#[test]
fn parse_ip_tokens_reports_valid_duplicate_and_invalid_tokens() {
    let parsed = parse_ip_tokens("1.1.1.1, 1.1.1.1\n240e:ff::1\tnope");
    assert_eq!(parsed.ips, vec!["1.1.1.1", "240e:ff::1"]);
    assert_eq!(parsed.duplicate, 1);
    assert_eq!(parsed.ignored, 1);
}
