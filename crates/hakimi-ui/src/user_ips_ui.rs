use std::collections::{HashMap, HashSet};

use hakimi_core::user_ips::{ImportPreview, UserIpListView};

use crate::model::{UserIpEntry, UserIpGroup, UserIpProbe};

/// The filtered list plus list-wide numbers.
///
/// The summary must describe the whole table, not just the rows that survived
/// the search box: showing "3 个域名 · 1 个 IP" while searching made the header
/// contradict the unscoped counts.
pub(crate) struct UserIpsList {
    pub entries: Vec<UserIpEntry>,
    pub groups: Vec<UserIpGroup>,
    pub host_count: usize,
    pub ip_count: usize,
    pub hits: usize,
    pub working: usize,
    pub failed: usize,
    pub pending: usize,
}

/// Flat list of manually maintained domains. Grouping and expand/collapse were
/// removed: the user works by domain name, and every address stays visible.
pub(crate) fn derive_entries(
    view: &UserIpListView,
    query: &str,
    results: &HashMap<(String, String), UserIpProbe>,
    armed: &HashSet<String>,
    armed_ips: &HashSet<(String, String)>,
    collapsed: &HashSet<String>,
) -> UserIpsList {
    let query = query.trim().to_lowercase();
    let mut entries = Vec::new();
    let mut ip_count = 0usize;
    let mut hits = 0usize;
    let mut working = 0usize;
    let mut failed = 0usize;
    let mut pending = 0usize;
    for host in &view.hosts {
        ip_count += host.ips.len();
        for ip in &host.ips {
            match results.get(&(host.host.clone(), ip.clone())) {
                Some(probe) if probe.pending => pending += 1,
                Some(probe) if probe.ok => working += 1,
                Some(_) => failed += 1,
                None => {}
            }
        }
        let matches_query = query.is_empty()
            || host.host.to_lowercase().contains(&query)
            || host
                .site
                .as_deref()
                .is_some_and(|site| site.to_lowercase().contains(&query))
            || host.ips.iter().any(|ip| ip.contains(&query));
        if !matches_query {
            continue;
        }
        hits += 1;
        let mut working_for_entry = 0;
        let mut failed_for_entry = 0;
        let mut pending_for_entry = 0;
        let ips: Vec<(String, Option<UserIpProbe>)> = host
            .ips
            .iter()
            .map(|ip| {
                let probe = results.get(&(host.host.clone(), ip.clone())).cloned();
                match probe.as_ref() {
                    Some(p) if p.pending => pending_for_entry += 1,
                    Some(p) if p.ok => working_for_entry += 1,
                    Some(_) => failed_for_entry += 1,
                    None => {}
                }
                (ip.clone(), probe)
            })
            .collect();
        entries.push(UserIpEntry {
            host: host.host.clone(),
            ips,
            working: working_for_entry,
            failed: failed_for_entry,
            pending: pending_for_entry,
            armed_ips: armed_ips
                .iter()
                .filter(|(armed_host, _)| armed_host == &host.host)
                .map(|(_, ip)| ip.clone())
                .collect(),
            group: host.group.clone(),
            site: host.site.clone(),
            routed: host.routed,
            warn: host.warn.clone(),
            open: true,
            armed: armed.contains(&host.host),
            first: hits == 1,
        });
    }
    let mut groups: Vec<UserIpGroup> = Vec::new();
    for entry in &entries {
        let key = entry.site.clone().unwrap_or_default();
        if let Some(group) = groups.iter_mut().find(|group| group.key == key) {
            group.entries.push(entry.clone());
            group.working += entry.working;
            group.failed += entry.failed;
            group.pending += entry.pending;
        } else {
            groups.push(UserIpGroup {
                key: key.clone(),
                site: if key.is_empty() {
                    "未分组".to_string()
                } else {
                    key.clone()
                },
                open: !query.is_empty() || !collapsed.contains(&key),
                working: entry.working,
                failed: entry.failed,
                pending: entry.pending,
                entries: vec![entry.clone()],
            });
        }
    }
    groups.sort_by(|a, b| {
        (a.key.is_empty(), a.site.to_lowercase()).cmp(&(b.key.is_empty(), b.site.to_lowercase()))
    });
    UserIpsList {
        entries,
        groups,
        host_count: view.host_count,
        ip_count,
        hits,
        working,
        failed,
        pending,
    }
}

/// One-line result for the import dialog's preview.
///
/// Returns `true` when the text cannot be imported as-is. The caller still
/// re-validates on confirm; the preview only explains the outcome first.
pub(crate) fn import_summary(preview: &ImportPreview) -> (String, bool) {
    if preview.entries.is_empty() {
        let suffix = if preview.invalid.is_empty() {
            String::new()
        } else {
            format!("（{} 行无法解析）", preview.invalid.len())
        };
        return (
            format!("没有可导入的条目{suffix}"),
            !preview.invalid.is_empty(),
        );
    }
    let mut facts = Vec::new();
    if preview.new_count > 0 {
        facts.push(format!("新增 {}", preview.new_count));
    }
    if preview.replace_count > 0 {
        facts.push(format!("覆盖 {}", preview.replace_count));
    }
    facts.push(format!("共 {} 个域名", preview.entries.len()));
    if preview.dropped_count > 0 {
        facts.push(format!("忽略 {} 个无效地址", preview.dropped_count));
    }
    let mut summary = facts.join(" · ");
    let mut severe = false;
    if !preview.invalid.is_empty() {
        summary.push_str(&format!("；{} 行无法解析", preview.invalid.len()));
        severe = true;
    }
    if preview.over_limit {
        summary.push_str("；超出数量上限");
        severe = true;
    }
    let node_unique: Vec<&str> = preview
        .entries
        .iter()
        .filter(|entry| entry.warn.is_some())
        .map(|entry| entry.host.as_str())
        .collect();
    if !node_unique.is_empty() {
        summary.push_str(&format!(
            "；节点唯一域名不能替换：{}",
            node_unique.join("、")
        ));
        severe = true;
    }
    (summary, severe)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hakimi_core::user_ips::UserIpView;

    fn view(hosts: &[(&str, Option<&str>, bool)]) -> UserIpListView {
        UserIpListView {
            hosts: hosts
                .iter()
                .map(|(host, group, routed)| UserIpView {
                    host: host.to_string(),
                    ips: vec!["1.1.1.1".to_string()],
                    count: 1,
                    group: group.map(str::to_string),
                    site: group.map(str::to_string),
                    routed: *routed,
                    warn: None,
                })
                .collect(),
            host_count: hosts.len(),
            ip_count: hosts.len(),
        }
    }

    #[test]
    fn entries_are_flat_and_search_matches_the_domain() {
        let view = view(&[
            ("a.example", Some("site"), true),
            ("b.example", None, false),
            ("c.example", Some("site"), true),
        ]);
        let list = derive_entries(
            &view,
            "",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(list.host_count, 3);
        assert_eq!(list.ip_count, 3);
        assert_eq!(list.hits, 3);
        assert_eq!(list.entries.len(), 3);
        assert_eq!(list.entries[0].host, "a.example");
        assert!(list.entries[0].open, "every address stays visible");
        assert!(list.entries[0].first, "no divider above the first entry");
        assert!(!list.entries[1].first);

        let list = derive_entries(
            &view,
            "B.EXAMPLE",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(list.hits, 1);
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].host, "b.example");
        assert!(list.entries[0].first, "filtering resets the first row");
        assert_eq!(list.ip_count, 3, "the header counts the whole table");
    }

    #[test]
    fn collapsed_sites_are_closed_until_a_search_finds_them() {
        let view = view(&[
            ("a.example", Some("site"), true),
            ("b.example", Some("site"), true),
        ]);
        let mut collapsed = HashSet::new();
        collapsed.insert("site".to_string());
        let list = derive_entries(
            &view,
            "",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &collapsed,
        );
        assert_eq!(list.groups.len(), 1);
        assert!(!list.groups[0].open);
        assert_eq!(list.groups[0].entries.len(), 2);

        let list = derive_entries(
            &view,
            "a.example",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &collapsed,
        );
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.groups[0].entries.len(), 1);
        assert!(
            list.groups[0].open,
            "searching a collapsed site should reveal its match"
        );
    }

    #[test]
    fn search_matches_site_names_and_ips() {
        let view = view(&[
            ("a.example", Some("github"), true),
            ("b.example", Some("other"), true),
        ]);
        let by_site = derive_entries(
            &view,
            "GITHUB",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(by_site.hits, 1);
        assert_eq!(by_site.entries[0].host, "a.example");

        let by_ip = derive_entries(
            &view,
            "1.1.1.1",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(by_ip.hits, 2);
    }

    #[test]
    fn a_search_term_only_matches_domains_sites_and_ips() {
        let view = view(&[("a.example", Some("site"), true)]);
        let list = derive_entries(
            &view,
            "nomatch",
            &HashMap::new(),
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(list.hits, 0);
        assert!(list.entries.is_empty());
    }

    #[test]
    fn the_summary_counts_every_probe_even_when_filtered() {
        let view = view(&[("a.example", None, false), ("b.example", None, false)]);
        let mut results = HashMap::new();
        results.insert(
            ("a.example".to_string(), "1.1.1.1".to_string()),
            UserIpProbe {
                pending: false,
                ok: true,
                latency_ms: Some(42),
                reason: None,
                strategy: None,
            },
        );
        results.insert(
            ("b.example".to_string(), "1.1.1.1".to_string()),
            UserIpProbe {
                pending: true,
                ok: false,
                latency_ms: None,
                reason: None,
                strategy: None,
            },
        );
        let list = derive_entries(
            &view,
            "a.example",
            &results,
            &HashSet::new(),
            &HashSet::new(),
            &HashSet::new(),
        );
        assert_eq!(list.entries.len(), 1);
        assert_eq!(
            list.working, 1,
            "b.example is outside the filter but still counted"
        );
        assert_eq!(list.pending, 1);
        assert_eq!(list.failed, 0);
    }

    #[test]
    fn armed_addresses_are_attached_to_their_host_only() {
        let view = view(&[("a.example", None, false), ("b.example", None, false)]);
        let mut armed = HashSet::new();
        armed.insert(("a.example".to_string(), "1.1.1.1".to_string()));
        let list = derive_entries(
            &view,
            "",
            &HashMap::new(),
            &HashSet::new(),
            &armed,
            &HashSet::new(),
        );
        assert!(list.entries[0].armed_ips.contains("1.1.1.1"));
        assert!(list.entries[1].armed_ips.is_empty());
    }

    #[test]
    fn import_summary_explains_replacements_and_blockers() {
        use hakimi_core::user_ips::ImportPreviewEntry;
        let preview = ImportPreview {
            entries: vec![ImportPreviewEntry {
                host: "github.com".into(),
                ips: vec!["1.1.1.1".into()],
                count: 1,
                dropped: 0,
                is_new: false,
                warn: None,
            }],
            invalid: Vec::new(),
            dropped_count: 0,
            new_count: 0,
            replace_count: 1,
            total_after: 1,
            over_limit: false,
        };
        let (summary, severe) = import_summary(&preview);
        assert_eq!(summary, "覆盖 1 · 共 1 个域名");
        assert!(!severe);

        let preview = ImportPreview {
            entries: vec![ImportPreviewEntry {
                host: "rr1---sn-x.googlevideo.com".into(),
                ips: vec!["1.1.1.1".into()],
                count: 17,
                dropped: 2,
                is_new: true,
                warn: Some("node".into()),
            }],
            invalid: vec!["bad line".into()],
            dropped_count: 2,
            new_count: 1,
            replace_count: 0,
            total_after: 17,
            over_limit: true,
        };
        let (summary, severe) = import_summary(&preview);
        assert!(severe);
        assert!(summary.contains("新增 1"), "{summary}");
        assert!(summary.contains("忽略 2 个无效地址"), "{summary}");
        assert!(summary.contains("超出数量上限"), "{summary}");
        assert!(summary.contains("googlevideo.com"), "{summary}");
    }
}
