//! Site groups, the built-in catalog, and the merge that keeps it current.

use serde::{Deserialize, Serialize};

use crate::strategy::TlsMode;

use super::model::AppConfig;
use super::route::{DomainRule, EchSource, RouteAttempt, RoutePolicy, VerifyMode};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct GroupConfig {
    pub id: String,
    pub name: String,
    pub domains: Vec<DomainRule>,
    pub enabled: bool,
    /// Canonical page opened by the UI's "visit" button. `None` falls back to
    /// the first exact routed domain, which is the right default for custom
    /// groups but not for presets such as Pixiv (bare `pixiv.net` is not the
    /// canonical `www.pixiv.net` host).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub homepage: Option<String>,
    /// Route used by domain rules without an explicit route.
    #[serde(default = "RoutePolicy::auto")]
    pub default_route: RoutePolicy,
    /// Certificate verification for every masked-SNI attempt of this group.
    /// Direct and ECH always verify the real name; this only applies when a
    /// route masks the SNI.
    #[serde(default)]
    pub verify: VerifyMode,
    /// Implies `enabled: false`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hidden: bool,
}

impl Default for GroupConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            domains: Vec::new(),
            enabled: true,
            homepage: None,
            default_route: RoutePolicy::auto(),
            verify: VerifyMode::Real,
            hidden: false,
        }
    }
}

impl GroupConfig {
    /// First exact domain, used for startup checks and group status.
    pub fn primary_domain(&self) -> Option<&str> {
        self.domains
            .iter()
            .find(|rule| !rule.pattern.starts_with("*."))
            .map(|rule| rule.pattern.as_str())
    }

    /// First `limit` exact domains, skipping wildcards.
    pub fn probe_domains(&self, limit: usize) -> Vec<&str> {
        self.domains
            .iter()
            .filter(|rule| !rule.pattern.starts_with("*."))
            .take(limit)
            .map(|rule| rule.pattern.as_str())
            .collect()
    }

    pub fn exact_domains(&self) -> impl Iterator<Item = &str> {
        self.domains
            .iter()
            .filter(|rule| !rule.pattern.starts_with("*."))
            .map(|rule| rule.pattern.as_str())
    }

    /// GitHub's edge occasionally answers a valid TLS route with an abuse
    /// page for one address. Only the built-in GitHub group opts into
    /// dropping that candidate; every other site keeps the old behavior.
    pub fn recovers_blocked_ips(&self) -> bool {
        self.id == "github"
    }

    /// Whether an HTTP 403/451 on a non-Direct route is a verdict on the route
    /// mode. Only GitHub opts in: its edge returns block pages that make the
    /// current route unusable. Every other site treats 403/451 as content-level,
    /// because a Cloudflare challenge or WAF 403 must not blacklist the only
    /// route that passes network filtering.
    pub fn rejects_blocked_routes(&self) -> bool {
        self.id == "github"
    }

    pub fn patterns(&self) -> impl Iterator<Item = &str> {
        self.domains.iter().map(|rule| rule.pattern.as_str())
    }

    /// Resolve the route for an already-normalized host (lowercase, no root dot).
    ///
    /// Exact patterns win over wildcards; among wildcards the longest suffix
    /// wins. A rule without a route inherits `default_route`.
    pub fn route_for(&self, host: &str) -> &RoutePolicy {
        let host = host.trim_end_matches('.');
        let mut wildcard: Option<(usize, &DomainRule)> = None;
        for rule in &self.domains {
            if let Some(suffix) = rule.pattern.strip_prefix("*.") {
                if host_matches_suffix(host, suffix) {
                    let labels = suffix.bytes().filter(|byte| *byte == b'.').count() + 1;
                    if wildcard.is_none_or(|(best, _)| labels > best) {
                        wildcard = Some((labels, rule));
                    }
                }
            } else if host.eq_ignore_ascii_case(rule.pattern.as_str()) {
                return rule.route.as_ref().unwrap_or(&self.default_route);
            }
        }
        wildcard
            .map(|(_, rule)| rule.route.as_ref().unwrap_or(&self.default_route))
            .unwrap_or(&self.default_route)
    }

    pub fn domain(&self, pattern: &str) -> Option<&DomainRule> {
        self.domains
            .iter()
            .find(|rule| rule.pattern.eq_ignore_ascii_case(pattern))
    }

    /// Route for a rule index already resolved by [`DomainMatcher`].
    ///
    /// The matcher stores the rule index alongside the group id, so hot paths
    /// that already matched the host can select the per-domain route without
    /// scanning every rule in the group again.
    pub fn route_at(&self, rule_index: usize) -> &RoutePolicy {
        self.domains
            .get(rule_index)
            .and_then(|rule| rule.route.as_ref())
            .unwrap_or(&self.default_route)
    }

    pub fn route_modes(&self, host: &str) -> Vec<TlsMode> {
        self.route_modes_for(self.route_for(host))
    }

    /// The configured modes of the route selected by [`Self::route_at`].
    pub fn route_modes_at(&self, rule_index: usize) -> Vec<TlsMode> {
        self.route_modes_for(self.route_at(rule_index))
    }

    fn route_modes_for(&self, route: &RoutePolicy) -> Vec<TlsMode> {
        route.attempts.iter().map(RouteAttempt::mode).collect()
    }

    /// True when any route in this group may fall back to Cloudflare's shared
    /// ECH config. Startup uses this to prefetch it once per group.
    pub fn uses_shared_ech(&self) -> bool {
        let uses_shared = |route: &RoutePolicy| {
            route
                .attempts
                .iter()
                .any(|attempt| attempt.ech_source() == Some(EchSource::Shared))
        };
        uses_shared(&self.default_route)
            || self
                .domains
                .iter()
                .filter_map(|rule| rule.route.as_ref())
                .any(uses_shared)
    }
}

pub(super) fn host_matches_suffix(host: &str, suffix: &str) -> bool {
    let host = host.as_bytes();
    let suffix = suffix.as_bytes();
    host.len() > suffix.len()
        && host[host.len() - suffix.len() - 1] == b'.'
        && host[host.len() - suffix.len()..].eq_ignore_ascii_case(suffix)
}

/// True when `pattern` already is exactly what [`DomainPattern::parse`] would
/// return, so canonicalizing it can be skipped without allocating. A pattern
/// this plain cannot be rewritten, only rejected — and rejecting is
/// [`AppConfig::validate`]'s job.
pub(super) fn is_canonical_pattern(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.ends_with('.')
        && pattern.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'-' | b'*')
        })
}

pub fn default_groups() -> Vec<GroupConfig> {
    fn group(
        id: &str,
        name: &str,
        domains: Vec<DomainRule>,
        default_route: RoutePolicy,
        enabled: bool,
        homepage: &str,
    ) -> GroupConfig {
        GroupConfig {
            id: id.to_string(),
            name: name.to_string(),
            domains,
            enabled,
            homepage: Some(homepage.to_string()),
            default_route,
            verify: VerifyMode::Real,
            hidden: false,
        }
    }

    let plain = |pattern: &str| DomainRule::new(pattern);
    let ech = |pattern: &str| DomainRule::routed(pattern, RoutePolicy::ech_shared());

    let mut groups = vec![
        group(
            "github",
            "GitHub",
            vec![
                plain("github.com"),
                plain("api.github.com"),
                // The default certificate on the shared GitHub edge does not
                // cover gist; api.github.com makes it serve the *.github.com
                // wildcard, which does.
                DomainRule::routed(
                    "gist.github.com",
                    RoutePolicy::sni(vec!["api.github.com".to_string()]),
                ),
                plain("codeload.github.com"),
                plain("raw.githubusercontent.com"),
                plain("*.githubusercontent.com"),
                plain("*.githubassets.com"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://github.com/",
        ),
        group(
            "pixiv",
            "Pixiv",
            vec![
                ech("pixiv.net"),
                ech("www.pixiv.net"),
                ech("*.pixiv.net"),
                plain("i.pximg.net"),
                plain("s.pximg.net"),
                plain("booth.pximg.net"),
                plain("*.pximg.net"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://www.pixiv.net/",
        ),
        group(
            "ao3",
            "AO3",
            vec![
                plain("archiveofourown.org"),
                plain("www.archiveofourown.org"),
                plain("*.archiveofourown.org"),
            ],
            RoutePolicy::sni(vec!["".to_string(), "archiveofourown.org.".to_string()]),
            true,
            "https://archiveofourown.org/",
        ),
        group(
            "eh",
            "E-Hentai",
            vec![
                plain("e-hentai.org"),
                // ExHentai only answers with a valid certificate through ECH;
                // plain direct or fake SNI fails certificate validation.
                ech("exhentai.org"),
                plain("*.e-hentai.org"),
                ech("*.exhentai.org"),
                plain("ehgt.org"),
                plain("*.ehgt.org"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://e-hentai.org/",
        ),
        group(
            "hitomi",
            "Hitomi",
            vec![
                plain("hitomi.la"),
                plain("*.hitomi.la"),
                plain("ltn.gold-usergeneratedcontent.net"),
                plain("*.gold-usergeneratedcontent.net"),
            ],
            RoutePolicy::auto(),
            true,
            "https://hitomi.la/",
        ),
        group(
            "hanime",
            "Hanime",
            vec![
                plain("hanime.tv"),
                plain("www.hanime.tv"),
                plain("*.hanime.tv"),
            ],
            RoutePolicy::auto(),
            true,
            "https://hanime.tv/",
        ),
        group(
            "steam",
            "Steam",
            vec![
                plain("store.steampowered.com"),
                plain("steamcommunity.com"),
                plain("*.steamcommunity.com"),
                plain("*.steampowered.com"),
                plain("*.steamstatic.com"),
                plain("steamcdn-a.akamaihd.net"),
            ],
            RoutePolicy::sni(Vec::new()),
            true,
            "https://store.steampowered.com/",
        ),
        group(
            "hf",
            "Hugging Face",
            vec![
                DomainRule::routed(
                    "huggingface.co",
                    RoutePolicy::sni(vec![
                        "huggingface.co.".to_string(),
                        "www.huggingface.co.".to_string(),
                    ]),
                ),
                DomainRule::routed(
                    "www.huggingface.co",
                    RoutePolicy::sni(vec![
                        "huggingface.co.".to_string(),
                        "www.huggingface.co.".to_string(),
                    ]),
                ),
                DomainRule::routed(
                    "*.huggingface.co",
                    RoutePolicy::sni(vec![
                        "huggingface.co.".to_string(),
                        "www.huggingface.co.".to_string(),
                    ]),
                ),
                DomainRule::routed("*.hf.co", RoutePolicy::direct()),
            ],
            RoutePolicy::sni(vec![
                "huggingface.co.".to_string(),
                "www.huggingface.co.".to_string(),
            ]),
            true,
            "https://huggingface.co/",
        ),
        group(
            "x-com",
            "X",
            vec![
                ech("twitter.com"),
                ech("x.com"),
                ech("*.x.com"),
                ech("t.co"),
                // The web app's entry bundle, styles and fonts live on
                // abs.twimg.com; without these the page never boots.
                // Fastly/Meta-fronted with no ECH RR: keep the auto default.
                plain("*.twimg.com"),
            ],
            RoutePolicy::auto(),
            true,
            "https://x.com/",
        ),
        group(
            "google",
            "Google",
            vec![
                DomainRule::routed(
                    "www.google.com",
                    RoutePolicy::sni(vec!["www.google.com.".to_string()]),
                ),
                DomainRule::routed(
                    "www.google.com.hk",
                    RoutePolicy::sni(vec!["www.google.com.hk.".to_string()]),
                ),
                DomainRule::routed(
                    "accounts.google.com",
                    RoutePolicy::sni(vec!["accounts.google.com.".to_string()]),
                ),
                plain("accounts.google.com.hk"),
                DomainRule::routed(
                    "myaccount.google.com",
                    RoutePolicy::sni(vec!["accounts.google.com.".to_string()]),
                ),
                DomainRule::routed(
                    "waa-pa.clients6.google.com",
                    RoutePolicy::sni(vec!["waa-pa.clients6.google.com.".to_string()]),
                ),
            ],
            RoutePolicy::sni(vec![
                "www.google.com.".to_string(),
                "www.google.com.hk.".to_string(),
            ]),
            true,
            "https://www.google.com.hk/",
        ),
        group(
            "gmail",
            "Gmail",
            vec![
                DomainRule::routed(
                    "mail.google.com",
                    RoutePolicy::sni(vec!["mail.google.com.".to_string()]),
                ),
                plain("lh3.google.com"),
                plain("*.gstatic.com"),
                plain("*.googleusercontent.com"),
                plain("workspace.google.com"),
                plain("contacts.google.com"),
                plain("calendar.google.com"),
            ],
            RoutePolicy::sni(vec!["g.cn".to_string()]),
            true,
            "https://mail.google.com/",
        ),
        group(
            "chrome-web-store",
            "Chrome Web Store",
            vec![
                plain("chromewebstore.google.com"),
                plain("chrome.google.com"),
                // Extension downloads; the install button needs it.
                plain("clients2.google.com"),
                plain("clients6.google.com"),
            ],
            RoutePolicy::sni(vec!["g.cn".to_string()]),
            true,
            "https://chromewebstore.google.com/",
        ),
        group(
            "translate",
            "Google Translate",
            vec![
                plain("translate.google.com"),
                DomainRule::routed("translate.googleapis.com", RoutePolicy::direct()),
                DomainRule::routed("translate-pa.googleapis.com", RoutePolicy::direct()),
            ],
            RoutePolicy::sni(vec!["translate.google.com.".to_string()]),
            true,
            "https://translate.google.com/",
        ),
    ];

    #[cfg(target_os = "android")]
    groups.push(group(
        "google-play",
        "Google Play",
        vec![
            plain("play.googleapis.com"),
            plain("play-fe.googleapis.com"),
            plain("play.google.com"),
            plain("android.clients.google.com"),
            plain("www.googleapis.com"),
            plain("android.googleapis.com"),
            plain("xn--ngstr-lra8j.com"),
            plain("*.xn--ngstr-lra8j.com"),
        ],
        RoutePolicy::direct(),
        true,
        "https://play.google.com/",
    ));

    // The SNI is a real name for the site, so verification follows it.
    for id in ["gmail", "chrome-web-store"] {
        if let Some(group) = groups.iter_mut().find(|group| group.id == id) {
            group.verify = VerifyMode::Sni;
        }
    }
    groups
}

/// A shipped group is re-added on load, so a removal would undo itself.
pub fn is_builtin_group(id: &str) -> bool {
    default_groups().iter().any(|group| group.id == id)
}

/// A shipped group's definition belongs to the build, so it is replaced
/// wholesale; only `enabled` and `hidden` carry over.
pub(super) fn merge_missing_builtin_groups(config: &mut AppConfig) {
    for mut shipped in default_groups() {
        match config
            .groups
            .iter_mut()
            .find(|group| group.id == shipped.id)
        {
            None => config.groups.push(shipped),
            Some(group) => {
                shipped.hidden = group.hidden;
                shipped.enabled = group.enabled && !group.hidden;
                *group = shipped;
            }
        }
    }
}
