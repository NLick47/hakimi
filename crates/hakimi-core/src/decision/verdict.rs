//! Whether an address answered within one route discovery. Shared by the race
//! and the serial probe so the two cannot drift.

use std::collections::HashMap;
use std::net::IpAddr;

use crate::strategy::FailureReason;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reach {
    Unseen,
    Probing,
    Answered,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Admission {
    Start,
    Queue,
    Retired,
}

#[derive(Default)]
pub(crate) struct AddressVerdicts {
    reach: HashMap<IpAddr, Reach>,
}

impl AddressVerdicts {
    pub fn admission(&self, ip: IpAddr) -> Admission {
        match self.reach.get(&ip).copied().unwrap_or(Reach::Unseen) {
            Reach::Unseen | Reach::Answered => Admission::Start,
            Reach::Probing => Admission::Queue,
            Reach::Retired => Admission::Retired,
        }
    }

    pub fn begin(&mut self, ip: IpAddr) {
        self.reach.entry(ip).or_insert(Reach::Probing);
    }

    pub fn failed(&mut self, ip: IpAddr, reason: FailureReason) {
        let reach = self.reach.get(&ip).copied().unwrap_or(Reach::Unseen);
        let next = match (reason.is_ip_level(), reach) {
            (_, Reach::Retired) => Reach::Retired,
            (false, _) => Reach::Answered,
            (true, Reach::Answered) => Reach::Answered,
            (true, _) => Reach::Retired,
        };
        tracing::debug!(
            ip = %ip,
            reason = %reason,
            from = ?reach,
            to = ?next,
            "address verdict"
        );
        self.reach.insert(ip, next);
    }

    pub fn is_retired(&self, ip: IpAddr) -> bool {
        self.reach.get(&ip) == Some(&Reach::Retired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip() -> IpAddr {
        "203.0.113.1".parse().unwrap()
    }

    #[test]
    fn the_first_plan_starts_and_holds_the_next_ones() {
        let mut verdicts = AddressVerdicts::default();
        assert_eq!(verdicts.admission(ip()), Admission::Start);
        verdicts.begin(ip());
        assert_eq!(verdicts.admission(ip()), Admission::Queue);
    }

    #[test]
    fn an_answer_opens_the_address_for_the_rest() {
        let mut verdicts = AddressVerdicts::default();
        verdicts.begin(ip());
        verdicts.failed(ip(), FailureReason::TlsReset);
        assert_eq!(verdicts.admission(ip()), Admission::Start);
        verdicts.failed(ip(), FailureReason::TcpTimeout);
        assert!(!verdicts.is_retired(ip()));
    }

    #[test]
    fn a_silent_first_probe_retires_the_address() {
        let mut verdicts = AddressVerdicts::default();
        verdicts.begin(ip());
        verdicts.failed(ip(), FailureReason::TcpTimeout);
        assert_eq!(verdicts.admission(ip()), Admission::Retired);
    }

    #[test]
    fn a_retired_address_stays_retired() {
        let mut verdicts = AddressVerdicts::default();
        verdicts.begin(ip());
        verdicts.failed(ip(), FailureReason::TcpRefused);
        verdicts.failed(ip(), FailureReason::TlsReset);
        assert!(verdicts.is_retired(ip()));
    }
}

/// The origin answers with its own namespace; an interceptor answers with unrelated names.
pub(crate) fn cert_belongs_to_origin(presented: &[String], domain: &str) -> bool {
    let target = domain.trim().trim_end_matches('.').to_ascii_lowercase();
    if target.is_empty() {
        return false;
    }
    // An address target is covered by the same address only; suffix matching
    // would make `2.3.4` or `evil.1.2.3.4` look like the same origin.
    if target.parse::<std::net::IpAddr>().is_ok() {
        return presented.iter().any(|name| {
            name.trim().trim_end_matches('.').to_ascii_lowercase() == target
        });
    }
    presented.iter().any(|name| {
        let name = name.trim().trim_end_matches('.').to_ascii_lowercase();
        let name = name.strip_prefix("*.").unwrap_or(&name).to_string();
        if name.is_empty() {
            return false;
        }
        // Same registrable tail: `wikipedia.org` vs `zh.wikipedia.org`.
        target == name || target.ends_with(&format!(".{name}")) || name.ends_with(&format!(".{target}"))
    })
}

#[cfg(test)]
mod cert_tests {
    use super::cert_belongs_to_origin;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn a_parent_wildcard_belongs_to_the_origin() {
        assert!(cert_belongs_to_origin(
            &names(&["*.wikipedia.org", "wikipedia.org"]),
            "zh.wikipedia.org"
        ));
    }

    #[test]
    fn a_look_alike_interception_certificate_does_not() {
        // Squatted typo domains, seen in the field answering for zh.wikipedia.org.
        assert!(!cert_belongs_to_origin(
            &names(&[
                "*.en-wp.com",
                "*.wiikipedia.com",
                "*.wikiepdia.org",
                "*.wikipedia.com",
            ]),
            "zh.wikipedia.org"
        ));
    }

    #[test]
    fn an_unrelated_origin_does_not() {
        assert!(!cert_belongs_to_origin(
            &names(&["*.pixiv.net"]),
            "www.bing.com"
        ));
    }

    #[test]
    fn a_sibling_name_belongs_to_the_origin() {
        assert!(cert_belongs_to_origin(
            &names(&["*.pixiv.net"]),
            "www.pixiv.net"
        ));
    }
}

#[cfg(test)]
mod cert_ip_tests {
    use super::cert_belongs_to_origin;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| name.to_string()).collect()
    }

    #[test]
    fn an_ip_literal_is_only_covered_by_the_same_ip_literal() {
        assert!(cert_belongs_to_origin(&names(&["1.2.3.4"]), "1.2.3.4"));
        // A DNS name ending in the same numeric labels is not an IP SAN.
        assert!(!cert_belongs_to_origin(&names(&["2.3.4"]), "1.2.3.4"));
        assert!(!cert_belongs_to_origin(&names(&["evil.1.2.3.4"]), "1.2.3.4"));
    }
}
