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
