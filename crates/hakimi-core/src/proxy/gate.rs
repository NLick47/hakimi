//! Plan scheduling for one route discovery: dial it, queue it behind the
//! address' first probe, or drop it.

use std::collections::VecDeque;
use std::net::IpAddr;

use crate::decision::{AddressVerdicts, Admission, ConnectPlan};
use crate::strategy::FailureReason;

#[derive(Default)]
pub(super) struct IpGate {
    verdicts: AddressVerdicts,
    waiting: VecDeque<ConnectPlan>,
    discarded: usize,
}

impl IpGate {
    pub fn new() -> Self {
        Self::default()
    }

    /// `Some` starts the plan now; `None` queued or discarded it.
    pub fn admit(&mut self, plan: ConnectPlan) -> Option<ConnectPlan> {
        match self.verdicts.admission(plan.ip) {
            Admission::Start => {
                self.verdicts.begin(plan.ip);
                Some(plan)
            }
            Admission::Queue => {
                self.waiting.push_back(plan);
                None
            }
            Admission::Retired => {
                tracing::debug!(
                    ip = %plan.ip,
                    mode = %plan.mode,
                    "address retired in this race; variant not dialled"
                );
                self.discarded += 1;
                None
            }
        }
    }

    pub fn record_failure(&mut self, ip: IpAddr, reason: FailureReason) {
        self.verdicts.failed(ip, reason);
        if self.verdicts.is_retired(ip) {
            let before = self.waiting.len();
            self.waiting.retain(|plan| plan.ip != ip);
            self.discarded += before - self.waiting.len();
        }
    }

    /// Plans that may start now, capped at `limit`; `out` is reused by the caller.
    pub fn drain_ready(&mut self, limit: usize, out: &mut Vec<ConnectPlan>) {
        out.clear();
        let mut index = 0;
        while index < self.waiting.len() && out.len() < limit {
            match self.verdicts.admission(self.waiting[index].ip) {
                Admission::Start => {
                    if let Some(plan) = self.waiting.remove(index) {
                        self.verdicts.begin(plan.ip);
                        out.push(plan);
                    }
                }
                Admission::Retired => {
                    self.waiting.remove(index);
                    self.discarded += 1;
                }
                Admission::Queue => index += 1,
            }
        }
    }

    pub fn is_idle(&self) -> bool {
        self.waiting.is_empty()
    }

    pub fn discarded(&self) -> usize {
        self.discarded
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::strategy::{IpSource, TlsMode};

    fn plan(ip: &str, sni: &str) -> ConnectPlan {
        ConnectPlan {
            domain: "example.com".into(),
            group_id: "g".into(),
            ip: ip.parse().unwrap(),
            port: 443,
            mode: TlsMode::FakeSni,
            sni: Some(sni.into()),
            verify: Default::default(),
            ech_config: None,
            ech_source: None,
            tls: true,
            source: IpSource::Remote,
            rule_index: None,
        }
    }

    fn direct(ip: &str) -> ConnectPlan {
        ConnectPlan {
            mode: TlsMode::Direct,
            sni: None,
            ..plan(ip, "unused")
        }
    }

    #[test]
    fn only_the_first_plan_of_an_address_starts() {
        let mut gate = IpGate::new();
        assert!(gate.admit(plan("1.1.1.1", "a")).is_some());
        assert!(gate.admit(plan("1.1.1.1", "b")).is_none());
        assert!(gate.admit(plan("1.1.1.1", "c")).is_none());
        assert!(!gate.is_idle());
        assert_eq!(gate.discarded(), 0);
    }

    #[test]
    fn a_variant_failure_opens_every_variant_of_that_address() {
        let mut gate = IpGate::new();
        let first = gate.admit(plan("1.1.1.1", "a")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.admit(plan("1.1.1.1", "c"));
        gate.record_failure(first.ip, FailureReason::TlsReset);
        let mut ready = Vec::new();
        gate.drain_ready(8, &mut ready);
        assert_eq!(ready.len(), 2, "the two queued variants must start");
        assert!(gate.admit(direct("1.1.1.1")).is_some(), "later plans pass");
        assert!(gate.is_idle());
    }

    #[test]
    fn a_tcp_failure_of_a_non_direct_probe_retires_the_address_and_its_queue() {
        let mut gate = IpGate::new();
        let first = gate.admit(plan("1.1.1.1", "a")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.admit(plan("1.1.1.1", "c"));
        gate.record_failure(first.ip, FailureReason::TcpTimeout);
        assert!(gate.is_idle(), "queued variants must be dropped");
        assert_eq!(gate.discarded(), 2);
        assert!(
            gate.admit(direct("1.1.1.1")).is_none(),
            "no new plan may start on a retired address"
        );
        let mut ready = Vec::new();
        gate.drain_ready(8, &mut ready);
        assert!(ready.is_empty());
    }

    #[test]
    fn a_real_domain_handshake_failure_keeps_the_masked_variants() {
        let mut gate = IpGate::new();
        let first = gate.admit(direct("1.1.1.1")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.admit(plan("1.1.1.1", "c"));
        gate.record_failure(first.ip, FailureReason::TlsReset);
        let mut ready = Vec::new();
        gate.drain_ready(8, &mut ready);
        assert_eq!(ready.len(), 2, "a real-SNI reset must not kill ECH/SNI");
        assert!(gate.admit(direct("1.1.1.1")).is_some());
    }

    #[test]
    fn a_silent_direct_probe_retires_the_whole_address() {
        let mut gate = IpGate::new();
        let first = gate.admit(direct("1.1.1.1")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.admit(plan("1.1.1.1", "c"));
        gate.record_failure(first.ip, FailureReason::TcpTimeout);
        assert!(gate.is_idle());
        assert_eq!(gate.discarded(), 2);
    }

    #[test]
    fn a_tcp_timeout_after_an_answer_does_not_retire_the_address() {
        let mut gate = IpGate::new();
        let first = gate.admit(plan("1.1.1.1", "a")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.record_failure(first.ip, FailureReason::TlsReset);
        let mut ready = Vec::new();
        gate.drain_ready(8, &mut ready);
        assert_eq!(ready.len(), 1);
        gate.record_failure(first.ip, FailureReason::TcpTimeout);
        assert!(gate.admit(plan("1.1.1.1", "c")).is_some());
        assert_eq!(gate.discarded(), 0);
    }

    #[test]
    fn a_tls_failure_keeps_the_address_open() {
        let mut gate = IpGate::new();
        let first = gate.admit(plan("1.1.1.1", "a")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.record_failure(first.ip, FailureReason::TlsReset);
        let mut ready = Vec::new();
        gate.drain_ready(8, &mut ready);
        assert_eq!(ready.len(), 1, "b must still be tried");
        assert!(gate.admit(direct("1.1.1.1")).is_some());
    }

    #[test]
    fn addresses_are_judged_independently() {
        let mut gate = IpGate::new();
        let dead = gate.admit(plan("1.1.1.1", "a")).unwrap();
        let live = gate.admit(plan("2.2.2.2", "a")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.admit(plan("2.2.2.2", "b"));

        gate.record_failure(dead.ip, FailureReason::TcpTimeout);
        gate.record_failure(live.ip, FailureReason::SniRejected);

        let mut ready = Vec::new();
        gate.drain_ready(8, &mut ready);
        assert_eq!(ready.len(), 1, "only the reachable address keeps variants");
        assert_eq!(ready[0].ip, live.ip);
        assert!(gate.is_idle());
    }

    #[test]
    fn draining_respects_the_window() {
        let mut gate = IpGate::new();
        let first = gate.admit(plan("1.1.1.1", "a")).unwrap();
        gate.admit(plan("1.1.1.1", "b"));
        gate.admit(plan("1.1.1.1", "c"));
        gate.record_failure(first.ip, FailureReason::TlsError);
        let mut ready = Vec::new();
        gate.drain_ready(1, &mut ready);
        assert_eq!(ready.len(), 1);
        gate.drain_ready(8, &mut ready);
        assert_eq!(ready.len(), 1);
        assert!(gate.is_idle());
    }
}
