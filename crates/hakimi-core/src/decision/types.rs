use std::collections::HashSet;
use std::net::IpAddr;

use crate::strategy::{DohSource, IpSource};

#[derive(Clone, Debug)]
pub(super) struct Candidate {
    pub(super) ip: IpAddr,
    pub(super) source: IpSource,
}

/// One consistent view of the verdicts that decide whether a candidate may be
/// dialled. The generation is bumped whenever these verdicts change, so a
/// cursor can cheaply tell when its filtered list is stale.
#[derive(Debug, Default)]
pub(super) struct CandidatePolicy {
    pub(super) ipv6_dead: bool,
    pub(super) rejected: HashSet<IpAddr>,
    pub(super) generation: u64,
}

#[derive(Debug, Default, Clone)]
pub(super) struct DohAnswers {
    pub(super) source: Option<DohSource>,
    pub(super) error: Option<String>,
    pub(super) stale: bool,
    pub(super) candidates: Vec<Candidate>,
}

#[derive(Debug, Default)]
pub(super) struct DohExpansion {
    pub(super) source: Option<DohSource>,
    pub(super) error: Option<String>,
    pub(super) stale: bool,
    /// How many new candidate addresses this lookup added. Callers use it to
    /// tell "every endpoint answered with the same dead addresses" from "a
    /// sweep found something new to try".
    pub(super) added: usize,
}

/// Floor for the initial-candidate count at which DoH expansion is allowed.
/// The cursor only expands once the initial list is exhausted (or has room
/// below its cap), so a full catalog list delays DoH until every candidate
/// has failed; `prefetch_cold_route` covers that window for real traffic.
pub(super) const EARLY_DOH_AFTER: usize = 3;
