//! Process-wide counters for the TUN path.
//!
//! One TUN session exists per process, so a single global block is enough.
//! Every counter is a Relaxed atomic written on an event, never per byte: the
//! forwarding path must not pay for observation it does not use.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use hakimi_core::strategy::IpSource;
use serde::Serialize;

/// The fragmentation shapes `hello_shapes` can produce, in race order.
pub const SHAPE_LABELS: [&str; 3] = ["4r-lastdot", "fine-sni", "split1-misalign"];

fn shape_slot(label: &str) -> Option<usize> {
    SHAPE_LABELS.iter().position(|known| *known == label)
}

/// Hosts kept in the per-domain table. Past it a new name shares one overflow
/// block, so a stream of one-off names cannot grow memory without bound.
const MAX_DOMAINS: usize = 512;
/// Hosts shipped in a status snapshot, busiest first.
const SNAPSHOT_DOMAINS: usize = 32;

/// Per-host counters. One bridge holds the `Arc` it got when the SNI parsed,
/// so its terminal outcome lands on the same block even after eviction.
#[derive(Default)]
pub struct DomainCounters {
    conns: AtomicU64,
    inflight: AtomicU64,
    ok: AtomicU64,
    fail: AtomicU64,
    ms_sum: AtomicU64,
}

impl DomainCounters {
    /// Upstream sent its first byte; `ms` is the wait since the bridge opened.
    pub fn record_ok(&self, ms: u64) {
        self.ok.fetch_add(1, Ordering::Relaxed);
        self.ms_sum.fetch_add(ms, Ordering::Relaxed);
    }

    pub fn record_fail(&self) {
        self.fail.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DomainStat {
    pub host: String,
    pub conns: u64,
    pub inflight: u64,
    pub ok: u64,
    pub fail: u64,
    pub avg_ms: u64,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ShapeStats {
    pub label: &'static str,
    pub dials: u64,
    pub wins: u64,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TunStatsSnapshot {
    /// Connections the bridge accepted.
    pub conns: u64,
    /// Bridges that are still open; `conns - inflight` already ended.
    pub inflight: u64,
    /// First ClientHellos parsed and fragmented.
    pub hellos: u64,
    /// First writes forwarded unchanged (not a TLS ClientHello).
    pub passthrough: u64,
    /// Upstream sent its first byte.
    pub first_byte: u64,
    /// Upstream closed before sending anything.
    pub closed_empty: u64,
    /// Upstream read failed before sending anything.
    pub read_reset: u64,
    /// A dial batch ended with no TCP connection.
    pub dial_failed: u64,
    /// Writing the ClientHello to the upstream failed.
    pub write_fail: u64,
    pub races: u64,
    pub race_all_failed: u64,
    pub decoy_dials: u64,
    pub decoy_wins: u64,
    /// Indexed like [`SHAPE_LABELS`].
    pub shapes: [ShapeStats; SHAPE_LABELS.len()],
    /// Busiest SNI hosts, highest connection count first.
    pub domains: Vec<DomainStat>,
    /// Distinct hosts in the table, including ones the snapshot omits.
    pub domain_count: u64,
    /// Plan source of the address the route selected.
    pub from_catalog: u64,
    pub from_doh: u64,
    pub from_user: u64,
    pub from_cache: u64,
}

#[derive(Default)]
pub struct TunStats {
    conns: AtomicU64,
    inflight: AtomicU64,
    hellos: AtomicU64,
    passthrough: AtomicU64,
    first_byte: AtomicU64,
    closed_empty: AtomicU64,
    read_reset: AtomicU64,
    dial_failed: AtomicU64,
    write_fail: AtomicU64,
    races: AtomicU64,
    race_all_failed: AtomicU64,
    decoy_dials: AtomicU64,
    decoy_wins: AtomicU64,
    dials: [AtomicU64; SHAPE_LABELS.len()],
    wins: [AtomicU64; SHAPE_LABELS.len()],
    domains: Mutex<HashMap<String, Arc<DomainCounters>>>,
    /// Counters for names past [`MAX_DOMAINS`]; kept out of the table so it
    /// stays bounded while a bridge still gets a block to write into.
    overflow: Arc<DomainCounters>,
    from_catalog: AtomicU64,
    from_doh: AtomicU64,
    from_user: AtomicU64,
    from_cache: AtomicU64,
}

impl TunStats {
    pub fn global() -> &'static Self {
        static GLOBAL: OnceLock<TunStats> = OnceLock::new();
        GLOBAL.get_or_init(TunStats::default)
    }

    fn bump(counter: &AtomicU64) {
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_connection(&self) {
        Self::bump(&self.conns);
    }

    /// Count one bridge and hold it open until the guard drops, so every exit
    /// path ends the connection without the caller having to remember.
    pub fn open_connection(&self) -> OpenConnection<'_> {
        self.record_connection();
        Self::bump(&self.inflight);
        OpenConnection {
            stats: self,
            domain: None,
        }
    }

    pub fn record_hello(&self, fragmented: bool) {
        Self::bump(if fragmented {
            &self.hellos
        } else {
            &self.passthrough
        });
    }

    pub fn record_first_byte(&self) {
        Self::bump(&self.first_byte);
    }

    pub fn record_closed_empty(&self) {
        Self::bump(&self.closed_empty);
    }

    pub fn record_read_reset(&self) {
        Self::bump(&self.read_reset);
    }

    pub fn record_dial_failed(&self) {
        Self::bump(&self.dial_failed);
    }

    pub fn record_write_failed(&self) {
        Self::bump(&self.write_fail);
    }

    pub fn record_race(&self, all_failed: bool) {
        Self::bump(&self.races);
        if all_failed {
            Self::bump(&self.race_all_failed);
        }
    }

    pub fn record_decoy_dial(&self) {
        Self::bump(&self.decoy_dials);
    }

    pub fn record_decoy_win(&self) {
        Self::bump(&self.decoy_wins);
    }

    pub fn record_shape_dial(&self, label: &str) {
        if let Some(slot) = shape_slot(label) {
            Self::bump(&self.dials[slot]);
        }
    }

    pub fn record_shape_win(&self, label: &str) {
        if let Some(slot) = shape_slot(label) {
            Self::bump(&self.wins[slot]);
        }
    }

    pub fn record_plan_source(&self, source: IpSource) {
        match source {
            IpSource::Remote => Self::bump(&self.from_catalog),
            IpSource::Doh | IpSource::DohCache => Self::bump(&self.from_doh),
            IpSource::User => Self::bump(&self.from_user),
            IpSource::Cache => Self::bump(&self.from_cache),
        }
    }

    /// Fetch (or create) the counters for `host`. Past [`MAX_DOMAINS`] a new
    /// host shares the overflow block so the table stays bounded; attaching it
    /// to an [`OpenConnection`] counts the connection.
    pub fn open_domain(&self, host: &str) -> Arc<DomainCounters> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let mut table = self.domain_table();
        if let Some(counters) = table.get(&host) {
            return counters.clone();
        }
        if table.len() >= MAX_DOMAINS {
            return self.overflow.clone();
        }
        let counters = Arc::new(DomainCounters::default());
        table.insert(host, counters.clone());
        counters
    }

    fn domain_table(&self) -> MutexGuard<'_, HashMap<String, Arc<DomainCounters>>> {
        self.domains
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn domain_snapshot(&self) -> Vec<DomainStat> {
        let table = self.domain_table();
        let mut stats: Vec<DomainStat> = table
            .iter()
            .map(|(host, counters)| {
                let ok = counters.ok.load(Ordering::Relaxed);
                DomainStat {
                    host: host.clone(),
                    conns: counters.conns.load(Ordering::Relaxed),
                    inflight: counters.inflight.load(Ordering::Relaxed),
                    ok,
                    fail: counters.fail.load(Ordering::Relaxed),
                    avg_ms: counters.ms_sum.load(Ordering::Relaxed) / ok.max(1),
                }
            })
            .collect();
        stats.sort_by(|a, b| b.conns.cmp(&a.conns).then_with(|| a.host.cmp(&b.host)));
        stats.truncate(SNAPSHOT_DOMAINS);
        stats
    }

    pub fn snapshot(&self) -> TunStatsSnapshot {
        let load = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        TunStatsSnapshot {
            conns: load(&self.conns),
            inflight: load(&self.inflight),
            hellos: load(&self.hellos),
            passthrough: load(&self.passthrough),
            first_byte: load(&self.first_byte),
            closed_empty: load(&self.closed_empty),
            read_reset: load(&self.read_reset),
            dial_failed: load(&self.dial_failed),
            write_fail: load(&self.write_fail),
            races: load(&self.races),
            race_all_failed: load(&self.race_all_failed),
            decoy_dials: load(&self.decoy_dials),
            decoy_wins: load(&self.decoy_wins),
            shapes: std::array::from_fn(|index| ShapeStats {
                label: SHAPE_LABELS[index],
                dials: load(&self.dials[index]),
                wins: load(&self.wins[index]),
            }),
            domains: self.domain_snapshot(),
            domain_count: self.domain_table().len() as u64,
            from_catalog: load(&self.from_catalog),
            from_doh: load(&self.from_doh),
            from_user: load(&self.from_user),
            from_cache: load(&self.from_cache),
        }
    }

    pub fn reset(&self) {
        for counter in [
            &self.conns,
            &self.inflight,
            &self.hellos,
            &self.passthrough,
            &self.first_byte,
            &self.closed_empty,
            &self.read_reset,
            &self.dial_failed,
            &self.write_fail,
            &self.races,
            &self.race_all_failed,
            &self.decoy_dials,
            &self.decoy_wins,
            &self.from_catalog,
            &self.from_doh,
            &self.from_user,
            &self.from_cache,
        ] {
            counter.store(0, Ordering::Relaxed);
        }
        for counter in self.dials.iter().chain(self.wins.iter()) {
            counter.store(0, Ordering::Relaxed);
        }
        self.domain_table().clear();
    }
}

/// One open bridge. Dropping it ends the connection, so every exit path counts.
pub struct OpenConnection<'a> {
    stats: &'a TunStats,
    domain: Option<Arc<DomainCounters>>,
}

impl OpenConnection<'_> {
    pub fn domain(&self) -> Option<&Arc<DomainCounters>> {
        self.domain.as_ref()
    }

    pub fn attach(&mut self, counters: Arc<DomainCounters>) {
        if let Some(previous) = self.domain.replace(counters.clone()) {
            previous.inflight.fetch_sub(1, Ordering::Relaxed);
        }
        TunStats::bump(&counters.conns);
        TunStats::bump(&counters.inflight);
    }
}

impl Drop for OpenConnection<'_> {
    fn drop(&mut self) {
        self.stats.inflight.fetch_sub(1, Ordering::Relaxed);
        if let Some(counters) = &self.domain {
            counters.inflight.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shape_counters_are_per_shape() {
        let stats = TunStats::default();
        stats.record_shape_dial("4r-lastdot");
        stats.record_shape_dial("4r-lastdot");
        stats.record_shape_dial("fine-sni");
        stats.record_shape_win("4r-lastdot");
        // Unknown labels are ignored instead of growing an unbounded table.
        stats.record_shape_dial("not-a-shape");

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.shapes[0].dials, 2);
        assert_eq!(snapshot.shapes[0].wins, 1);
        assert_eq!(snapshot.shapes[1].label, "fine-sni");
        assert_eq!(snapshot.shapes[1].dials, 1);
        assert_eq!(snapshot.shapes[1].wins, 0);
        assert_eq!(
            snapshot.shapes.iter().map(|shape| shape.dials).sum::<u64>(),
            3
        );
    }

    #[test]
    fn terminal_outcomes_never_exceed_accepted_connections() {
        let stats = TunStats::default();
        for _ in 0..3 {
            stats.record_connection();
        }
        stats.record_first_byte();
        stats.record_closed_empty();
        stats.record_read_reset();
        stats.record_race(true);
        stats.record_race(false);

        let snapshot = stats.snapshot();
        assert!(
            snapshot.first_byte + snapshot.closed_empty + snapshot.read_reset <= snapshot.conns,
            "each connection can end in at most one terminal outcome"
        );
        assert_eq!(snapshot.races, 2);
        assert_eq!(snapshot.race_all_failed, 1);
    }

    #[test]
    fn sources_land_in_their_own_bucket() {
        let stats = TunStats::default();
        stats.record_plan_source(IpSource::Remote);
        stats.record_plan_source(IpSource::DohCache);
        stats.record_plan_source(IpSource::User);
        stats.record_plan_source(IpSource::Cache);

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.from_catalog, 1);
        assert_eq!(snapshot.from_doh, 1);
        assert_eq!(snapshot.from_user, 1);
        assert_eq!(snapshot.from_cache, 1);
    }

    #[test]
    fn domain_counters_keep_their_own_totals() {
        let stats = TunStats::default();
        {
            let mut open = stats.open_connection();
            let github = stats.open_domain("GitHub.com.");
            open.attach(github.clone());
            github.record_ok(120);
            github.record_ok(80);
        }
        {
            let mut open = stats.open_connection();
            let pixiv = stats.open_domain("i.pximg.net");
            open.attach(pixiv.clone());
            pixiv.record_fail();
        }
        {
            let mut open = stats.open_connection();
            open.attach(stats.open_domain("github.com"));
        }

        let snapshot = stats.snapshot();
        assert_eq!(snapshot.domains.len(), 2);
        let github = &snapshot.domains[0];
        assert_eq!(github.host, "github.com");
        assert_eq!(github.conns, 2);
        assert_eq!(github.inflight, 0);
        assert_eq!(github.ok, 2);
        assert_eq!(github.fail, 0);
        assert_eq!(github.avg_ms, 100);
        let pixiv = &snapshot.domains[1];
        assert_eq!(pixiv.host, "i.pximg.net");
        assert_eq!(pixiv.conns, 1);
        assert_eq!(pixiv.inflight, 0);
        assert_eq!(pixiv.fail, 1);
        assert_eq!(pixiv.ok, 0);
    }

    #[test]
    fn looking_up_a_domain_without_attaching_counts_nothing() {
        let stats = TunStats::default();
        let _discarded = stats.open_domain("discarded.example");
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.domains.len(), 1);
        assert_eq!(snapshot.domains[0].conns, 0);
        assert_eq!(snapshot.domains[0].inflight, 0);
    }

    #[test]
    fn domain_table_stays_bounded() {
        let stats = TunStats::default();
        for _ in 0..2 {
            let mut open = stats.open_connection();
            let hot = stats.open_domain("hot.example");
            open.attach(hot.clone());
            hot.record_ok(5);
        }
        for index in 0..MAX_DOMAINS + 20 {
            let mut open = stats.open_connection();
            open.attach(stats.open_domain(&format!("host{index}.example")));
        }
        let mut open = stats.open_connection();
        open.attach(stats.open_domain("late.example"));
        open.domain().unwrap().record_ok(1);

        assert_eq!(stats.domain_table().len(), MAX_DOMAINS);
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.domains.len(), SNAPSHOT_DOMAINS);
        assert_eq!(snapshot.domain_count, MAX_DOMAINS as u64);
        assert_eq!(snapshot.domains[0].host, "hot.example");
        assert_eq!(snapshot.domains[0].conns, 2);
        assert!(snapshot
            .domains
            .iter()
            .all(|domain| domain.host != "late.example"));
    }

    #[test]
    fn resetting_clears_every_counter() {
        let stats = TunStats::default();
        stats.record_connection();
        stats.record_hello(true);
        stats.record_shape_dial("fine-sni");
        stats.record_shape_win("fine-sni");
        stats.record_decoy_dial();
        stats.record_decoy_win();
        stats.record_race(false);
        stats.record_plan_source(IpSource::Doh);
        let mut open = stats.open_connection();
        open.attach(stats.open_domain("example.com"));
        drop(open);

        stats.reset();
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.conns, 0);
        assert_eq!(snapshot.inflight, 0);
        assert_eq!(snapshot.hellos, 0);
        assert_eq!(snapshot.races, 0);
        assert_eq!(snapshot.decoy_dials, 0);
        assert_eq!(snapshot.decoy_wins, 0);
        assert_eq!(snapshot.from_doh, 0);
        assert_eq!(
            snapshot.shapes.iter().map(|shape| shape.dials).sum::<u64>(),
            0
        );
        assert!(snapshot.domains.is_empty());
        assert_eq!(snapshot.domain_count, 0);
    }

    #[test]
    fn an_open_connection_stops_counting_once_it_ends() {
        let stats = TunStats::default();
        {
            let mut open = stats.open_connection();
            open.attach(stats.open_domain("example.com"));
            let snapshot = stats.snapshot();
            assert_eq!(snapshot.conns, 1);
            assert_eq!(snapshot.inflight, 1);
            assert_eq!(snapshot.domains[0].conns, 1);
            assert_eq!(snapshot.domains[0].inflight, 1);
        }
        let snapshot = stats.snapshot();
        assert_eq!(snapshot.conns, 1);
        assert_eq!(snapshot.inflight, 0);
        assert_eq!(snapshot.domains[0].inflight, 0);
    }
}
