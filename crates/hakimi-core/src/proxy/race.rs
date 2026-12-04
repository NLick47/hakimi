use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use futures_util::stream::{FuturesUnordered, StreamExt};
use tokio::sync::watch;

pub(crate) const WINDOW: usize = 8;
pub(crate) const STAGGER: Duration = Duration::from_millis(150);

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stagger {
    Once,
    RearmOnFailure,
}

#[derive(Clone, Copy)]
pub(crate) struct RacePolicy {
    pub window: usize,
    pub stagger: Duration,
    pub mode: Stagger,
}

impl Default for RacePolicy {
    fn default() -> Self {
        Self {
            window: WINDOW,
            stagger: STAGGER,
            mode: Stagger::RearmOnFailure,
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AttemptBudget {
    pub per_attempt: Option<Duration>,
    pub overall: Option<tokio::time::Instant>,
}

impl AttemptBudget {
    pub fn per_attempt(timeout: Duration) -> Self {
        Self {
            per_attempt: Some(timeout),
            overall: None,
        }
    }

    pub fn within(overall: tokio::time::Instant) -> Self {
        Self {
            per_attempt: None,
            overall: Some(overall),
        }
    }

    pub fn both(timeout: Duration, overall: tokio::time::Instant) -> Self {
        Self {
            per_attempt: Some(timeout),
            overall: Some(overall),
        }
    }

    pub fn for_attempt(&self) -> Option<Duration> {
        self.per_attempt.or_else(|| {
            self.overall
                .map(|at| at.saturating_duration_since(tokio::time::Instant::now()))
        })
    }
}

pub(crate) enum Pull<P> {
    Plan(P),
    Empty,
}

#[async_trait::async_trait]
pub(crate) trait Host {
    type Plan: Clone + Send + 'static;
    type Kind: Copy + Send + 'static;

    /// Dropped whenever a dial reports first; must be cancellation safe.
    async fn pull(&mut self) -> Pull<Self::Plan>;

    fn note_failure(&mut self, plan: &Self::Plan, kind: Self::Kind, detail: &str, latency_ms: u64);

    fn note_success(&mut self, plan: &Self::Plan, latency_ms: u64);
}

pub(crate) trait Admission<P, K> {
    fn admit(&mut self, plan: P) -> Option<P>;

    fn release(&mut self, window: usize, out: &mut Vec<P>) {
        let _ = (window, out);
    }

    fn note_failure(&mut self, plan: &P, kind: K) {
        let _ = (plan, kind);
    }

    fn discarded(&self) -> usize {
        0
    }
}

pub(crate) struct NoAdmission;

impl<P, K> Admission<P, K> for NoAdmission {
    fn admit(&mut self, plan: P) -> Option<P> {
        Some(plan)
    }
}

#[async_trait::async_trait]
pub(crate) trait Dialer {
    type Plan: Clone + Send + 'static;
    type Io: Send + 'static;
    type Kind: Copy + Send + 'static;

    fn eligible(&self, plan: &Self::Plan) -> bool {
        let _ = plan;
        true
    }

    async fn dial(
        &self,
        plan: Self::Plan,
        budget: AttemptBudget,
    ) -> Result<Self::Io, (Self::Kind, String)>;
}

pub(crate) struct Attempt<K> {
    pub kind: K,
    pub detail: String,
}

pub(crate) struct RaceOutcome<P, K, Io> {
    pub winner: Option<(P, Io, u64)>,
    pub attempts: Vec<Attempt<K>>,
    pub dials: usize,
    pub discarded: usize,
}

type AttemptResult<P, K, Io> = Result<(P, Io, u64), (P, K, String, u64)>;
type AttemptFuture<'a, P, K, Io> =
    Pin<Box<dyn Future<Output = AttemptResult<P, K, Io>> + Send + 'a>>;

enum Event<P, K, Io> {
    Pull(Pull<P>),
    Result(AttemptResult<P, K, Io>),
    Deadline,
}

pub(crate) async fn race<'d, H, A, D>(
    host: &mut H,
    admission: &mut A,
    dialer: &'d D,
    seed: Option<H::Plan>,
    policy: RacePolicy,
    budget: AttemptBudget,
) -> RaceOutcome<H::Plan, H::Kind, D::Io>
where
    H: Host,
    D: Dialer<Plan = H::Plan, Kind = H::Kind> + Sync,
    A: Admission<H::Plan, H::Kind>,
{
    let window = policy.window.max(1);
    let mut pending: FuturesUnordered<AttemptFuture<'d, H::Plan, H::Kind, D::Io>> =
        FuturesUnordered::new();
    let mut attempts: Vec<Attempt<H::Kind>> = Vec::new();
    let mut ready: Vec<H::Plan> = Vec::new();
    let mut dials = 0usize;
    let mut first_start: Option<Instant> = None;
    let mut idle = false;
    let (failure_tx, failure_rx) = watch::channel(false);

    if let Some(plan) = seed {
        if let Some(plan) = admission.admit(plan) {
            let delay = stagger_delay(&mut first_start, policy);
            launch(&mut pending, dialer, plan, delay, failure_rx.clone(), budget);
            dials += 1;
        }
    }

    let mut winner = None;
    loop {
        ready.clear();
        admission.release(window.saturating_sub(pending.len()), &mut ready);
        for plan in ready.drain(..) {
            launch(&mut pending, dialer, plan, None, failure_rx.clone(), budget);
            dials += 1;
        }
        if idle && pending.is_empty() {
            break;
        }

        let can_pull = !idle && pending.len() < window;
        let deadline = budget.overall;
        let event = tokio::select! {
            result = pending.next(), if !pending.is_empty() => {
                Event::Result(result.expect("guarded by pending"))
            }
            pulled = host.pull(), if can_pull => Event::Pull(pulled),
            _ = sleep_until(deadline), if deadline.is_some() => Event::Deadline,
        };

        match event {
            Event::Deadline => break,
            Event::Pull(Pull::Empty) => idle = true,
            Event::Pull(Pull::Plan(plan)) => {
                if !dialer.eligible(&plan) {
                    continue;
                }
                let Some(plan) = admission.admit(plan) else {
                    continue;
                };
                let delay = stagger_delay(&mut first_start, policy);
                launch(&mut pending, dialer, plan, delay, failure_rx.clone(), budget);
                dials += 1;
            }
            Event::Result(Ok((plan, io, latency_ms))) => {
                host.note_success(&plan, latency_ms);
                winner = Some((plan, io, latency_ms));
                break;
            }
            Event::Result(Err((plan, kind, detail, latency_ms))) => {
                host.note_failure(&plan, kind, detail.as_str(), latency_ms);
                admission.note_failure(&plan, kind);
                attempts.push(Attempt { kind, detail });
                if policy.mode == Stagger::RearmOnFailure {
                    first_start = None;
                }
                let _ = failure_tx.send(true);
                // A failure can unlock plans the host could not offer before.
                idle = false;
            }
        }
    }

    RaceOutcome {
        winner,
        attempts,
        dials,
        discarded: admission.discarded(),
    }
}

fn stagger_delay(first_start: &mut Option<Instant>, policy: RacePolicy) -> Option<Duration> {
    match *first_start {
        None => {
            *first_start = Some(Instant::now());
            None
        }
        Some(start) => {
            let at = start + policy.stagger;
            let now = Instant::now();
            (now < at).then(|| at - now)
        }
    }
}

fn launch<'d, P, K, D>(
    pending: &mut FuturesUnordered<AttemptFuture<'d, P, K, D::Io>>,
    dialer: &'d D,
    plan: P,
    delay: Option<Duration>,
    mut failure_rx: watch::Receiver<bool>,
    budget: AttemptBudget,
) where
    P: Clone + Send + 'static,
    K: Copy + Send + 'static,
    D: Dialer<Plan = P, Kind = K> + Sync,
{
    pending.push(Box::pin(async move {
        if let Some(delay) = delay {
            if !*failure_rx.borrow() {
                tokio::select! {
                    _ = tokio::time::sleep(delay) => {}
                    _ = failure_rx.changed() => {}
                }
            }
        }
        let started = Instant::now();
        let latency = || started.elapsed().as_millis() as u64;
        match dialer.dial(plan.clone(), budget).await {
            Ok(io) => Ok((plan, io, latency())),
            Err((kind, detail)) => Err((plan, kind, detail, latency())),
        }
    }));
}

async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

pub(crate) struct CursorHost<'a> {
    cursor: &'a mut crate::decision::RouteCursor,
}

impl<'a> CursorHost<'a> {
    pub fn new(cursor: &'a mut crate::decision::RouteCursor) -> Self {
        Self { cursor }
    }

    pub fn into_inner(self) -> &'a mut crate::decision::RouteCursor {
        self.cursor
    }
}

#[async_trait::async_trait]
impl Host for CursorHost<'_> {
    type Plan = std::sync::Arc<crate::decision::ConnectPlan>;
    type Kind = crate::strategy::FailureReason;

    async fn pull(&mut self) -> Pull<Self::Plan> {
        match self.cursor.next_plan().await {
            Some(plan) => Pull::Plan(std::sync::Arc::new(plan)),
            None => Pull::Empty,
        }
    }

    fn note_failure(
        &mut self,
        plan: &Self::Plan,
        kind: Self::Kind,
        detail: &str,
        latency_ms: u64,
    ) {
        self.cursor.forget_plan(plan);
        self.cursor
            .note_failure(plan, kind, detail.to_string(), Some(latency_ms));
    }

    fn note_success(&mut self, plan: &Self::Plan, latency_ms: u64) {
        let _ = self.cursor.note_success(std::sync::Arc::clone(plan), latency_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    enum Step {
        Ok(&'static str),
        Fail(&'static str, &'static str),
        Hang,
    }

    #[derive(Default)]
    struct Scripted {
        script: Mutex<VecDeque<Step>>,
        dialled: Mutex<Vec<&'static str>>,
        started: Mutex<Vec<Instant>>,
    }

    #[async_trait::async_trait]
    impl Dialer for Scripted {
        type Plan = &'static str;
        type Io = &'static str;
        type Kind = &'static str;

        fn eligible(&self, plan: &Self::Plan) -> bool {
            *plan != "skip"
        }

        async fn dial(
            &self,
            plan: Self::Plan,
            _budget: AttemptBudget,
        ) -> Result<Self::Io, (Self::Kind, String)> {
            self.dialled.lock().unwrap().push(plan);
            self.started.lock().unwrap().push(Instant::now());
            let step = self.script.lock().unwrap().pop_front().unwrap();
            match step {
                Step::Ok(io) => Ok(io),
                Step::Fail(kind, detail) => Err((kind, detail.to_string())),
                Step::Hang => std::future::pending().await,
            }
        }
    }

    #[derive(Default)]
    struct ListHost {
        plans: VecDeque<&'static str>,
        failures: Vec<String>,
    }

    #[async_trait::async_trait]
    impl Host for ListHost {
        type Plan = &'static str;
        type Kind = &'static str;

        async fn pull(&mut self) -> Pull<Self::Plan> {
            match self.plans.pop_front() {
                Some(plan) => Pull::Plan(plan),
                None => Pull::Empty,
            }
        }

        fn note_failure(
            &mut self,
            plan: &Self::Plan,
            kind: Self::Kind,
            detail: &str,
            _latency_ms: u64,
        ) {
            self.failures.push(format!("{plan}:{kind}:{detail}"));
        }

        fn note_success(&mut self, _plan: &Self::Plan, _latency_ms: u64) {}
    }

    #[derive(Default)]
    struct EscalatingHost {
        pulled: usize,
        failed: bool,
    }

    #[async_trait::async_trait]
    impl Host for EscalatingHost {
        type Plan = &'static str;
        type Kind = &'static str;

        async fn pull(&mut self) -> Pull<Self::Plan> {
            self.pulled += 1;
            match (self.pulled, self.failed) {
                (1, _) => Pull::Plan("a"),
                (_, true) => Pull::Plan("b"),
                _ => Pull::Empty,
            }
        }

        fn note_failure(&mut self, _p: &Self::Plan, _k: Self::Kind, _d: &str, _l: u64) {
            self.failed = true;
        }

        fn note_success(&mut self, _p: &Self::Plan, _l: u64) {}
    }

    fn script(dialer: &Scripted, step: Step) {
        dialer.script.lock().unwrap().push_back(step);
    }

    #[tokio::test]
    async fn candidates_start_in_one_staggered_wave() {
        let dialer = Scripted::default();
        script(&dialer, Step::Hang);
        script(&dialer, Step::Hang);
        script(&dialer, Step::Ok("ok"));
        let mut host = ListHost {
            plans: ["a", "b", "c"].into_iter().collect(),
            ..Default::default()
        };

        let outcome = race(
            &mut host,
            &mut NoAdmission,
            &dialer,
            None,
            RacePolicy {
                stagger: Duration::from_millis(120),
                ..Default::default()
            },
            AttemptBudget::per_attempt(Duration::from_secs(5)),
        )
        .await;

        assert_eq!(outcome.winner.map(|(plan, io, _)| (plan, io)), Some(("c", "ok")));
        let started = dialer.started.lock().unwrap();
        assert_eq!(dialer.dialled.lock().unwrap().len(), 3);
        assert!(started[1] - started[0] >= Duration::from_millis(80));
        assert!(started[2] - started[0] < Duration::from_millis(200));
    }

    #[tokio::test]
    async fn a_failure_unlocks_plans_the_host_held_back() {
        let dialer = Scripted::default();
        script(&dialer, Step::Fail("timeout", "dead"));
        script(&dialer, Step::Ok("ok"));
        let mut host = EscalatingHost::default();

        let outcome = race(
            &mut host,
            &mut NoAdmission,
            &dialer,
            None,
            RacePolicy::default(),
            AttemptBudget::per_attempt(Duration::from_secs(5)),
        )
        .await;

        assert_eq!(outcome.winner.map(|(plan, _, _)| plan), Some("b"));
        assert_eq!(*dialer.dialled.lock().unwrap(), vec!["a", "b"]);
    }

    #[tokio::test]
    async fn ineligible_plans_are_never_dialled() {
        let dialer = Scripted::default();
        script(&dialer, Step::Ok("ok"));
        let mut host = ListHost {
            plans: ["skip", "ok"].into_iter().collect(),
            ..Default::default()
        };

        let outcome = race(
            &mut host,
            &mut NoAdmission,
            &dialer,
            None,
            RacePolicy::default(),
            AttemptBudget::per_attempt(Duration::from_secs(5)),
        )
        .await;

        assert_eq!(outcome.winner.map(|(plan, _, _)| plan), Some("ok"));
        assert_eq!(*dialer.dialled.lock().unwrap(), vec!["ok"]);
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AddressFailure {
    Timeout,
    Refused,
}

pub(crate) struct AddressHost {
    addresses: std::vec::IntoIter<std::net::SocketAddr>,
}

impl AddressHost {
    pub(crate) fn new(addresses: Vec<std::net::SocketAddr>) -> Self {
        Self {
            addresses: addresses.into_iter(),
        }
    }
}

#[async_trait::async_trait]
impl Host for AddressHost {
    type Plan = std::net::SocketAddr;
    type Kind = AddressFailure;

    async fn pull(&mut self) -> Pull<Self::Plan> {
        match self.addresses.next() {
            Some(address) => Pull::Plan(address),
            None => Pull::Empty,
        }
    }

    fn note_failure(&mut self, _plan: &Self::Plan, _kind: Self::Kind, _detail: &str, _latency_ms: u64) {}

    fn note_success(&mut self, _plan: &Self::Plan, _latency_ms: u64) {}
}
