use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use futures_util::stream::FuturesUnordered;
use tokio::sync::watch::{self, Receiver, Sender};

pub(crate) const WINDOW: usize = 8;
pub(crate) const STAGGER: Duration = Duration::from_millis(150);

pub(crate) type FailureRx = Receiver<bool>;
pub(crate) type RaceFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
pub(crate) type RaceSet<T> = FuturesUnordered<RaceFuture<T>>;

#[derive(Clone)]
pub(crate) struct FailureGate {
    tx: Sender<bool>,
}

impl FailureGate {
    pub(crate) fn new() -> (Self, FailureRx) {
        let (tx, rx) = watch::channel(false);
        (Self { tx }, rx)
    }

    pub(crate) fn release(&self) {
        let _ = self.tx.send(true);
    }

    pub(crate) async fn wait_until(rx: FailureRx, at: tokio::time::Instant) {
        let mut rx = rx;
        if *rx.borrow() {
            return;
        }
        let _ = tokio::select! {
            _ = tokio::time::sleep_until(at) => (),
            _ = rx.changed() => (),
        };
    }
}

#[derive(Default)]
pub(crate) struct Stagger {
    first_start: Option<tokio::time::Instant>,
}

impl Stagger {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn next_deadline(&mut self) -> Option<tokio::time::Instant> {
        match self.first_start {
            None => {
                self.first_start = Some(tokio::time::Instant::now());
                None
            }
            Some(start) => Some(start + STAGGER),
        }
    }

    pub(crate) fn reset(&mut self) {
        self.first_start = None;
    }

}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn failure_releases_waiter() {
        let (gate, rx) = FailureGate::new();
        let task = tokio::spawn(async move {
            FailureGate::wait_until(rx, tokio::time::Instant::now() + Duration::from_secs(10))
                .await;
        });
        tokio::task::yield_now().await;
        gate.release();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn released_gate_never_waits() {
        let (gate, rx) = FailureGate::new();
        gate.release();
        FailureGate::wait_until(rx, tokio::time::Instant::now() + Duration::from_secs(10)).await;
    }

    #[test]
    fn stagger_uses_one_deadline_and_resets() {
        let mut stagger = Stagger::new();
        assert_eq!(stagger.next_deadline(), None);
        let deadline = stagger.next_deadline().unwrap();
        assert_eq!(stagger.next_deadline(), Some(deadline));
        stagger.reset();
        assert_eq!(stagger.next_deadline(), None);
    }
}
