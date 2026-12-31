//! Owns the TUN forwarding thread and its dup'd fd.

use std::io;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::runtime::Handle;

use hakimi_core::decision::DecisionEngine;

use super::engine;

pub struct TunSession {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TunSession {
    pub fn start(tun_fd: RawFd, handle: Handle, engine: Arc<DecisionEngine>) -> io::Result<Self> {
        // Java owns the tagged fd; smoltcp closes what it is given, so hand it a dup.
        let duplicated = unsafe { libc::dup(tun_fd) };
        if duplicated < 0 {
            return Err(io::Error::last_os_error());
        }
        super::stats::TunStats::global().reset();
        super::decoy::clear_hop_cache();
        let stop = Arc::new(AtomicBool::new(false));
        // spawn returns the dup'd fd to nobody on failure, so close it here.
        let thread = match engine::spawn(duplicated, stop.clone(), handle, engine) {
            Ok(thread) => thread,
            Err(error) => {
                unsafe { libc::close(duplicated) };
                return Err(error);
            }
        };
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }

    pub fn running(&self) -> bool {
        self.thread
            .as_ref()
            .is_some_and(|thread| !thread.is_finished())
    }

    pub fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for TunSession {
    fn drop(&mut self) {
        self.stop();
        // One line per session: the UI polls the JSON, crash reports carry the log.
        let stats = super::stats::TunStats::global().snapshot();
        let shapes: Vec<String> = stats
            .shapes
            .iter()
            .map(|shape| format!("{}={}/{}", shape.label, shape.wins, shape.dials))
            .collect();
        tracing::info!(
            conns = stats.conns,
            hellos = stats.hellos,
            passthrough = stats.passthrough,
            first_byte = stats.first_byte,
            closed_empty = stats.closed_empty,
            read_reset = stats.read_reset,
            dial_failed = stats.dial_failed,
            write_fail = stats.write_fail,
            races = stats.races,
            race_all_failed = stats.race_all_failed,
            decoy_dials = stats.decoy_dials,
            decoy_wins = stats.decoy_wins,
            from_catalog = stats.from_catalog,
            from_doh = stats.from_doh,
            from_user = stats.from_user,
            from_cache = stats.from_cache,
            shapes = %shapes.join(","),
            "tun stats"
        );
    }
}
