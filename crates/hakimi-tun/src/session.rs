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
    }
}
