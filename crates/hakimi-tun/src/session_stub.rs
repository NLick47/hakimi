//! Desktop stub so `cargo check --workspace` succeeds; TUN is Android-only.

use std::io;
use std::os::fd::RawFd;
use std::sync::Arc;

use hakimi_core::decision::DecisionEngine;
use tokio::runtime::Handle;

pub struct TunSession;

impl TunSession {
    pub fn start(_tun_fd: RawFd, _handle: Handle, _engine: Arc<DecisionEngine>) -> io::Result<Self> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TUN forwarding is only available on Android",
        ))
    }

    pub fn running(&self) -> bool {
        false
    }

    pub fn stop(&mut self) {}
}
