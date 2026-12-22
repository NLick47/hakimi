//! Wait until the peer ACKs everything written (lumine's `waitForAck`).
//! Android's libc does not export `tcp_info`, so mirror the kernel prefix.

use std::io;
use std::os::fd::RawFd;
use std::time::{Duration, Instant};

const ACK_TIMEOUT: Duration = Duration::from_secs(3);
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Kernel `struct tcp_info` prefix through `tcpi_unacked` (NDK linux/tcp.h).
#[cfg(target_os = "android")]
#[repr(C)]
struct TcpInfoPrefix {
    state: u8,
    ca_state: u8,
    retransmits: u8,
    probes: u8,
    backoff: u8,
    options: u8,
    snd_wscale: u8,
    rcv_wscale: u8,
    rto: u32,
    ato: u32,
    snd_mss: u32,
    rcv_mss: u32,
    unacked: u32,
    // The kernel writes only `len` bytes.
    rest: [u8; 256],
}

/// Awaits the peer's ACK; cancelling the future stops the wait at once.
pub async fn wait_for_ack(fd: RawFd) -> io::Result<()> {
    let deadline = Instant::now() + ACK_TIMEOUT;
    loop {
        let unacked = unacked_bytes(fd)?;
        if unacked == 0 {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "timeout waiting for peer ACK",
            ));
        }
        tokio::time::sleep(POLL_INTERVAL).await;
    }
}

#[cfg(target_os = "android")]
fn unacked_bytes(fd: RawFd) -> io::Result<u32> {
    let mut info: TcpInfoPrefix = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<TcpInfoPrefix>() as libc::socklen_t;
    // SAFETY: `info` is a valid, correctly-sized buffer; `len` is its size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            &mut info as *mut _ as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.unacked)
}

#[cfg(not(target_os = "android"))]
fn unacked_bytes(_fd: RawFd) -> io::Result<u32> {
    Ok(0)
}
