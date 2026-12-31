//! One dedicated thread drives smoltcp (!Send); each accepted connection is
//! bridged to a tokio task that fragments and ACK-gates the first ClientHello.

use std::collections::VecDeque;
#[cfg(target_os = "android")]
use std::collections::{HashMap, HashSet};
#[cfg(target_os = "android")]
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
#[cfg(target_os = "android")]
use std::os::fd::RawFd;
#[cfg(target_os = "android")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use hakimi_core::decision::DecisionEngine;
use hakimi_core::strategy::FailureReason;
#[cfg(target_os = "android")]
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
#[cfg(target_os = "android")]
use smoltcp::phy::{wait, Medium, TunTapInterface};
use smoltcp::socket::tcp;
#[cfg(target_os = "android")]
use smoltcp::socket::tcp::SocketBuffer;
#[cfg(target_os = "android")]
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::IpAddress;
#[cfg(target_os = "android")]
use smoltcp::wire::{HardwareAddress, IpCidr};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(target_os = "android")]
use tokio::runtime::Handle;
use tokio::sync::mpsc;

use super::gate::{ClientHelloGate, GateResult};
use super::planner;
use super::stats::TunStats;
use super::wait_ack;

#[cfg(target_os = "android")]
const LISTEN_PORT: u16 = 443;
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(2500);
#[cfg(target_os = "android")]
const LISTEN_SOCKETS: usize = 8;
const BUFFER: usize = 16 * 1024;
/// Ceiling for upstream bytes waiting on smoltcp; past it the bridge blocks.
const MAX_PENDING_OUT: usize = 64 * 1024;
/// Queue depth in each direction, one BUFFER per slot.
const QUEUE: usize = 4;
/// Number of TLS records a ClientHello is split into (lumine default).
const FRAGMENT_RECORDS: usize = 4;
const DISORDER_AFTER_RESET: bool = true;
const RACE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
const REPLY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
const DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);
/// Each shape runs on every raced candidate, so wins compare shapes on the same addresses.
const RACE_CANDIDATES: usize = 2;

enum FromBridge {
    Data(Vec<u8>),
    Eof,
    Failed(String),
    /// Sent last by the bridge; only then may the poll side drop the Receiver.
    Done,
}

struct Connection {
    /// Taken when the app side closes; dropping it ends the bridge's read loop.
    to_upstream: Option<mpsc::Sender<Vec<u8>>>,
    from_upstream: mpsc::Receiver<FromBridge>,
    /// Upstream bytes smoltcp's tx buffer has not accepted yet.
    pending_out: VecDeque<u8>,
    /// Upstream is done; close the smoltcp write half once pending_out drains.
    closing: bool,
    close_issued: bool,
    done: bool,
}

fn pump_connection(socket: &mut tcp::Socket<'_>, connection: &mut Connection) {
    // Reserve before reading: with no room the app's rx buffer must stay full so
    // its window closes, instead of the bytes piling up in our own queue.
    if socket.may_recv() {
        if let Some(tx) = connection.to_upstream.as_ref() {
            if let Ok(permit) = tx.try_reserve() {
                let mut buf = [0u8; BUFFER];
                if let Ok(n) = socket.recv_slice(&mut buf) {
                    if n > 0 {
                        permit.send(buf[..n].to_vec());
                    }
                }
            }
        }
    }
    // A FIN from the app is CLOSE-WAIT; release the bridge so it can shutdown().
    if matches!(socket.state(), tcp::State::Closed | tcp::State::CloseWait) && !socket.can_recv() {
        connection.to_upstream.take();
    }

    // Stop reading once at the ceiling: the bounded channel then blocks the bridge.
    while connection.pending_out.len() < MAX_PENDING_OUT {
        match connection.from_upstream.try_recv() {
            Ok(FromBridge::Data(data)) => connection.pending_out.extend(data),
            Ok(FromBridge::Eof) => connection.closing = true,
            Ok(FromBridge::Failed(reason)) => {
                tracing::warn!(%reason, "tun upstream bridge failed");
                connection.closing = true;
            }
            Ok(FromBridge::Done) => {
                connection.done = true;
                break;
            }
            Err(mpsc::error::TryRecvError::Empty) => break,
            Err(mpsc::error::TryRecvError::Disconnected) => {
                // A panicked bridge never reaches the Done send.
                connection.done = true;
                break;
            }
        }
    }
    while !connection.pending_out.is_empty() && socket.can_send() {
        let n = {
            let front = connection.pending_out.make_contiguous();
            match socket.send_slice(front) {
                Ok(n) => n,
                Err(_) => break,
            }
        };
        if n == 0 {
            break;
        }
        connection.pending_out.drain(..n);
    }
    if socket.state() == tcp::State::Closed {
        connection.pending_out.clear();
    }
    if (connection.closing || connection.done)
        && !connection.close_issued
        && connection.pending_out.is_empty()
        && socket.is_open()
    {
        // Bound a peer that never ACKs the FIN.
        socket.set_timeout(Some(smoltcp::time::Duration::from_secs(10)));
        socket.close();
        connection.close_issued = true;
        connection.closing = false;
    }
}

// Remove only after our FIN is ACKed (or fully closed); removing earlier drops it.
fn should_remove(connection: &Connection, socket: &tcp::Socket<'_>) -> bool {
    connection.done
        && connection.pending_out.is_empty()
        && matches!(
            socket.state(),
            tcp::State::Closed | tcp::State::TimeWait | tcp::State::FinWait2
        )
}

#[cfg(target_os = "android")]
fn add_listen(sockets: &mut SocketSet<'_>) -> SocketHandle {
    let rx = SocketBuffer::new(vec![0u8; BUFFER]);
    let tx = SocketBuffer::new(vec![0u8; BUFFER]);
    let mut socket = tcp::Socket::new(rx, tx);
    socket.listen(LISTEN_PORT).unwrap();
    sockets.add(socket)
}

/// The device is built inside the thread because smoltcp is `!Send`.
#[cfg(target_os = "android")]
pub fn spawn(
    tun_fd: RawFd,
    stop: Arc<AtomicBool>,
    handle: Handle,
    engine: Arc<DecisionEngine>,
) -> io::Result<std::thread::JoinHandle<()>> {
    if tun_fd < 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "negative TUN fd",
        ));
    }
    Ok(std::thread::spawn(move || {
        run(tun_fd, stop, handle, engine)
    }))
}

#[cfg(target_os = "android")]
fn run(tun_fd: RawFd, stop: Arc<AtomicBool>, handle: Handle, engine: Arc<DecisionEngine>) {
    let mut device = match TunTapInterface::from_fd(tun_fd, Medium::Ip, 1500) {
        Ok(device) => device,
        Err(error) => {
            tracing::error!(%error, "opening TUN device failed");
            return;
        }
    };
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = seed;
    let mut iface = Interface::new(config, &mut device, SmolInstant::now());
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::v4(172, 19, 0, 1), 30))
            .unwrap();
    });
    iface.set_any_ip(true);

    let mut sockets: SocketSet<'static> = SocketSet::new(Vec::new());
    let mut listening: HashSet<SocketHandle> = HashSet::new();
    for _ in 0..LISTEN_SOCKETS {
        listening.insert(add_listen(&mut sockets));
    }
    let mut connections: HashMap<SocketHandle, Connection> = HashMap::new();

    while !stop.load(Ordering::Relaxed) {
        iface.poll(SmolInstant::now(), &mut device, &mut sockets);

        let accepted: Vec<SocketHandle> = listening
            .iter()
            .copied()
            .filter(|h| !sockets.get::<tcp::Socket>(*h).is_listening())
            .collect();
        for old in accepted {
            listening.remove(&old);
            let target = sockets
                .get::<tcp::Socket>(old)
                .local_endpoint()
                .map(|endpoint| endpoint.addr);
            let Some(target) = target else {
                sockets.remove(old);
                listening.insert(add_listen(&mut sockets));
                continue;
            };
            let (to_upstream, from_poll) = mpsc::channel(QUEUE);
            let (to_poll, from_upstream) = mpsc::channel(QUEUE);
            let done_tx = to_poll.clone();
            let engine_for_bridge = engine.clone();
            handle.spawn(async move {
                bridge(target, LISTEN_PORT, from_poll, to_poll, engine_for_bridge).await;
                let _ = done_tx.send(FromBridge::Done).await;
            });
            connections.insert(
                old,
                Connection {
                    to_upstream: Some(to_upstream),
                    from_upstream,
                    pending_out: VecDeque::new(),
                    closing: false,
                    close_issued: false,
                    done: false,
                },
            );
            listening.insert(add_listen(&mut sockets));
            tracing::debug!(%target, "tun accepted a connection");
        }

        let mut done = Vec::new();
        for (h, connection) in connections.iter_mut() {
            let socket = sockets.get_mut::<tcp::Socket>(*h);
            pump_connection(socket, connection);
            if should_remove(connection, socket) {
                done.push(*h);
            }
        }
        for h in done {
            connections.remove(&h);
            sockets.remove(h);
        }

        let delay = iface
            .poll_delay(SmolInstant::now(), &sockets)
            .unwrap_or(smoltcp::time::Duration::from_millis(10));
        // Cap the wait so stop is observed within 100ms.
        let delay = delay.min(smoltcp::time::Duration::from_millis(100));
        if wait(device.as_raw_fd(), Some(delay)).is_err() {
            break;
        }
    }
}

/// Move to the next candidate after a failed dial or a failed ClientHello.
/// A transport failure (RST / ACK timeout) does NOT retire the address: the
/// cursor still advances to the next candidate, but the score is untouched.
async fn retry_target(
    state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
) -> bool {
    let Some(t) = state.as_mut() else {
        return false;
    };
    let Some(plan) = t.cursor.next_plan().await else {
        return false;
    };
    let next = SocketAddr::new(plan.ip, plan.port);
    tracing::info!(%next, "tun route fallback");
    t.plan = Arc::new(plan);
    t.connect_to = next;
    *connect_candidates = vec![next];
    true
}

async fn connect_first(
    candidates: &[SocketAddr],
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), (String, FailureReason)> {
    let mut last = ("connect failed".to_string(), FailureReason::TcpTimeout);
    for &addr in candidates {
        let started = std::time::Instant::now();
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => {
                return Ok((stream, addr, started.elapsed().as_millis() as u64));
            }
            Ok(Err(error)) => {
                tracing::warn!(%addr, %error, "tun upstream connect failed");
                last = (error.to_string(), planner::connect_reason(&error));
            }
            Err(_) => {
                tracing::warn!(%addr, "tun upstream connect timed out");
                last = ("connect timeout".into(), FailureReason::TcpTimeout);
            }
        }
    }
    Err(last)
}

/// Byte offset inside the ClientHello where the disorder split lands: in the
/// middle of the hostname, so the stream after the dropped head starts mid-name.
fn disorder_split(whole: &[u8]) -> Option<usize> {
    if whole.len() < 5 {
        return None;
    }
    let end = 5usize.checked_add(u16::from_be_bytes([whole[3], whole[4]]) as usize)?;
    if whole.len() < end {
        return None;
    }
    let hello = super::client_hello::parse_client_hello(&whole[..end]).ok()?;
    let split = hello.sni_range.start + hello.sni_range.len() / 2;
    (split > hello.sni_range.start && split < hello.sni_range.end).then_some(split)
}

pub(super) fn set_ttl(fd: std::os::fd::RawFd, ipv6: bool, ttl: i32) -> std::io::Result<()> {
    let (level, name) = if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    };
    let value = ttl as libc::c_int;
    // SAFETY: `value` lives for the call and the fd is owned by the caller.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Send the head of the ClientHello with TTL 1 so it dies before the DPI, then
/// the rest normally; the peer SACKs the hole and the kernel retransmits the
/// head, so the server still reassembles a valid handshake.
async fn dial_disorder(
    addr: SocketAddr,
    whole: &[u8],
    split: usize,
) -> Option<(tokio::net::TcpStream, u64)> {
    let started = std::time::Instant::now();
    let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let _ = stream.set_nodelay(true);
    let fd = stream.as_raw_fd();
    let ipv6 = addr.is_ipv6();
    if set_ttl(fd, ipv6, 1).is_err() {
        tracing::warn!(%addr, "tun disorder: setting ttl=1 failed");
        return None;
    }
    if let Err(error) = stream.write_all(&whole[..split]).await {
        tracing::warn!(%addr, %error, "tun disorder hello head write failed");
        return None;
    }
    if set_ttl(fd, ipv6, 64).is_err() {
        tracing::warn!(%addr, "tun disorder: restoring ttl failed");
        return None;
    }
    if let Err(error) = stream.write_all(&whole[split..]).await {
        tracing::warn!(%addr, %error, "tun disorder hello tail write failed");
        return None;
    }
    Some((stream, started.elapsed().as_millis() as u64))
}

struct ForwardError {
    reason: String,
    connected: Option<SocketAddr>,
}

#[derive(Default)]
struct RetryState {
    addr: Option<SocketAddr>,
    disorder: bool,
}

impl RetryState {
    fn enter(&mut self, addr: SocketAddr) {
        if self.addr != Some(addr) {
            self.addr = Some(addr);
            self.disorder = false;
        }
    }
}

async fn retry_same_address(
    addr: SocketAddr,
    whole: &[u8],
    retry: &mut RetryState,
) -> Option<(tokio::net::TcpStream, u64)> {
    retry.enter(addr);
    if DISORDER_AFTER_RESET && !retry.disorder {
        retry.disorder = true;
        if let Some(split) = disorder_split(whole) {
            if let Some((stream, ms)) = dial_disorder(addr, whole, split).await {
                tracing::info!(%addr, bytes = whole.len(), split, "tun same address retried disordered");
                return Some((stream, ms));
            }
        }
    }
    None
}

const ONLY_SHAPE: Option<&str> = None;

#[derive(Clone)]
struct HelloShape {
    label: &'static str,
    records: Vec<Vec<u8>>,
    ack: bool,
    mss: Option<i32>,
    gap_ms: u64,
}

/// Linux rejects TCP_MAXSEG values below 88 with EINVAL.
const SPLIT1_MSS: i32 = 88;
const SPLIT1_GAP_MS: u64 = 10;
/// TLS record payload size for the fine-sni shape. A smaller chunk spreads
/// the name over more records; the server reassembles them regardless.
const FINE_SNI_CHUNK: usize = 3;

fn wrap_records(parts: &[&[u8]], minor: u8) -> Vec<Vec<u8>> {
    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        if part.is_empty() {
            continue;
        }
        let mut record = Vec::with_capacity(5 + part.len());
        record.extend_from_slice(&[0x16, 0x03, minor]);
        record.extend_from_slice(&(part.len() as u16).to_be_bytes());
        record.extend_from_slice(part);
        out.push(record);
    }
    out
}

fn split_even<'a>(data: &'a [u8], count: usize, out: &mut Vec<&'a [u8]>) {
    if data.is_empty() || count == 0 {
        return;
    }
    let count = count.min(data.len());
    let base = data.len() / count;
    for index in 0..count {
        let start = index * base;
        let end = if index + 1 == count {
            data.len()
        } else {
            start + base
        };
        out.push(&data[start..end]);
    }
}

fn hello_shapes(whole: &[u8]) -> Vec<HelloShape> {
    let mut shapes = Vec::new();
    if whole.len() < 5 {
        return shapes;
    }
    let end = match 5usize.checked_add(u16::from_be_bytes([whole[3], whole[4]]) as usize) {
        Some(end) if end <= whole.len() => end,
        _ => return shapes,
    };
    let record = &whole[..end];
    let hello = match super::client_hello::parse_client_hello(record) {
        Ok(hello) => hello,
        Err(_) => return shapes,
    };
    if hello.sni_range.start < 5 || hello.sni_range.end > record.len() {
        return shapes;
    }
    let payload = &record[5..];
    let name = &record[hello.sni_range.clone()];
    let last_dot = name
        .iter()
        .rposition(|byte| *byte == b'.')
        .unwrap_or(name.len() / 2);
    let cut_last = hello.sni_range.start - 5 + last_dot;

    // A small pause between TLS records keeps the SNI from landing in one DPI
    // reassembly window: the filter would have to hold state across the gap,
    // which the GFW's high-speed path does not do reliably.
    let record_gap_ms = 10;
    let mut parts = Vec::new();
    split_even(&payload[..cut_last], 2, &mut parts);
    split_even(&payload[cut_last..], 2, &mut parts);
    shapes.push(HelloShape {
        label: "4r-lastdot",
        records: wrap_records(&parts, 0x04),
        ack: true,
        mss: None,
        gap_ms: record_gap_ms,
    });

    let sni_start = hello.sni_range.start - 5;
    let sni_end = hello.sni_range.end - 5;
    let mut parts: Vec<&[u8]> = vec![&payload[..sni_start]];
    for chunk in payload[sni_start..sni_end].chunks(FINE_SNI_CHUNK) {
        parts.push(chunk);
    }
    parts.push(&payload[sni_end..]);
    shapes.push(HelloShape {
        label: "fine-sni",
        records: wrap_records(&parts, 0x04),
        ack: false,
        mss: None,
        gap_ms: record_gap_ms,
    });

    let mut parts: Vec<&[u8]> = vec![&payload[..1]];
    let rest = &payload[1..];
    let header = super::client_hello::TLS_RECORD_HEADER_LEN;
    let pieces = (rest.len() / (SPLIT1_MSS as usize - header + 1)).clamp(1, 7);
    let chunk = rest.len().div_ceil(pieces).max(1);
    for piece in rest.chunks(chunk) {
        parts.push(piece);
    }
    shapes.push(HelloShape {
        label: "split1-misalign",
        records: wrap_records(&parts, 0x04),
        ack: false,
        mss: Some(SPLIT1_MSS),
        gap_ms: SPLIT1_GAP_MS,
    });
    if let Some(only) = ONLY_SHAPE {
        shapes.retain(|shape| shape.label == only);
    }
    shapes
}

async fn connect_with_mss(addr: SocketAddr, mss: i32) -> Option<tokio::net::TcpStream> {
    let socket = if addr.is_ipv6() {
        tokio::net::TcpSocket::new_v6().ok()?
    } else {
        tokio::net::TcpSocket::new_v4().ok()?
    };
    let value = mss as libc::c_int;
    // SAFETY: `value` lives for the call and the socket fd is owned here.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_MAXSEG,
            &value as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        tracing::debug!(%addr, %mss, "tun race setting mss failed");
    }
    tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(addr))
        .await
        .ok()?
        .ok()
}

async fn dial_shape(
    addr: SocketAddr,
    records: Vec<Vec<u8>>,
    trailing: &[u8],
    ack: bool,
    mss: Option<i32>,
    gap_ms: u64,
) -> Option<(tokio::net::TcpStream, u64)> {
    let started = std::time::Instant::now();
    let mut stream = match mss {
        Some(mss) => connect_with_mss(addr, mss).await?,
        None => tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr))
            .await
            .ok()?
            .ok()?,
    };
    let _ = stream.set_nodelay(true);
    let fd = stream.as_raw_fd();
    let last = records.len().saturating_sub(1);
    for (index, chunk) in records.iter().enumerate() {
        if let Err(error) = stream.write_all(chunk).await {
            tracing::debug!(%addr, index, %error, "tun race shape write failed");
            return None;
        }
        if gap_ms > 0 && index < last {
            tokio::time::sleep(std::time::Duration::from_millis(gap_ms)).await;
        }
        if ack && index < last && wait_ack::wait_for_ack(fd).await.is_err() {
            tracing::debug!(%addr, index, "tun race shape ack failed");
            return None;
        }
    }
    if !trailing.is_empty() {
        if let Err(error) = stream.write_all(trailing).await {
            tracing::debug!(%addr, %error, "tun race shape trailing write failed");
            return None;
        }
    }
    let mut probe = [0u8; 1];
    match tokio::time::timeout(REPLY_TIMEOUT, stream.peek(&mut probe)).await {
        Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
            tracing::debug!(%addr, "tun race shape got no upstream reply");
            return None;
        }
        Ok(Ok(_)) => {}
    }
    Some((stream, started.elapsed().as_millis() as u64))
}

enum RaceOutcome {
    Winner((tokio::net::TcpStream, SocketAddr, u64)),
    AllFailed,
    NotRaced,
}

async fn forward_race(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    whole: &[u8],
) -> RaceOutcome {
    let shapes = hello_shapes(whole);
    if shapes.is_empty() {
        return RaceOutcome::NotRaced;
    }
    let Some(t) = target_state.as_mut() else {
        return RaceOutcome::NotRaced;
    };
    let mut plans = vec![t.plan.clone()];
    while plans.len() < RACE_CANDIDATES {
        match t.cursor.next_plan().await {
            Some(plan) => plans.push(Arc::new(plan)),
            None => break,
        }
    }
    let record_end = 5usize.saturating_add(u16::from_be_bytes([whole[3], whole[4]]) as usize);
    let trailing = whole.get(record_end..).unwrap_or(&[]).to_vec();

    let mut set = tokio::task::JoinSet::new();
    for plan in &plans {
        let addr = SocketAddr::new(plan.ip, plan.port);
        for shape in &shapes {
            let label = shape.label;
            let records = shape.records.clone();
            let ack = shape.ack;
            let mss = shape.mss;
            let gap_ms = shape.gap_ms;
            let trailing = trailing.clone();
            let plan = Arc::clone(plan);
            TunStats::global().record_shape_dial(label);
            set.spawn(async move {
                dial_shape(addr, records, &trailing, ack, mss, gap_ms)
                    .await
                    .map(|(stream, ms)| (stream, plan, addr, ms, label))
            });
        }
    }
    let winner = tokio::time::timeout(RACE_DEADLINE, async {
        while let Some(joined) = set.join_next().await {
            if let Ok(Some(result)) = joined {
                return Some(result);
            }
        }
        None
    })
    .await
    .ok()
    .flatten();
    drop(set);

    TunStats::global().record_race(winner.is_none());
    let Some((stream, plan, addr, ms, label)) = winner else {
        tracing::warn!("tun race: all shapes failed");
        if let Some(t) = target_state.as_mut() {
            for plan in &plans {
                t.cursor
                    .note_name_failure(plan, "all racing shapes failed".into());
            }
        }
        return RaceOutcome::AllFailed;
    };
    TunStats::global().record_shape_win(label);
    tracing::info!(%addr, shape = label, "tun race winner");
    let Some(t) = target_state.as_mut() else {
        return RaceOutcome::AllFailed;
    };
    t.plan = plan;
    t.connect_to = addr;
    *connect_candidates = vec![addr];
    RaceOutcome::Winner((stream, addr, ms))
}

/// Dial the current plan once and send the fragmented ClientHello, recovering a
/// reset with the disordered form. A failure is returned to the caller, which
/// escalates; a healthy route never opens more than one upstream socket.
async fn forward_one(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &[SocketAddr],
    first_outgoing: &[Vec<u8>],
    whole: Option<&[u8]>,
    retry: &mut RetryState,
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    let total_first: usize = first_outgoing.iter().map(Vec::len).sum();
    let chunks: Vec<&Vec<u8>> = first_outgoing.iter().filter(|c| !c.is_empty()).collect();

    let (mut stream, addr, elapsed) = match connect_first(connect_candidates).await {
        Ok(ok) => ok,
        Err((message, reason)) => {
            TunStats::global().record_dial_failed();
            if let Some(t) = target_state.as_mut() {
                planner::note_failure(&mut t.cursor, &t.plan, reason);
            }
            return Err(ForwardError {
                reason: message,
                connected: None,
            });
        }
    };
    let _ = stream.set_nodelay(true);

    let fd = stream.as_raw_fd();
    let mut handshake_error: Option<String> = None;
    let mut rejected = false;
    for (index, chunk) in chunks.iter().enumerate() {
        if let Err(error) = stream.write_all(chunk).await {
            TunStats::global().record_write_failed();
            tracing::warn!(%addr, bytes = total_first, index, len = chunk.len(), %error, "tun first ClientHello write failed");
            rejected = is_rejection(&error);
            handshake_error = Some("first ClientHello write failed".into());
            break;
        }
        if index + 1 < chunks.len() {
            // lumine's wait_for_ack: next record only after this one is ACKed.
            if let Err(error) = wait_ack::wait_for_ack(fd).await {
                tracing::warn!(%addr, index, len = chunk.len(), %error, "tun wait_for_ack failed");
                handshake_error = Some("wait_for_ack failed".into());
                break;
            }
        }
    }
    if let Some(reason) = handshake_error {
        if rejected {
            if let Some(bytes) = whole {
                if let Some((stream, ms)) = retry_same_address(addr, bytes, retry).await {
                    tracing::info!(%addr, bytes = bytes.len(), "tun ClientHello recovered after a reset");
                    return Ok((stream, addr, elapsed + ms));
                }
            }
        }
        if let Some(t) = target_state.as_mut() {
            t.cursor.note_name_failure(&t.plan, reason.clone());
        }
        return Err(ForwardError {
            reason,
            connected: Some(addr),
        });
    }

    tracing::info!(%addr, bytes = total_first, pieces = chunks.len(), "tun ClientHello forwarded");
    Ok((stream, addr, elapsed))
}

/// Dial one upstream socket first; only its failure may start a race.
async fn first_stream_with(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    first_outgoing: &[Vec<u8>],
    whole: Option<&[u8]>,
    retry: &mut RetryState,
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    match forward_one(
        target_state,
        connect_candidates,
        first_outgoing,
        whole,
        retry,
    )
    .await
    {
        Ok(ok) => Ok(ok),
        Err(error) => {
            escalate(
                target_state,
                connect_candidates,
                first_outgoing,
                whole,
                retry,
                error.connected,
                error.reason,
            )
            .await
        }
    }
}

#[cfg(test)]
async fn first_stream(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    first_outgoing: &[Vec<u8>],
    whole: Option<&[u8]>,
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), String> {
    let mut retry = RetryState::default();
    first_stream_with(
        target_state,
        connect_candidates,
        first_outgoing,
        whole,
        &mut retry,
    )
    .await
    .map_err(|error| error.reason)
}

/// The current plan already failed (dial, reset, or silence). Advance the cursor
/// and race every shape on the next candidates until one succeeds or the cursor is spent.
async fn escalate(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    first_outgoing: &[Vec<u8>],
    whole: Option<&[u8]>,
    retry: &mut RetryState,
    mut connected: Option<SocketAddr>,
    mut fallback: String,
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    loop {
        if target_state.is_some() {
            if !retry_target(target_state, connect_candidates).await {
                return Err(ForwardError {
                    reason: fallback,
                    connected,
                });
            }
            match forward_race(target_state, connect_candidates, whole.unwrap_or(&[])).await {
                RaceOutcome::Winner(winner) => return Ok(winner),
                RaceOutcome::AllFailed => {
                    fallback = "all racing shapes failed".into();
                    connected = None;
                }
                RaceOutcome::NotRaced => {
                    match forward_one(
                        target_state,
                        connect_candidates,
                        first_outgoing,
                        whole,
                        retry,
                    )
                    .await
                    {
                        Ok(winner) => return Ok(winner),
                        Err(error) => {
                            fallback = error.reason;
                            connected = error.connected;
                        }
                    }
                }
            }
        } else {
            let Some(failed) = connected else {
                return Err(ForwardError {
                    reason: fallback,
                    connected,
                });
            };
            let before = connect_candidates.len();
            connect_candidates.retain(|candidate| *candidate != failed);
            if connect_candidates.len() == before || connect_candidates.is_empty() {
                return Err(ForwardError {
                    reason: fallback,
                    connected: Some(failed),
                });
            }
            match forward_one(
                target_state,
                connect_candidates,
                first_outgoing,
                whole,
                retry,
            )
            .await
            {
                Ok(winner) => return Ok(winner),
                Err(error) => {
                    fallback = error.reason;
                    connected = error.connected;
                }
            }
        }
    }
}

#[cfg(target_os = "android")]
enum DecoyAttemptError {
    Connect(std::io::Error),
    Failed(String),
}

#[cfg(target_os = "android")]
async fn decoy_attempt(
    addr: SocketAddr,
    decoy: &super::decoy::DecoyHello,
    trailing: &[u8],
) -> Result<(tokio::net::TcpStream, u64), DecoyAttemptError> {
    let started = std::time::Instant::now();
    let mut stream =
        match tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(error)) => return Err(DecoyAttemptError::Connect(error)),
            Err(_) => {
                return Err(DecoyAttemptError::Connect(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "connect timeout",
                )))
            }
        };
    let _ = stream.set_nodelay(true);
    let hops = super::decoy::measure_hops(addr)
        .await
        .ok_or_else(|| DecoyAttemptError::Failed("hop measurement failed".into()))?;
    let ttl = super::decoy::ttl_for_hops(hops)
        .ok_or_else(|| DecoyAttemptError::Failed(format!("server too close: {hops} hops")))?;
    tracing::info!(%addr, hops, ttl, name = %decoy.decoy_name, "tun decoy hop measured");
    super::decoy::swap_send(&mut stream, decoy, ttl)
        .await
        .map_err(|error| DecoyAttemptError::Failed(format!("swap failed: {error}")))?;
    if !trailing.is_empty() {
        stream.write_all(trailing).await.map_err(|error| {
            DecoyAttemptError::Failed(format!("trailing write failed: {error}"))
        })?;
    }
    let mut probe = [0u8; 1];
    match tokio::time::timeout(REPLY_TIMEOUT, stream.peek(&mut probe)).await {
        Ok(Ok(0)) => Err(DecoyAttemptError::Failed(
            "upstream closed before reply".into(),
        )),
        Ok(Ok(_)) => Ok((stream, started.elapsed().as_millis() as u64)),
        Ok(Err(error)) => Err(DecoyAttemptError::Failed(format!(
            "upstream read failed: {error}"
        ))),
        Err(_) => Err(DecoyAttemptError::Failed("no upstream reply".into())),
    }
}

#[cfg(target_os = "android")]
const DECOY_CANDIDATES: usize = 2;

async fn advance_decoy_candidate(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    failed: SocketAddr,
) -> bool {
    if target_state.is_some() {
        retry_target(target_state, connect_candidates).await
    } else {
        let before = connect_candidates.len();
        connect_candidates.retain(|candidate| *candidate != failed);
        connect_candidates.len() < before
    }
}

#[cfg(target_os = "android")]
async fn forward_decoy(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    whole: &[u8],
    decoy_names: &[String],
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    let record_end = whole
        .get(3..5)
        .map(|bytes| 5usize.saturating_add(u16::from_be_bytes([bytes[0], bytes[1]]) as usize))
        .unwrap_or(0);
    let Some(record) = whole.get(..record_end) else {
        return Err(ForwardError {
            reason: "bad ClientHello".into(),
            connected: None,
        });
    };
    let Some(decoy) = super::decoy::DecoyHello::build(record, decoy_names) else {
        tracing::warn!("tun decoy: no usable name in fakeSniCandidates");
        return Err(ForwardError {
            reason: "decoy SNI unavailable".into(),
            connected: None,
        });
    };
    let trailing = whole.get(record_end..).unwrap_or(&[]);
    let mut last_reason = "decoy failed".to_string();
    let mut attempts = 0usize;
    while attempts < DECOY_CANDIDATES {
        let addr = if let Some(t) = target_state.as_ref() {
            t.connect_to
        } else if let Some(addr) = connect_candidates.first() {
            *addr
        } else {
            break;
        };
        attempts += 1;
        TunStats::global().record_decoy_dial();
        match decoy_attempt(addr, &decoy, trailing).await {
            Ok((stream, ms)) => {
                TunStats::global().record_decoy_win();
                tracing::info!(%addr, ms, name = %decoy.decoy_name, "tun decoy connected");
                return Ok((stream, addr, ms));
            }
            Err(DecoyAttemptError::Connect(error)) => {
                TunStats::global().record_dial_failed();
                tracing::warn!(%addr, %error, "tun decoy connect failed");
                last_reason = error.to_string();
                if let Some(t) = target_state.as_mut() {
                    planner::note_failure(&mut t.cursor, &t.plan, planner::connect_reason(&error));
                }
            }
            Err(DecoyAttemptError::Failed(reason)) => {
                tracing::warn!(%addr, %reason, "tun decoy attempt failed");
                last_reason = reason;
            }
        }
        if !advance_decoy_candidate(target_state, connect_candidates, addr).await {
            break;
        }
    }
    Err(ForwardError {
        reason: last_reason,
        connected: None,
    })
}

#[cfg(not(target_os = "android"))]
async fn forward_decoy(
    _target_state: &mut Option<planner::Target>,
    _connect_candidates: &mut Vec<SocketAddr>,
    _whole: &[u8],
    _decoy_names: &[String],
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    Err(ForwardError {
        reason: "decoy SNI requires Android".into(),
        connected: None,
    })
}

async fn escalate_decoy(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    whole: &[u8],
    decoy_names: &[String],
    connected: Option<SocketAddr>,
    fallback: String,
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    let advanced = match connected {
        Some(failed) => advance_decoy_candidate(target_state, connect_candidates, failed).await,
        None => target_state.is_some() || !connect_candidates.is_empty(),
    };
    if !advanced {
        return Err(ForwardError {
            reason: fallback,
            connected,
        });
    }
    forward_decoy(target_state, connect_candidates, whole, decoy_names)
        .await
        .map_err(|error| ForwardError {
            reason: error.reason,
            connected: error.connected.or(connected),
        })
}

#[allow(clippy::too_many_arguments)]
async fn escalate_any(
    decoy_names: Option<&[String]>,
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    first_outgoing: &[Vec<u8>],
    whole: Option<&[u8]>,
    retry: &mut RetryState,
    connected: Option<SocketAddr>,
    reason: String,
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), ForwardError> {
    if let (Some(names), Some(whole)) = (decoy_names, whole) {
        escalate_decoy(
            target_state,
            connect_candidates,
            whole,
            names,
            connected,
            reason,
        )
        .await
    } else {
        escalate(
            target_state,
            connect_candidates,
            first_outgoing,
            whole,
            retry,
            connected,
            reason,
        )
        .await
    }
}

fn is_rejection(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
    )
}

async fn unless_closed<T>(
    to_poll: &mpsc::Sender<FromBridge>,
    work: impl std::future::Future<Output = T>,
) -> Option<T> {
    tokio::select! {
        biased;
        _ = to_poll.closed() => None,
        result = work => Some(result),
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
async fn bridge(
    target: IpAddress,
    port: u16,
    mut from_poll: mpsc::Receiver<Vec<u8>>,
    to_poll: mpsc::Sender<FromBridge>,
    engine: Arc<DecisionEngine>,
) {
    let mut open_conn = TunStats::global().open_connection();
    let started = std::time::Instant::now();
    let IpAddress::Ipv4(ip) = target;
    let octets = ip.octets();
    let original = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
        port,
    );

    let mut gate = ClientHelloGate::new(FRAGMENT_RECORDS);
    let mut first_outgoing: Vec<Vec<u8>> = Vec::new();
    let mut whole_hello: Option<Vec<u8>> = None;
    let mut retry = RetryState::default();
    let mut target_state: Option<planner::Target> = None;
    let mut connect_candidates = vec![original];
    let mut sni = String::new();
    let decoy_names: Option<Vec<String>> = {
        let config = engine.config.snapshot();
        config
            .advanced
            .tun_decoy_sni
            .then(|| config.advanced.fake_sni_candidates.clone())
    };

    loop {
        let Some(data) = from_poll.recv().await else {
            return;
        };
        match gate.feed(&data) {
            GateResult::NeedMore => continue,
            GateResult::PassThrough(bytes) => {
                TunStats::global().record_hello(false);
                first_outgoing.push(bytes);
                break;
            }
            GateResult::Fragmented {
                sni: hello_sni,
                mut records,
                whole,
                trailing,
            } => {
                TunStats::global().record_hello(true);
                sni = hello_sni;
                tracing::info!(%sni, records = records.len(), "tun fragmented ClientHello");
                match planner::select_target(&engine, &sni, port).await {
                    planner::Selection::Plan(t) => {
                        let t = *t;
                        TunStats::global().record_plan_source(t.plan.source);
                        connect_candidates = vec![t.connect_to];
                        tracing::info!(%sni, chosen_ip = %t.plan.ip, original_ip = %original.ip(), "tun route selected");
                        target_state = Some(t);
                    }
                    planner::Selection::Direct => {
                        tracing::info!(%sni, original_ip = %original.ip(), "tun bypass: original destination")
                    }
                    planner::Selection::DohFallback => {
                        if planner::is_private_ip(original.ip()) {
                            tracing::info!(%sni, original_ip = %original.ip(), "tun unmatched: private destination, no doh");
                        } else {
                            let doh = planner::doh_candidates(&engine, &sni, port).await;
                            tracing::info!(%sni, doh = doh.len(), original_ip = %original.ip(), "tun unmatched: doh first");
                            connect_candidates = planner::with_original(doh, original);
                        }
                    }
                }
                let mut bytes = whole;
                bytes.extend_from_slice(&trailing);
                whole_hello = Some(bytes);
                records.push(trailing);
                first_outgoing.extend(records);
                break;
            }
        }
    }

    // Passthrough (non-TLS) has no name to attribute; everything else is SNI.
    if !sni.is_empty() {
        open_conn.attach(TunStats::global().open_domain(&sni));
    }
    // One upstream socket is the default; the race is only the fallback for a
    // failed first plan, so a healthy route never spends extra dials and hellos.
    let initial = unless_closed(&to_poll, async {
        match (decoy_names.as_deref(), whole_hello.as_deref()) {
            (Some(names), Some(whole)) => {
                forward_decoy(&mut target_state, &mut connect_candidates, whole, names).await
            }
            _ => {
                first_stream_with(
                    &mut target_state,
                    &mut connect_candidates,
                    &first_outgoing,
                    whole_hello.as_deref(),
                    &mut retry,
                )
                .await
            }
        }
    })
    .await;
    let (mut stream, mut target_addr, mut dial_ms) = match initial {
        Some(Ok(ok)) => ok,
        Some(Err(error)) => {
            if let Some(counters) = open_conn.domain() {
                counters.record_fail();
            }
            let _ = to_poll.send(FromBridge::Failed(error.reason)).await;
            return;
        }
        None => return,
    };

    let mut buf = [0u8; BUFFER];
    // A silent candidate is transport-level: swap instead of holding the app.
    'respond: loop {
        let mut from_app = 0usize;
        let mut to_app = 0usize;
        let mut app_closed = false;
        let mut drain_deadline = tokio::time::Instant::now() + DRAIN_GRACE;
        let silence_deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
        loop {
            // Keep draining upstream after the app's FIN; breaking here drops the response tail.
            let recv_from_app = async {
                if app_closed {
                    std::future::pending::<Option<Vec<u8>>>().await
                } else {
                    from_poll.recv().await
                }
            };
            tokio::select! {
                incoming = recv_from_app => {
                    let Some(data) = incoming else {
                        tracing::info!(%target_addr, from_app, to_app, "tun app half closed; draining upstream");
                        let _ = stream.shutdown().await;
                        app_closed = true;
                        drain_deadline = tokio::time::Instant::now() + DRAIN_GRACE;
                        continue;
                    };
                    from_app += data.len();
                    if let Err(error) = stream.write_all(&data).await {
                        tracing::warn!(%target_addr, from_app, to_app, %error, "tun upstream write failed");
                        let _ = to_poll
                            .send(FromBridge::Failed("upstream write failed".into()))
                            .await;
                        break;
                    }
                }
                // Don't hold a keep-alive upstream forever after the app's FIN.
                _ = tokio::time::sleep_until(drain_deadline), if app_closed => {
                    tracing::info!(%target_addr, from_app, to_app, "tun drain deadline reached");
                    break;
                }
                _ = tokio::time::sleep_until(silence_deadline), if to_app == 0 && !app_closed => {
                    if decoy_names.is_none() {
                        if let Some(t) = target_state.as_mut() {
                            t.cursor.note_name_failure(&t.plan, "no upstream response".into());
                        }
                    }
                    let escalated = unless_closed(
                        &to_poll,
                        escalate_any(
                            decoy_names.as_deref(),
                            &mut target_state,
                            &mut connect_candidates,
                            &first_outgoing,
                            whole_hello.as_deref(),
                            &mut retry,
                            Some(target_addr),
                            "no upstream response".into(),
                        ),
                    )
                    .await;
                    match escalated {
                        Some(Ok((next_stream, next_addr, next_ms))) => {
                            tracing::warn!(%target_addr, next = %next_addr, "tun upstream silent, switching candidate");
                            stream = next_stream;
                            target_addr = next_addr;
                            dial_ms = next_ms;
                            continue 'respond;
                        }
                        Some(Err(error)) => {
                            if let Some(counters) = open_conn.domain() {
                                counters.record_fail();
                            }
                            let _ = to_poll.send(FromBridge::Failed(error.reason)).await;
                            return;
                        }
                        None => return,
                    }
                }
                read = stream.read(&mut buf) => {
                    match read {
                        Ok(0) => {
                            if to_app == 0 {
                                TunStats::global().record_closed_empty();
                                if decoy_names.is_none() {
                                    if let Some(t) = target_state.as_mut() {
                                        t.cursor.note_name_failure(
                                            &t.plan,
                                            "upstream closed before reply".into(),
                                        );
                                    }
                                }
                                let escalated = unless_closed(
                                    &to_poll,
                                    escalate_any(
                                        decoy_names.as_deref(),
                                        &mut target_state,
                                        &mut connect_candidates,
                                        &first_outgoing,
                                        whole_hello.as_deref(),
                                        &mut retry,
                                        Some(target_addr),
                                        "upstream closed before reply".into(),
                                    ),
                                )
                                .await;
                                match escalated {
                                    Some(Ok((next_stream, next_addr, next_ms))) => {
                                        tracing::warn!(%target_addr, next = %next_addr, "tun upstream closed empty, switching candidate");
                                        stream = next_stream;
                                        target_addr = next_addr;
                                        dial_ms = next_ms;
                                        continue 'respond;
                                    }
                                    Some(Err(error)) => {
                                        if let Some(counters) = open_conn.domain() {
                                            counters.record_fail();
                                        }
                                        let _ = to_poll
                                            .send(FromBridge::Failed(error.reason))
                                            .await;
                                        return;
                                    }
                                    None => return,
                                }
                            }
                            tracing::info!(%target_addr, from_app, to_app, "tun upstream closed");
                            let _ = to_poll.send(FromBridge::Eof).await;
                            break;
                        }
                        Ok(n) => {
                            // Only bytes from upstream prove the route actually works.
                            if to_app == 0 {
                                TunStats::global().record_first_byte();
                                if let Some(counters) = open_conn.domain() {
                                    counters
                                        .record_ok(started.elapsed().as_millis() as u64);
                                }
                                if let Some(t) = target_state.as_mut() {
                                    t.cursor.note_tunnel_success(t.plan.clone(), dial_ms);
                                }
                            }
                            to_app += n;
                            if to_poll
                                .send(FromBridge::Data(buf[..n].to_vec()))
                                .await
                                .is_err()
                            {
                                tracing::warn!(%target_addr, from_app, to_app, "tun poll receiver gone");
                                break;
                            }
                        }
                        Err(error) => {
                            tracing::warn!(%target_addr, from_app, to_app, %error, "tun upstream read failed");
                            if to_app == 0 {
                                if is_rejection(&error) && decoy_names.is_none() {
                                    if let Some(bytes) = whole_hello.as_deref() {
                                        let retried = unless_closed(
                                            &to_poll,
                                            retry_same_address(target_addr, bytes, &mut retry),
                                        )
                                        .await;
                                        let Some(retried) = retried else {
                                            return;
                                        };
                                        if let Some((next_stream, next_ms)) = retried {
                                            stream = next_stream;
                                            dial_ms = next_ms;
                                            continue 'respond;
                                        }
                                    }
                                }
                                TunStats::global().record_read_reset();
                                let detail = if is_rejection(&error) {
                                    "upstream read reset"
                                } else {
                                    "upstream read failed before reply"
                                };
                                if decoy_names.is_none() {
                                    if let Some(t) = target_state.as_mut() {
                                        t.cursor.note_name_failure(&t.plan, detail.into());
                                    }
                                }
                                let escalated = unless_closed(
                                    &to_poll,
                                    escalate_any(
                                        decoy_names.as_deref(),
                                        &mut target_state,
                                        &mut connect_candidates,
                                        &first_outgoing,
                                        whole_hello.as_deref(),
                                        &mut retry,
                                        Some(target_addr),
                                        detail.into(),
                                    ),
                                )
                                .await;
                                match escalated {
                                    Some(Ok((next_stream, next_addr, next_ms))) => {
                                        tracing::warn!(%target_addr, next = %next_addr, "tun upstream read failed, switching candidate");
                                        stream = next_stream;
                                        target_addr = next_addr;
                                        dial_ms = next_ms;
                                        continue 'respond;
                                    }
                                    Some(Err(error)) => {
                                        if let Some(counters) = open_conn.domain() {
                                            counters.record_fail();
                                        }
                                        let _ = to_poll
                                            .send(FromBridge::Failed(error.reason))
                                            .await;
                                        return;
                                    }
                                    None => return,
                                }
                            }
                            let _ = to_poll
                                .send(FromBridge::Failed("upstream read failed".into()))
                                .await;
                            break;
                        }
                    }
                }
            }
        }
        break;
    }
}

#[cfg(test)]
mod tests;
