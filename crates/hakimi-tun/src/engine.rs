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
use super::wait_ack;

const LISTEN_PORT: u16 = 443;
const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
#[cfg(target_os = "android")]
const LISTEN_SOCKETS: usize = 8;
const BUFFER: usize = 16 * 1024;
/// Ceiling for upstream bytes waiting on smoltcp; past it the bridge blocks.
const MAX_PENDING_OUT: usize = 64 * 1024;
/// Queue depth in each direction, one BUFFER per slot.
const QUEUE: usize = 4;
/// Number of TLS records a ClientHello is split into (lumine default).
const FRAGMENT_RECORDS: usize = 4;
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
const DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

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
                bridge(target, from_poll, to_poll, engine_for_bridge).await;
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

/// Dial a candidate, send the fragmented ClientHello, and retry on any dial or
/// handshake failure. Transport failures (RST / ACK timeout) skip the current
/// candidate without retiring its address; dial failures retire it as before.
async fn forward_first(
    target_state: &mut Option<planner::Target>,
    connect_candidates: &mut Vec<SocketAddr>,
    first_outgoing: &[Vec<u8>],
) -> Result<(tokio::net::TcpStream, SocketAddr, u64), String> {
    let total_first: usize = first_outgoing.iter().map(Vec::len).sum();
    let chunks: Vec<&Vec<u8>> = first_outgoing.iter().filter(|c| !c.is_empty()).collect();

    loop {
        let (mut stream, addr, elapsed) = match connect_first(connect_candidates).await {
            Ok(ok) => ok,
            Err((message, reason)) => {
                if let Some(t) = target_state.as_mut() {
                    planner::note_failure(&mut t.cursor, &t.plan, reason);
                }
                if retry_target(target_state, connect_candidates).await {
                    continue;
                }
                return Err(message);
            }
        };
        let _ = stream.set_nodelay(true);

        let fd = stream.as_raw_fd();
        let mut handshake_error: Option<String> = None;
        for (index, chunk) in chunks.iter().enumerate() {
            if let Err(error) = stream.write_all(chunk).await {
                tracing::warn!(%addr, bytes = total_first, %error, "tun first ClientHello write failed");
                handshake_error = Some("first ClientHello write failed".into());
                break;
            }
            if index + 1 < chunks.len() {
                // lumine's wait_for_ack: next record only after this one is ACKed.
                if let Err(error) = tokio::task::block_in_place(|| wait_ack::wait_for_ack(fd)) {
                    tracing::warn!(%addr, %error, "tun wait_for_ack failed");
                    handshake_error = Some("wait_for_ack failed".into());
                    break;
                }
            }
        }
        if let Some(reason) = handshake_error {
            // RST/ACK timeouts are transport-level: skip this candidate without
            // retiring the address, then dial the next one and resend the hello.
            if retry_target(target_state, connect_candidates).await {
                continue;
            }
            return Err(reason);
        }

        tracing::info!(%addr, bytes = total_first, pieces = chunks.len(), "tun ClientHello forwarded");
        return Ok((stream, addr, elapsed));
    }
}

#[cfg_attr(not(target_os = "android"), allow(dead_code))]
async fn bridge(
    target: IpAddress,
    mut from_poll: mpsc::Receiver<Vec<u8>>,
    to_poll: mpsc::Sender<FromBridge>,
    engine: Arc<DecisionEngine>,
) {
    let IpAddress::Ipv4(ip) = target;
    let octets = ip.octets();
    let original = SocketAddr::new(
        IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3])),
        LISTEN_PORT,
    );

    let mut gate = ClientHelloGate::new(FRAGMENT_RECORDS);
    let mut first_outgoing: Vec<Vec<u8>> = Vec::new();
    let mut target_state: Option<planner::Target> = None;
    let mut connect_candidates = vec![original];

    loop {
        let Some(data) = from_poll.recv().await else {
            return;
        };
        match gate.feed(&data) {
            GateResult::NeedMore => continue,
            GateResult::PassThrough(bytes) => {
                first_outgoing.push(bytes);
                break;
            }
            GateResult::Fragmented {
                sni,
                mut records,
                trailing,
            } => {
                tracing::info!(%sni, records = records.len(), "tun fragmented ClientHello");
                match planner::select_target(&engine, &sni, LISTEN_PORT).await {
                    planner::Selection::Plan(t) => {
                        let t = *t;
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
                            let doh = planner::doh_candidates(&engine, &sni, LISTEN_PORT).await;
                            tracing::info!(%sni, doh = doh.len(), original_ip = %original.ip(), "tun unmatched: doh first");
                            connect_candidates = planner::with_original(doh, original);
                        }
                    }
                }
                records.push(trailing);
                first_outgoing.extend(records);
                break;
            }
        }
    }

    let (mut stream, mut target_addr, mut dial_ms) = match forward_first(
        &mut target_state,
        &mut connect_candidates,
        &first_outgoing,
    )
    .await
    {
        Ok(ok) => ok,
        Err(reason) => {
            let _ = to_poll.send(FromBridge::Failed(reason)).await;
            return;
        }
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
                    if retry_target(&mut target_state, &mut connect_candidates).await {
                        match forward_first(&mut target_state, &mut connect_candidates, &first_outgoing).await {
                            Ok((next_stream, next_addr, next_ms)) => {
                                tracing::warn!(%target_addr, next = %next_addr, "tun upstream silent, switching candidate");
                                stream = next_stream;
                                target_addr = next_addr;
                                dial_ms = next_ms;
                                continue 'respond;
                            }
                            Err(reason) => {
                                let _ = to_poll.send(FromBridge::Failed(reason)).await;
                                return;
                            }
                        }
                    }
                    let _ = to_poll
                        .send(FromBridge::Failed("no upstream response".into()))
                        .await;
                    return;
                }
                read = stream.read(&mut buf) => {
                    match read {
                        Ok(0) => {
                            tracing::info!(%target_addr, from_app, to_app, "tun upstream closed");
                            let _ = to_poll.send(FromBridge::Eof).await;
                            break;
                        }
                        Ok(n) => {
                            // Only bytes from upstream prove the route actually works.
                            if to_app == 0 {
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
