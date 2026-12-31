use super::client_hello::parse_client_hello;

const TTL_MARGIN: u8 = 2;
const MIN_HOPS: u8 = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecoyHello {
    pub decoy: Vec<u8>,
    pub real: Vec<u8>,
    pub decoy_name: String,
}

impl DecoyHello {
    pub fn build(record: &[u8], candidates: &[String]) -> Option<Self> {
        let hello = parse_client_hello(record).ok()?;
        if hello.record.len() != record.len() {
            return None;
        }
        for raw in candidates {
            let Ok(name) = hakimi_core::domain::normalize_hostname(raw) else {
                continue;
            };
            if name.is_empty() || name.len() > 255 {
                continue;
            }
            if let Some(decoy) = replace_sni(record, &hello, name.as_bytes()) {
                return Some(Self {
                    decoy,
                    real: record.to_vec(),
                    decoy_name: name,
                });
            }
        }
        None
    }
}

fn replace_sni(
    record: &[u8],
    hello: &super::client_hello::ClientHello<'_>,
    name: &[u8],
) -> Option<Vec<u8>> {
    let old_len = hello.sni_range.len();
    let new_len = name.len();
    let shrink = old_len as isize - new_len as isize;
    let cut_from_session = if shrink < 0 {
        (-shrink) as usize
    } else if shrink > 0 {
        4usize.saturating_sub(shrink as usize)
    } else {
        0
    };
    if cut_from_session > hello.session_id_range.len() {
        return None;
    }

    let filler_len = if shrink > 0 {
        (shrink as usize).max(4)
    } else {
        0
    };
    let spare = if filler_len > 0 {
        let used: std::collections::HashSet<u16> = hello.extension_types.iter().copied().collect();
        (0x0au8..=0xff)
            .step_by(0x10)
            .map(|byte| u16::from_be_bytes([byte, byte]))
            .find(|kind| !used.contains(kind))?
    } else {
        0
    };

    let mut filler = Vec::new();
    if filler_len > 0 {
        let content_len = filler_len - 4;
        filler.extend_from_slice(&spare.to_be_bytes());
        filler.extend_from_slice(&(content_len as u16).to_be_bytes());
        filler.resize(filler_len, 0);
    }

    let extensions_len = read_u16(record, hello.extensions_len_offset)?;
    let sni_ext_len = read_u16(record, hello.sni_len_offsets[0])?;
    let sni_list_len = read_u16(record, hello.sni_len_offsets[1])?;
    let new_extensions_len = extensions_len.checked_add(cut_from_session as u16)?;
    let new_sni_ext_len = (sni_ext_len as isize).checked_sub(shrink)?;
    let new_sni_list_len = (sni_list_len as isize).checked_sub(shrink)?;
    if new_sni_ext_len < 0
        || new_sni_ext_len > u16::MAX as isize
        || new_sni_list_len < 0
        || new_sni_list_len > u16::MAX as isize
        || new_len > u16::MAX as usize
    {
        return None;
    }

    let mut out = record.to_vec();
    write_u16(&mut out, hello.extensions_len_offset, new_extensions_len)?;
    write_u16(&mut out, hello.sni_len_offsets[0], new_sni_ext_len as u16)?;
    write_u16(&mut out, hello.sni_len_offsets[1], new_sni_list_len as u16)?;
    write_u16(&mut out, hello.sni_len_offsets[2], new_len as u16)?;
    let session_len_offset = hello.session_id_range.start.checked_sub(1)?;
    let new_session_len = hello.session_id_range.len().checked_sub(cut_from_session)?;
    *out.get_mut(session_len_offset)? = new_session_len as u8;

    if cut_from_session > 0 {
        let drain_start = hello.session_id_range.end - cut_from_session;
        out.drain(drain_start..hello.session_id_range.end);
    }
    let start = hello.sni_range.start.checked_sub(cut_from_session)?;
    let end = hello.sni_range.end.checked_sub(cut_from_session)?;
    if start > end || end > out.len() {
        return None;
    }
    out.splice(
        start..end,
        name.iter().copied().chain(filler.iter().copied()),
    );
    if out.len() != record.len() {
        return None;
    }
    let parsed = parse_client_hello(&out).ok()?;
    if parsed.sni.as_bytes() != name || parsed.record.len() != record.len() {
        return None;
    }
    Some(out)
}

fn read_u16(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([
        *data.get(at)?,
        *data.get(at.checked_add(1)?)?,
    ]))
}

fn write_u16(data: &mut [u8], at: usize, value: u16) -> Option<()> {
    let end = at.checked_add(2)?;
    let slot = data.get_mut(at..end)?;
    slot.copy_from_slice(&value.to_be_bytes());
    Some(())
}

pub fn ttl_for_hops(hops: u8) -> Option<u8> {
    (hops >= MIN_HOPS).then(|| hops - TTL_MARGIN)
}

#[allow(dead_code)]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct TcpInfo {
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
    sacked: u32,
    lost: u32,
    retrans: u32,
    fackets: u32,
    last_data_sent: u32,
    last_ack_sent: u32,
    last_data_recv: u32,
    last_ack_recv: u32,
    pmtu: u32,
    rcv_ssthresh: u32,
    rtt: u32,
    rttvar: u32,
    snd_ssthresh: u32,
    snd_cwnd: u32,
    advmss: u32,
    reordering: u32,
    rcv_rtt: u32,
    rcv_space: u32,
    total_retrans: u32,
    pacing_rate: u64,
    max_pacing_rate: u64,
    bytes_acked: u64,
    bytes_received: u64,
    segs_out: u32,
    segs_in: u32,
    notsent_bytes: u32,
}

#[cfg(target_os = "android")]
mod android {
    use std::collections::HashMap;
    use std::io;
    use std::net::SocketAddr;
    use std::os::fd::{AsRawFd, RawFd};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use tokio::net::{TcpSocket, TcpStream};

    use super::{DecoyHello, TcpInfo};

    const MAX_HOPS: u8 = 32;
    const HOP_WAIT: Duration = Duration::from_millis(1500);
    const HOP_CACHE_TTL: Duration = Duration::from_secs(600);
    const SEND_WAIT: Duration = Duration::from_millis(500);
    const ACK_WAIT: Duration = Duration::from_secs(4);
    const POLL_INTERVAL: Duration = Duration::from_millis(5);
    const MIN_PAUSE: Duration = Duration::from_millis(30);
    const NORMAL_TTL: i32 = 64;

    static HOP_CACHE: OnceLock<Mutex<HashMap<SocketAddr, (Instant, u8)>>> = OnceLock::new();

    fn cache() -> &'static Mutex<HashMap<SocketAddr, (Instant, u8)>> {
        HOP_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    pub fn clear_hop_cache() {
        if let Some(cache) = HOP_CACHE.get() {
            cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
        }
    }

    pub async fn measure_hops(addr: SocketAddr) -> Option<u8> {
        if !addr.is_ipv4() {
            return None;
        }
        let now = Instant::now();
        if let Some(&(at, hops)) = cache().lock().unwrap_or_else(|e| e.into_inner()).get(&addr) {
            if now.duration_since(at) < HOP_CACHE_TTL {
                return Some(hops);
            }
        }
        let hops = probe_hops(addr).await?;
        cache()
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(addr, (Instant::now(), hops));
        Some(hops)
    }

    async fn probe_hops(addr: SocketAddr) -> Option<u8> {
        let mut set = tokio::task::JoinSet::new();
        for ttl in 1..=MAX_HOPS {
            let Ok(socket) = TcpSocket::new_v4() else {
                continue;
            };
            if super::super::engine::set_ttl(socket.as_raw_fd(), false, ttl as i32).is_err() {
                continue;
            }
            set.spawn(async move {
                match socket.connect(addr).await {
                    Ok(_stream) => Some(ttl),
                    Err(_) => None,
                }
            });
        }
        if set.is_empty() {
            return None;
        }
        let deadline = tokio::time::Instant::now() + HOP_WAIT;
        let mut best: Option<u8> = None;
        while let Ok(joined) = tokio::time::timeout_at(deadline, set.join_next()).await {
            let Some(result) = joined else {
                break;
            };
            if let Ok(Some(ttl)) = result {
                best = Some(best.map_or(ttl, |current| current.min(ttl)));
            }
        }
        set.abort_all();
        best
    }

    #[repr(C)]
    struct Memfd {
        fd: RawFd,
        mapped: *mut u8,
        len: usize,
    }

    // SAFETY: the mapping is owned exclusively and only touched through `&mut self`.
    unsafe impl Send for Memfd {}

    impl Memfd {
        fn create(contents: &[u8]) -> io::Result<Self> {
            let len = contents.len();
            if len == 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty decoy"));
            }
            let name = b"hakimi-decoy\0";
            // SAFETY: the name is NUL-terminated and the syscall arguments are plain values.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_memfd_create as libc::c_long,
                    name.as_ptr(),
                    0 as libc::c_int,
                )
            } as libc::c_int;
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut written = 0usize;
            while written < len {
                // SAFETY: the slice is valid for `len - written` bytes and fd is open.
                let n = unsafe {
                    libc::write(
                        fd,
                        contents[written..].as_ptr() as *const libc::c_void,
                        len - written,
                    )
                };
                if n < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    // SAFETY: fd is owned here and not mapped yet.
                    unsafe { libc::close(fd) };
                    return Err(error);
                }
                if n == 0 {
                    // SAFETY: fd is owned here and not mapped yet.
                    unsafe { libc::close(fd) };
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "memfd write"));
                }
                written += n as usize;
            }
            // SAFETY: fd is a fresh memfd of `len` bytes; offset 0, shared writable mapping.
            let mapped = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    fd,
                    0,
                )
            };
            if mapped == libc::MAP_FAILED {
                let error = io::Error::last_os_error();
                // SAFETY: fd is owned here.
                unsafe { libc::close(fd) };
                return Err(error);
            }
            Ok(Self {
                fd,
                mapped: mapped as *mut u8,
                len,
            })
        }

        fn overwrite(&mut self, contents: &[u8]) {
            debug_assert_eq!(contents.len(), self.len);
            // SAFETY: the mapping covers `self.len` writable bytes and stays alive here.
            unsafe {
                std::ptr::copy_nonoverlapping(contents.as_ptr(), self.mapped, self.len);
            }
        }
    }

    impl Drop for Memfd {
        fn drop(&mut self) {
            // SAFETY: both resources are owned by this struct and were created together.
            unsafe {
                libc::munmap(self.mapped as *mut libc::c_void, self.len);
                libc::close(self.fd);
            }
        }
    }

    fn read_tcp_info(fd: RawFd) -> io::Result<TcpInfo> {
        let mut info = TcpInfo::default();
        let mut len = std::mem::size_of::<TcpInfo>() as libc::socklen_t;
        // SAFETY: info is a valid buffer of `len` bytes.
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
        let needed = std::mem::offset_of!(TcpInfo, notsent_bytes) + 4;
        if (len as usize) < needed {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "tcp_info too short",
            ));
        }
        Ok(info)
    }

    fn set_recverr(fd: RawFd, on: bool) -> io::Result<()> {
        let value: libc::c_int = i32::from(on);
        // SAFETY: value is a valid c_int for the call.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IP,
                libc::IP_RECVERR,
                &value as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn socket_error(fd: RawFd) -> io::Result<i32> {
        let mut value: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: value/len are valid buffers for SO_ERROR.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut value as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(value)
    }

    fn acceptable_router_error(error: i32) -> bool {
        error == 0 || error == libc::EHOSTUNREACH || error == libc::ENETUNREACH
    }

    fn drain_error_queue(fd: RawFd) {
        let mut buf = [0u8; 256];
        let mut control = [0u8; 512];
        loop {
            let mut iov = libc::iovec {
                iov_base: buf.as_mut_ptr() as *mut libc::c_void,
                iov_len: buf.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = control.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = control.len();
            // SAFETY: msg, iov and control are valid buffers for the duration of the call.
            let n = unsafe { libc::recvmsg(fd, &mut msg, libc::MSG_ERRQUEUE | libc::MSG_DONTWAIT) };
            if n < 0 {
                break;
            }
        }
    }

    async fn sendfile_all(stream: &TcpStream, in_fd: RawFd, len: usize) -> io::Result<()> {
        let out_fd = stream.as_raw_fd();
        let mut offset: libc::off_t = 0;
        while (offset as usize) < len {
            let remaining = len - offset as usize;
            // SAFETY: out_fd is an open socket, in_fd an open memfd, offset is valid.
            let n = unsafe { libc::sendfile(out_fd, in_fd, &mut offset, remaining) };
            if n > 0 {
                continue;
            }
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::WriteZero, "sendfile"));
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => stream.writable().await?,
                _ => return Err(error),
            }
        }
        Ok(())
    }

    async fn wait_sent(fd: RawFd) -> io::Result<()> {
        let deadline = Instant::now() + SEND_WAIT;
        loop {
            if read_tcp_info(fd)?.notsent_bytes == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "decoy not sent"));
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }

    fn pause_for_rtt(rtt_us: u32) -> Duration {
        let wait = Duration::from_micros((rtt_us as u64) * 3 / 2);
        wait.max(MIN_PAUSE)
    }

    pub async fn swap_send(stream: &mut TcpStream, decoy: &DecoyHello, ttl: u8) -> io::Result<()> {
        let len = decoy.real.len();
        if len == 0 || decoy.decoy.len() != len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "decoy length mismatch",
            ));
        }
        let fd = stream.as_raw_fd();
        let mut file = Memfd::create(&decoy.decoy)?;
        let before = read_tcp_info(fd)?;
        let result = async {
            super::super::engine::set_ttl(fd, false, ttl as i32)?;
            set_recverr(fd, true)?;
            sendfile_all(stream, file.fd, len).await?;
            wait_sent(fd).await?;
            let rtt = read_tcp_info(fd)?.rtt;
            tokio::time::sleep(pause_for_rtt(rtt)).await;
            let after = read_tcp_info(fd)?;
            if after.bytes_acked > before.bytes_acked {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "decoy was acked before swap",
                ));
            }
            if after.unacked == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionAborted,
                    "unacked is zero before swap",
                ));
            }
            file.overwrite(&decoy.real);
            super::super::engine::set_ttl(fd, false, NORMAL_TTL)?;
            set_recverr(fd, false)?;
            drain_error_queue(fd);
            let first_error = socket_error(fd)?;
            if !acceptable_router_error(first_error) {
                return Err(io::Error::from_raw_os_error(first_error));
            }
            let retrans_before = after.total_retrans;
            let deadline = Instant::now() + ACK_WAIT;
            loop {
                let info = read_tcp_info(fd)?;
                if info.unacked == 0 && info.notsent_bytes == 0 {
                    if info.bytes_acked < before.bytes_acked + len as u64 {
                        return Err(io::Error::new(
                            io::ErrorKind::NotConnected,
                            "decoy bytes were not acked",
                        ));
                    }
                    if info.total_retrans <= retrans_before {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "no retransmission after swap",
                        ));
                    }
                    let error = socket_error(fd)?;
                    if !acceptable_router_error(error) {
                        return Err(io::Error::from_raw_os_error(error));
                    }
                    return Ok(());
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "waiting for the real retransmission",
                    ));
                }
                let error = socket_error(fd)?;
                if !acceptable_router_error(error) {
                    return Err(io::Error::from_raw_os_error(error));
                }
                tokio::time::sleep(POLL_INTERVAL).await;
            }
        }
        .await;
        if result.is_err() {
            let _ = set_recverr(fd, false);
            let _ = super::super::engine::set_ttl(fd, false, NORMAL_TTL);
        }
        result
    }
}

#[cfg(target_os = "android")]
pub use android::{clear_hop_cache, measure_hops, swap_send};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::real_client_hello;

    #[test]
    fn decoy_replaces_the_sni_without_changing_the_record_length() {
        let real = real_client_hello("www.example.com");
        let decoy = DecoyHello::build(&real, &["www.bing.com".to_string()]).unwrap();
        assert_eq!(decoy.decoy.len(), real.len());
        assert_eq!(decoy.real, real);
        let parsed = parse_client_hello(&decoy.decoy).unwrap();
        assert_eq!(parsed.sni, "www.bing.com");
        assert_eq!(decoy.decoy_name, "www.bing.com");
    }

    #[test]
    fn a_longer_decoy_name_shortens_the_session_id_and_keeps_the_record_valid() {
        let real = real_client_hello("x.com");
        let decoy = DecoyHello::build(&real, &["www.bing.com".to_string()]).unwrap();
        assert_eq!(decoy.decoy.len(), real.len());
        let original = parse_client_hello(&real).unwrap();
        let parsed = parse_client_hello(&decoy.decoy).unwrap();
        assert_eq!(parsed.sni, "www.bing.com");
        assert!(
            parsed.session_id_range.len() < original.session_id_range.len(),
            "a longer decoy name must take space from the session id"
        );
        assert_eq!(decoy.real, real);
    }

    #[test]
    fn a_shorter_decoy_name_adds_a_filler_extension() {
        let real = real_client_hello("www.example.com");
        let decoy = DecoyHello::build(&real, &["a.co".to_string()]).unwrap();
        assert_eq!(decoy.decoy.len(), real.len());
        let parsed = parse_client_hello(&decoy.decoy).unwrap();
        assert_eq!(parsed.sni, "a.co");
        assert_eq!(parsed.extension_types.len(), {
            let original = parse_client_hello(&real).unwrap();
            original.extension_types.len() + 1
        });
    }

    #[test]
    fn unusable_candidates_are_skipped() {
        let real = real_client_hello("www.example.com");
        assert!(DecoyHello::build(&real, &[]).is_none());
        assert!(DecoyHello::build(&real, &["".to_string(), "Bad Name".to_string()]).is_none());
        assert!(DecoyHello::build(b"GET / HTTP/1.1\r\n", &["www.bing.com".to_string()]).is_none());
        let decoy =
            DecoyHello::build(&real, &["".to_string(), "www.bing.com".to_string()]).unwrap();
        assert_eq!(decoy.decoy_name, "www.bing.com");
    }

    #[test]
    fn ttl_stays_below_the_server_hop() {
        assert_eq!(ttl_for_hops(0), None);
        assert_eq!(ttl_for_hops(3), None);
        assert_eq!(ttl_for_hops(4), Some(2));
        assert_eq!(ttl_for_hops(16), Some(14));
    }

    #[test]
    fn tcp_info_layout_matches_the_linux_prefix() {
        assert_eq!(std::mem::offset_of!(TcpInfo, unacked), 24);
        assert_eq!(std::mem::offset_of!(TcpInfo, rtt), 68);
        assert_eq!(std::mem::offset_of!(TcpInfo, total_retrans), 100);
        assert_eq!(std::mem::offset_of!(TcpInfo, bytes_acked), 120);
        assert_eq!(std::mem::offset_of!(TcpInfo, notsent_bytes), 144);
    }
}
