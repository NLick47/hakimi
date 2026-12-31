use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl,
    TcpPacket, TcpRepr, TcpSeqNumber,
};
use tokio::sync::mpsc;

use super::{
    connect_first, pump_connection, should_remove, Connection, FromBridge, BUFFER, MAX_PENDING_OUT,
    QUEUE,
};

const CLIENT_PORT: u16 = 51000;
const CLIENT_ISN: i32 = 1000;

#[derive(Default)]
struct Caps {
    rx: Option<Vec<u8>>,
    tx: Vec<Vec<u8>>,
}

struct MockDevice {
    caps: Rc<RefCell<Caps>>,
}

struct MockRx(Vec<u8>);
impl RxToken for MockRx {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct MockTx(Rc<RefCell<Caps>>);
impl TxToken for MockTx {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.borrow_mut().tx.push(buf);
        result
    }
}

impl Device for MockDevice {
    type RxToken<'a> = MockRx;
    type TxToken<'a> = MockTx;
    fn receive(&mut self, _: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.caps.borrow_mut().rx.take()?;
        Some((MockRx(packet), MockTx(self.caps.clone())))
    }
    fn transmit(&mut self, _: Instant) -> Option<Self::TxToken<'_>> {
        Some(MockTx(self.caps.clone()))
    }
    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = 1500;
        caps
    }
}

struct Fixture {
    caps: Rc<RefCell<Caps>>,
    iface: Interface,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
    server_isn: i32,
}

impl Fixture {
    fn new() -> Self {
        let caps = Rc::new(RefCell::new(Caps::default()));
        let mut device = MockDevice { caps: caps.clone() };
        let mut config = Config::new(HardwareAddress::Ip);
        config.random_seed = 1;
        let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::v4(172, 19, 0, 1), 30))
                .unwrap();
        });
        iface.set_any_ip(true);

        let rx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let tx = tcp::SocketBuffer::new(vec![0u8; 4096]);
        let mut socket = tcp::Socket::new(rx, tx);
        socket.listen(443).unwrap();
        let mut sockets = SocketSet::new(vec![]);
        let handle = sockets.add(socket);

        let mut fixture = Self {
            caps,
            iface,
            sockets,
            handle,
            server_isn: 0,
        };
        fixture.inject(
            packet(TcpControl::Syn, TcpSeqNumber(CLIENT_ISN), None, &[]),
            1,
        );
        let reply = fixture.caps.borrow().tx.last().cloned().expect("SYN-ACK");
        fixture.server_isn = tcp_repr(&reply).seq_number.0;
        fixture.inject(
            packet(
                TcpControl::None,
                TcpSeqNumber(CLIENT_ISN + 1),
                Some(TcpSeqNumber(fixture.server_isn + 1)),
                &[],
            ),
            2,
        );
        assert_eq!(fixture.socket().state(), tcp::State::Established);
        fixture
    }

    fn poll(&mut self, millis: i64) {
        let mut device = MockDevice {
            caps: self.caps.clone(),
        };
        self.iface
            .poll(Instant::from_millis(millis), &mut device, &mut self.sockets);
    }

    fn inject(&mut self, packet: Vec<u8>, millis: i64) {
        self.caps.borrow_mut().rx = Some(packet);
        self.poll(millis);
    }

    fn socket(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(self.handle)
    }

    fn clear_tx(&self) {
        self.caps.borrow_mut().tx.clear();
    }

    fn outgoing(&self) -> Vec<(TcpControl, TcpSeqNumber, Vec<u8>)> {
        self.caps
            .borrow()
            .tx
            .iter()
            .map(|frame| {
                let repr = tcp_repr(frame);
                (repr.control, repr.seq_number, repr.payload.to_vec())
            })
            .collect()
    }
}

fn tcp_repr(frame: &[u8]) -> TcpRepr<'_> {
    let ip = Ipv4Packet::new_unchecked(frame);
    let repr = Ipv4Repr::parse(&ip, &Default::default()).unwrap();
    let tcp = TcpPacket::new_unchecked(ip.payload());
    TcpRepr::parse(
        &tcp,
        &IpAddress::v4(
            repr.src_addr.octets()[0],
            repr.src_addr.octets()[1],
            repr.src_addr.octets()[2],
            repr.src_addr.octets()[3],
        ),
        &IpAddress::v4(
            repr.dst_addr.octets()[0],
            repr.dst_addr.octets()[1],
            repr.dst_addr.octets()[2],
            repr.dst_addr.octets()[3],
        ),
        &Default::default(),
    )
    .unwrap()
}

fn packet(
    control: TcpControl,
    seq: TcpSeqNumber,
    ack: Option<TcpSeqNumber>,
    payload: &[u8],
) -> Vec<u8> {
    let client = Ipv4Address::new(172, 19, 0, 2);
    let target = Ipv4Address::new(93, 184, 216, 34);
    let tcp_repr = TcpRepr {
        src_port: CLIENT_PORT,
        dst_port: 443,
        control,
        seq_number: seq,
        ack_number: ack,
        window_len: 64240,
        window_scale: Some(7),
        max_seg_size: Some(1460),
        sack_permitted: true,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip_repr = Ipv4Repr {
        src_addr: client,
        dst_addr: target,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let mut buf = vec![0u8; 20 + tcp_repr.buffer_len()];
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut buf[..]);
        ip_repr.emit(&mut ip, &Default::default());
    }
    {
        let mut tcp = TcpPacket::new_unchecked(&mut buf[20..]);
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::v4(172, 19, 0, 2),
            &IpAddress::v4(93, 184, 216, 34),
            &Default::default(),
        );
    }
    buf
}

fn connection() -> (
    Connection,
    mpsc::Receiver<Vec<u8>>,
    mpsc::Sender<FromBridge>,
) {
    let (to_upstream, from_poll) = mpsc::channel(QUEUE);
    let (to_poll, from_upstream) = mpsc::channel(QUEUE);
    (
        Connection {
            to_upstream: Some(to_upstream),
            from_upstream,
            pending_out: VecDeque::new(),
            closing: false,
            close_issued: false,
            done: false,
        },
        from_poll,
        to_poll,
    )
}

#[test]
fn data_then_eof_then_done_is_sent_before_fin() {
    let mut fixture = Fixture::new();
    fixture.clear_tx();
    let (mut connection, _from_poll, to_poll) = connection();
    to_poll
        .try_send(FromBridge::Data(b"tail".to_vec()))
        .unwrap();
    to_poll.try_send(FromBridge::Eof).unwrap();
    to_poll.try_send(FromBridge::Done).unwrap();

    pump_connection(fixture.socket(), &mut connection);

    assert!(connection.pending_out.is_empty());
    assert_eq!(fixture.socket().state(), tcp::State::FinWait1);
    fixture.poll(3);

    let outgoing = fixture.outgoing();
    let payload: Vec<u8> = outgoing
        .iter()
        .flat_map(|(_, _, payload)| payload.iter().copied())
        .collect();
    assert_eq!(payload, b"tail");
    assert!(outgoing
        .iter()
        .any(|(control, _, _)| *control == TcpControl::Fin));
}

#[test]
fn eof_then_done_without_pending_data_still_sends_fin() {
    let mut fixture = Fixture::new();
    fixture.clear_tx();
    let (mut connection, _from_poll, to_poll) = connection();
    to_poll.try_send(FromBridge::Eof).unwrap();
    to_poll.try_send(FromBridge::Done).unwrap();

    pump_connection(fixture.socket(), &mut connection);
    fixture.poll(3);

    let outgoing = fixture.outgoing();
    assert!(outgoing
        .iter()
        .any(|(control, _, payload)| *control == TcpControl::Fin && payload.is_empty()));
}

#[test]
fn done_without_eof_closes_instead_of_leaking() {
    let mut fixture = Fixture::new();
    fixture.clear_tx();
    let (mut connection, _from_poll, to_poll) = connection();
    to_poll.try_send(FromBridge::Done).unwrap();

    pump_connection(fixture.socket(), &mut connection);
    fixture.poll(3);

    assert!(fixture
        .outgoing()
        .iter()
        .any(|(control, _, _)| *control == TcpControl::Fin));
}

#[test]
fn a_failed_bridge_closes_the_app_side_with_fin() {
    let mut fixture = Fixture::new();
    fixture.clear_tx();
    let (mut connection, _from_poll, to_poll) = connection();
    to_poll.try_send(FromBridge::Failed("boom".into())).unwrap();

    pump_connection(fixture.socket(), &mut connection);
    fixture.poll(3);

    assert!(fixture
        .outgoing()
        .iter()
        .any(|(control, _, _)| *control == TcpControl::Fin));
}

#[test]
fn a_dropped_bridge_sender_still_closes_the_app_side() {
    let mut fixture = Fixture::new();
    fixture.clear_tx();
    let (mut connection, _from_poll, to_poll) = connection();
    drop(to_poll);

    pump_connection(fixture.socket(), &mut connection);
    fixture.poll(3);

    assert!(connection.done);
    assert!(fixture
        .outgoing()
        .iter()
        .any(|(control, _, _)| *control == TcpControl::Fin));
}

#[test]
fn a_client_fin_releases_the_bridge_sender() {
    let mut fixture = Fixture::new();
    let (mut connection, mut from_poll, _to_poll) = connection();
    fixture.inject(
        packet(
            TcpControl::Fin,
            TcpSeqNumber(CLIENT_ISN + 1),
            Some(TcpSeqNumber(fixture.server_isn + 1)),
            &[],
        ),
        3,
    );
    assert_eq!(fixture.socket().state(), tcp::State::CloseWait);

    pump_connection(fixture.socket(), &mut connection);

    assert!(connection.to_upstream.is_none());
    assert!(from_poll.try_recv().is_err());
}

#[test]
fn buffered_app_bytes_are_forwarded_before_the_sender_is_released() {
    let mut fixture = Fixture::new();
    let (mut connection, mut from_poll, _to_poll) = connection();
    fixture.inject(
        packet(
            TcpControl::Fin,
            TcpSeqNumber(CLIENT_ISN + 1),
            Some(TcpSeqNumber(fixture.server_isn + 1)),
            b"body",
        ),
        3,
    );

    pump_connection(fixture.socket(), &mut connection);

    assert_eq!(from_poll.try_recv().unwrap(), b"body");
    assert!(connection.to_upstream.is_none());
}

#[test]
fn a_socket_in_fin_wait_is_not_removed_before_the_peer_acks_the_fin() {
    let mut fixture = Fixture::new();
    let (mut connection, _from_poll, to_poll) = connection();
    to_poll.try_send(FromBridge::Eof).unwrap();
    to_poll.try_send(FromBridge::Done).unwrap();
    pump_connection(fixture.socket(), &mut connection);

    assert_eq!(fixture.socket().state(), tcp::State::FinWait1);
    assert!(!should_remove(&connection, fixture.socket()));
    fixture.poll(3);

    let fin_seq = fixture
        .outgoing()
        .iter()
        .find(|(control, _, _)| *control == TcpControl::Fin)
        .map(|(_, seq, _)| *seq)
        .expect("FIN");
    fixture.inject(
        packet(
            TcpControl::None,
            TcpSeqNumber(CLIENT_ISN + 1),
            Some(TcpSeqNumber(fin_seq.0 + 1)),
            &[],
        ),
        4,
    );

    assert_eq!(fixture.socket().state(), tcp::State::FinWait2);
    assert!(should_remove(&connection, fixture.socket()));
}

#[tokio::test]
async fn connect_first_skips_a_refused_candidate() {
    let dead = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live = listener.local_addr().unwrap();

    let (_stream, addr, _) = connect_first(&[dead, live]).await.unwrap();
    assert_eq!(addr, live);
}

#[tokio::test]
async fn connect_first_reports_a_failure_when_every_candidate_is_refused() {
    let dead = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap()
    };
    assert!(connect_first(&[dead]).await.is_err());
}

#[test]
fn pending_out_stops_at_the_ceiling_and_leaves_the_queue_holding_bytes() {
    let mut fixture = Fixture::new();
    let (to_upstream, _from_poll) = mpsc::channel(1);
    let (to_poll, from_upstream) = mpsc::channel(QUEUE);
    let mut connection = Connection {
        to_upstream: Some(to_upstream),
        from_upstream,
        pending_out: VecDeque::from(vec![0u8; MAX_PENDING_OUT]),
        closing: false,
        close_issued: false,
        done: false,
    };
    for _ in 0..QUEUE {
        to_poll
            .try_send(FromBridge::Data(vec![0u8; BUFFER]))
            .unwrap();
    }

    pump_connection(fixture.socket(), &mut connection);

    assert!(connection.pending_out.len() <= MAX_PENDING_OUT);
    assert!(
        connection.from_upstream.try_recv().is_ok(),
        "bytes past the ceiling must stay in the queue, not move into memory"
    );
}

#[test]
fn a_full_app_queue_stops_reading_instead_of_dropping_bytes() {
    let mut fixture = Fixture::new();
    fixture.inject(
        packet(
            TcpControl::None,
            TcpSeqNumber(CLIENT_ISN + 1),
            Some(TcpSeqNumber(fixture.server_isn + 1)),
            b"body",
        ),
        3,
    );
    assert!(fixture.socket().can_recv());

    let (to_upstream, mut from_poll) = mpsc::channel(1);
    let (_to_poll, from_upstream) = mpsc::channel(QUEUE);
    let mut connection = Connection {
        to_upstream: Some(to_upstream),
        from_upstream,
        pending_out: VecDeque::new(),
        closing: false,
        close_issued: false,
        done: false,
    };
    connection
        .to_upstream
        .as_ref()
        .unwrap()
        .try_send(b"queued".to_vec())
        .unwrap();

    pump_connection(fixture.socket(), &mut connection);
    assert!(
        fixture.socket().can_recv(),
        "a full queue must leave the app's bytes in the rx buffer"
    );
    assert_eq!(from_poll.try_recv().unwrap(), b"queued");

    pump_connection(fixture.socket(), &mut connection);
    assert_eq!(from_poll.try_recv().unwrap(), b"body");
}

mod first_stream_policy {
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use hakimi_core::cache::CacheManager;
    use hakimi_core::catalog::RemoteIpProvider;
    use hakimi_core::config::{ConfigManager, DomainRule, GroupConfig, RoutePolicy, VerifyMode};
    use hakimi_core::decision::{DecisionEngine, Prober};
    use hakimi_core::ip_tester::{ConnectError, ProbeSuccess};
    use hakimi_core::paths::Paths;
    use hakimi_core::resolver::{DohResolution, EchOutcome, IpResolver};
    use hakimi_core::status::StatusStore;
    use hakimi_core::strategy::TlsMode;
    use tokio::net::TcpListener;

    use super::super::{
        bridge, escalate, first_stream, forward_race, FromBridge, RaceOutcome, RetryState,
    };
    use crate::planner::{self, Selection};

    struct FixedIps(Vec<IpAddr>);
    impl RemoteIpProvider for FixedIps {
        fn remote_ips(&self, _domain: &str) -> Option<Arc<[IpAddr]>> {
            Some(self.0.clone().into())
        }
        fn has_ip_catalog(&self) -> bool {
            true
        }
    }

    struct NoDoh;
    #[async_trait]
    impl IpResolver for NoDoh {
        async fn doh_ips(&self, _domain: &str) -> anyhow::Result<DohResolution> {
            anyhow::bail!("no doh in this test")
        }
        async fn doh_ech_config(
            &self,
            _domain: &str,
            _allow_shared: bool,
        ) -> anyhow::Result<EchOutcome> {
            anyhow::bail!("no ech in this test")
        }
    }

    struct HangingDoh {
        calls: Arc<std::sync::atomic::AtomicUsize>,
        hit: Arc<tokio::sync::Notify>,
    }

    #[async_trait]
    impl IpResolver for HangingDoh {
        async fn doh_ips(&self, _domain: &str) -> anyhow::Result<DohResolution> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.hit.notify_one();
            std::future::pending().await
        }
        async fn doh_ech_config(
            &self,
            _domain: &str,
            _allow_shared: bool,
        ) -> anyhow::Result<EchOutcome> {
            anyhow::bail!("no ech in this test")
        }
    }

    struct NoProbe;
    #[async_trait]
    impl Prober for NoProbe {
        async fn probe_tls(
            &self,
            _ip: IpAddr,
            _port: u16,
            _domain: &str,
            _mode: TlsMode,
            _sni: Option<&str>,
            _ech: Option<&[u8]>,
            _verify: VerifyMode,
            _timeout: Duration,
        ) -> Result<ProbeSuccess, ConnectError> {
            Err(ConnectError::TlsReset("unused".into()))
        }
        async fn probe_tcp(
            &self,
            _ip: IpAddr,
            _port: u16,
            _timeout: Duration,
        ) -> Result<u64, ConnectError> {
            Err(ConnectError::TcpTimeout)
        }
    }

    fn engine_with_resolver(
        dir: &tempfile::TempDir,
        domain: &str,
        ips: Vec<IpAddr>,
        resolver: Arc<dyn IpResolver>,
    ) -> Arc<DecisionEngine> {
        let paths = Paths::new(dir.path());
        paths.ensure().unwrap();
        let config = Arc::new(ConfigManager::load_or_create(&paths).unwrap());
        config
            .upsert_group(GroupConfig {
                id: "race-test".into(),
                name: "Race Test".into(),
                domains: vec![DomainRule::new(domain)],
                enabled: true,
                homepage: None,
                default_route: RoutePolicy::direct(),
                verify: VerifyMode::Real,
                hidden: false,
            })
            .unwrap();
        let cache = Arc::new(CacheManager::load(paths.state_file()).unwrap());
        DecisionEngine::new(
            config,
            cache,
            Arc::new(FixedIps(ips)),
            resolver,
            Arc::new(NoProbe),
            Arc::new(StatusStore::new()),
        )
    }

    fn engine_for(dir: &tempfile::TempDir, domain: &str, ips: Vec<IpAddr>) -> Arc<DecisionEngine> {
        engine_with_resolver(dir, domain, ips, Arc::new(NoDoh))
    }

    async fn target_for(
        engine: &Arc<DecisionEngine>,
        domain: &str,
        port: u16,
    ) -> (Option<planner::Target>, Vec<std::net::SocketAddr>) {
        let Selection::Plan(target) = planner::select_target(engine, domain, port).await else {
            panic!("expected a direct plan for {domain}");
        };
        let candidates = vec![target.connect_to];
        (Some(*target), candidates)
    }

    fn hello(domain: &str) -> (Vec<Vec<u8>>, Vec<u8>) {
        let hello = crate::testutil::real_client_hello(domain);
        let mut gate = crate::gate::ClientHelloGate::new(4);
        match gate.feed(&hello) {
            crate::gate::GateResult::Fragmented {
                mut records,
                whole,
                trailing,
                ..
            } => {
                if !trailing.is_empty() {
                    records.push(trailing);
                }
                (records, whole)
            }
            other => panic!("expected a fragmented ClientHello, got {other:?}"),
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_healthy_first_plan_opens_exactly_one_upstream_socket() {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();

        let dir = tempfile::tempdir().unwrap();
        let domain = "example.com";
        let engine = engine_for(
            &dir,
            domain,
            vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        );
        let (mut target, mut candidates) = target_for(&engine, domain, port).await;
        assert_eq!(
            candidates[0].ip().to_string(),
            "127.0.0.1",
            "the ranked first candidate must lead"
        );
        let (records, whole) = hello(domain);

        let winner = first_stream(&mut target, &mut candidates, &records, Some(&whole)).await;
        assert!(
            winner.is_ok(),
            "the healthy first plan must dial: {:?}",
            winner.err()
        );
        tokio::time::timeout(Duration::from_secs(2), first.accept())
            .await
            .expect("the first candidate must receive the connection")
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(300), second.accept())
                .await
                .is_err(),
            "a healthy first plan must not open a second upstream socket"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_first_plan_escalates_to_the_next_candidate() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Only the second candidate is listening; 127.0.0.1 on the same port refuses.
        let second = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await.unwrap();
        let port = second.local_addr().unwrap().port();
        let reply = tokio::spawn(async move {
            let (mut stream, _) = second.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf).await;
            let _ = stream.write_all(b"R").await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let domain = "example.com";
        let engine = engine_for(
            &dir,
            domain,
            vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        );
        let (mut target, mut candidates) = target_for(&engine, domain, port).await;
        let (records, whole) = hello(domain);

        let winner = first_stream(&mut target, &mut candidates, &records, Some(&whole)).await;
        assert!(
            winner.is_ok(),
            "escalation must reach the second candidate: {:?}",
            winner.err()
        );
        reply.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn escalation_keeps_advancing_past_two_failed_candidates() {
        let third = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = third.local_addr().unwrap().port();

        let dir = tempfile::tempdir().unwrap();
        let domain = "example.com";
        let engine = engine_for(
            &dir,
            domain,
            vec![
                "0.0.0.1".parse().unwrap(),
                "224.0.0.1".parse().unwrap(),
                "127.0.0.1".parse().unwrap(),
            ],
        );
        let (mut target, mut candidates) = target_for(&engine, domain, port).await;
        assert_eq!(
            target.as_ref().unwrap().plan.ip.to_string(),
            "0.0.0.1",
            "the first two candidates must fail before the listener"
        );
        let passthrough = vec![b"GET / HTTP/1.1\r\n\r\n".to_vec()];

        let winner = first_stream(&mut target, &mut candidates, &passthrough, None).await;
        assert!(
            winner.is_ok(),
            "escalation must reach the listening third candidate: {:?}",
            winner.err()
        );
        tokio::time::timeout(Duration::from_secs(2), third.accept())
            .await
            .expect("the third candidate must receive the connection")
            .unwrap();
    }

    async fn spawn_replying_listener(listener: TcpListener) -> tokio::task::JoinHandle<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = stream.read(&mut buf).await;
                    let _ = stream.write_all(b"R").await;
                    tokio::time::sleep(Duration::from_millis(200)).await;
                });
            }
        })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn eof_before_first_byte_escalates_to_the_next_candidate() {
        use smoltcp::wire::IpAddress;
        use tokio::io::AsyncReadExt;
        use tokio::sync::mpsc;

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let domain = "example.com";
        let (records, _) = hello(domain);
        let expected_first: usize = records.iter().map(Vec::len).sum();
        let first_ends = tokio::spawn(async move {
            let (mut stream, _) = first.accept().await.unwrap();
            let mut buf = vec![0u8; expected_first];
            stream.read_exact(&mut buf).await.unwrap();
        });
        let second_replies = spawn_replying_listener(second).await;

        let dir = tempfile::tempdir().unwrap();
        let engine = engine_for(
            &dir,
            domain,
            vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        );
        let (from_poll, from_poll_rx) = mpsc::channel(4);
        let (to_poll, mut to_poll_rx) = mpsc::channel(8);
        let bridge_task = tokio::spawn(bridge(
            IpAddress::v4(127, 0, 0, 1),
            port,
            from_poll_rx,
            to_poll,
            engine,
        ));
        from_poll
            .send(crate::testutil::real_client_hello(domain))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(6), async {
            match to_poll_rx.recv().await {
                Some(FromBridge::Data(bytes)) => Some(bytes),
                Some(FromBridge::Eof | FromBridge::Failed(_) | FromBridge::Done) | None => None,
            }
        })
        .await
        .expect("bridge must answer within the deadline");
        assert_eq!(
            received.as_deref(),
            Some(&b"R"[..]),
            "EOF before the first reply must escalate, not end the bridge"
        );
        bridge_task.abort();
        first_ends.await.unwrap();
        second_replies.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reset_before_first_byte_escalates_to_the_next_candidate() {
        use smoltcp::wire::IpAddress;
        use std::os::fd::AsRawFd;
        use tokio::io::AsyncReadExt;
        use tokio::sync::mpsc;

        fn reset_on_drop(stream: &tokio::net::TcpStream) {
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: `linger` is valid for the call and the fd belongs to `stream`.
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    &linger as *const _ as *const libc::c_void,
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                );
            }
        }

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let domain = "example.com";
        let (records, _) = hello(domain);
        let expected_first: usize = records.iter().map(Vec::len).sum();
        let first_resets = tokio::spawn(async move {
            let (mut stream, _) = first.accept().await.unwrap();
            let mut buf = vec![0u8; expected_first];
            stream.read_exact(&mut buf).await.unwrap();
            reset_on_drop(&stream);
            drop(stream);
            drop(first);
        });
        let second_replies = spawn_replying_listener(second).await;

        let dir = tempfile::tempdir().unwrap();
        let engine = engine_for(
            &dir,
            domain,
            vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        );
        let (from_poll, from_poll_rx) = mpsc::channel(4);
        let (to_poll, mut to_poll_rx) = mpsc::channel(8);
        let bridge_task = tokio::spawn(bridge(
            IpAddress::v4(127, 0, 0, 1),
            port,
            from_poll_rx,
            to_poll,
            engine,
        ));
        from_poll
            .send(crate::testutil::real_client_hello(domain))
            .await
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(6), async {
            match to_poll_rx.recv().await {
                Some(FromBridge::Data(bytes)) => Some(bytes),
                Some(FromBridge::Eof | FromBridge::Failed(_) | FromBridge::Done) | None => None,
            }
        })
        .await
        .expect("bridge must answer within the deadline");
        assert_eq!(
            received.as_deref(),
            Some(&b"R"[..]),
            "RST before the first reply must escalate after same-address retries fail"
        );
        bridge_task.abort();
        first_resets.await.unwrap();
        second_replies.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_direct_plan_starts_a_background_doh_prefetch() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let hit = Arc::new(tokio::sync::Notify::new());
        let engine = engine_with_resolver(
            &dir,
            "example.com",
            vec!["127.0.0.1".parse().unwrap()],
            Arc::new(HangingDoh {
                calls: calls.clone(),
                hit: hit.clone(),
            }),
        );
        let selection = tokio::time::timeout(
            Duration::from_millis(500),
            planner::select_target(&engine, "example.com", 443),
        )
        .await
        .expect("the prefetch must not block selecting the first plan");
        assert!(matches!(selection, Selection::Plan(_)));
        tokio::time::timeout(Duration::from_millis(500), hit.notified())
            .await
            .expect("the direct plan must warm the DoH cache in the background");
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_decoy_switch_selects_the_independent_branch() {
        use smoltcp::wire::IpAddress;
        use tokio::sync::mpsc;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let domain = "example.com";
        let engine = engine_for(&dir, domain, vec!["127.0.0.1".parse().unwrap()]);
        let mut config = engine.config.snapshot().as_ref().clone();
        config.advanced.tun_decoy_sni = true;
        engine.config.update(config).unwrap();

        let (from_poll, from_poll_rx) = mpsc::channel(4);
        let (to_poll, mut to_poll_rx) = mpsc::channel(8);
        let bridge_task = tokio::spawn(bridge(
            IpAddress::v4(127, 0, 0, 1),
            port,
            from_poll_rx,
            to_poll,
            engine,
        ));
        from_poll
            .send(crate::testutil::real_client_hello(domain))
            .await
            .unwrap();

        let outcome = tokio::time::timeout(Duration::from_secs(2), to_poll_rx.recv())
            .await
            .expect("the bridge must answer");
        match outcome {
            Some(FromBridge::Failed(reason)) => {
                assert!(reason.contains("decoy SNI requires Android"), "{reason}");
            }
            _ => panic!("the decoy switch must not use the fragmentation path"),
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(200), listener.accept())
                .await
                .is_err(),
            "the decoy branch must not dial the fragmentation upstream"
        );
        bridge_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_closed_app_socket_cancels_pending_escalation() {
        use smoltcp::wire::IpAddress;
        use tokio::io::AsyncReadExt;
        use tokio::sync::{mpsc, oneshot};

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let domain = "example.com";
        let (records, _) = hello(domain);
        let expected_first: usize = records.iter().map(Vec::len).sum();
        let first_ends = tokio::spawn(async move {
            let (mut stream, _) = first.accept().await.unwrap();
            let mut buf = vec![0u8; expected_first];
            stream.read_exact(&mut buf).await.unwrap();
        });
        let (connected_tx, connected_rx) = oneshot::channel();
        let second_holds = tokio::spawn(async move {
            let (stream, _) = second.accept().await.unwrap();
            let _hold = stream;
            let _ = connected_tx.send(());
            tokio::time::sleep(Duration::from_secs(3)).await;
        });

        let dir = tempfile::tempdir().unwrap();
        let engine = engine_for(
            &dir,
            domain,
            vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        );
        let (from_poll, from_poll_rx) = mpsc::channel(4);
        let (to_poll, to_poll_rx) = mpsc::channel(8);
        let bridge_task = tokio::spawn(bridge(
            IpAddress::v4(127, 0, 0, 1),
            port,
            from_poll_rx,
            to_poll,
            engine,
        ));
        from_poll
            .send(crate::testutil::real_client_hello(domain))
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), connected_rx)
            .await
            .expect("the fallback candidate must be dialled")
            .unwrap();
        drop(to_poll_rx);

        tokio::time::timeout(Duration::from_millis(500), bridge_task)
            .await
            .expect("a closed app socket must cancel the racing escalation")
            .unwrap();
        first_ends.await.unwrap();
        second_holds.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_race_candidate_is_tried_with_every_shape() {
        use tokio::io::AsyncWriteExt;

        async fn collect(listener: TcpListener) -> usize {
            let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
            let mut streams = Vec::new();
            while let Ok(Ok((stream, _))) =
                tokio::time::timeout_at(deadline, listener.accept()).await
            {
                streams.push(stream);
            }
            let count = streams.len();
            for mut stream in streams {
                let _ = stream.write_all(b"R").await;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
            count
        }

        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        let second = TcpListener::bind((Ipv6Addr::LOCALHOST, port))
            .await
            .unwrap();
        let first_count = tokio::spawn(collect(first));
        let second_count = tokio::spawn(collect(second));

        let dir = tempfile::tempdir().unwrap();
        let domain = "example.com";
        let engine = engine_for(
            &dir,
            domain,
            vec!["127.0.0.1".parse().unwrap(), "::1".parse().unwrap()],
        );
        let (mut target, mut candidates) = target_for(&engine, domain, port).await;
        let (_records, whole) = hello(domain);
        let outcome = forward_race(&mut target, &mut candidates, &whole).await;
        assert!(matches!(outcome, RaceOutcome::Winner(_)));

        let first_connections = first_count.await.unwrap();
        let second_connections = second_count.await.unwrap();
        assert!(
            first_connections >= 2 && second_connections >= 2,
            "every candidate must receive every working shape, got {first_connections} and {second_connections}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn escalation_without_a_cursor_tries_the_remaining_candidates() {
        let live = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        let dead = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        let accept = tokio::spawn(async move {
            let (_stream, _) = live.accept().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        });

        let mut state = None;
        let mut candidates = vec![dead, live_addr];
        let result = escalate(
            &mut state,
            &mut candidates,
            &[b"GET / HTTP/1.1\r\n\r\n".to_vec()],
            None,
            &mut RetryState::default(),
            Some(dead),
            "first candidate failed".into(),
        )
        .await;
        assert!(
            result.is_ok(),
            "unmatched DoH fallback must try the remaining addresses: {:?}",
            result.err().map(|error| error.reason)
        );
        assert_eq!(candidates, vec![live_addr]);
        accept.await.unwrap();
    }
}

mod race_shapes {
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::super::{dial_disorder, dial_shape, disorder_split, hello_shapes, SPLIT1_MSS};

    #[test]
    fn every_racing_shape_preserves_the_original_handshake() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let end = 5 + u16::from_be_bytes([hello[3], hello[4]]) as usize;
        let payload = &hello[5..end];
        let shapes = hello_shapes(&hello);
        assert_eq!(
            shapes.iter().map(|shape| shape.label).collect::<Vec<_>>(),
            vec!["4r-lastdot", "fine-sni", "split1-misalign"]
        );
        for shape in shapes {
            let mut joined = Vec::new();
            for record in &shape.records {
                assert_eq!(record[0], 0x16);
                assert_eq!(record[1], 0x03);
                let len = u16::from_be_bytes([record[3], record[4]]) as usize;
                assert_eq!(record.len(), 5 + len);
                joined.extend_from_slice(&record[5..]);
            }
            assert_eq!(
                joined, payload,
                "shape {} corrupted the ClientHello",
                shape.label
            );
        }
    }

    #[test]
    fn fine_sni_splits_the_name_into_three_byte_records() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let shapes = hello_shapes(&hello);
        let fine = shapes
            .iter()
            .find(|shape| shape.label == "fine-sni")
            .unwrap();
        let name_records: Vec<usize> = fine.records[1..fine.records.len() - 1]
            .iter()
            .map(|record| record.len() - 5)
            .collect();
        assert!(!name_records.is_empty() && name_records.iter().all(|len| *len <= 3));
        assert!(name_records.len() > 3);
        assert!(!fine.ack);
        assert!(!fine.records.is_empty());
        assert_eq!(fine.records[0][2], 0x04);
    }

    #[test]
    fn split1_starts_with_one_byte_and_uses_small_segments() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let shapes = hello_shapes(&hello);
        let split1 = shapes
            .iter()
            .find(|shape| shape.label == "split1-misalign")
            .unwrap();
        assert_eq!(split1.records[0][3..5], [0, 1]);
        assert_eq!(split1.records[0][5], 0x01);
        assert_eq!(split1.records[0][2], 0x04);
        assert_eq!(split1.mss, Some(SPLIT1_MSS));
        assert!(
            split1.mss.unwrap() >= 88,
            "Linux rejects smaller TCP_MAXSEG"
        );
        for record in &split1.records[1..] {
            assert!(
                record.len() > SPLIT1_MSS as usize,
                "each rest record must exceed the MSS so its TCP segments split it"
            );
        }
        assert!(!split1.ack);
        assert!(split1.gap_ms > 0);
    }

    #[test]
    fn record_shapes_ack_gate_while_fine_shapes_do_not() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let shapes = hello_shapes(&hello);
        for shape in &shapes {
            assert!(
                shape.gap_ms > 0,
                "{} must pause between records",
                shape.label
            );
            assert_eq!(
                shape.records[0][2], 0x04,
                "{} must use the TLS 1.3 record header",
                shape.label
            );
        }
        let four = shapes
            .iter()
            .find(|shape| shape.label == "4r-lastdot")
            .unwrap();
        assert!(four.ack);
    }

    #[test]
    fn the_disorder_split_lands_inside_the_hostname() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let split = disorder_split(&hello).unwrap();
        let parsed = crate::client_hello::parse_client_hello(&hello).unwrap();
        assert!(split > parsed.sni_range.start && split < parsed.sni_range.end);
        assert!(disorder_split(b"GET / HTTP/1.1\r\n\r\n").is_none());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dial_disorder_sends_the_whole_hello_in_two_parts() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let split = disorder_split(&hello).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let expected = hello.clone();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut got = vec![0u8; expected.len()];
            stream.read_exact(&mut got).await.unwrap();
            got
        });
        let (_stream, _) = dial_disorder(addr, &hello, split).await.unwrap();
        assert_eq!(server.await.unwrap(), hello);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn every_racing_shape_writes_records_then_trailing_and_keeps_the_reply() {
        let hello = crate::testutil::real_client_hello("www.example.com");
        let shapes = hello_shapes(&hello);
        let trailing = b"\x17\x03\x03\x00\x05EARLY".to_vec();
        for shape in shapes {
            let expected: Vec<u8> = shape
                .records
                .iter()
                .flat_map(|record| record.iter().copied())
                .chain(trailing.iter().copied())
                .collect();
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let label = shape.label;
            let expected_len = expected.len();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut got = vec![0u8; expected_len];
                stream.read_exact(&mut got).await.unwrap();
                stream.write_all(b"R").await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                got
            });
            let (mut stream, _) = dial_shape(
                addr,
                shape.records,
                &trailing,
                shape.ack,
                shape.mss,
                shape.gap_ms,
            )
            .await
            .unwrap_or_else(|| panic!("{label} shape must finish"));
            let mut reply = [0u8; 1];
            tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut reply))
                .await
                .unwrap_or_else(|_| panic!("{label} reply timed out"))
                .unwrap();
            assert_eq!(reply[0], b'R', "{label}: peek must not consume the reply");
            assert_eq!(
                server.await.unwrap(),
                expected,
                "{label}: trailing bytes lost"
            );
        }
    }
}
