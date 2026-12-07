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

fn connection() -> (Connection, mpsc::Receiver<Vec<u8>>, mpsc::Sender<FromBridge>) {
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
    to_poll.try_send(FromBridge::Data(b"tail".to_vec())).unwrap();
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
