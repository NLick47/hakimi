use std::cell::RefCell;
use std::rc::Rc;

use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket,
    TcpRepr, TcpSeqNumber,
};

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

fn syn_packet(client: Ipv4Address, target: Ipv4Address, dport: u16) -> Vec<u8> {
    let tcp_repr = TcpRepr {
        src_port: 51000,
        dst_port: dport,
        control: TcpControl::Syn,
        seq_number: TcpSeqNumber(1000),
        ack_number: None,
        window_len: 64240,
        window_scale: Some(7),
        max_seg_size: Some(1460),
        sack_permitted: true,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload: &[],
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
            &IpAddress::v4(
                client.octets()[0],
                client.octets()[1],
                client.octets()[2],
                client.octets()[3],
            ),
            &IpAddress::v4(
                target.octets()[0],
                target.octets()[1],
                target.octets()[2],
                target.octets()[3],
            ),
            &Default::default(),
        );
    }
    buf
}

/// A SYN to an arbitrary public IP must get a SYN-ACK sourced from that IP.
#[test]
fn a_syn_to_an_arbitrary_public_ip_gets_a_syn_ack_from_that_ip() {
    let client = Ipv4Address::new(172, 19, 0, 2);
    let target = Ipv4Address::new(93, 184, 216, 34); // cloudflare-dns.com
    let caps = Rc::new(RefCell::new(Caps::default()));
    let syn = syn_packet(client, target, 443);
    caps.borrow_mut().rx = Some(syn);
    let mut device = MockDevice { caps: caps.clone() };

    let mut config = Config::new(smoltcp::wire::HardwareAddress::Ip);
    config.random_seed = 1;
    let mut iface = Interface::new(config, &mut device, Instant::now());
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(IpAddress::v4(172, 19, 0, 1), 30))
            .unwrap();
    });
    iface.set_any_ip(true);

    let rx_buf = tcp::SocketBuffer::new(vec![0u8; 4096]);
    let tx_buf = tcp::SocketBuffer::new(vec![0u8; 4096]);
    let mut socket = tcp::Socket::new(rx_buf, tx_buf);
    socket.listen(443).unwrap();
    let mut sockets = SocketSet::new(vec![]);
    sockets.add(socket);

    iface.poll(Instant::now(), &mut device, &mut sockets);

    let tx = caps.borrow().tx.clone();
    assert!(!tx.is_empty(), "smoltcp must answer the SYN");
    let reply = Ipv4Packet::new_unchecked(&tx[0]);
    let reply_repr = Ipv4Repr::parse(&reply, &Default::default()).unwrap();
    assert_eq!(
        reply_repr.src_addr, target,
        "SYN-ACK must come from the original target IP"
    );
    assert_eq!(reply_repr.dst_addr, client);
    assert_eq!(reply_repr.next_header, IpProtocol::Tcp);
    let tcp = TcpPacket::new_unchecked(reply.payload());
    let tcp_repr = TcpRepr::parse(
        &tcp,
        &IpAddress::v4(
            reply_repr.src_addr.octets()[0],
            reply_repr.src_addr.octets()[1],
            reply_repr.src_addr.octets()[2],
            reply_repr.src_addr.octets()[3],
        ),
        &IpAddress::v4(
            reply_repr.dst_addr.octets()[0],
            reply_repr.dst_addr.octets()[1],
            reply_repr.dst_addr.octets()[2],
            reply_repr.dst_addr.octets()[3],
        ),
        &Default::default(),
    )
    .unwrap();
    assert_eq!(tcp_repr.control, TcpControl::Syn);
    assert!(tcp_repr.ack_number.is_some(), "SYN-ACK must carry an ACK");
}
