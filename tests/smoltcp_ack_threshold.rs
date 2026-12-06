//! The immediate-ACK threshold, read off the wire.
//!
//! Two smoltcp interfaces joined by in-memory links, one segment delivered
//! per poll on a manual clock. The receiver's ACKs are read as packets, for an
//! in-order stream, a stream with a gap, and a stream that stops short of the
//! threshold, and the default is shown to emit exactly the packets of a socket
//! that never had the setting touched.

use std::collections::VecDeque;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket,
};

const MTU: usize = 1500;
/// 1500 less the IPv4 and TCP headers; both ends advertise it.
const MSS: usize = 1460;
const SENDER: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const RECEIVER: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);
const PORT: u16 = 80;

/// One end's link: what was handed to it, and what it composed.
#[derive(Default)]
struct Link {
    inbound: VecDeque<Vec<u8>>,
    outbound: Vec<Vec<u8>>,
}

struct Rx(Vec<u8>);
struct Tx<'a>(&'a mut Vec<Vec<u8>>);

impl phy::RxToken for Rx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        f(&self.0)
    }
}

impl phy::TxToken for Tx<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut packet = vec![0u8; len];
        let result = f(&mut packet);
        self.0.push(packet);
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Rx;
    type TxToken<'a> = Tx<'a>;

    fn receive(&mut self, _: Instant) -> Option<(Rx, Tx<'_>)> {
        let packet = self.inbound.pop_front()?;
        Some((Rx(packet), Tx(&mut self.outbound)))
    }

    fn transmit(&mut self, _: Instant) -> Option<Tx<'_>> {
        Some(Tx(&mut self.outbound))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = MTU;
        capabilities
    }
}

struct End {
    iface: Interface,
    link: Link,
    sockets: SocketSet<'static>,
    handle: SocketHandle,
}

impl End {
    fn new(address: Ipv4Address, socket: tcp::Socket<'static>) -> Self {
        let mut link = Link::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::ZERO);
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(address), 24))
                .unwrap();
        });
        let mut sockets = SocketSet::new(Vec::new());
        let handle = sockets.add(socket);
        Self {
            iface,
            link,
            sockets,
            handle,
        }
    }

    fn socket(&mut self) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(self.handle)
    }

    /// Poll at `now` and take what was composed.
    fn poll(&mut self, now: Instant) -> Vec<Vec<u8>> {
        self.iface.poll(now, &mut self.link, &mut self.sockets);
        std::mem::take(&mut self.link.outbound)
    }
}

/// What the receiver sent: its ACK number, and whether it carried data.
fn ack_of(packet: &[u8]) -> (u32, usize) {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    assert_eq!(ip.next_header(), IpProtocol::Tcp);
    let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
    assert!(tcp.ack());
    (tcp.ack_number().0 as u32, tcp.payload().len())
}

fn seq_of(packet: &[u8]) -> u32 {
    let ip = Ipv4Packet::new_checked(packet).unwrap();
    TcpPacket::new_checked(ip.payload()).unwrap().seq_number().0 as u32
}

/// A connected pair: the receiver with `threshold` applied (or left alone),
/// the sender holding `segments` full segments queued and sent, and the
/// time reached. Returns the sender's data segments, in order, undelivered.
fn connected(threshold: Option<u16>, segments: usize) -> (End, End, Vec<Vec<u8>>, Instant) {
    let buffer = || tcp::SocketBuffer::new(vec![0u8; 256 * 1024]);
    let mut receiver_socket = tcp::Socket::new(buffer(), buffer());
    if let Some(threshold) = threshold {
        receiver_socket.set_ack_threshold(threshold);
    }
    receiver_socket.listen(PORT).unwrap();
    let mut receiver = End::new(RECEIVER, receiver_socket);
    let mut sender = End::new(SENDER, tcp::Socket::new(buffer(), buffer()));
    let context = sender.iface.context();
    sender
        .sockets
        .get_mut::<tcp::Socket>(sender.handle)
        .connect(context, (IpAddress::Ipv4(RECEIVER), PORT), 49152)
        .unwrap();

    // Handshake, at one instant: SYN, SYN-ACK, ACK.
    let mut now = Instant::ZERO;
    for _ in 0..3 {
        let to_receiver = sender.poll(now);
        receiver.link.inbound.extend(to_receiver);
        let to_sender = receiver.poll(now);
        sender.link.inbound.extend(to_sender);
    }
    let _ = sender.poll(now);
    assert_eq!(sender.socket().state(), tcp::State::Established);
    assert_eq!(receiver.socket().state(), tcp::State::Established);

    // Let any handshake ACK timer run out, then queue the stream.
    now += Duration::from_millis(100);
    assert!(receiver.poll(now).is_empty());
    let data = vec![7u8; segments * MSS];
    assert_eq!(sender.socket().send_slice(&data).unwrap(), data.len());
    let stream = sender.poll(now);
    assert_eq!(stream.len(), segments, "every segment leaves in one poll");
    (receiver, sender, stream, now)
}

/// Deliver `packets` to the receiver one per poll at `now`, and return, per
/// delivery, the ACK numbers it sent straight away (relative to the stream's
/// first byte).
fn deliver(receiver: &mut End, packets: &[Vec<u8>], now: Instant, base: u32) -> Vec<Vec<u32>> {
    packets
        .iter()
        .map(|packet| {
            receiver.link.inbound.push_back(packet.clone());
            receiver
                .poll(now)
                .iter()
                .map(|sent| {
                    let (ack, payload) = ack_of(sent);
                    assert_eq!(payload, 0, "the receiver only acknowledges");
                    ack.wrapping_sub(base)
                })
                .collect()
        })
        .collect()
}

#[test]
fn in_order_stream_is_acked_every_threshold_plus_one_segments() {
    for threshold in [1u16, 2, 8] {
        let period = usize::from(threshold) + 1;
        let segments = 3 * period + 1;
        let (mut receiver, _sender, stream, now) = connected(Some(threshold), segments);
        let base = seq_of(&stream[0]);
        let acks = deliver(&mut receiver, &stream, now, base);
        for (index, sent) in acks.iter().enumerate() {
            let expected: Vec<u32> = if (index + 1) % period == 0 {
                vec![((index + 1) * MSS) as u32]
            } else {
                Vec::new()
            };
            assert_eq!(sent, &expected, "threshold {threshold}, segment {index}");
        }
        // The last segment is held until the delayed-ACK timer runs out.
        assert!(receiver.poll(now + Duration::from_millis(9)).is_empty());
        let late: Vec<u32> = receiver
            .poll(now + Duration::from_millis(10))
            .iter()
            .map(|sent| ack_of(sent).0.wrapping_sub(base))
            .collect();
        assert_eq!(late, vec![(segments * MSS) as u32], "threshold {threshold}");
    }
}

#[test]
fn a_gap_and_its_fill_are_acked_at_once() {
    for threshold in [2u16, 8] {
        let (mut receiver, _sender, stream, now) = connected(Some(threshold), 3);
        let base = seq_of(&stream[0]);
        // Segment 1 is lost; 2 arrives out of order, then 1 is resent.
        let order = [stream[0].clone(), stream[2].clone(), stream[1].clone()];
        let acks = deliver(&mut receiver, &order, now, base);
        assert_eq!(
            acks,
            vec![vec![], vec![MSS as u32], vec![(3 * MSS) as u32]],
            "threshold {threshold}"
        );
        assert!(receiver.poll(now + Duration::from_millis(10)).is_empty());
    }
}

#[test]
fn a_stream_short_of_the_threshold_is_acked_by_the_timer() {
    for threshold in [2u16, 8] {
        let held = usize::from(threshold);
        let (mut receiver, _sender, stream, now) = connected(Some(threshold), held);
        let base = seq_of(&stream[0]);
        let acks = deliver(&mut receiver, &stream, now, base);
        assert!(acks.iter().all(Vec::is_empty), "threshold {threshold}");
        assert!(receiver.poll(now + Duration::from_millis(9)).is_empty());
        let late: Vec<u32> = receiver
            .poll(now + Duration::from_millis(10))
            .iter()
            .map(|sent| ack_of(sent).0.wrapping_sub(base))
            .collect();
        assert_eq!(late, vec![(held * MSS) as u32], "threshold {threshold}");
    }
}

/// The default threshold changes no packet: a receiver whose setting was
/// never touched and one set to 1 send byte-identical packets for the same
/// in-order stream, gap and timer expiry.
#[test]
fn default_threshold_sends_the_same_packets_as_an_untouched_socket() {
    let run = |threshold: Option<u16>| {
        let (mut receiver, _sender, stream, now) = connected(threshold, 7);
        let mut sent = Vec::new();
        for packet in [0usize, 1, 3, 2, 4, 5] {
            receiver.link.inbound.push_back(stream[packet].clone());
            sent.extend(receiver.poll(now));
        }
        receiver.link.inbound.push_back(stream[6].clone());
        sent.extend(receiver.poll(now));
        sent.extend(receiver.poll(now + Duration::from_millis(10)));
        sent
    };
    let untouched = run(None);
    assert!(!untouched.is_empty());
    assert_eq!(untouched, run(Some(1)));
}
