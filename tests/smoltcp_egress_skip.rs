//! The egress skip, read off the wire.
//!
//! Two smoltcp interfaces joined by in-memory links on a manual clock, both
//! polled every millisecond, so every socket is offered to egress on every
//! pass. Each scenario records every packet either end emits, with its time,
//! and each end's `poll_at` whenever it changes. The same scenario runs with
//! the skip off and on (`Interface::set_egress_skip`) and the two records
//! must match line for line. The record with the skip on is also written
//! under `CARGO_TARGET_TMPDIR`.

use std::collections::VecDeque;
use std::fmt::Write as _;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::{dns, tcp, udp};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{
    DnsQueryType, HardwareAddress, IpAddress, IpCidr, IpEndpoint, IpProtocol, Ipv4Address,
    Ipv4Packet, TcpPacket, UdpPacket,
};

const MTU: usize = 1500;
const A: Ipv4Address = Ipv4Address::new(10, 0, 0, 1);
const B: Ipv4Address = Ipv4Address::new(10, 0, 0, 2);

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
    last_poll_at: Option<Option<Instant>>,
}

impl End {
    fn new(address: Ipv4Address, skip: bool) -> Self {
        let mut link = Link::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::ZERO);
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(address), 24))
                .unwrap();
        });
        iface.set_egress_skip(skip);
        Self {
            iface,
            link,
            sockets: SocketSet::new(Vec::new()),
            last_poll_at: None,
        }
    }

    fn tcp(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(handle)
    }

    fn udp(&mut self, handle: SocketHandle) -> &mut udp::Socket<'static> {
        self.sockets.get_mut::<udp::Socket>(handle)
    }

    fn listen(&mut self, port: u16, buffer: usize) -> SocketHandle {
        let mut socket = tcp_socket(buffer);
        socket.listen(port).unwrap();
        self.sockets.add(socket)
    }

    fn connect(&mut self, to: Ipv4Address, port: u16, local: u16, buffer: usize) -> SocketHandle {
        let mut socket = tcp_socket(buffer);
        socket
            .connect(self.iface.context(), (IpAddress::Ipv4(to), port), local)
            .unwrap();
        self.sockets.add(socket)
    }

    fn bind_udp(&mut self, port: u16) -> SocketHandle {
        let buffer =
            || udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 8], vec![0u8; 8 * 1024]);
        let mut socket = udp::Socket::new(buffer(), buffer());
        socket.bind(port).unwrap();
        self.sockets.add(socket)
    }
}

fn tcp_socket(buffer: usize) -> tcp::Socket<'static> {
    tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; buffer]),
        tcp::SocketBuffer::new(vec![0u8; buffer]),
    )
}

/// Decides, per packet A emits, whether the link loses it.
type Loss = Box<dyn FnMut(&[u8]) -> bool>;

/// Two ends, their record, and the clock.
struct World {
    a: End,
    b: End,
    now: u64,
    record: Vec<String>,
    lose: Loss,
}

impl World {
    fn new(skip: bool) -> Self {
        Self {
            a: End::new(A, skip),
            b: End::new(B, skip),
            now: 0,
            record: Vec::new(),
            lose: Box::new(|_| false),
        }
    }

    fn now(&self) -> Instant {
        Instant::from_millis(self.now as i64)
    }

    /// Poll A then B at the current time, carry what they emitted, record
    /// it, and advance the clock by a millisecond.
    fn step(&mut self) {
        let now = self.now();
        self.a
            .iface
            .poll(now, &mut self.a.link, &mut self.a.sockets);
        for packet in std::mem::take(&mut self.a.link.outbound) {
            let lost = (self.lose)(&packet);
            self.record.push(format!(
                "{} A{} {}",
                self.now,
                if lost { " lost" } else { "" },
                hex(&packet)
            ));
            if !lost {
                self.b.link.inbound.push_back(packet);
            }
        }
        self.b
            .iface
            .poll(now, &mut self.b.link, &mut self.b.sockets);
        for packet in std::mem::take(&mut self.b.link.outbound) {
            self.record.push(format!("{} B {}", self.now, hex(&packet)));
            self.a.link.inbound.push_back(packet);
        }
        for (name, end) in [("A", &mut self.a), ("B", &mut self.b)] {
            let poll_at = end.iface.poll_at(now, &end.sockets);
            if end.last_poll_at != Some(poll_at) {
                end.last_poll_at = Some(poll_at);
                self.record.push(format!(
                    "{} {name} poll_at {:?}",
                    self.now,
                    poll_at.map(|at| at.total_millis())
                ));
            }
        }
        self.now += 1;
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

/// A recorded packet: time, sender, bytes.
fn packets(record: &[String]) -> Vec<(u64, char, Vec<u8>)> {
    record
        .iter()
        .filter_map(|line| {
            let mut parts = line.split(' ');
            let time = parts.next()?.parse().ok()?;
            let side = match parts.next()? {
                "A" => 'A',
                "B" => 'B',
                _ => return None,
            };
            let rest: Vec<&str> = parts.collect();
            if rest.first() == Some(&"poll_at") {
                return None;
            }
            Some((time, side, unhex(rest.last()?)))
        })
        .collect()
}

/// TCP view of a packet: (source port, destination port, seq, flags FIN/SYN, payload).
fn tcp_of(packet: &[u8]) -> Option<(u16, u16, u32, bool, Vec<u8>)> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    Some((
        tcp.src_port(),
        tcp.dst_port(),
        tcp.seq_number().0 as u32,
        tcp.fin(),
        tcp.payload().to_vec(),
    ))
}

fn udp_dst_of(packet: &[u8]) -> Option<u16> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Udp {
        return None;
    }
    Some(UdpPacket::new_checked(ip.payload()).ok()?.dst_port())
}

/// Write `record` under `CARGO_TARGET_TMPDIR`, to be read after a run.
fn keep(name: &str, record: &[String]) {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("egress-skip-{name}.record"));
    std::fs::write(path, record.join("\n")).unwrap();
}

fn assert_same(off: &[String], on: &[String]) {
    if let Some(at) = off.iter().zip(on).position(|(left, right)| left != right) {
        panic!(
            "line {at} differs\n  off: {}\n  on:  {}",
            &off[at][..off[at].len().min(200)],
            &on[at][..on[at].len().min(200)]
        );
    }
    assert_eq!(off.len(), on.len(), "one record is longer");
}

const BULK: usize = 1024 * 1024;
const BULK_PORT: u16 = 1000;
const KEEP_PORT: u16 = 1001;
const LATE_PORT: u16 = 1002;
const IDLE_PORTS: std::ops::Range<u16> = 1010..1020;
const UDP_B: u16 = 2000;
const UDP_A: u16 = 3000;
const LATE_AT: u64 = 12_000;
const LATE_DATA: &[u8] = b"sent after twelve idle seconds";

/// Handshakes, a bulk transfer each way with one segment lost, delayed ACKs,
/// a keep-alive connection, ten idle connections, one connection idle until
/// it sends late, UDP both ways, and both ends closing the bulk connection
/// through TIME-WAIT.
fn streams(skip: bool) -> Vec<String> {
    let mut world = World::new(skip);
    let pattern: Vec<u8> = (0..BULK).map(|i| (i % 251) as u8).collect();

    let b_bulk = world.b.listen(BULK_PORT, 256 * 1024);
    let b_keep = world.b.listen(KEEP_PORT, 4096);
    let b_late = world.b.listen(LATE_PORT, 4096);
    for port in IDLE_PORTS {
        world.b.listen(port, 4096);
    }
    let b_udp = world.b.bind_udp(UDP_B);

    let a_bulk = world.a.connect(B, BULK_PORT, 50_000, 256 * 1024);
    let a_keep = world.a.connect(B, KEEP_PORT, 50_001, 4096);
    world
        .a
        .tcp(a_keep)
        .set_keep_alive(Some(Duration::from_millis(500)));
    let a_late = world.a.connect(B, LATE_PORT, 50_002, 4096);
    for (i, port) in IDLE_PORTS.enumerate() {
        world.a.connect(B, port, 50_100 + i as u16, 4096);
    }
    let a_udp = world.a.bind_udp(UDP_A);

    // Lose the 30th full data segment A sends on the bulk connection.
    let mut full_segments = 0;
    world.lose = Box::new(move |packet| match tcp_of(packet) {
        Some((50_000, BULK_PORT, _, _, payload)) if payload.len() >= 1000 => {
            full_segments += 1;
            full_segments == 30
        }
        _ => false,
    });

    let (mut a_sent, mut b_sent, mut a_got, mut b_got) = (0, 0, 0, 0);
    let (mut a_closed, mut b_closed) = (false, false);
    let mut scratch = vec![0u8; 256 * 1024];
    for _ in 0..25_000 {
        let now = world.now;
        if a_sent < BULK && world.a.tcp(a_bulk).may_send() {
            a_sent += world.a.tcp(a_bulk).send_slice(&pattern[a_sent..]).unwrap();
        }
        if b_sent < BULK && world.b.tcp(b_bulk).may_send() {
            b_sent += world.b.tcp(b_bulk).send_slice(&pattern[b_sent..]).unwrap();
        }
        if now.is_multiple_of(50) {
            while world.a.tcp(a_bulk).can_recv() {
                a_got += world.a.tcp(a_bulk).recv_slice(&mut scratch).unwrap();
            }
            while world.b.tcp(b_bulk).can_recv() {
                b_got += world.b.tcp(b_bulk).recv_slice(&mut scratch).unwrap();
            }
        }
        if !a_closed && a_sent == BULK {
            world.a.tcp(a_bulk).close();
            a_closed = true;
        }
        if !b_closed && b_sent == BULK && b_got == BULK {
            world.b.tcp(b_bulk).close();
            b_closed = true;
        }
        if now == LATE_AT {
            world.a.tcp(a_late).send_slice(LATE_DATA).unwrap();
        }
        if now == 3_000 || now == 7_000 {
            let to = IpEndpoint::new(IpAddress::Ipv4(B), UDP_B);
            world.a.udp(a_udp).send_slice(&[now as u8; 64], to).unwrap();
        }
        if world.b.sockets.get::<udp::Socket>(b_udp).can_recv() {
            let (length, from) = world.b.udp(b_udp).recv_slice(&mut scratch).unwrap();
            let reply = scratch[..length].to_vec();
            world
                .b
                .udp(b_udp)
                .send_slice(&reply, from.endpoint)
                .unwrap();
        }
        if world.a.sockets.get::<udp::Socket>(a_udp).can_recv() {
            world.a.udp(a_udp).recv_slice(&mut scratch).unwrap();
        }
        if world.b.sockets.get::<tcp::Socket>(b_late).can_recv() {
            world.b.tcp(b_late).recv_slice(&mut scratch).unwrap();
        }
        world.step();
    }

    let a_keep_state = world.a.tcp(a_keep).state();
    let b_keep_state = world.b.tcp(b_keep).state();
    world.record.push(format!(
        "end a_sent={a_sent} b_sent={b_sent} a_got={a_got} b_got={b_got} \
         a_bulk={} b_bulk={} a_keep={a_keep_state} b_keep={b_keep_state}",
        world.a.tcp(a_bulk).state(),
        world.b.tcp(b_bulk).state(),
    ));
    world.record
}

#[test]
fn the_skip_emits_the_same_packets_at_the_same_times_for_streams() {
    let record = streams(true);
    keep("streams", &record);

    let last = record.last().unwrap();
    assert!(
        last.starts_with(&format!(
            "end a_sent={BULK} b_sent={BULK} a_got={BULK} b_got={BULK} a_bulk=CLOSED b_bulk=CLOSED"
        )),
        "{last}"
    );

    let packets = packets(&record);
    let mut seen = std::collections::HashSet::new();
    let mut retransmitted = false;
    let mut keep_alives = 0;
    let (mut a_fin, mut b_fin) = (false, false);
    let mut late = None;
    let mut udp = 0;
    for (time, side, bytes) in &packets {
        if let Some((source, destination, seq, fin, payload)) = tcp_of(bytes) {
            if *side == 'A' && source == 50_000 && !payload.is_empty() && !seen.insert(seq) {
                retransmitted = true;
            }
            if *side == 'A' && destination == KEEP_PORT && payload.len() == 1 {
                keep_alives += 1;
            }
            if fin && source == 50_000 {
                a_fin = true;
            }
            if fin && source == BULK_PORT {
                b_fin = true;
            }
            if destination == LATE_PORT && payload == LATE_DATA {
                late = Some(*time);
            }
        } else if udp_dst_of(bytes).is_some() {
            udp += 1;
        }
    }
    assert!(retransmitted, "the lost segment was never sent again");
    assert!(keep_alives >= 40, "only {keep_alives} keep-alives");
    assert!(a_fin && b_fin, "both ends close");
    assert_eq!(late, Some(LATE_AT));
    assert_eq!(udp, 4);

    assert_same(&streams(false), &record);
}

const DNS_START: u64 = 1_000;

/// A DNS query to a server that never answers while a TCP connection sends
/// every 100 ms. The query times out at its `timeout_at` (start + 10 s),
/// five seconds before its next retransmission; the other traffic is what
/// makes the stack notice. The query is restarted the moment it fails.
fn dns_window(skip: bool) -> Vec<String> {
    let mut world = World::new(skip);

    let b_tcp = world.b.listen(BULK_PORT, 4096);
    let b_server = world.b.bind_udp(53);
    let a_tcp = world.a.connect(B, BULK_PORT, 50_000, 4096);
    let a_dns = world
        .a
        .sockets
        .add(dns::Socket::new(&[IpAddress::Ipv4(B)], vec![None, None]));

    let mut scratch = vec![0u8; 4096];
    let mut query = None;
    let mut restarted = false;
    for _ in 0..20_000 {
        let now = world.now;
        if now.is_multiple_of(100) && world.a.tcp(a_tcp).may_send() {
            world.a.tcp(a_tcp).send_slice(&[1u8; 100]).unwrap();
        }
        if world.b.sockets.get::<tcp::Socket>(b_tcp).can_recv() {
            world.b.tcp(b_tcp).recv_slice(&mut scratch).unwrap();
        }
        if world.b.sockets.get::<udp::Socket>(b_server).can_recv() {
            world.b.udp(b_server).recv_slice(&mut scratch).unwrap();
        }
        if now == DNS_START {
            let socket = world.a.sockets.get_mut::<dns::Socket>(a_dns);
            query = Some(
                socket
                    .start_query(world.a.iface.context(), "weaver.test", DnsQueryType::A)
                    .unwrap(),
            );
        }
        if let Some(handle) = query {
            let socket = world.a.sockets.get_mut::<dns::Socket>(a_dns);
            match socket.get_query_result(handle) {
                Err(dns::GetQueryResultError::Pending) => {}
                Err(dns::GetQueryResultError::Failed) => {
                    world.record.push(format!("{now} query failed"));
                    query = None;
                    if !restarted {
                        restarted = true;
                        query = Some(
                            socket
                                .start_query(
                                    world.a.iface.context(),
                                    "weaver.test",
                                    DnsQueryType::A,
                                )
                                .unwrap(),
                        );
                    }
                }
                Ok(addresses) => panic!("no server answers, yet got {addresses:?}"),
            }
        }
        world.step();
    }
    world.record
}

#[test]
fn the_skip_emits_the_same_packets_at_the_same_times_for_a_dns_timeout() {
    let record = dns_window(true);
    keep("dns", &record);

    let failures: Vec<u64> = record
        .iter()
        .filter_map(|line| line.strip_suffix(" query failed")?.parse().ok())
        .collect();
    // Upstream compares `timeout_at < now`, so the poll at start + 10.001 s
    // fails the query and the application sees it on its next turn; the next
    // retransmission would have been at start + 15 s.
    assert_eq!(
        failures.first(),
        Some(&(DNS_START + 10_002)),
        "{failures:?}"
    );

    let queries: Vec<u64> = packets(&record)
        .into_iter()
        .filter(|(_, side, bytes)| *side == 'A' && udp_dst_of(bytes) == Some(53))
        .map(|(time, _, _)| time)
        .collect();
    let first = DNS_START;
    assert_eq!(
        &queries[..5],
        &[
            first,
            first + 1_000,
            first + 3_000,
            first + 7_000,
            first + 10_002
        ],
        "the restarted query goes out the moment the first one fails"
    );

    assert_same(&dns_window(false), &record);
}

const MOVED: Ipv4Address = Ipv4Address::new(10, 0, 0, 3);

/// An idle connection whose local address is taken off A's interface. The
/// socket has nothing due, so only the address change can make the stack
/// look at it again; upstream resets it on the next pass.
fn address_change(skip: bool) -> Vec<String> {
    let mut world = World::new(skip);
    world.b.listen(BULK_PORT, 4096);
    let a_tcp = world.a.connect(B, BULK_PORT, 50_000, 4096);

    let mut state = None;
    for _ in 0..3_000 {
        if world.now == 2_000 {
            world.a.iface.update_ip_addrs(|addresses| {
                addresses.clear();
                addresses
                    .push(IpCidr::new(IpAddress::Ipv4(MOVED), 24))
                    .unwrap();
            });
        }
        world.step();
        let now_state = world.a.sockets.get::<tcp::Socket>(a_tcp).state();
        if state != Some(now_state) {
            state = Some(now_state);
            world
                .record
                .push(format!("{} A state {now_state}", world.now));
        }
    }
    world.record
}

#[test]
fn the_skip_drops_its_cache_when_the_addresses_change() {
    let record = address_change(true);
    keep("address", &record);
    assert!(
        record.iter().any(|line| line == "2001 A state CLOSED"),
        "{record:?}"
    );

    assert_same(&address_change(false), &record);
}
