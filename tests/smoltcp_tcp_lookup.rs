//! The TCP ingress lookup, read off the wire.
//!
//! Two smoltcp interfaces joined by in-memory links on a manual clock, both
//! polled every millisecond. Each scenario records every packet either end
//! emits, with its time. A scenario runs with the lookup off
//! (`SocketSet::set_tcp_lookup`, which gives the upstream slot-order scan) and
//! on, and where no two sockets can accept the same segment the two records
//! must match line for line. Both records are also written under
//! `CARGO_TARGET_TMPDIR`.

use std::collections::VecDeque;
use std::fmt::Write as _;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::tcp;
use smoltcp::time::Instant;
use smoltcp::wire::{
    HardwareAddress, IpAddress, IpCidr, IpProtocol, Ipv4Address, Ipv4Packet, TcpPacket,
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
}

impl End {
    fn new(address: Ipv4Address, lookup: bool) -> Self {
        let mut link = Link::default();
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::ZERO);
        iface.update_ip_addrs(|addresses| {
            addresses
                .push(IpCidr::new(IpAddress::Ipv4(address), 24))
                .unwrap();
        });
        let mut sockets = SocketSet::new(Vec::new());
        set_lookup(&mut sockets, lookup);
        Self {
            iface,
            link,
            sockets,
        }
    }

    fn tcp(&mut self, handle: SocketHandle) -> &mut tcp::Socket<'static> {
        self.sockets.get_mut::<tcp::Socket>(handle)
    }

    fn state(&self, handle: SocketHandle) -> tcp::State {
        self.sockets.get::<tcp::Socket>(handle).state()
    }

    fn listen(&mut self, port: u16) -> SocketHandle {
        let mut socket = tcp_socket();
        socket.listen(port).unwrap();
        self.sockets.add(socket)
    }

    fn connect(&mut self, to: Ipv4Address, port: u16, local: u16) -> SocketHandle {
        let mut socket = tcp_socket();
        socket
            .connect(self.iface.context(), (IpAddress::Ipv4(to), port), local)
            .unwrap();
        self.sockets.add(socket)
    }

    /// Connect an existing socket again, through the application's accessor.
    fn reconnect(&mut self, handle: SocketHandle, to: Ipv4Address, port: u16, local: u16) {
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        socket
            .connect(self.iface.context(), (IpAddress::Ipv4(to), port), local)
            .unwrap();
    }

    fn drain(&mut self, handle: SocketHandle) -> usize {
        let mut scratch = [0u8; 8192];
        let mut total = 0;
        while self.sockets.get::<tcp::Socket>(handle).can_recv() {
            total += self.tcp(handle).recv_slice(&mut scratch).unwrap();
        }
        total
    }
}

fn set_lookup(sockets: &mut SocketSet<'static>, lookup: bool) {
    sockets.set_tcp_lookup(lookup);
}

fn tcp_socket() -> tcp::Socket<'static> {
    tcp::Socket::new(
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
    )
}

/// Decides, per packet A emits, whether the link loses it.
type Loss = Box<dyn FnMut(&[u8]) -> bool>;

struct World {
    a: End,
    b: End,
    now: u64,
    record: Vec<String>,
    lose: Loss,
}

impl World {
    fn new(lookup: bool) -> Self {
        Self {
            a: End::new(A, lookup),
            b: End::new(B, lookup),
            now: 0,
            record: Vec::new(),
            lose: Box::new(|_| false),
        }
    }

    /// Poll A then B, carry and record what they emitted, advance a
    /// millisecond. Returns what B emitted.
    fn step(&mut self) -> Vec<Vec<u8>> {
        let now = Instant::from_millis(self.now as i64);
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
        let from_b = std::mem::take(&mut self.b.link.outbound);
        for packet in &from_b {
            self.record.push(format!("{} B {}", self.now, hex(packet)));
            self.a.link.inbound.push_back(packet.clone());
        }
        self.now += 1;
        from_b
    }

    fn run(&mut self, steps: u64) {
        for _ in 0..steps {
            self.step();
        }
    }

    /// The first packet A emitted that matches.
    fn sent_by_a(&self, matches: impl Fn(&Segment) -> bool) -> Vec<u8> {
        self.record
            .iter()
            .filter_map(|line| {
                let mut parts = line.split(' ');
                parts.next()?;
                (parts.next()? == "A").then_some(())?;
                Some(unhex(parts.next()?))
            })
            .find(|packet| segment(packet).is_some_and(|s| matches(&s)))
            .expect("A sent no such packet")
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

struct Segment {
    src: u16,
    dst: u16,
    syn: bool,
    ack: bool,
    rst: bool,
    payload: usize,
}

fn segment(packet: &[u8]) -> Option<Segment> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    Some(Segment {
        src: tcp.src_port(),
        dst: tcp.dst_port(),
        syn: tcp.syn(),
        ack: tcp.ack(),
        rst: tcp.rst(),
        payload: tcp.payload().len(),
    })
}

/// The segments B emitted, from a record.
fn from_b(record: &[String]) -> Vec<Segment> {
    record
        .iter()
        .filter(|line| line.split(' ').nth(1) == Some("B"))
        .filter_map(|line| segment(&unhex(line.rsplit(' ').next()?)))
        .collect()
}

/// A small deterministic generator, so the seeded traffic is the same in
/// every run and every build.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

fn keep(name: &str, mode: &str, record: &[String]) {
    let path = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("tcp-lookup-{name}-{mode}.record"));
    std::fs::write(path, record.join("\n")).unwrap();
}

/// Run a scenario with the lookup off and on, keep both records, and require
/// them to match line for line.
fn same_either_way(name: &str, scenario: fn(bool) -> Vec<String>) -> Vec<String> {
    let off = scenario(false);
    keep(name, "off", &off);
    let on = scenario(true);
    keep(name, "on", &on);
    if let Some(at) = off.iter().zip(&on).position(|(left, right)| left != right) {
        panic!(
            "line {at} differs\n  off: {}\n  on:  {}",
            &off[at][..off[at].len().min(200)],
            &on[at][..on[at].len().min(200)]
        );
    }
    assert_eq!(off.len(), on.len(), "one record is longer");
    off
}

const PORTS: std::ops::Range<u16> = 2000..2005;
const CONNECTIONS: u16 = 60;

/// (a) Seeded traffic where no two sockets can accept the same segment: one
/// listener per port at a time, refilled when it takes a connection; A opens
/// connections from distinct local ports at seeded times, sends seeded
/// amounts, loses some data segments (never a SYN, so no SYN is repeated),
/// and closes; both ends drop closed sockets, so slots are reused.
fn seeded(lookup: bool) -> Vec<String> {
    let mut world = World::new(lookup);
    let mut rng = Rng(0x5eed_1234_abcd_0001);
    let mut loss = Rng(0x5eed_1234_abcd_0002);
    world.lose = Box::new(move |packet| {
        segment(packet).is_some_and(|s| s.payload > 0) && loss.below(50) == 0
    });

    let mut listeners: Vec<(u16, SocketHandle)> =
        PORTS.map(|port| (port, world.b.listen(port))).collect();
    let mut served: Vec<SocketHandle> = Vec::new();
    // (handle, bytes still to send)
    let mut clients: Vec<(SocketHandle, usize)> = Vec::new();
    let (mut opened, mut sent, mut got) = (0u16, 0usize, 0usize);
    let payload = vec![0x5au8; 4096];

    for _ in 0..30_000 {
        if opened < CONNECTIONS && world.now < 8_000 && rng.below(100) == 0 {
            let port = PORTS.start + rng.below(PORTS.len() as u64) as u16;
            let handle = world.a.connect(B, port, 40_000 + opened);
            clients.push((handle, 1 + rng.below(12_000) as usize));
            opened += 1;
        }
        for (handle, left) in &mut clients {
            if *left > 0 && world.a.tcp(*handle).may_send() {
                let chunk = (*left).min(1 + rng.below(4096) as usize);
                let n = world.a.tcp(*handle).send_slice(&payload[..chunk]).unwrap();
                *left -= n;
                sent += n;
                if *left == 0 {
                    world.a.tcp(*handle).close();
                }
            }
        }
        clients.retain(|(handle, _)| {
            let closed = world.a.state(*handle) == tcp::State::Closed;
            if closed {
                world.a.sockets.remove(*handle);
            }
            !closed
        });
        for (port, handle) in &mut listeners {
            if world.b.state(*handle) != tcp::State::Listen {
                served.push(*handle);
                *handle = world.b.listen(*port);
            }
        }
        for handle in &served {
            got += world.b.drain(*handle);
            let socket = world.b.tcp(*handle);
            if !socket.may_recv() && socket.state() == tcp::State::CloseWait {
                socket.close();
            }
        }
        served.retain(|handle| {
            let closed = world.b.state(*handle) == tcp::State::Closed;
            if closed {
                world.b.sockets.remove(*handle);
            }
            !closed
        });
        world.step();
    }
    world.record.push(format!(
        "end opened={opened} sent={sent} got={got} clients={} served={}",
        clients.len(),
        served.len()
    ));
    assert_eq!(opened, CONNECTIONS);
    assert_eq!(got, sent, "B received every byte A sent");
    world.record
}

#[test]
fn a_seeded_mix_is_the_same_on_the_wire() {
    let record = same_either_way("seeded", seeded);
    assert!(
        record.iter().any(|line| line.contains(" A lost ")),
        "the mix loses some segments"
    );
}

const PORT: u16 = 3000;
const CLIENT_PORT: u16 = 40_000;

/// What became of a copy of the client's first SYN.
struct Copy {
    /// What B emitted on the pass that took the copy.
    reply: Vec<Vec<u8>>,
    listener: tcp::State,
    listener_holds_a_tuple: bool,
    established: tcp::State,
    /// Bytes the established socket received after the copy.
    after: usize,
}

/// (b) An established connection held in a higher slot than a listener on
/// the same port, then a copy of the client's first SYN.
fn duplicate_syn(lookup: bool, warm: bool) -> Copy {
    let mut world = World::new(lookup);
    // Slot 0 holds a socket that never opens; slot 1 listens.
    let placeholder = world.b.sockets.add(tcp_socket());
    let established = world.b.listen(PORT);
    let client = world.a.connect(B, PORT, CLIENT_PORT);
    world.run(5);
    assert_eq!(world.b.state(established), tcp::State::Established);

    // Some data, so the established socket has taken segments.
    world.a.tcp(client).send_slice(b"before").unwrap();
    world.run(5);
    assert_eq!(world.b.drain(established), 6);

    // A listener on the same port takes the lower slot.
    world.b.sockets.remove(placeholder);
    let listener = world.b.listen(PORT);
    assert!(listener < established, "the listener is in the lower slot");
    if !warm {
        // Turning the lookup off forgets every entry; on again, it starts
        // cold.
        set_lookup(&mut world.b.sockets, false);
        set_lookup(&mut world.b.sockets, lookup);
    }

    let syn = world.sent_by_a(|s| s.syn && !s.ack && s.src == CLIENT_PORT);
    world.b.link.inbound.push_back(syn);
    let reply = world.step();
    let copy_listener = world.b.state(listener);
    let listener_holds_a_tuple = world
        .b
        .sockets
        .get::<tcp::Socket>(listener)
        .remote_endpoint()
        .is_some();
    let copy_established = world.b.state(established);

    world.run(5);
    if world.a.tcp(client).may_send() {
        world.a.tcp(client).send_slice(b"after").unwrap();
    }
    world.run(5);
    let after = world.b.drain(established);
    Copy {
        reply,
        listener: copy_listener,
        listener_holds_a_tuple,
        established: copy_established,
        after,
    }
}

fn assert_established_socket_took_the_copy(warm: bool) {
    let copy = duplicate_syn(true, warm);
    assert!(
        !copy.reply.iter().any(|p| segment(p).is_some_and(|s| s.syn)),
        "no socket answered the copy with a SYN-ACK"
    );
    assert_eq!(copy.listener, tcp::State::Listen);
    assert!(
        !copy.listener_holds_a_tuple,
        "the listener did not take the tuple"
    );
    assert_eq!(copy.established, tcp::State::Established);
    assert_eq!(copy.after, 5, "the connection still carries data");
}

#[test]
fn a_duplicate_syn_goes_to_the_established_socket_with_the_cache_warm() {
    assert_established_socket_took_the_copy(true);
}

#[test]
fn a_duplicate_syn_goes_to_the_established_socket_with_the_cache_cold() {
    assert_established_socket_took_the_copy(false);
}

/// The ruled divergence: upstream's scan gives the copy to the listener in
/// the lower slot, which takes the tuple and answers with a SYN-ACK.
#[test]
fn upstream_gives_a_duplicate_syn_to_the_lower_listener() {
    let copy = duplicate_syn(false, true);
    assert!(
        copy.reply
            .iter()
            .any(|p| segment(p).is_some_and(|s| s.syn && s.ack))
    );
    assert_eq!(copy.listener, tcp::State::SynReceived);
    assert!(copy.listener_holds_a_tuple);
    assert_eq!(copy.established, tcp::State::Established);
    println!(
        "upstream: the established socket received {} bytes after the copy",
        copy.after
    );
}

/// (c) A tuple moves between sockets. A connection is reset; the closed
/// socket stays in the set with its old entry, and a second listener takes
/// the same tuple. That one is reset too, and the first socket listens
/// again (its tuple changes through the application) and takes the tuple
/// back. On A the same socket is reset and connected again each time.
fn tuple_reuse(lookup: bool) -> Vec<String> {
    let mut world = World::new(lookup);
    let first = world.b.listen(PORT);
    let client = world.a.connect(B, PORT, CLIENT_PORT);
    world.run(5);
    world.a.tcp(client).send_slice(b"one").unwrap();
    world.run(5);
    let one = world.b.drain(first);

    world.a.tcp(client).abort();
    world.run(5);
    let first_after_reset = world.b.state(first);
    let second = world.b.listen(PORT);
    world.a.reconnect(client, B, PORT, CLIENT_PORT);
    world.run(5);
    world.a.tcp(client).send_slice(b"two").unwrap();
    world.run(5);
    let two = world.b.drain(second);

    world.a.tcp(client).abort();
    world.run(5);
    let second_after_reset = world.b.state(second);
    world.b.tcp(first).listen(PORT).unwrap();
    world.a.reconnect(client, B, PORT, CLIENT_PORT);
    world.run(5);
    world.a.tcp(client).send_slice(b"three").unwrap();
    world.run(5);
    let three = world.b.drain(first);

    world.record.push(format!(
        "end one={one} two={two} three={three} first_after_reset={first_after_reset} \
         second_after_reset={second_after_reset} first={} second={}",
        world.b.state(first),
        world.b.state(second),
    ));
    assert_eq!((one, two, three), (3, 3, 5));
    assert_eq!(first_after_reset, tcp::State::Closed);
    assert_eq!(second_after_reset, tcp::State::Closed);
    world.record
}

#[test]
fn a_reused_tuple_goes_to_the_socket_that_holds_it_now() {
    same_either_way("tuple-reuse", tuple_reuse);
}

/// The entry for a tuple names a socket that was reset and listens again
/// (it holds no tuple now), and a listener in a lower slot appears. A new
/// SYN for the tuple goes to the first listener in slot order, as upstream
/// sends it, not to the socket the stale entry names.
fn stale_entry_on_a_listener(lookup: bool) -> Vec<String> {
    let mut world = World::new(lookup);
    let lower = world.b.sockets.add(tcp_socket());
    let named = world.b.listen(PORT);
    let client = world.a.connect(B, PORT, CLIENT_PORT);
    world.run(5);
    world.a.tcp(client).abort();
    world.run(5);
    world.b.tcp(named).listen(PORT).unwrap();
    world.b.tcp(lower).listen(PORT).unwrap();
    world.a.reconnect(client, B, PORT, CLIENT_PORT);
    world.run(5);
    world.a.tcp(client).send_slice(b"data").unwrap();
    world.run(5);
    let lower_got = world.b.drain(lower);
    world.record.push(format!(
        "end lower={} named={} lower_got={lower_got}",
        world.b.state(lower),
        world.b.state(named)
    ));
    assert_eq!(world.b.state(lower), tcp::State::Established);
    assert_eq!(world.b.state(named), tcp::State::Listen);
    assert_eq!(lower_got, 4);
    world.record
}

#[test]
fn a_stale_entry_on_a_listener_does_not_take_a_new_syn() {
    same_either_way("stale-listener", stale_entry_on_a_listener);
}

/// (d) Segments no socket takes: a SYN to a port nobody listens on, and a
/// data segment replayed for a connection whose socket was reset (its
/// entry is stale) and then removed.
fn no_socket(lookup: bool) -> Vec<String> {
    let mut world = World::new(lookup);
    let refused = world.a.connect(B, PORT + 1, CLIENT_PORT + 1);
    world.run(5);
    let refused_state = world.a.state(refused);

    let server = world.b.listen(PORT);
    let client = world.a.connect(B, PORT, CLIENT_PORT);
    world.run(5);
    world.a.tcp(client).send_slice(b"data").unwrap();
    world.run(5);
    world.b.drain(server);
    world.b.tcp(server).abort();
    world.run(5);
    let data = world.sent_by_a(|s| s.src == CLIENT_PORT && s.payload > 0);
    world.b.link.inbound.push_back(data.clone());
    let stale = world.step();
    world.b.sockets.remove(server);
    world.b.link.inbound.push_back(data);
    let removed = world.step();

    let resets = |packets: &[Vec<u8>]| {
        packets
            .iter()
            .filter(|p| segment(p).is_some_and(|s| s.rst && s.dst == CLIENT_PORT))
            .count()
    };
    world.record.push(format!(
        "end refused={refused_state} stale_resets={} removed_resets={}",
        resets(&stale),
        resets(&removed)
    ));
    assert_eq!(refused_state, tcp::State::Closed, "the SYN was refused");
    assert_eq!(resets(&stale), 1);
    assert_eq!(resets(&removed), 1);
    world.record
}

#[test]
fn a_segment_for_no_socket_gets_a_reset() {
    let record = same_either_way("no-socket", no_socket);
    assert!(
        from_b(&record)
            .iter()
            .any(|s| s.rst && s.dst == CLIENT_PORT + 1),
        "the refused SYN got a reset"
    );
}

const POOL: usize = 4;
const HANDSHAKES: u16 = 400;

/// (e) A pool of listeners on one port, refilled after every pass, under
/// bursts of handshakes as large as the pool. Every connection sends a
/// little and closes; both ends drop closed sockets.
fn pool(lookup: bool) -> Vec<String> {
    let mut world = World::new(lookup);
    let mut idle: Vec<SocketHandle> = (0..POOL).map(|_| world.b.listen(PORT)).collect();
    let mut served: Vec<SocketHandle> = Vec::new();
    // (handle, sent yet)
    let mut clients: Vec<(SocketHandle, bool)> = Vec::new();
    let (mut opened, mut got) = (0u16, 0usize);

    for _ in 0..20_000 {
        if opened < HANDSHAKES && world.now.is_multiple_of(2) {
            for _ in 0..POOL {
                let handle = world.a.connect(B, PORT, CLIENT_PORT + opened);
                clients.push((handle, false));
                opened += 1;
            }
        }
        for (handle, sent) in &mut clients {
            if !*sent && world.a.tcp(*handle).may_send() {
                world.a.tcp(*handle).send_slice(&[7u8; 100]).unwrap();
                world.a.tcp(*handle).close();
                *sent = true;
            }
        }
        clients.retain(|(handle, _)| {
            let closed = world.a.state(*handle) == tcp::State::Closed;
            if closed {
                world.a.sockets.remove(*handle);
            }
            !closed
        });
        idle.retain(|handle| {
            let listening = world.b.state(*handle) == tcp::State::Listen;
            if !listening {
                served.push(*handle);
            }
            listening
        });
        while idle.len() < POOL {
            idle.push(world.b.listen(PORT));
        }
        for handle in &served {
            got += world.b.drain(*handle);
            let socket = world.b.tcp(*handle);
            if !socket.may_recv() && socket.state() == tcp::State::CloseWait {
                socket.close();
            }
        }
        served.retain(|handle| {
            let closed = world.b.state(*handle) == tcp::State::Closed;
            if closed {
                world.b.sockets.remove(*handle);
            }
            !closed
        });
        world.step();
    }
    world.record.push(format!(
        "end opened={opened} got={got} clients={} served={}",
        clients.len(),
        served.len()
    ));
    assert_eq!(opened, HANDSHAKES);
    assert_eq!(
        got,
        100 * HANDSHAKES as usize,
        "every connection was served"
    );
    world.record
}

#[test]
fn the_listener_pool_refills_under_many_handshakes() {
    let record = same_either_way("pool", pool);
    assert!(
        !from_b(&record).iter().any(|s| s.rst),
        "no handshake was refused"
    );
}

/// The application connects a socket in a lower slot to a tuple that a
/// socket in a higher slot already holds. Upstream's scan gives the next
/// segment for that tuple to the lower socket; the lookup must too, though
/// its entry names the higher one.
fn duplicate_connect(lookup: bool) -> Vec<String> {
    let mut world = World::new(lookup);
    let server = world.b.listen(PORT);
    let lower = world.a.sockets.add(tcp_socket());
    let higher = world.a.connect(B, PORT, CLIENT_PORT);
    world.run(5);
    world.b.tcp(server).send_slice(b"first").unwrap();
    world.run(5);
    let first = world.a.drain(higher);

    world.a.reconnect(lower, B, PORT, CLIENT_PORT);
    world.b.tcp(server).set_nagle_enabled(false);
    world.b.tcp(server).send_slice(b"second").unwrap();
    world.run(50);
    world.record.push(format!(
        "end first={first} lower={} higher={} higher_has={}",
        world.a.state(lower),
        world.a.state(higher),
        world.a.sockets.get::<tcp::Socket>(higher).recv_queue(),
    ));
    assert_eq!(first, 5);
    world.record
}

#[test]
fn a_duplicate_connect_takes_the_tuple_as_upstream_does() {
    same_either_way("duplicate-connect", duplicate_connect);
}
