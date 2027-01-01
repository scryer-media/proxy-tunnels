//! A real WireGuard peer, in process, for tests.
//!
//! The engine is tested against an actual second gotatun device rather than a
//! mock of one: a real Noise handshake over a real loopback UDP socket, real
//! encryption, and a second smoltcp stack on the far side answering real TCP
//! and real DNS. That is what makes assertions like "the name was resolved
//! *through* the tunnel" mean something — the peer's DNS log is the proof, and
//! the operating system's resolver is demonstrably never asked.
//!
//! The keys are derived in code from fixed seeds. Nothing that protects
//! anything is committed, and an X25519 secret is just 32 bytes, so a fixed
//! pattern is as good a key as a random one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gotatun::device::{Device, DeviceBuilder, Peer};
use gotatun::udp::{UdpSend, UdpTransportFactory, UdpTransportFactoryParams};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

use crate::error::TunnelError;
use crate::test_support::{FIXTURE_REQUEST_TIMEOUT, HISTORY_ENTRIES, preview, remember};
use crate::wireguard::WireGuardSpec;
use crate::wireguard::adapter::{DeviceToStack, StackToDevice, ip_channels};
use crate::wireguard::spec::{DEFAULT_WIREGUARD_KEEPALIVE, DEFAULT_WIREGUARD_MTU, IpCidr};
use crate::wireguard::stack::{StackConfig, WgStack};
use crate::wireguard::tcp::WgTcpStream;
use crate::wireguard::transport::{TunnelSocket, TunnelUdpFactory};
use crate::wireguard::udp::{UdpFault, WgUdpSocket};

/// The peer's tunnel address — the "server" side of the point-to-point link.
pub const TEST_PEER_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 63, 0, 1);
/// The client's tunnel address, and what the peer routes to.
pub const TEST_CLIENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 63, 0, 2);
/// The port the peer's echo/HTTP service listens on inside the tunnel.
pub const TEST_PEER_HTTP_PORT: u16 = 8080;

/// Deterministic key material. Never used outside tests.
pub fn test_key(seed: u8) -> [u8; 32] {
    std::array::from_fn(|index| {
        seed.wrapping_mul(97)
            .wrapping_add((index as u8).wrapping_mul(13))
            .wrapping_add(index as u8)
    })
}

/// The client's private key in every test spec.
pub fn test_client_private_key() -> [u8; 32] {
    test_key(11)
}

/// The peer's private key.
pub fn test_peer_private_key() -> [u8; 32] {
    test_key(29)
}

/// A preshared key, for the tests that use one.
pub fn test_preshared_key() -> [u8; 32] {
    test_key(43)
}

/// How the peer should behave.
#[derive(Clone)]
pub struct WireGuardTestPeerOptions {
    /// The peer's own private key. Defaults to [`test_peer_private_key`].
    pub private_key: [u8; 32],
    /// The client public key it will accept. Defaults to the public half of
    /// [`test_client_private_key`].
    pub client_public_key: [u8; 32],
    /// Preshared key the peer requires, if any.
    pub preshared_key: Option<[u8; 32]>,
    /// Names the peer's resolver knows.
    pub names: HashMap<String, Vec<IpAddr>>,
    /// The port the echo/HTTP service binds inside the tunnel.
    pub http_port: u16,
    /// Body the HTTP service answers with.
    pub body: String,
    /// Relay UDP arriving on this port inside the tunnel to a loopback
    /// target, and the target's answers back. This is how a second
    /// WireGuard peer becomes reachable *through* this one: its endpoint is
    /// this peer's tunnel address and this port, and the relay records every
    /// datagram it carried in [`WireGuardTestPeer::udp_forwarded`].
    pub udp_forward: Option<(u16, SocketAddr)>,
}

/// What a peer's UDP relay saw from one source inside the tunnel.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ForwardedUdp {
    /// Datagrams relayed from this source.
    pub datagrams: u64,
    /// How many of them were shaped like WireGuard messages: a known message
    /// type, zeroed reserved bytes and that type's length. A tunnel carried
    /// inside this one sends nothing else; its plaintext never appears here.
    pub wireguard_datagrams: u64,
}

/// Recent datagrams kept for inspection, beyond the per-source counters.
const FORWARD_SAMPLE: usize = 64;

#[derive(Default)]
struct ForwardLog {
    sources: HashMap<SocketAddr, ForwardedUdp>,
    recent: std::collections::VecDeque<Vec<u8>>,
}

impl ForwardLog {
    /// Count a datagram against its source, up to [`HISTORY_ENTRIES`]
    /// sources, and keep it among the recent ones.
    fn note(&mut self, source: SocketAddr, datagram: &[u8]) {
        if self.sources.len() < HISTORY_ENTRIES || self.sources.contains_key(&source) {
            let entry = self.sources.entry(source).or_default();
            entry.datagrams += 1;
            if is_wireguard_message(datagram) {
                entry.wireguard_datagrams += 1;
            }
        }
        if self.recent.len() >= FORWARD_SAMPLE {
            self.recent.pop_front();
        }
        self.recent.push_back(datagram.to_vec());
    }
}

impl Default for WireGuardTestPeerOptions {
    fn default() -> Self {
        let mut names = HashMap::new();
        names.insert(
            "origin.tunnel.test".to_string(),
            vec![IpAddr::V4(TEST_PEER_ADDRESS)],
        );
        Self {
            private_key: test_peer_private_key(),
            client_public_key: *PublicKey::from(&StaticSecret::from(test_client_private_key()))
                .as_bytes(),
            preshared_key: None,
            names,
            http_port: TEST_PEER_HTTP_PORT,
            body: "through the tunnel".to_string(),
            udp_forward: None,
        }
    }
}

/// A running WireGuard peer: a gotatun device on loopback UDP with its own
/// smoltcp stack, a TCP service and a DNS resolver.
pub struct WireGuardTestPeer {
    endpoint: SocketAddr,
    public_key: [u8; 32],
    client_public_key: [u8; 32],
    preshared_key: Option<[u8; 32]>,
    http_port: u16,
    dns_queries: Arc<Mutex<Vec<String>>>,
    requests: Arc<Mutex<Vec<String>>>,
    forwarded: Arc<Mutex<ForwardLog>>,
    shutdown: Arc<Notify>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
    _device: Device<TestPeerTransports>,
    _stack: WgStack,
    _pump: tokio::task::JoinHandle<()>,
}

/// The engine's transports, with a UDP factory that reports its port.
type TestPeerTransports = (PortReportingUdpFactory, DeviceToStack, StackToDevice);

/// Binds as the engine's factory does, on IPv4 loopback, then records the
/// address the socket landed on. gotatun keeps that address to itself.
///
/// gotatun's device asks for a dual-stack socket, and macOS can give one a
/// port another program's IPv4 socket holds, which then takes every datagram
/// a client sends the peer (see `os_socket_params`). An IPv4 loopback socket
/// gets a port of its own.
struct PortReportingUdpFactory {
    inner: TunnelUdpFactory,
    bound: Arc<Mutex<Option<SocketAddr>>>,
}

impl UdpTransportFactory for PortReportingUdpFactory {
    type Send = TunnelSocket;
    type Recv = TunnelSocket;

    async fn bind(
        &mut self,
        params: &UdpTransportFactoryParams,
    ) -> std::io::Result<(TunnelSocket, TunnelSocket)> {
        let params = UdpTransportFactoryParams {
            addr: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            ..*params
        };
        let (send, recv) = self.inner.bind(&params).await?;
        *self.bound.lock().expect("bound address") = send.local_addr()?;
        Ok((send, recv))
    }
}

impl WireGuardTestPeer {
    /// Start a peer with the default behaviour.
    pub async fn start() -> Self {
        Self::start_with(WireGuardTestPeerOptions::default()).await
    }

    /// Start a peer.
    pub async fn start_with(options: WireGuardTestPeerOptions) -> Self {
        Self::start_for_downloads(options, None, Duration::ZERO, false).await
    }

    /// Start an isolated download fixture, optionally forwarding to a local
    /// TCP service and delaying inbound packets to model acknowledgement RTT.
    /// Existing fixtures keep their original options and buffer defaults.
    pub async fn start_for_downloads(
        options: WireGuardTestPeerOptions,
        tcp_forward: Option<SocketAddr>,
        ingress_delay: Duration,
        download_tuning: bool,
    ) -> Self {
        Self::start_for_downloads_with_sockets(
            options,
            tcp_forward,
            ingress_delay,
            download_tuning,
            super::DEFAULT_MAX_SOCKETS,
        )
        .await
    }

    /// As `start_for_downloads`, with the peer's stack holding up to
    /// `max_sockets` sockets instead of the default.
    pub async fn start_for_downloads_with_sockets(
        options: WireGuardTestPeerOptions,
        tcp_forward: Option<SocketAddr>,
        ingress_delay: Duration,
        download_tuning: bool,
        max_sockets: usize,
    ) -> Self {
        assert!(tcp_forward.is_none_or(|address| address.ip().is_loopback()));

        let shutdown = Arc::new(Notify::new());
        let (to_stack, to_device, inbound, outbound) = ip_channels(DEFAULT_WIREGUARD_MTU);
        let (inbound, delay_task) = if ingress_delay.is_zero() {
            (inbound, None)
        } else {
            let (tx, rx) = tokio::sync::mpsc::channel(super::adapter::PACKET_QUEUE_DEPTH);
            (
                rx,
                Some(tokio::spawn(delay_ingress(inbound, tx, ingress_delay))),
            )
        };
        let (stack, pump) = WgStack::start(
            StackConfig {
                addresses: vec![IpCidr::host(IpAddr::V4(TEST_PEER_ADDRESS))],
                dns_servers: Vec::new(),
                mtu: DEFAULT_WIREGUARD_MTU,
                proxy_config_id: "wireguard-test-peer".to_string(),
                download_tuning,
                max_sockets,
                tcp_memory: None,
            },
            inbound,
            outbound,
            Arc::clone(&shutdown),
            &tokio::runtime::Handle::current(),
        );

        let mut peer =
            Peer::new(PublicKey::from(options.client_public_key)).with_allowed_ips(vec![
                IpNetwork::new(IpAddr::V4(TEST_CLIENT_ADDRESS), 32).expect("a /32"),
            ]);
        peer.preshared_key = options.preshared_key.map(gotatun::noise::PresharedKey::new);

        // Port 0: the operating system picks the port as the socket binds, and
        // the factory reports it. Probing for a free port first and binding it
        // afterwards races every other test on the machine for that port.
        let bound = Arc::new(Mutex::new(None));
        let device = DeviceBuilder::new()
            .with_udp(PortReportingUdpFactory {
                inner: TunnelUdpFactory {
                    tuning: download_tuning,
                    bound: None,
                    source: Arc::new(Mutex::new(None)),
                    datagram: None,
                },
                bound: Arc::clone(&bound),
            })
            .with_ip_pair(to_stack, to_device)
            .with_listen_port(0)
            .with_private_key(StaticSecret::from(options.private_key))
            .with_peer(peer)
            .build()
            .await
            .expect("the test peer's device binds");
        let endpoint = bound
            .lock()
            .expect("bound address")
            .expect("the test peer's device reports its bound address");

        let dns_queries = Arc::new(Mutex::new(Vec::new()));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let mut tasks = vec![
            tokio::spawn(serve_http(
                stack.clone(),
                options.http_port,
                options.body.clone(),
                tcp_forward,
                Arc::clone(&requests),
            )),
            tokio::spawn(serve_dns(
                stack.clone(),
                options.names.clone(),
                Arc::clone(&dns_queries),
            )),
        ];

        let forwarded = Arc::new(Mutex::new(ForwardLog::default()));
        if let Some((port, target)) = options.udp_forward {
            assert!(target.ip().is_loopback());
            tasks.push(tokio::spawn(forward_udp(
                stack.clone(),
                port,
                target,
                Arc::clone(&forwarded),
            )));
        }

        tasks.extend(delay_task);
        Self {
            endpoint,
            public_key: *PublicKey::from(&StaticSecret::from(options.private_key)).as_bytes(),
            client_public_key: options.client_public_key,
            preshared_key: options.preshared_key,
            http_port: options.http_port,
            dns_queries,
            requests,
            forwarded,
            shutdown,
            tasks,
            _device: device,
            _stack: stack,
            _pump: pump,
        }
    }

    /// The peer's public UDP endpoint.
    pub fn endpoint(&self) -> SocketAddr {
        self.endpoint
    }

    /// The peer's public key, as a client's `[Peer] PublicKey` must list it.
    pub fn public_key(&self) -> [u8; 32] {
        self.public_key
    }

    /// The peer's tunnel address.
    pub fn tunnel_address(&self) -> IpAddr {
        IpAddr::V4(TEST_PEER_ADDRESS)
    }

    /// The port the peer's TCP service is on, inside the tunnel.
    pub fn http_port(&self) -> u16 {
        self.http_port
    }

    /// Names the peer's resolver was asked about, the latest 4096. The proof that a lookup
    /// travelled through the tunnel rather than to the operating system.
    pub fn dns_queries(&self) -> Vec<String> {
        self.dns_queries.lock().expect("dns queries").clone()
    }

    /// Bytes the peer has received from the client, and how long ago the
    /// client last shook hands. Proof of whether a client device is still
    /// talking: a stopped one sends nothing, not even keepalives.
    pub async fn client_rx_bytes(&self) -> usize {
        self._device
            .peers()
            .await
            .into_iter()
            .find(|entry| entry.peer.public_key.as_bytes() == &self.client_public_key)
            .map(|entry| entry.stats.rx_bytes)
            .unwrap_or_default()
    }

    /// What the UDP relay carried, by source address inside the tunnel.
    pub fn udp_forwarded(&self) -> HashMap<SocketAddr, ForwardedUdp> {
        self.forwarded.lock().expect("forward log").sources.clone()
    }

    /// The most recent datagrams the UDP relay carried, oldest first.
    pub fn udp_forwarded_recent(&self) -> Vec<Vec<u8>> {
        self.forwarded
            .lock()
            .expect("forward log")
            .recent
            .iter()
            .cloned()
            .collect()
    }

    /// Dial the client's tunnel address on `port` from the peer's side, the
    /// way a peer on the far side's network reaches a port the client listens
    /// on inside the tunnel. The client must have shaken hands first: until
    /// then the peer does not know where to send.
    ///
    /// Waits for as long as the connection takes: the client's tunnel accepts
    /// it or refuses it.
    pub async fn dial_client(&self, port: u16) -> Result<WgTcpStream, TunnelError> {
        self._stack
            .connect_unbounded(SocketAddr::new(IpAddr::V4(TEST_CLIENT_ADDRESS), port))
            .await
    }

    /// Request lines the peer's TCP service received, the latest 4096.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("requests").clone()
    }

    /// A [`WireGuardSpec`] a client can use to reach this peer. Its
    /// `request_timeout` is a day, so it never fires in a test; one about the
    /// timeout sets its own.
    pub fn client_spec(&self, proxy_config_id: &str) -> WireGuardSpec {
        WireGuardSpec {
            proxy_config_id: proxy_config_id.to_string(),
            proxy_name: "Test VPN".to_string(),
            revision: format!("{proxy_config_id}@v1"),
            endpoint_host: self.endpoint.ip().to_string(),
            endpoint_port: self.endpoint.port(),
            private_key: test_client_private_key(),
            peer_public_key: self.public_key,
            preshared_key: self.preshared_key,
            addresses: vec![IpCidr::host(IpAddr::V4(TEST_CLIENT_ADDRESS))],
            dns_servers: vec![IpAddr::V4(TEST_PEER_ADDRESS)],
            mtu: DEFAULT_WIREGUARD_MTU,
            persistent_keepalive: Some(DEFAULT_WIREGUARD_KEEPALIVE),
            request_timeout: FIXTURE_REQUEST_TIMEOUT,
            max_sockets: super::DEFAULT_MAX_SOCKETS,
        }
    }
}

impl Drop for WireGuardTestPeer {
    fn drop(&mut self) {
        self.shutdown.notify_waiters();
        for task in &self.tasks {
            task.abort();
        }
        self._pump.abort();
    }
}

async fn delay_ingress(
    mut inbound: super::adapter::InboundRx,
    outbound: super::adapter::OutboundTx,
    delay: Duration,
) {
    use tokio::time::Instant;
    let mut queue = std::collections::VecDeque::new();
    let mut batch = Vec::with_capacity(64);
    loop {
        let deadline = queue
            .front()
            .map(|(at, _)| *at)
            .unwrap_or_else(|| Instant::now() + delay);
        tokio::select! {
            () = tokio::time::sleep_until(deadline), if !queue.is_empty() => {
                for _ in 0..64 {
                    if !queue.front().is_some_and(|(at, _)| *at <= Instant::now()) { break; }
                    let (_, packet) = queue.pop_front().unwrap();
                    if outbound.send(packet).await.is_err() { return; }
                }
            }
            received = inbound.recv_many(&mut batch, 64), if queue.len() <= 16384 - 64 => {
                if received == 0 { return; }
                let at = Instant::now() + delay;
                queue.extend(batch.drain(..).map(|packet| (at, packet)));
            }
        }
    }
}

/// A tiny HTTP origin inside the tunnel: answers every request with the same
/// body, and records the request line.
async fn serve_http(
    stack: WgStack,
    port: u16,
    body: String,
    tcp_forward: Option<SocketAddr>,
    requests: Arc<Mutex<Vec<String>>>,
) {
    let Ok(mut listener) = stack.listen(port, 4) else {
        return;
    };
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if connections.len() >= stack.max_sockets() {
            connections.join_next().await;
            continue;
        }
        let Ok(mut stream) = listener.accept().await else {
            return;
        };
        let body = body.clone();
        let requests = Arc::clone(&requests);
        connections.spawn(async move {
            if let Some(addr) = tcp_forward {
                if let Ok(mut upstream) = tokio::net::TcpStream::connect(addr).await {
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                }
                return;
            }
            let mut buffer = vec![0u8; 8192];
            let read = stream.read(&mut buffer).await.unwrap_or(0);
            if read == 0 {
                return;
            }
            let request = String::from_utf8_lossy(&buffer[..read]).to_string();
            remember(
                &mut requests.lock().expect("requests"),
                preview(request.lines().next().unwrap_or_default()),
                String::len,
            );
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/plain\r\ncontent-length: {}\r\n\
                 connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.flush().await;
            // A dropped stream still delivers what was written, and its end.
            let _ = stream.shutdown().await;
        });
    }
}

/// How many datagrams the relay socket queues, in multiples of what a carrier
/// socket queues.
///
/// The relay reads one datagram at a time and logs it, so it drains slower
/// than a tunnel engine, which takes whole batches. With a carrier-sized
/// queue a burst from a tunnel nested inside this one overflows it and the
/// nested tunnel's TCP retransmits, so a nested bench measured the relay
/// rather than the tunnels.
const RELAY_QUEUE_FACTOR: usize = 16;

/// Inside sources the relay carries at once. Each costs a loopback socket and
/// a task. Past it the least recently used one gives way to the arrival. A
/// nested tunnel is one source, and one more per reconnect; the tests here
/// and in the applications use fewer than ten.
pub(super) const MAX_RELAY_ASSOCIATIONS: usize = 64;

/// The loopback socket that carries one inside source, and the task that
/// relays its answers, which ends with the association.
struct RelayAssociation {
    socket: Arc<tokio::net::UdpSocket>,
    /// When a datagram last went either way, on the relay's count of uses.
    last_use: Arc<AtomicU64>,
    answers: tokio::task::AbortHandle,
}

impl RelayAssociation {
    /// Whether the target's answers still find their way back.
    fn is_live(&self) -> bool {
        !self.answers.is_finished()
    }
}

impl Drop for RelayAssociation {
    fn drop(&mut self) {
        self.answers.abort();
    }
}

/// Counts the datagrams the relay carries, which orders its associations by
/// use without a clock.
#[derive(Clone, Default)]
struct RelayUses(Arc<AtomicU64>);

impl RelayUses {
    fn mark(&self, last_use: &AtomicU64) {
        let now = self.0.fetch_add(1, Ordering::SeqCst) + 1;
        last_use.fetch_max(now, Ordering::SeqCst);
    }
}

/// The relay's associations, by inside source. Dropping it ends them all.
pub(super) struct RelayAssociations {
    by_source: HashMap<SocketAddr, RelayAssociation>,
    uses: RelayUses,
}

impl RelayAssociations {
    pub(super) fn new() -> Self {
        Self {
            by_source: HashMap::new(),
            uses: RelayUses::default(),
        }
    }

    /// The socket that carries `source`, opening one if there is none. At
    /// [`MAX_RELAY_ASSOCIATIONS`] the least recently used association ends to
    /// make room, answered or not. `None` only when no socket could be
    /// opened.
    pub(super) async fn socket_for(
        &mut self,
        source: SocketAddr,
        target: SocketAddr,
        inside: &Arc<WgUdpSocket>,
    ) -> Option<Arc<tokio::net::UdpSocket>> {
        if let Some(association) = self.by_source.get(&source)
            && association.is_live()
        {
            self.uses.mark(&association.last_use);
            return Some(Arc::clone(&association.socket));
        }
        self.by_source
            .retain(|_, association| association.is_live());
        let socket = relay_session_socket().ok()?;
        socket.connect(target).await.ok()?;
        while self.by_source.len() >= MAX_RELAY_ASSOCIATIONS {
            let idlest = self
                .by_source
                .iter()
                .min_by_key(|(_, association)| association.last_use.load(Ordering::SeqCst))
                .map(|(source, _)| *source)?;
            self.by_source.remove(&idlest);
        }
        let socket = Arc::new(socket);
        let last_use = Arc::new(AtomicU64::new(0));
        self.uses.mark(&last_use);
        let answers = tokio::spawn({
            let replies = Arc::clone(&socket);
            let inside = Arc::clone(inside);
            let uses = self.uses.clone();
            let last_use = Arc::clone(&last_use);
            async move {
                let mut buffer = vec![0u8; RELAY_BUFFER];
                while let Ok(read) = replies.recv(&mut buffer).await {
                    uses.mark(&last_use);
                    if inside.send_to(&buffer[..read], source).await.is_err() {
                        return;
                    }
                }
            }
        })
        .abort_handle();
        self.by_source.insert(
            source,
            RelayAssociation {
                socket: Arc::clone(&socket),
                last_use,
                answers,
            },
        );
        Some(socket)
    }

    /// The sources whose associations are live.
    #[cfg(test)]
    pub(super) fn sources(&self) -> std::collections::HashSet<SocketAddr> {
        self.by_source
            .iter()
            .filter(|(_, association)| association.is_live())
            .map(|(source, _)| *source)
            .collect()
    }

    /// End `source`'s answer task and wait until it has ended.
    #[cfg(test)]
    pub(super) async fn end_answers_of(&mut self, source: SocketAddr) {
        let association = &self.by_source[&source];
        association.answers.abort();
        while association.is_live() {
            tokio::task::yield_now().await;
        }
    }
}

/// The relay's receive buffer: larger than any datagram a link at the largest
/// tunnel MTU carries.
const RELAY_BUFFER: usize = 4096;

/// Relay UDP from `port` inside the tunnel to `target` on loopback, with one
/// loopback socket per inside source so answers find their way back.
async fn forward_udp(stack: WgStack, port: u16, target: SocketAddr, log: Arc<Mutex<ForwardLog>>) {
    let packets = RELAY_QUEUE_FACTOR * crate::wireguard::phy::PACKET_QUEUE_DEPTH;
    let Ok(inside) = stack.bind_udp_sized(port, packets, packets * usize::from(stack.mtu())) else {
        return;
    };
    let inside = Arc::new(inside);
    let mut associations = RelayAssociations::new();
    let mut buffer = vec![0u8; RELAY_BUFFER];
    loop {
        let (read, source) = match inside.recv_datagram(&mut buffer).await {
            Ok(received) => received,
            Err(UdpFault::Truncated) => continue,
            // Only a send is unaddressable.
            Err(UdpFault::Stopped | UdpFault::Unaddressable) => return,
        };
        let datagram = &buffer[..read];
        let Some(socket) = associations.socket_for(source, target, &inside).await else {
            continue;
        };
        log.lock().expect("forward log").note(source, datagram);
        let _ = socket.send(datagram).await;
    }
}

/// How much the relay's loopback sockets ask the kernel to queue: what a
/// tunnel's own socket asks for.
const RELAY_SOCKET_BUFFER: usize = 4 * 1024 * 1024;

/// A loopback socket for one inside source's answers.
///
/// Its reader hands one datagram at a time to the stack, so a burst from the
/// next peer queues in the kernel meanwhile. At the kernel's default queue
/// that burst overflowed and was dropped, and the tunnel nested inside lost
/// segments to the relay. The buffer is asked for, not required: a kernel
/// that caps it still relays, with a shallower queue.
fn relay_session_socket() -> std::io::Result<tokio::net::UdpSocket> {
    let socket = std::net::UdpSocket::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(RELAY_SOCKET_BUFFER);
    socket.set_nonblocking(true)?;
    tokio::net::UdpSocket::from_std(socket)
}

/// Whether `datagram` has the shape of a WireGuard message: type 1 to 4,
/// three zero reserved bytes, and the length that type always has. A data
/// message is at least its 16-byte header and 16-byte tag; its padded payload
/// has no fixed multiple, because padding stops at the tunnel's MTU.
pub fn is_wireguard_message(datagram: &[u8]) -> bool {
    if datagram.len() < 4 || datagram[1..4] != [0, 0, 0] {
        return false;
    }
    match datagram[0] {
        1 => datagram.len() == 148,
        2 => datagram.len() == 92,
        3 => datagram.len() == 64,
        4 => datagram.len() >= 32,
        _ => false,
    }
}

/// A DNS resolver inside the tunnel, answering from a fixed table.
async fn serve_dns(
    stack: WgStack,
    names: HashMap<String, Vec<IpAddr>>,
    log: Arc<Mutex<Vec<String>>>,
) {
    if let Ok(socket) = stack.bind_udp(53) {
        serve_dns_on(socket, names, log).await;
    }
}

pub(super) async fn serve_dns_on(
    socket: WgUdpSocket,
    names: HashMap<String, Vec<IpAddr>>,
    log: Arc<Mutex<Vec<String>>>,
) {
    let mut buffer = vec![0u8; 1500];
    loop {
        let (read, from) = match socket.recv_datagram(&mut buffer).await {
            Ok(received) => received,
            Err(UdpFault::Truncated) => continue,
            // Only a send is unaddressable.
            Err(UdpFault::Stopped | UdpFault::Unaddressable) => return,
        };
        let Some((name, answer)) = build_dns_answer(&buffer[..read], &names) else {
            continue;
        };
        remember(
            &mut log.lock().expect("dns log"),
            preview(&name),
            String::len,
        );
        let _ = socket.send_to(&answer, from).await;
    }
}

/// Parse one DNS query and compose the response.
///
/// Hand-rolled because smoltcp's `DnsRepr` only emits *queries*; a resolver has
/// to write answer records, which means writing the wire format directly.
/// Returns the queried name and the response bytes.
pub(crate) fn build_dns_answer(
    query: &[u8],
    names: &HashMap<String, Vec<IpAddr>>,
) -> Option<(String, Vec<u8>)> {
    if query.len() < 12 {
        return None;
    }
    let transaction_id = u16::from_be_bytes([query[0], query[1]]);
    if u16::from_be_bytes([query[4], query[5]]) != 1 {
        return None;
    }

    // Walk the question's labels. No compression pointers: a query never has
    // one, because there is nothing earlier in the packet to point at.
    let mut cursor = 12;
    let mut labels = Vec::new();
    loop {
        let length = *query.get(cursor)? as usize;
        cursor += 1;
        if length == 0 {
            break;
        }
        if length & 0xc0 != 0 {
            return None;
        }
        let label = query.get(cursor..cursor + length)?;
        labels.push(String::from_utf8_lossy(label).to_string());
        cursor += length;
    }
    let question_end = cursor + 4;
    let query_type = u16::from_be_bytes([*query.get(cursor)?, *query.get(cursor + 1)?]);
    let name = labels.join(".");

    let wanted_v4 = query_type == 1;
    let wanted_v6 = query_type == 28;
    if !wanted_v4 && !wanted_v6 {
        return None;
    }

    let answers: Vec<IpAddr> = names
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(&name))
        .map(|(_, addresses)| addresses.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|address| address.is_ipv4() == wanted_v4)
        .collect();

    let mut response = Vec::with_capacity(query.len() + answers.len() * 32);
    response.extend_from_slice(&transaction_id.to_be_bytes());
    // QR=1 (response), RD and RA copied/asserted, RCODE 0 — or NXDOMAIN when
    // the table has nothing.
    let flags: u16 = if answers.is_empty() { 0x8183 } else { 0x8180 };
    response.extend_from_slice(&flags.to_be_bytes());
    response.extend_from_slice(&1u16.to_be_bytes()); // question count
    response.extend_from_slice(&(answers.len() as u16).to_be_bytes());
    response.extend_from_slice(&0u16.to_be_bytes()); // authority count
    response.extend_from_slice(&0u16.to_be_bytes()); // additional count
    // Echo the question verbatim, which is what the client matches on.
    response.extend_from_slice(query.get(12..question_end)?);

    for address in &answers {
        // The name again, uncompressed. Compression is optional and a client
        // that cannot read an uncompressed name is broken.
        for label in &labels {
            response.push(label.len() as u8);
            response.extend_from_slice(label.as_bytes());
        }
        response.push(0);
        response.extend_from_slice(&query_type.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes()); // class IN
        response.extend_from_slice(&60u32.to_be_bytes()); // ttl
        match address {
            IpAddr::V4(address) => {
                response.extend_from_slice(&4u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
            IpAddr::V6(address) => {
                response.extend_from_slice(&16u16.to_be_bytes());
                response.extend_from_slice(&address.octets());
            }
        }
    }

    Some((name, response))
}
