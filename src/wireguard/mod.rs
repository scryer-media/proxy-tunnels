//! The WireGuard implementation of [`TunnelProvider`], entirely in process.
//!
//! ```text
//!   caller ──▶ SOCKS5 front ──▶ WireGuardTunnelProvider::dial
//!                                 │
//!                                 ├─ resolve the name *through* the tunnel (smoltcp DNS)
//!                                 └─ open a TCP socket on the tunnel's smoltcp interface
//!                                       │
//!                                    the tunnel's engine — one task: decrypt, poll, encrypt
//!                                       │  (gotatun's Tunn: handshake, encrypt, rekey, keepalive)
//!                                       │
//!                                    Tokio UDP socket on an ephemeral local port
//! ```
//!
//! Nothing here needs a `tun` device, a route, a firewall rule or a
//! capability: the "network interface" is a queue in memory, and the only
//! socket the operating system sees is one ordinary UDP socket. That is what
//! makes a VPN tunnel usable from inside a container that has no `NET_ADMIN`,
//! and it is why this can be a per-proxy tunnel rather than a machine-wide one.
//!
//! ## What each half owns
//!
//! * **gotatun** owns the protocol: the Noise handshake, encryption, rekeying,
//!   keepalives, session state and the WireGuard timers.
//! * **smoltcp** owns everything above IP: the interface, TCP, UDP and DNS.
//! * This module owns the engine that moves packets between the two and the
//!   UDP socket ([`engine`]), and the lifecycle.
//!
//! ## Identity
//!
//! There is no trust-on-first-use step and no host key to learn, so
//! [`TunnelObserver::host_key_pinned`] is never called for this family. The
//! peer's public key *is* its identity, the operator configures it up front,
//! and a peer that does not hold the matching private key simply never
//! answers — which is also why a wrong key and an unreachable endpoint are
//! indistinguishable from here, and why [`TunnelError::WireGuardConnect`]
//! does not pretend otherwise.
//!
//! ## One tunnel inside another
//!
//! A tunnel's encrypted packets normally leave through an OS UDP socket. Built
//! with [`WireGuardTunnelProvider::with_datagram_transport`] they leave through
//! a [`DatagramSocket`] instead, and every [`WireGuardTunnelProvider`] is
//! itself a [`DatagramTransport`] that binds such sockets on its own stack. So
//! a tunnel can ride inside another:
//!
//! ```text
//!   inner smoltcp ─▶ inner engine ─▶ UDP socket on the outer stack
//!                                        ─▶ outer engine ─▶ OS UDP socket
//! ```
//!
//! The outer peer only ever sees the inner tunnel's WireGuard datagrams. The
//! inner tunnel's MTU shrinks by the outer IP, UDP and WireGuard headers it
//! now has to fit inside ([`carried_mtu`]), the inner endpoint name resolves
//! through the outer tunnel's resolver, and an inner tunnel whose carrier
//! stopped is treated as dead rather than waited on.

#[cfg(any(test, feature = "test-support"))]
mod adapter;
mod capture;
mod engine;
mod phy;
mod spec;
mod stack;
mod tcp;
mod transport;
mod udp;
mod wakes;
mod worker;

#[cfg(test)]
mod stacked_tests;
#[cfg(any(test, feature = "test-support"))]
mod test_peer;
#[cfg(test)]
mod tests;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use gotatun::packet::{Ip, IpNextProtocol, Ipv4Header, Packet};
use gotatun::udp::UdpTransportFactory as _;
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use tokio::sync::Notify;

use crate::endpoint::{DatagramSocket, DatagramTransport};
use crate::error::TunnelError;
use crate::provider::{TunnelObserver, TunnelProvider, TunnelStream};

pub use spec::{
    DEFAULT_WIREGUARD_KEEPALIVE, DEFAULT_WIREGUARD_MTU, IpCidr, MAX_WIREGUARD_MTU,
    MIN_WIREGUARD_MTU, WIREGUARD_KEY_MESSAGE, WireGuardSpec, parse_key, public_key_of,
    validate_wireguard_keys,
};
pub use stack::{
    DEFAULT_MAX_SOCKETS, MAX_LISTEN_BACKLOG, MAX_MAX_SOCKETS, MAX_TCP_BUFFER_BYTES,
    MIN_MAX_SOCKETS, MIN_TCP_BUFFER_BYTES, TCP_PAGE_BYTES, TcpBuffers, TcpMemory, WgStack,
    socket_cap,
};
pub use tcp::{WgTcpAborter, WgTcpListener, WgTcpStream};
pub use udp::WgUdpSocket;

#[cfg(any(test, feature = "test-support"))]
pub use test_peer::{
    ForwardedUdp, TEST_CLIENT_ADDRESS, TEST_PEER_ADDRESS, TEST_PEER_HTTP_PORT, WireGuardTestPeer,
    WireGuardTestPeerOptions, is_wireguard_message, test_client_private_key, test_key,
    test_peer_private_key, test_preshared_key,
};

pub(crate) use stack::StackConfig;

/// gotatun's own point of no return for a session: after three times
/// `REJECT_AFTER_TIME` with no handshake it clears its keys, and its timers
/// do nothing more until a packet is sent. A tunnel whose session is this old
/// handshakes again before it is used ([`Health::Stale`]).
const SESSION_EXPIRY: Duration = Duration::from_secs(180 * 3);

/// How often to look for the first handshake while bringing a tunnel up.
const HANDSHAKE_POLL_INTERVAL: Duration = Duration::from_millis(25);

/// When, after its first handshake initiation, a bring-up that is still
/// unanswered sends a fresh one. gotatun retries an unanswered initiation
/// only after `REKEY_TIMEOUT`, five seconds plus up to a third of a second,
/// so each early resend saves a bring-up that wait. Later retries keep
/// gotatun's own timers.
///
/// - 1 s: a first initiation lost on the way, or sent while the server still
///   holds a session for the same key elsewhere, is sent again here.
/// - 4.5 s: a server that has not seen the key for a while can drop
///   everything through the tunnel for about four seconds after its first
///   handshake. A tunnel carried through such a server loses the first
///   initiation and the one at 1 s; without this resend it waits for
///   gotatun's retry at about 6 s after the one at 1 s. This one comes just
///   after that window and before gotatun's own retry would.
///
/// That is three initiations in the first 4.5 s, then gotatun's own every
/// five. gotatun as a responder counts handshakes per source address against
/// a limit of 100 a second before it answers with a cookie (its
/// `noise/rate_limiter.rs`, counts cleared every second), so three in 4.5 s
/// stay far below it. A responder that does answer with a cookie is under
/// load for its own reasons; the engine keeps that cookie across a resend
/// ([`engine::Engine`]'s restart), so the next initiation carries it and is
/// answered rather than refused again. A responder takes only an initiation
/// stamped later than the last it accepted from the key; each resend is
/// stamped from the clock when it is made, so it is later.
const BRING_UP_RESENDS: [Duration; 2] = [Duration::from_secs(1), Duration::from_millis(4500)];

#[cfg(test)]
thread_local! {
    /// How many early resends bring-ups on this thread have made. A test on
    /// a current-thread runtime reads it to count its own.
    pub(crate) static BRING_UP_RESENDS_MADE: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// WireGuard's `REKEY_AFTER_TIME`. A peer that completed a handshake more
/// recently than this has proven, cryptographically, that it is alive, so a
/// dial that answered nothing inside such a window is the *destination*
/// keeping quiet (a firewalled port drops SYNs without a word), not the
/// tunnel, and such a dial gets the whole request timeout.
const RECENT_HANDSHAKE: Duration = Duration::from_secs(120);

/// How many of an endpoint name's addresses a bring-up tries, in the order
/// the resolver gave them.
const MAX_ENDPOINT_ADDRESSES: usize = 8;

/// What WireGuard adds to every packet it carries: a 16-byte data-message
/// header (type, receiver index, counter) and a 16-byte authentication tag.
pub const WIREGUARD_DATA_OVERHEAD: u16 = 32;

/// The UDP header every WireGuard packet travels in.
const UDP_HEADER: u16 = 8;

/// The smallest MTU a tunnel carried inside another may be left with: the
/// minimum datagram every IPv4 host must accept. A link too narrow for this
/// is too narrow to carry a tunnel usefully.
pub const MIN_CARRIED_MTU: u16 = 576;

/// The MTU of a tunnel carried over a link of `link_mtu` to `endpoint`.
///
/// Every packet of the carried tunnel becomes one UDP datagram on the link,
/// grown by WireGuard's own overhead, a UDP header and the link's IP header
/// (20 bytes to an IPv4 endpoint, 40 to an IPv6 one). The carried tunnel must
/// leave room for all of that, so its MTU is the smaller of what the operator
/// configured and what the link leaves over. Without this, every full-sized
/// packet would be too large for the link and silently lost.
///
/// What the link leaves over is rounded down to a multiple of 16. WireGuard
/// pads every packet up to a multiple of 16, bounded only by the *sender's*
/// MTU, and the peer at the far end of the carried tunnel has its own,
/// usually larger, MTU. A packet that fits exactly could still grow by up to
/// 15 bytes of padding on its way back and no longer fit the link; one sized
/// to a multiple of 16 never grows.
pub fn carried_mtu(configured: u16, link_mtu: u16, endpoint: IpAddr) -> Result<u16, TunnelError> {
    let ip_header: u16 = if endpoint.is_ipv4() { 20 } else { 40 };
    let overhead = ip_header + UDP_HEADER + WIREGUARD_DATA_OVERHEAD;
    let available = link_mtu.saturating_sub(overhead) & !15;
    if available < MIN_CARRIED_MTU {
        return Err(TunnelError::Configuration(format!(
            "the tunnel beneath has an MTU of {link_mtu}, which leaves {available} bytes per \
             packet once this tunnel's {overhead} bytes of headers are added; at least \
             {MIN_CARRIED_MTU} are needed. Raise the MTU of the tunnel beneath."
        )));
    }
    Ok(configured.min(available))
}

/// What one successful handshake established. Returned by the health probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WireGuardHandshake {
    /// `host:port` of the peer's UDP endpoint, as configured.
    pub endpoint: String,
    /// The peer's base64 public key. Its identity, and safe to show.
    pub peer_public_key: String,
    /// *Our* base64 public key — the line the operator must have put in the
    /// server's `[Peer]` section. Reporting it is what turns "it does not
    /// connect" into "you configured the wrong key over there".
    pub our_public_key: String,
    /// How long the handshake took: from queuing the packet that makes the
    /// device initiate to the first check that finds the session established,
    /// so it reads high by at most one poll interval and never low.
    pub handshake_at: Duration,
}

/// One live WireGuard tunnel: a smoltcp stack and the engine that drives it.
struct WgTunnel {
    stack: WgStack,
    /// The engine's task. It owns the UDP socket and the WireGuard session;
    /// once it ends, the stack is stopped and nothing moves again.
    pump: tokio::task::JoinHandle<()>,
    /// What the engine reports: when it last completed a handshake, and
    /// whether it still hears from the peer.
    engine: Arc<engine::EngineStatus>,
    /// Held while a new handshake is asked for and awaited, so callers that
    /// find the session stale at once share one handshake.
    renewing: tokio::sync::Mutex<()>,
    /// The peer address this tunnel sends to.
    endpoint: SocketAddr,
    shutdown: Arc<Notify>,
    handshake_at: Duration,
    /// The socket this tunnel rides on when it is carried by another
    /// transport. Once it closes, the tunnel can never move a packet again.
    carrier: Option<Arc<dyn DatagramSocket>>,
    /// Stops the pump once the carrier closes, so a carried tunnel whose
    /// carrier is gone ends its connections instead of leaving them waiting
    /// for packets that can never arrive.
    carrier_watch: Option<tokio::task::JoinHandle<()>>,
    /// The runtime the engine's task lives on. The registry drops tunnels
    /// from plain threads (a config update on the blocking plugin worker,
    /// `stop_all` at shutdown), so the drop stops the engine by spawning onto
    /// this handle rather than the current one, which may not exist.
    runtime: tokio::runtime::Handle,
    /// The thread `runtime` belongs to, for a tunnel built with download
    /// tuning (see [`worker`]); `None` when the tasks run on the caller's
    /// runtime.
    worker: Option<worker::TunnelWorker>,
}

/// What state a tunnel is in, as far as using it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Health {
    /// The engine has stopped, or the carrier beneath has closed. Nothing
    /// will move on this stack again, and only a new tunnel helps.
    Dead,
    /// The session has gone unrenewed past WireGuard's own expiry, so gotatun
    /// has thrown its keys away. The stack and its sockets are fine; a new
    /// handshake on the same engine brings the session back.
    Stale,
    /// Up, with a session.
    Alive,
}

impl WgTunnel {
    fn health(&self) -> Health {
        if self.pump.is_finished()
            || self.engine.is_stopped()
            || self
                .carrier
                .as_ref()
                .is_some_and(|carrier| carrier.is_closed())
        {
            return Health::Dead;
        }
        match self.last_handshake_age() {
            Some(age) if age < SESSION_EXPIRY => Health::Alive,
            _ => Health::Stale,
        }
    }

    fn last_handshake_age(&self) -> Option<Duration> {
        self.engine.last_handshake_age()
    }

    /// Have the engine handshake again on this same tunnel, by `deadline`.
    /// The stack, its sockets and the engine all stay; only the session is
    /// new. Whether the peer answered.
    ///
    /// Callers that ask at once share one handshake: a caller that waited
    /// for another's to finish takes that one rather than starting another,
    /// which would void the answer the first is waiting for.
    async fn rehandshake(&self, deadline: tokio::time::Instant) -> bool {
        let before = self.engine.handshakes();
        let Ok(_renewing) = tokio::time::timeout_at(deadline, self.renewing.lock()).await else {
            return false;
        };
        if self.engine.handshakes() > before {
            return true;
        }
        let before = self.engine.handshakes();
        self.engine.rekey(self.stack.shared());
        self.engine.await_handshake_after(before, deadline).await
    }
}

impl Drop for WgTunnel {
    fn drop(&mut self) {
        // The engine stops on its runtime whatever thread this drop runs on
        // (see the field's comment for why that matters), and its socket
        // closes with it.
        let shutdown = Arc::clone(&self.shutdown);
        let pump = self.pump.abort_handle();
        let watch = self
            .carrier_watch
            .as_ref()
            .map(tokio::task::JoinHandle::abort_handle);
        // A tunnel thread ends once this teardown has run on it.
        let thread = self.worker.as_mut().and_then(worker::TunnelWorker::release);
        self.runtime.spawn(async move {
            shutdown.notify_waiters();
            pump.abort();
            if let Some(watch) = watch {
                watch.abort();
            }
            drop(thread);
        });
    }
}

/// How a provider builds its tunnel: everything a bring-up reads, shared
/// with the bring-up's own task.
#[derive(Clone)]
struct Settings {
    spec: WireGuardSpec,
    download_tuning: bool,
    tcp_memory: Option<TcpMemory>,
    capture: Option<std::path::PathBuf>,
    udp_factory: Option<Arc<dyn crate::endpoint::UdpSocketFactory>>,
    datagram: Option<Arc<dyn DatagramTransport>>,
    endpoint_resolver: Option<Arc<dyn crate::endpoint::EndpointResolver>>,
    bring_up_scope: Option<BringUpScope>,
    source: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>>,
}

/// The work of one bring-up, as [`BringUpScope`] is handed it.
pub type BringUpWork = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Wraps the work of a bring-up
/// ([`WireGuardTunnelProvider::with_bring_up_scope`]).
pub type BringUpScope = Arc<dyn Fn(BringUpWork) -> BringUpWork + Send + Sync>;

/// Brings tunnels up from a provider's [`Settings`].
#[derive(Clone)]
struct TunnelBuilder {
    settings: Arc<Settings>,
}

/// What a provider's tunnel is now.
enum Slot {
    /// None, and none coming.
    Empty,
    /// Up, or as last seen up; [`WgTunnel::health`] says how it is.
    Up(Arc<WgTunnel>),
    /// Coming up. Every caller that wants a tunnel meanwhile waits for this
    /// one bring-up and takes its outcome.
    BringingUp(Arc<BringUp>),
}

/// The outcome of a bring-up, once there is one.
type Outcome = Option<Result<Arc<WgTunnel>, TunnelError>>;

/// One bring-up in flight, run by a task of its own so that no caller owns
/// it: a caller that gives up, or whose future is dropped, leaves it running
/// for the others.
struct BringUp {
    outcome: Arc<tokio::sync::watch::Sender<Outcome>>,
    /// The deadline the bring-up runs to. It bounds itself by this, apart
    /// from a carrier beneath, which bounds its own bring-up.
    deadline: tokio::time::Instant,
    abort: tokio::task::AbortHandle,
    task: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

/// A WireGuard tunnel to one configured peer.
pub struct WireGuardTunnelProvider {
    settings: Arc<Settings>,
    observer: Arc<dyn TunnelObserver>,
    /// Never held across an await.
    slot: Arc<std::sync::Mutex<Slot>>,
    closed: std::sync::atomic::AtomicBool,
}

impl WireGuardTunnelProvider {
    /// Build a provider. No I/O happens here.
    ///
    /// Deliberately the same shape as [`crate::SshTunnelProvider::new`]: the
    /// registry's factory closure is synchronous and is called from paths with
    /// no runtime at all (a blocking plugin worker), so bringing the tunnel up
    /// has to be the first dial's job. A failed bring-up therefore leaves the
    /// provider empty rather than poisoned, so the next dial tries again
    /// instead of the proxy being dead until a restart.
    pub fn new(spec: WireGuardSpec, observer: Arc<dyn TunnelObserver>) -> Self {
        Self {
            settings: Arc::new(Settings {
                spec,
                download_tuning: false,
                tcp_memory: None,
                capture: None,
                udp_factory: None,
                datagram: None,
                endpoint_resolver: None,
                bring_up_scope: None,
                source: Arc::new(std::sync::Mutex::new(None)),
            }),
            observer,
            slot: Arc::new(std::sync::Mutex::new(Slot::Empty)),
            closed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Opt into 1 MiB TCP buffers in each direction by default and a larger
    /// UDP receive buffer for concurrent bulk downloads. A buffer holds pages
    /// only for the octets in it, but at the 256-socket limit, default-sized
    /// TCP buffers alone can reach 512 MiB when every one is full. Ordinary
    /// providers retain 64 KiB buffers and the operating system's UDP
    /// defaults. A dial or listener that names its own sizes
    /// ([`Self::dial_with`], [`Self::listen_with`]) holds those instead, on
    /// either kind of tunnel; its caller bounds that memory.
    ///
    /// A tuned tunnel also runs its device and stack on a thread of its own,
    /// so its packets pass between its tasks without waking the caller's
    /// runtime workers. Each tunnel then uses at most one core.
    pub fn with_download_tuning(mut self) -> Self {
        Arc::make_mut(&mut self.settings).download_tuning = true;
        self
    }

    /// Bound what the tunnel's TCP socket buffers hold: see [`TcpMemory`].
    /// For a caller that budgets the tunnel's memory itself; without it the
    /// buffers are bounded only by their sizes.
    pub fn with_tcp_memory(mut self, memory: TcpMemory) -> Self {
        Arc::make_mut(&mut self.settings).tcp_memory = Some(memory);
        self
    }

    /// A diagnostic tap: write the headers of every packet inside the tunnel,
    /// in both directions, to a pcap file at `path`, replacing any file there
    /// each time the tunnel comes up.
    ///
    /// Each record is the IP header, then a TCP header with its options, or a
    /// UDP header and the 20 bytes after it (a uTP header). No TCP payload is
    /// written. The file names both ends of every flow the tunnel carries, so
    /// it is readable by its owner only. Records are dropped, never waited
    /// for, when the disk cannot keep up. A path that cannot be opened is
    /// logged and the tunnel runs without the tap.
    ///
    /// Off unless called. Not for an instance in ordinary use.
    pub fn with_packet_capture(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        Arc::make_mut(&mut self.settings).capture = Some(path.into());
        self
    }

    /// Bind the tunnel's OS UDP socket through `factory`, for example on a
    /// chosen egress interface.
    pub fn with_udp_factory(mut self, factory: Arc<dyn crate::endpoint::UdpSocketFactory>) -> Self {
        let settings = Arc::make_mut(&mut self.settings);
        settings.udp_factory = Some(factory);
        settings.datagram = None;
        self
    }

    /// Resolve an endpoint name with `resolver`. A tunnel carried by a
    /// [`DatagramTransport`] asks that transport instead, and an endpoint
    /// written as an address is never resolved.
    pub fn with_endpoint_resolver(
        mut self,
        resolver: Arc<dyn crate::endpoint::EndpointResolver>,
    ) -> Self {
        Arc::make_mut(&mut self.settings).endpoint_resolver = Some(resolver);
        self
    }

    /// Run each bring-up inside what `scope` returns.
    ///
    /// A tunnel is brought up on a task of its own, shared by every caller
    /// waiting for it, so nothing task-local to the caller reaches the
    /// endpoint resolver, the UDP factory or the transport beneath. `scope`
    /// is called on the task of the caller that starts a bring-up, where it
    /// can read that caller's task-local state, and the future it returns is
    /// what the bring-up's task runs. It must run the work it is handed to
    /// completion.
    pub fn with_bring_up_scope(mut self, scope: BringUpScope) -> Self {
        Arc::make_mut(&mut self.settings).bring_up_scope = Some(scope);
        self
    }

    /// Carry the tunnel over `transport` instead of an OS UDP socket.
    ///
    /// The endpoint name then resolves on the transport's far side, and the
    /// tunnel's MTU is reduced to fit inside the transport's link
    /// ([`carried_mtu`]). Replaces any [`Self::with_udp_factory`].
    pub fn with_datagram_transport(mut self, transport: Arc<dyn DatagramTransport>) -> Self {
        let settings = Arc::make_mut(&mut self.settings);
        settings.datagram = Some(transport);
        settings.udp_factory = None;
        self
    }

    /// Carry the tunnel inside `outer`: its peer is reached through the outer
    /// tunnel, which only ever sees this tunnel's encrypted datagrams.
    pub fn with_inner_wireguard(self, outer: Arc<WireGuardTunnelProvider>) -> Self {
        self.with_datagram_transport(outer)
    }

    /// Accept TCP connections on `port` inside the tunnel, bringing the tunnel
    /// up if it is not. `0` picks a free ephemeral port; the listener's
    /// [`WgTcpListener::local_addr`] says which.
    ///
    /// The listener belongs to the tunnel that is current now. A new
    /// handshake, after a silence or an expired session, keeps the tunnel and
    /// the listener. When the tunnel itself ends (a retire, its engine or the
    /// carrier beneath stopping) its stack stops and
    /// [`WgTcpListener::accept`] fails, so a caller that wants to keep
    /// listening listens again, on the new tunnel.
    pub async fn listen(&self, port: u16, backlog: usize) -> Result<WgTcpListener, TunnelError> {
        self.tunnel().await?.stack.listen(port, backlog)
    }

    /// Like [`Self::listen`], every connection the listener accepts holding
    /// `buffers` instead of the tunnel's default sizes. The sizes apply to
    /// this tunnel's own stack, where the listener's sockets live, however
    /// many tunnels carry it.
    pub async fn listen_with(
        &self,
        port: u16,
        backlog: usize,
        buffers: TcpBuffers,
    ) -> Result<WgTcpListener, TunnelError> {
        self.tunnel()
            .await?
            .stack
            .listen_with(port, backlog, buffers)
    }

    /// Bind a UDP socket on `port` inside the tunnel, bringing the tunnel up
    /// if it is not. This is the socket peers outside reach through a port
    /// the tunnel's gateway forwards. `0` picks a free ephemeral port; the
    /// socket's [`DatagramSocket::local_addr`] says which. A port another UDP
    /// socket on this tunnel holds is refused, and it is free again once
    /// that socket is dropped.
    ///
    /// Like [`Self::listen`], the socket belongs to the tunnel that is
    /// current now, and is sized to carry another tunnel's packets.
    pub async fn bind_datagrams(&self, port: u16) -> Result<Arc<dyn DatagramSocket>, TunnelError> {
        let bound = match self.tunnel().await {
            Ok(tunnel) => tunnel.stack.bind_transport_udp(port),
            Err(error) => Err(error),
        };
        match bound {
            Ok(socket) => {
                self.observer
                    .tunnel_dial_succeeded(&self.settings.spec.proxy_config_id);
                Ok(Arc::new(socket))
            }
            Err(error) => {
                self.observer
                    .tunnel_dial_failed(&self.settings.spec.proxy_config_id, &error.to_string());
                Err(error)
            }
        }
    }

    /// Like [`TunnelProvider::dial`], the connection's socket holding
    /// `buffers` instead of the tunnel's default sizes.
    ///
    /// The socket lives on this tunnel's own stack, so the sizes apply there
    /// however many tunnels carry this one; a tunnel beneath only carries its
    /// datagrams.
    pub async fn dial_with(
        &self,
        host: &str,
        port: u16,
        buffers: TcpBuffers,
    ) -> Result<WgTcpStream, TunnelError> {
        self.dial_sized(host, port, Some(buffers)).await
    }

    /// Whether the tunnel that is current now is running and a listener
    /// inside it holds `port`. Never brings a tunnel up: with no running
    /// tunnel, nothing listens. A tunnel whose session has expired still
    /// counts: its listener stays, and the next handshake serves it again.
    pub async fn listens_on(&self, port: u16) -> bool {
        match self.current() {
            Some(tunnel) => tunnel.health() != Health::Dead && tunnel.stack.listening_on(port),
            None => false,
        }
    }

    /// The bytes of pages the TCP socket buffers of the tunnel that is up now
    /// hold, or zero with no tunnel up. With [`Self::with_tcp_memory`] set
    /// this never passes the bound it describes.
    pub fn tcp_buffer_bytes(&self) -> usize {
        self.current()
            .map_or(0, |tunnel| tunnel.stack.tcp_buffer_bytes())
    }

    /// The tunnel that is up now, if there is one; a tunnel still coming up
    /// is not.
    fn current(&self) -> Option<Arc<WgTunnel>> {
        match &*self.slot.lock().expect("WireGuard tunnel slot") {
            Slot::Up(tunnel) => Some(Arc::clone(tunnel)),
            Slot::Empty | Slot::BringingUp(_) => None,
        }
    }

    /// What brings this provider's tunnels up.
    fn builder(&self) -> TunnelBuilder {
        TunnelBuilder {
            settings: Arc::clone(&self.settings),
        }
    }

    /// Resolve a destination using only this tunnel's configured DNS servers.
    pub async fn resolve_host(&self, host: &str) -> Result<Vec<IpAddr>, TunnelError> {
        self.tunnel()
            .await?
            .stack
            .resolve(host, self.settings.spec.request_timeout)
            .await
    }

    /// Bring a tunnel up, report what the handshake established, tear it down.
    ///
    /// This is the health probe's entry point. Like the SSH one it deliberately
    /// does not touch the registry: probing must not leave a device behind, and
    /// it must fail with the real reason rather than "the proxy is unreachable".
    pub async fn handshake(
        spec: WireGuardSpec,
        observer: Arc<dyn TunnelObserver>,
    ) -> Result<WireGuardHandshake, TunnelError> {
        WireGuardTunnelProvider::new(spec, observer)
            .probe_handshake()
            .await
    }

    /// Bring this provider's tunnel up once, as configured (including any
    /// carrier set with [`Self::with_datagram_transport`]), report what the
    /// handshake established and tear it down. The provider's own session is
    /// neither used nor kept.
    pub async fn probe_handshake(&self) -> Result<WireGuardHandshake, TunnelError> {
        let spec = &self.settings.spec;
        let endpoint = spec.endpoint_description();
        let peer_public_key = base64_of(&spec.peer_public_key);
        let our_public_key = spec.public_key();
        let tunnel = self.builder().bring_up(self.request_deadline()).await?;
        let handshake = WireGuardHandshake {
            endpoint,
            peer_public_key,
            our_public_key,
            handshake_at: tunnel.handshake_at,
        };
        drop(tunnel);
        Ok(handshake)
    }

    /// The tunnel's stack, bringing the tunnel up if there is none.
    ///
    /// Also the place an expired session is noticed: a tunnel whose session
    /// has gone unrenewed past WireGuard's own expiry handshakes again here,
    /// on the same stack, rather than being discovered by a dial that then
    /// has to unwind.
    async fn tunnel(&self) -> Result<Arc<WgTunnel>, TunnelError> {
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(provider_stopped());
        }
        let current = self.current();
        let deadline = self.request_deadline();
        match current {
            Some(tunnel) if tunnel.health() == Health::Alive => Ok(tunnel),
            Some(tunnel) => self.recover(&tunnel, deadline).await,
            None => self.rebuild(None, deadline).await,
        }
    }

    /// When a request that starts now must be done by.
    fn request_deadline(&self) -> tokio::time::Instant {
        tokio::time::Instant::now() + self.settings.spec.request_timeout
    }

    /// Bring `suspect`'s session back by `deadline`, keeping its stack and
    /// every socket on it.
    ///
    /// A tunnel whose engine still runs handshakes again in place. Only a
    /// tunnel that can never move a packet again (its engine stopped, or the
    /// carrier beneath closed) is replaced, and so is one whose endpoint name
    /// no longer resolves to the address it sends to, when the peer did not
    /// answer there. Otherwise a peer that does not answer leaves the tunnel
    /// as it is, gotatun's own timers still retrying, and the request fails.
    async fn recover(
        &self,
        suspect: &Arc<WgTunnel>,
        deadline: tokio::time::Instant,
    ) -> Result<Arc<WgTunnel>, TunnelError> {
        if suspect.health() != Health::Dead {
            tracing::debug!(
                proxy_config_id = self.settings.spec.proxy_config_id.as_str(),
                tunnel = self.settings.spec.describe().as_str(),
                "handshaking again with the WireGuard peer"
            );
            if suspect.rehandshake(deadline).await {
                return Ok(Arc::clone(suspect));
            }
            if suspect.health() != Health::Dead && !self.endpoint_moved(suspect, deadline).await {
                return Err(TunnelError::WireGuardConnect {
                    host: self.settings.spec.endpoint_host.clone(),
                    port: self.settings.spec.endpoint_port,
                    detail: format!(
                        "the peer did not answer a new handshake within {}s; the tunnel stays up \
                         and keeps trying",
                        self.settings.spec.request_timeout.as_secs().max(1)
                    ),
                });
            }
        }
        tracing::debug!(
            proxy_config_id = self.settings.spec.proxy_config_id.as_str(),
            tunnel = self.settings.spec.describe().as_str(),
            "the WireGuard tunnel can no longer carry packets; bringing it up again"
        );
        self.rebuild(Some(suspect), deadline).await
    }

    /// Whether the endpoint is a name that no longer resolves to the address
    /// `tunnel` sends to. A lookup that fails says nothing either way.
    async fn endpoint_moved(&self, tunnel: &WgTunnel, deadline: tokio::time::Instant) -> bool {
        let host = self.settings.spec.endpoint_host.trim();
        if host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .parse::<IpAddr>()
            .is_ok()
        {
            return false;
        }
        match self.builder().resolve_endpoint(deadline).await {
            Ok(endpoints) => !endpoints.contains(&tunnel.endpoint),
            Err(_) => false,
        }
    }

    /// Drop `stale` if it is still the current tunnel, and have a new one by
    /// `deadline`. With no `stale`, bring one up only if there is none.
    ///
    /// One bring-up serves every caller: one that finds a bring-up in flight
    /// waits for it and takes its outcome, success or failure, rather than
    /// starting another. One that comes after an outcome was delivered and
    /// finds no tunnel starts a new bring-up at once. Each caller waits only
    /// until its own `deadline`; the bring-up runs to the deadline of the
    /// caller that started it.
    async fn rebuild(
        &self,
        stale: Option<&Arc<WgTunnel>>,
        deadline: tokio::time::Instant,
    ) -> Result<Arc<WgTunnel>, TunnelError> {
        let (mut outcome, bounded, replaced) = {
            let mut slot = self.slot.lock().expect("WireGuard tunnel slot");
            if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                return Err(provider_stopped());
            }
            match &*slot {
                Slot::Up(current)
                    if stale.is_none_or(|stale| !Arc::ptr_eq(current, stale))
                        && current.health() != Health::Dead =>
                {
                    // Another caller already brought one up; use theirs.
                    return Ok(Arc::clone(current));
                }
                Slot::BringingUp(bring_up) => (
                    bring_up.outcome.subscribe(),
                    deadline < bring_up.deadline,
                    None,
                ),
                Slot::Up(_) | Slot::Empty => {
                    let bring_up =
                        BringUp::start(self.builder(), Arc::downgrade(&self.slot), deadline)?;
                    let outcome = bring_up.outcome.subscribe();
                    let replaced = std::mem::replace(&mut *slot, Slot::BringingUp(bring_up));
                    (outcome, false, Some(replaced))
                }
            }
        };
        // The tunnel replaced is torn down outside the lock.
        drop(replaced);

        // A caller whose deadline is no earlier than the bring-up's takes its
        // outcome, whose failure says why; only one that must be done sooner
        // gives up on its own.
        let waited = if bounded {
            tokio::time::timeout_at(deadline, outcome.wait_for(Option::is_some))
                .await
                .map(|waited| waited.map(|delivered| (*delivered).clone()))
        } else {
            Ok(outcome
                .wait_for(Option::is_some)
                .await
                .map(|delivered| (*delivered).clone()))
        };
        match waited {
            Ok(Ok(delivered)) => delivered.unwrap_or_else(|| Err(provider_stopped())),
            // The bring-up ended without an outcome.
            Ok(Err(_)) => Err(provider_stopped()),
            Err(_) => Err(TunnelError::WireGuardConnect {
                host: self.settings.spec.endpoint_host.clone(),
                port: self.settings.spec.endpoint_port,
                detail: "the tunnel was still coming up when this request ran out of time"
                    .to_string(),
            }),
        }
    }
}

impl BringUp {
    /// Start bringing a tunnel up by `deadline`, on a task of its own on the
    /// current runtime. The task puts the tunnel in `slot` only if the slot
    /// still holds this bring-up.
    fn start(
        builder: TunnelBuilder,
        slot: std::sync::Weak<std::sync::Mutex<Slot>>,
        deadline: tokio::time::Instant,
    ) -> Result<Arc<Self>, TunnelError> {
        let runtime = tokio::runtime::Handle::try_current().map_err(|_| {
            TunnelError::Engine("a WireGuard tunnel needs a tokio runtime".to_string())
        })?;
        let outcome = Arc::new(tokio::sync::watch::Sender::new(None));
        let scope = builder.settings.bring_up_scope.clone();
        Ok(Arc::new_cyclic(|me| {
            let work: BringUpWork = Box::pin(Self::run(
                builder,
                slot,
                me.clone(),
                Arc::clone(&outcome),
                deadline,
            ));
            // Called here, on the starting caller's task.
            let task = runtime.spawn(match scope {
                Some(scope) => scope(work),
                None => work,
            });
            BringUp {
                outcome,
                deadline,
                abort: task.abort_handle(),
                task: std::sync::Mutex::new(Some(task)),
            }
        }))
    }

    async fn run(
        builder: TunnelBuilder,
        slot: std::sync::Weak<std::sync::Mutex<Slot>>,
        me: std::sync::Weak<BringUp>,
        outcome: Arc<tokio::sync::watch::Sender<Outcome>>,
        deadline: tokio::time::Instant,
    ) {
        let result = builder.bring_up(deadline).await.map(Arc::new);
        let Some(slot) = slot.upgrade() else {
            // The provider is gone; so is anyone waiting.
            return;
        };
        let mut slot = slot.lock().expect("WireGuard tunnel slot");
        let ours = matches!(
            &*slot,
            Slot::BringingUp(current) if std::ptr::eq(Arc::as_ptr(current), me.as_ptr())
        );
        if !ours {
            // Retired while it came up: whatever came up goes, and the
            // waiters were already told.
            drop(slot);
            drop(result);
            deliver(&outcome, Err(retired()));
            return;
        }
        let now = match &result {
            Ok(tunnel) => Slot::Up(Arc::clone(tunnel)),
            Err(_) => Slot::Empty,
        };
        // Written and delivered under the lock, so a caller that finds the
        // slot moved on never waits on an outcome not yet sent.
        let replaced = std::mem::replace(&mut *slot, now);
        deliver(&outcome, result);
        drop(slot);
        drop(replaced);
    }
}

impl Drop for BringUp {
    fn drop(&mut self) {
        // A bring-up nobody holds any more (its provider dropped) stops.
        self.abort.abort();
    }
}

/// Deliver a bring-up's outcome; only the first is kept.
fn deliver(
    outcome: &tokio::sync::watch::Sender<Outcome>,
    result: Result<Arc<WgTunnel>, TunnelError>,
) {
    let mut result = Some(result);
    outcome.send_if_modified(|delivered| {
        if delivered.is_none() {
            *delivered = result.take();
            true
        } else {
            false
        }
    });
}

fn provider_stopped() -> TunnelError {
    TunnelError::Engine("tunnel provider stopped".into())
}

fn retired() -> TunnelError {
    TunnelError::Engine("the tunnel was retired while it was coming up".into())
}

impl TunnelBuilder {
    /// Everything between "a validated spec" and "a tunnel that has shaken
    /// hands": resolve the endpoint, start the stack, build the device, prove
    /// the peer answers. Resolution and the handshake share one deadline.
    ///
    /// An endpoint name that resolves to several addresses is tried in order,
    /// each address given an even share of what is left, and a failure to
    /// reach one moves on to the next. That never widens trust: every
    /// address must complete a handshake with the configured peer key, and
    /// nothing falls back to a direct connection.
    async fn bring_up(&self, deadline: tokio::time::Instant) -> Result<WgTunnel, TunnelError> {
        self.settings.spec.validate()?;

        let endpoints = self.resolve_endpoint(deadline).await?;
        let count = endpoints.len();
        let mut last = None;
        for (index, endpoint) in endpoints.into_iter().enumerate() {
            let attempt = tokio::time::Instant::now() + share_of(deadline, count - index);
            match self.bring_up_at(endpoint, attempt).await {
                Ok(tunnel) => return Ok(tunnel),
                Err(error @ TunnelError::WireGuardConnect { .. }) if index + 1 < count => {
                    tracing::debug!(
                        proxy_config_id = self.settings.spec.proxy_config_id.as_str(),
                        endpoint = %endpoint,
                        error = %error,
                        "the WireGuard endpoint address did not answer; trying the next"
                    );
                    last = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last.unwrap_or_else(|| TunnelError::WireGuardConnect {
            host: self.settings.spec.endpoint_host.clone(),
            port: self.settings.spec.endpoint_port,
            detail: "the endpoint name resolved to no addresses".to_string(),
        }))
    }

    /// Bring the tunnel up against one endpoint address, by `deadline`.
    async fn bring_up_at(
        &self,
        endpoint: SocketAddr,
        deadline: tokio::time::Instant,
    ) -> Result<WgTunnel, TunnelError> {
        let caller = tokio::runtime::Handle::try_current().map_err(|_| {
            TunnelError::Engine("a WireGuard tunnel needs a tokio runtime".to_string())
        })?;
        // A tuned tunnel's device and pump run on a thread of their own.
        let worker = if self.settings.download_tuning {
            Some(worker::TunnelWorker::start(
                &self.settings.spec.proxy_config_id,
            )?)
        } else {
            None
        };
        let runtime = worker
            .as_ref()
            .map_or(caller, |worker| worker.handle().clone());

        // A carried tunnel binds its socket first: the link it lands on
        // decides how large this tunnel's packets may be. Binding may bring
        // the carrier up from cold, which the carrier bounds by its own
        // timeouts; this tunnel's request timeout covers only its own
        // handshake.
        let (datagram, carrier, mtu) = match &self.settings.datagram {
            None => (None, None, self.settings.spec.mtu),
            Some(transport) => {
                let carrier = transport
                    .bind(endpoint)
                    .await
                    .map_err(|error| self.carrier_failure(error.to_string()))?;
                let mtu = match carrier.link_mtu() {
                    Some(link) => carried_mtu(self.settings.spec.mtu, link, endpoint.ip())?,
                    None => self.settings.spec.mtu,
                };
                let binding = transport::DatagramBinding {
                    transport: Arc::clone(transport),
                    peer: endpoint,
                    prebound: Some(Arc::clone(&carrier)),
                };
                (Some(binding), Some(carrier), mtu)
            }
        };

        let capture =
            self.settings.capture.clone().and_then(|path| {
                capture::Capture::start(path, &self.settings.spec.proxy_config_id)
            });
        let stack = WgStack::build_for_engine_captured(
            StackConfig {
                addresses: self.settings.spec.addresses.clone(),
                dns_servers: self.settings.spec.dns_servers.clone(),
                mtu,
                proxy_config_id: self.settings.spec.proxy_config_id.clone(),
                download_tuning: self.settings.download_tuning,
                max_sockets: stack::socket_cap(self.settings.spec.max_sockets),
                tcp_memory: self.settings.tcp_memory,
            },
            capture,
        );

        // An ephemeral local port on an ordinary UDP socket. No listen port is
        // configured: nothing dials *us*. The socket is bound on the runtime
        // the engine runs on, whose reactor then serves it.
        let mut factory = transport::TunnelUdpFactory {
            tuning: self.settings.download_tuning,
            bound: self
                .settings
                .udp_factory
                .clone()
                .map(|factory| (factory, endpoint)),
            source: self.settings.source.clone(),
            datagram,
        };
        let params = os_socket_params(endpoint);
        let bound = match &worker {
            None => factory
                .bind(&params)
                .await
                .map_err(|error| error.to_string()),
            Some(_) => match runtime
                .spawn(async move { factory.bind(&params).await })
                .await
            {
                Ok(bound) => bound.map_err(|error| error.to_string()),
                Err(error) => Err(error.to_string()),
            },
        };
        let (send, recv) = bound.map_err(|detail| TunnelError::WireGuardConnect {
            host: self.settings.spec.endpoint_host.clone(),
            port: self.settings.spec.endpoint_port,
            detail,
        })?;

        // The engine starts by sending the probe, which makes it initiate:
        // WireGuard only handshakes when it has something to send, so a
        // tunnel with no persistent keepalive would otherwise sit idle until
        // the first dial, and the point of waiting here is that a wrong key or
        // an unreachable endpoint surfaces as a connect error rather than as a
        // mysteriously slow first request.
        let probe_spec = self.settings.spec.clone();
        let config = engine::EngineConfig {
            private_key: StaticSecret::from(self.settings.spec.private_key),
            peer_public_key: PublicKey::from(self.settings.spec.peer_public_key),
            preshared_key: self.settings.spec.preshared_key,
            persistent_keepalive: self.settings.spec.persistent_keepalive,
            endpoint,
            allowed: allowed_networks(&self.settings.spec),
            mtu,
            probe: Box::new(move || handshake_probe(&probe_spec)),
            own_thread: worker.is_some(),
        };
        let status = Arc::new(engine::EngineStatus::default());
        let shutdown = Arc::new(Notify::new());
        let probed = std::time::Instant::now();
        let pump = runtime.spawn(
            engine::Engine::new(config, send, recv, Arc::clone(&status))
                .run(Arc::clone(stack.shared()), Arc::clone(&shutdown)),
        );
        // The tunnel exists from here, so its drop stops the engine however
        // this ends: a failed handshake, or this future dropped part way.
        let mut tunnel = WgTunnel {
            stack,
            pump,
            engine: status,
            renewing: tokio::sync::Mutex::new(()),
            endpoint,
            shutdown,
            handshake_at: Duration::ZERO,
            carrier,
            carrier_watch: None,
            runtime,
            worker,
        };

        tunnel.handshake_at = self
            .await_handshake(
                &tunnel.stack,
                &tunnel.engine,
                &tunnel.pump,
                probed,
                deadline,
            )
            .await?;
        tunnel.carrier_watch = tunnel.carrier.as_ref().map(|carrier| {
            let carrier = Arc::clone(carrier);
            let pump = tunnel.pump.abort_handle();
            tunnel.runtime.spawn(async move {
                carrier.closed().await;
                pump.abort();
            })
        });
        tracing::info!(
            proxy_config_id = self.settings.spec.proxy_config_id.as_str(),
            tunnel = self.settings.spec.describe().as_str(),
            handshake_ms = tunnel.handshake_at.as_millis() as u64,
            mtu,
            carried = tunnel.carrier.is_some(),
            "brought up a WireGuard tunnel"
        );

        Ok(tunnel)
    }

    /// The tunnel beneath this one could not give it a socket.
    fn carrier_failure(&self, detail: String) -> TunnelError {
        TunnelError::WireGuardConnect {
            host: self.settings.spec.endpoint_host.clone(),
            port: self.settings.spec.endpoint_port,
            detail: format!("the tunnel beneath could not carry this one: {detail}"),
        }
    }

    /// Wait for the peer to answer, and say how long after `probed` it had,
    /// or say that it did not.
    ///
    /// An initiation still unanswered at each of [`BRING_UP_RESENDS`] is sent
    /// again: the engine drops its handshake state, which has no session to
    /// lose yet, and initiates afresh. That leaves the engine's socket as it
    /// is, and its timers at gotatun's defaults.
    ///
    /// The time is this function's own measurement, taken at the first check
    /// that finds the session established, so it reads high by at most one
    /// poll interval and never low.
    async fn await_handshake(
        &self,
        stack: &WgStack,
        status: &engine::EngineStatus,
        pump: &tokio::task::JoinHandle<()>,
        probed: std::time::Instant,
        deadline: tokio::time::Instant,
    ) -> Result<Duration, TunnelError> {
        let started = tokio::time::Instant::now();
        let mut resends = BRING_UP_RESENDS.iter().map(|after| started + *after);
        let mut next_resend = resends.next();
        let waited = tokio::time::timeout_at(deadline, async {
            loop {
                if status.last_handshake_age().is_some() {
                    return Some(probed.elapsed());
                }
                if next_resend.is_some_and(|at| tokio::time::Instant::now() >= at) {
                    next_resend = resends.next();
                    status.restart(stack.shared());
                    #[cfg(test)]
                    BRING_UP_RESENDS_MADE.with(|made| made.set(made.get() + 1));
                }
                if pump.is_finished() {
                    // The engine died under us; there will never be a
                    // handshake, so do not sit out the whole budget.
                    return None;
                }
                tokio::time::sleep(HANDSHAKE_POLL_INTERVAL).await;
            }
        })
        .await;

        match waited {
            Ok(Some(handshake_at)) => Ok(handshake_at),
            Ok(None) => Err(TunnelError::WireGuardConnect {
                host: self.settings.spec.endpoint_host.clone(),
                port: self.settings.spec.endpoint_port,
                detail: "the tunnel's network stack stopped before the handshake completed"
                    .to_string(),
            }),
            Err(_) => Err(TunnelError::WireGuardConnect {
                host: self.settings.spec.endpoint_host.clone(),
                port: self.settings.spec.endpoint_port,
                detail: format!(
                    "the peer did not complete a handshake within {}s. WireGuard answers nothing \
                     it cannot authenticate, so this is what a wrong private key, a wrong peer \
                     public key, a wrong or missing preshared key and an unreachable endpoint all \
                     look like. Check that the server's `[Peer]` section lists this tunnel's \
                     public key ({}).",
                    self.settings.spec.request_timeout.as_secs().max(1),
                    self.settings.spec.public_key()
                ),
            }),
        }
    }

    /// Resolve the peer's endpoint with the injected resolver, or, for a
    /// carried tunnel, with its carrier's.
    ///
    /// This one name is outside the tunnel by definition: it is the hop that
    /// carries the tunnel, so there is nothing to resolve it through yet. When
    /// another tunnel carries this one, the name means something on *that*
    /// tunnel's far side, so that is where it is asked.
    async fn resolve_endpoint(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Vec<SocketAddr>, TunnelError> {
        let host = self.settings.spec.endpoint_host.trim().to_string();
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(address) = bare.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(
                address,
                self.settings.spec.endpoint_port,
            )]);
        }

        let port = self.settings.spec.endpoint_port;
        let endpoints = |addresses: Vec<IpAddr>| {
            let endpoints: Vec<SocketAddr> = addresses
                .into_iter()
                .take(MAX_ENDPOINT_ADDRESSES)
                .map(|address| SocketAddr::new(address, port))
                .collect();
            if endpoints.is_empty() {
                Err(TunnelError::WireGuardConnect {
                    host: host.clone(),
                    port,
                    detail: "the endpoint name resolved to no addresses".to_string(),
                })
            } else {
                Ok(endpoints)
            }
        };
        if let Some(transport) = &self.settings.datagram {
            // Asked of the carrier, which may have to come up first and
            // bounds that and the lookup by its own timeouts.
            let addresses = transport.resolve(&host).await.map_err(|error| {
                let detail = format!(
                    "the endpoint name could not be resolved through the tunnel beneath: {error}"
                );
                TunnelError::WireGuardConnect {
                    host: host.clone(),
                    port,
                    detail,
                }
            })?;
            return endpoints(addresses);
        }
        let Some(resolver) = &self.settings.endpoint_resolver else {
            return Err(TunnelError::WireGuardConnect {
                host: host.clone(),
                port,
                detail: "the endpoint is a name and no resolver was given for it".to_string(),
            });
        };
        let resolved = tokio::time::timeout_at(deadline, resolver.resolve(&host))
            .await
            .map_err(|_| TunnelError::WireGuardConnect {
                host: host.clone(),
                port,
                detail: "the endpoint name did not resolve in time".to_string(),
            })?;

        let addresses = resolved.map_err(|error| TunnelError::WireGuardConnect {
            host: host.clone(),
            port,
            detail: format!("the endpoint name could not be resolved: {error}"),
        })?;

        endpoints(addresses)
    }
}

impl WireGuardTunnelProvider {
    /// A dial whose socket holds `buffers`, or the tunnel's default sizes
    /// when `None`.
    async fn dial_sized(
        &self,
        host: &str,
        port: u16,
        buffers: Option<TcpBuffers>,
    ) -> Result<WgTcpStream, TunnelError> {
        let tunnel = self.tunnel().await.inspect_err(|error| {
            self.observer
                .tunnel_dial_failed(&self.settings.spec.proxy_config_id, &error.to_string());
        })?;

        // One deadline covers the whole dial: resolution, every address, and
        // the new handshake and second attempt when there is one. A tunnel
        // whose peer shook hands moments ago is provably up, so it gets the
        // whole budget; any other tunnel keeps half of it back for a new
        // handshake and a second attempt.
        //
        // A silence costs the tunnel nothing unless the tunnel itself went
        // quiet: when the peer sent anything at all during the attempt, the
        // silence is the destination's. Otherwise the session may be gone at
        // the far end, and a new handshake on the same stack brings it back;
        // no socket on the tunnel notices.
        let deadline = self.request_deadline();
        let recently_shaken =
            matches!(tunnel.last_handshake_age(), Some(age) if age < RECENT_HANDSHAKE);
        let first_deadline = if recently_shaken {
            deadline
        } else {
            tokio::time::Instant::now() + self.settings.spec.request_timeout / 2
        };
        let heard = tunnel.engine.heard();
        let outcome = match self
            .dial_on(&tunnel, host, port, first_deadline, buffers)
            .await
        {
            Ok(stream) => Ok(stream),
            Err(DialFailure::Destination(error)) => Err(error),
            Err(DialFailure::Tunnel(first)) if tunnel.engine.heard() != heard => Err(first),
            // The whole budget is spent. gotatun handshakes again on its own
            // when what it sent goes unanswered for long enough.
            Err(DialFailure::Tunnel(first)) if recently_shaken => Err(first),
            Err(DialFailure::Tunnel(first)) => {
                tracing::debug!(
                    proxy_config_id = self.settings.spec.proxy_config_id.as_str(),
                    error = %first,
                    "the WireGuard tunnel carried nothing back; handshaking again once"
                );
                match self.recover(&tunnel, deadline).await {
                    Ok(tunnel) => self
                        .dial_on(&tunnel, host, port, deadline, buffers)
                        .await
                        .map_err(DialFailure::into_error),
                    Err(error) => Err(error),
                }
            }
        };

        match outcome {
            Ok(stream) => {
                self.observer
                    .tunnel_dial_succeeded(&self.settings.spec.proxy_config_id);
                Ok(stream)
            }
            Err(error) => {
                self.observer
                    .tunnel_dial_failed(&self.settings.spec.proxy_config_id, &error.to_string());
                Err(error)
            }
        }
    }

    /// One dial attempt on a tunnel that is already up, done by `deadline`.
    ///
    /// Resolution and every address share that deadline. Each address gets
    /// an even share of what is left, so a silent address cannot spend the
    /// time of the addresses after it.
    async fn dial_on(
        &self,
        tunnel: &WgTunnel,
        host: &str,
        port: u16,
        deadline: tokio::time::Instant,
        buffers: Option<TcpBuffers>,
    ) -> Result<WgTcpStream, DialFailure> {
        let out_of_time = || TunnelError::Dial {
            host: host.to_string(),
            port,
            detail: "the tunnel did not open a connection in time".to_string(),
        };
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(DialFailure::Tunnel(out_of_time()));
        }
        let addresses = tunnel
            .stack
            .resolve(host, remaining)
            .await
            .map_err(|error| DialFailure::Destination(relabel(error, host, port)))?;

        let mut last = None;
        let count = addresses.len();
        for (index, address) in addresses.into_iter().enumerate() {
            let share = share_of(deadline, count - index);
            if share.is_zero() {
                last = Some(out_of_time());
                break;
            }
            match tunnel
                .stack
                .connect_sized(SocketAddr::new(address, port), share, buffers)
                .await
            {
                Ok(stream) => return Ok(stream),
                Err(error) => last = Some(error),
            }
        }

        let error = last.unwrap_or_else(|| TunnelError::Dial {
            host: host.to_string(),
            port,
            detail: "the name resolved to no usable address".to_string(),
        });
        // A refusal is the destination's answer and proves the tunnel works; a
        // silence might be either, so it is the only failure allowed to cost a
        // reconnect.
        if is_silence(&error) {
            Err(DialFailure::Tunnel(error))
        } else {
            Err(DialFailure::Destination(error))
        }
    }
}

/// Whether a failed dial means "that destination is bad" or "this tunnel may
/// be gone".
enum DialFailure {
    Destination(TunnelError),
    Tunnel(TunnelError),
}

impl DialFailure {
    fn into_error(self) -> TunnelError {
        match self {
            DialFailure::Destination(error) | DialFailure::Tunnel(error) => error,
        }
    }
}

/// An even share of what is left before `deadline`, for one of `left`
/// attempts still to make.
fn share_of(deadline: tokio::time::Instant, left: usize) -> Duration {
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    remaining / u32::try_from(left.max(1)).unwrap_or(u32::MAX)
}

/// A dial that produced no answer at all, as opposed to a refusal.
fn is_silence(error: &TunnelError) -> bool {
    matches!(error, TunnelError::Dial { detail, .. } if detail.contains("in time"))
}

/// Re-label a resolver failure with the destination the caller asked for.
///
/// [`WgStack::resolve`] reports against the DNS port, because that is the hop
/// that failed; by the time it reaches an operator the interesting address is
/// the one they were trying to reach.
fn relabel(error: TunnelError, host: &str, port: u16) -> TunnelError {
    match error {
        TunnelError::Dial { detail, .. } => TunnelError::Dial {
            host: host.to_string(),
            port,
            detail,
        },
        other => other,
    }
}

#[async_trait::async_trait]
impl TunnelProvider for WireGuardTunnelProvider {
    async fn prepare(&self) -> Result<(), TunnelError> {
        self.tunnel().await.map(|_| ())
    }

    fn source_address(&self) -> Option<std::net::SocketAddr> {
        *self.settings.source.lock().expect("WireGuard source")
    }

    async fn shutdown(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.retire().await;
    }
    async fn retire(&self) {
        let taken = std::mem::replace(
            &mut *self.slot.lock().expect("WireGuard tunnel slot"),
            Slot::Empty,
        );
        match taken {
            Slot::Empty => {}
            Slot::Up(tunnel) => {
                tunnel.shutdown.notify_waiters();
                tunnel.pump.abort();
                if let Some(watch) = &tunnel.carrier_watch {
                    watch.abort();
                }
                if let Ok(mut tunnel) = Arc::try_unwrap(tunnel) {
                    let _ = (&mut tunnel.pump).await;
                }
            }
            // A bring-up in flight ends now, and so does what it built:
            // dropping its task drops the tunnel, which stops the engine.
            // Its waiters fail at once.
            Slot::BringingUp(bring_up) => {
                bring_up.abort.abort();
                let error = if self.closed.load(std::sync::atomic::Ordering::Acquire) {
                    provider_stopped()
                } else {
                    retired()
                };
                deliver(&bring_up.outcome, Err(error));
                let task = bring_up.task.lock().expect("bring-up task").take();
                if let Some(task) = task {
                    let _ = task.await;
                }
            }
        }
    }

    async fn dial(&self, host: &str, port: u16) -> Result<Box<dyn TunnelStream>, TunnelError> {
        self.dial_sized(host, port, None)
            .await
            .map(|stream| Box::new(stream) as Box<dyn TunnelStream>)
    }

    fn describe(&self) -> String {
        self.settings.spec.describe()
    }
}

/// A tunnel is a datagram transport for tunnels inside it: each bind opens a
/// UDP socket on this tunnel's stack, bringing the tunnel up if needed.
#[async_trait::async_trait]
impl DatagramTransport for WireGuardTunnelProvider {
    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, TunnelError> {
        self.resolve_host(host).await
    }

    async fn bind(&self, _peer: SocketAddr) -> Result<Arc<dyn DatagramSocket>, TunnelError> {
        self.bind_datagrams(0).await
    }
}

/// The peer's allowed IPs, as gotatun wants them.
fn allowed_networks(spec: &WireGuardSpec) -> Vec<IpNetwork> {
    spec.allowed_ips()
        .into_iter()
        .filter_map(|cidr| IpNetwork::new(cidr.address, cidr.prefix_len).ok())
        .collect()
}

/// A single inert IP packet, purely to make gotatun start a handshake.
///
/// gotatun encapsulates whatever the "tun device" hands it; with no session
/// yet it queues the packet and emits a handshake initiation instead, then
/// retransmits that on its own timer. The packet itself carries protocol 59
/// ("no next header") and no payload, so if the peer ever does decrypt it,
/// there is nothing there to act on.
fn handshake_probe(spec: &WireGuardSpec) -> Packet<Ip> {
    let source = spec
        .addresses
        .first()
        .map(|cidr| cidr.address)
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    // Addressed to ourselves: the destination only has to match the peer's
    // allowed IPs (which are the default routes), and pointing it anywhere
    // else would put an address on the wire that is not ours to use.
    match source {
        IpAddr::V4(address) => {
            let mut header = Ipv4Header::new(address, address, IpNextProtocol::Ipv6NoNxt, &[]);
            header.header_checksum = ipv4_header_checksum(&header).into();
            Packet::copy_from(&header)
                .into_bytes()
                .try_into_ip()
                .expect("a hand-built IPv4 header is a valid IP packet")
        }
        IpAddr::V6(address) => {
            let mut bytes = Vec::with_capacity(40);
            bytes.extend_from_slice(&[0x60, 0x00, 0x00, 0x00]); // version 6
            bytes.extend_from_slice(&0u16.to_be_bytes()); // payload length
            bytes.push(59); // no next header
            bytes.push(64); // hop limit
            bytes.extend_from_slice(&address.octets());
            bytes.extend_from_slice(&address.octets());
            Packet::copy_from(bytes.as_slice())
                .try_into_ip()
                .expect("a hand-built IPv6 header is a valid IP packet")
        }
    }
}

/// The standard one's-complement checksum over an IPv4 header whose own
/// checksum field is zero.
fn ipv4_header_checksum(header: &Ipv4Header) -> u16 {
    let bytes = header_bytes(header);
    let mut sum: u32 = 0;
    for word in bytes.chunks(2) {
        let value = match word {
            [high, low] => u16::from_be_bytes([*high, *low]),
            [high] => u16::from_be_bytes([*high, 0]),
            _ => unreachable!("chunks(2) yields one or two bytes"),
        };
        sum += u32::from(value);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// The header's own bytes, via a packet, so no zerocopy import is needed here.
fn header_bytes(header: &Ipv4Header) -> Vec<u8> {
    Packet::copy_from(header).into_bytes().as_ref().to_vec()
}

/// How a tunnel's own OS socket binds: an ephemeral port on the wildcard
/// address of `endpoint`'s family, never a dual-stack socket.
///
/// macOS picks an ephemeral port for a dual-stack socket without looking at
/// the IPv4 sockets on the machine, so such a socket can share its port with
/// another program's IPv4 socket. That socket is the more specific match and
/// receives every IPv4 datagram for the port: the peer's answers never reach
/// the tunnel, and its handshake times out. A socket of the endpoint's own
/// family gets a port no other socket of that family holds. Only an
/// IPv4-mapped IPv6 endpoint, which only a dual-stack socket can reach, keeps
/// one.
pub(crate) fn os_socket_params(endpoint: SocketAddr) -> gotatun::udp::UdpTransportFactoryParams {
    let addr = match endpoint {
        SocketAddr::V4(_) => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        SocketAddr::V6(v6) if v6.ip().to_ipv4_mapped().is_some() => None,
        SocketAddr::V6(_) => Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
    };
    gotatun::udp::UdpTransportFactoryParams {
        addr,
        port: 0,
        #[cfg(target_os = "linux")]
        fwmark: None,
    }
}

fn base64_of(key: &[u8; 32]) -> String {
    use base64::Engine as _;
    base64::prelude::BASE64_STANDARD.encode(key)
}

#[cfg(test)]
mod probe_tests {
    use super::*;
    use std::net::Ipv6Addr;
    use std::time::Duration;

    fn spec_with(address: &str) -> WireGuardSpec {
        WireGuardSpec {
            proxy_config_id: "probe".to_string(),
            proxy_name: "Probe".to_string(),
            revision: "probe@v1".to_string(),
            endpoint_host: "vpn.test".to_string(),
            endpoint_port: 51820,
            private_key: [1u8; 32],
            peer_public_key: [2u8; 32],
            preshared_key: None,
            addresses: vec![address.parse().expect("an address")],
            dns_servers: Vec::new(),
            mtu: DEFAULT_WIREGUARD_MTU,
            persistent_keepalive: None,
            request_timeout: Duration::from_secs(5),
            max_sockets: DEFAULT_MAX_SOCKETS,
        }
    }

    /// A packet the peer will drop for a bad checksum still triggers the
    /// handshake, so a wrong checksum here would be invisible in the
    /// end-to-end tests. Check it directly instead.
    #[test]
    fn the_ipv4_probe_is_a_well_formed_packet_with_a_valid_checksum() {
        let probe = handshake_probe(&spec_with("10.63.0.2/32"));
        assert_eq!(
            probe.destination(),
            Some(IpAddr::V4(Ipv4Addr::new(10, 63, 0, 2))),
            "gotatun routes the probe by its destination, so it must be readable"
        );

        let bytes = Packet::<[u8]>::from(probe);
        let bytes = bytes.as_ref();
        assert_eq!(bytes.len(), 20, "an IPv4 header and no payload");
        assert_eq!(bytes[0] >> 4, 4, "version");
        assert_eq!(bytes[9], 59, "no next header");

        // A header's checksum is valid when the one's-complement sum over the
        // whole header, checksum field included, is 0xffff.
        let mut sum: u32 = 0;
        for word in bytes.chunks(2) {
            sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        assert_eq!(sum as u16, 0xffff, "the header checksum must verify");
    }

    #[test]
    fn the_ipv6_probe_is_a_well_formed_packet() {
        let probe = handshake_probe(&spec_with("fd00::2/128"));
        assert_eq!(
            probe.destination(),
            Some(IpAddr::V6(
                "fd00::2".parse::<Ipv6Addr>().expect("a v6 address")
            ))
        );

        let bytes = Packet::<[u8]>::from(probe);
        let bytes = bytes.as_ref();
        assert_eq!(bytes.len(), 40, "an IPv6 header and no payload");
        assert_eq!(bytes[0] >> 4, 6, "version");
        assert_eq!(
            u16::from_be_bytes([bytes[4], bytes[5]]),
            0,
            "payload length"
        );
        assert_eq!(bytes[6], 59, "no next header");
        assert_eq!(bytes[7], 64, "hop limit");
    }

    /// The probe must be inert: it carries nothing a peer could act on, and it
    /// never puts an address on the wire that is not the tunnel's own.
    #[test]
    fn the_probe_uses_only_the_tunnels_own_address() {
        let probe = handshake_probe(&spec_with("10.63.0.2/32"));
        assert_eq!(probe.source(), probe.destination());
    }
}
