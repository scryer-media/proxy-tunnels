//! The tunnel's engine: one task that moves every packet of one tunnel.
//!
//! A pass of the engine reads every datagram the UDP socket holds (up to a
//! bound), decrypts each one, hands the lot to the smoltcp stack, polls the
//! stack once, encrypts whatever the stack composed, and writes it to the
//! socket in batches, each as soon as it is encrypted. Decryption, the stack
//! and encryption happen on the engine's own task, on the packets' own
//! buffers, with no channel or task between them, so a burst of packets
//! costs one wake-up rather than several per packet.
//!
//! ```text
//!   UDP ──▶ verify ─▶ decrypt ─▶ smoltcp poll ─▶ encrypt ──▶ UDP
//!                 (one task, one pass per burst)
//! ```
//!
//! The WireGuard protocol itself, handshakes, sessions, rekeying, replay
//! protection, cookies and keepalives, is gotatun's [`Tunn`]; the engine only
//! feeds it. A tunnel has exactly one peer, at a fixed endpoint, so there is
//! no peer table to look packets up in: every datagram goes to the one
//! [`Tunn`], which rejects what is not addressed to its sessions.
//!
//! The protocol's timers run every [`TIMER_TICK`], as gotatun's own device
//! runs them, and are checked on every pass as well as when the engine is
//! idle, so a tunnel that never stops receiving still sends its keepalives
//! and rekeys on time.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use gotatun::noise::errors::WireGuardError;
use gotatun::noise::index_table::IndexTable;
use gotatun::noise::rate_limiter::RateLimiter;
use gotatun::noise::{Tunn, TunnResult};
use gotatun::packet::{Ip, Packet, PacketBufPool, WgKind};
use gotatun::tun::MtuWatcher;
use gotatun::udp::{UdpRecv, UdpSend};
use gotatun::x25519::{PublicKey, StaticSecret};
use ipnetwork::IpNetwork;
use tokio::sync::Notify;

use crate::wireguard::phy::PACKET_QUEUE_DEPTH;
use crate::wireguard::stack::StackShared;
use crate::wireguard::transport::{RecvBatch, TunnelSocket};

/// How often the WireGuard timers run: gotatun's own device period.
pub(crate) const TIMER_TICK: Duration = Duration::from_millis(250);

/// How many handshakes one source address may start each second before it is
/// asked to prove its address with a cookie: gotatun's own device limit.
const HANDSHAKE_RATE_LIMIT: u64 = 100;

/// Receive buffers kept for reuse: one pass's worth of datagrams and one
/// socket read beyond it.
const RECEIVE_BUFFERS: usize = PACKET_QUEUE_DEPTH + 64;

/// How long a pass may wait, on a busy link, for more datagrams to join the
/// few it read.
///
/// A real link hands datagrams over spaced out, one or two per read, and
/// every pass costs a wake of the engine, a stack poll, an ACK and a wake of
/// each reader it fed, whatever it carries. Holding a short read this long
/// gathers the link's next datagrams into the same pass. Measured on a paced
/// 25 MB/s link with a 40 ms round trip, one tunnel's download then costs
/// well under half the CPU per gigabyte, at the same speed.
///
/// The cost is that delay on the datagrams held: the first of a pass waits
/// the whole hold, the last none. It is paid only where it is small next to
/// the round trip ([`HOLD_ROUND_TRIP_SHARE`]), and it adds up over nested
/// tunnels, each of which holds. A hold of 1 ms (which tokio's millisecond
/// timer made nearly 2 ms) slowed three nested tunnels by a quarter at
/// 100 MB/s; 500 µs cost three nested tunnels resends at 25 MB/s; this one
/// cost neither.
const RECEIVE_HOLD: Duration = Duration::from_micros(350);

/// A pass holds a read only when [`RECEIVE_HOLD`] is at most this share of
/// the tunnel's round trip (1/20, 5%), as the last handshake measured it. A
/// connection whose window, not the link, limits it slows by about that
/// share at worst; one the link limits does not slow at all. Over a short
/// round trip (loopback, a LAN) the engine never holds.
const HOLD_ROUND_TRIP_SHARE: u32 = 20;

/// A read of at least this many datagrams is already a burst, and is never
/// held.
const HOLD_BELOW: usize = 8;

/// A pass holds a read only when the link has lately brought at least this
/// many datagrams per [`RECEIVE_HOLD`]. A hold that gathers fewer costs more
/// than the passes it saves: measured on a paced 10 MB/s upload, whose ACKs
/// come about one per hold, holding cost a quarter more CPU per gigabyte.
const HOLD_GATHERS: u128 = 2;

/// How long the link's arrival rate is counted over before it is judged
/// again.
const RATE_WINDOW: Duration = Duration::from_millis(4);

/// How long the receive rests after the first error that leaves its socket
/// open. Each further error in a row doubles the rest, up to
/// [`RECEIVE_REST_CAP`]; a good receive starts again from here.
pub(crate) const RECEIVE_REST_FIRST: Duration = Duration::from_millis(100);

/// The longest the receive rests after an error.
pub(crate) const RECEIVE_REST_CAP: Duration = Duration::from_secs(5);

/// Whether a receive error means the socket is closed for good, which ends
/// the engine. Any other error (an ICMP report such as a host or network
/// that cannot be reached, a refused or filtered path) passes, and the
/// receive rests and reads again.
fn closed_for_good(error: &std::io::Error, socket: &TunnelSocket) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::NotConnected
    ) || socket.is_closed()
}

/// The rest the receive takes after errors that leave its socket open, and
/// the errors not yet logged.
struct ReceiveRest {
    next: Duration,
    unlogged: u64,
}

impl ReceiveRest {
    fn new() -> Self {
        Self {
            next: RECEIVE_REST_FIRST,
            unlogged: 0,
        }
    }

    /// An error a read between passes met; the next logged line counts it.
    fn note(&mut self) {
        self.unlogged += 1;
    }

    /// An error that rests the receive: one line for it and those noted
    /// since the last, and how long to rest.
    fn rest(&mut self, error: &std::io::Error, proxy_config_id: &str) -> Duration {
        self.unlogged += 1;
        let rest = self.next;
        tracing::warn!(
            proxy_config_id,
            %error,
            errors = self.unlogged,
            rest_ms = rest.as_millis() as u64,
            "the tunnel's UDP socket failed a receive; resting before reading again"
        );
        self.unlogged = 0;
        self.next = (rest * 2).min(RECEIVE_REST_CAP);
        rest
    }

    /// A good receive: the next error rests from the start again.
    fn recovered(&mut self) {
        self.next = RECEIVE_REST_FIRST;
    }
}

/// What woke one turn of the engine's loop.
enum Turn {
    /// The socket's read, with what it returned.
    Read(std::io::Result<()>),
    /// A rest after a receive error ran out.
    Rested,
    /// Anything else: the stack, the timers, or more to send.
    Other,
}

/// What one tunnel's engine is built from.
pub(crate) struct EngineConfig {
    pub(crate) private_key: StaticSecret,
    pub(crate) peer_public_key: PublicKey,
    pub(crate) preshared_key: Option<[u8; 32]>,
    pub(crate) persistent_keepalive: Option<u16>,
    /// Where every packet goes. The socket is connected to it when it can
    /// be, and the engine never follows a peer to another address.
    pub(crate) endpoint: SocketAddr,
    /// The peer's allowed IPs. A packet goes to the peer only when its
    /// destination is among them, and a decrypted packet is accepted only
    /// when its source is.
    pub(crate) allowed: Vec<IpNetwork>,
    /// The tunnel's MTU, which every packet is padded within.
    pub(crate) mtu: u16,
    /// Makes the packet whose sending starts a handshake.
    pub(crate) probe: Box<dyn Fn() -> Packet<Ip> + Send + Sync>,
    /// Whether the engine runs on a thread of its own, which it may then
    /// block for a [`RECEIVE_HOLD`]. An engine on the caller's runtime never
    /// holds.
    pub(crate) own_thread: bool,
}

/// What the rest of the tunnel can see of, and ask of, a running engine.
///
/// The engine writes it at most once per pass and once per handshake, so
/// reading it costs the engine nothing.
#[derive(Default)]
pub(crate) struct EngineStatus {
    /// When a handshake last established a session.
    last_handshake: Mutex<Option<std::time::Instant>>,
    /// How many handshakes have established a session.
    handshakes: AtomicU64,
    /// How many passes of the engine took in anything the peer
    /// authenticated: data, a keepalive, a handshake message or a cookie
    /// reply. The proof that the tunnel itself still carries packets.
    heard: AtomicU64,
    /// Rung on every handshake and when the engine stops.
    changed: Notify,
    /// Set once the engine has stopped, however it stopped.
    stopped: AtomicBool,
    /// Set to have the engine drop its handshake state and initiate afresh.
    restart: AtomicBool,
    /// Set to have the engine initiate a new handshake on its current
    /// session state, keeping the session it has until the new one is up.
    rekey: AtomicBool,
    /// Set to have the engine forget its sessions, as gotatun does when a
    /// session expires.
    #[cfg(test)]
    forget: AtomicBool,
    /// How much older than the clock says every recorded time is.
    #[cfg(test)]
    skew: Mutex<Duration>,
}

impl EngineStatus {
    /// How long ago a handshake last established a session, if one ever has.
    pub(crate) fn last_handshake_age(&self) -> Option<Duration> {
        let at = (*self.last_handshake.lock().expect("tunnel handshake time"))?;
        #[cfg(test)]
        let at = at
            .checked_sub(*self.skew.lock().expect("tunnel clock skew"))
            .unwrap_or(at);
        Some(at.elapsed())
    }

    /// How many handshakes have established a session.
    pub(crate) fn handshakes(&self) -> u64 {
        self.handshakes.load(Ordering::Acquire)
    }

    /// A count that grows whenever the engine takes in anything the peer
    /// authenticated. Compare two readings to learn whether the tunnel
    /// carried anything in between.
    pub(crate) fn heard(&self) -> u64 {
        self.heard.load(Ordering::Acquire)
    }

    /// Whether the engine has stopped.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Ask the engine to start over with fresh handshake state and initiate
    /// a new handshake, as if it had just been built. `stack` is the engine's
    /// stack, rung so the engine acts on the next pass.
    pub(crate) fn restart(&self, stack: &StackShared) {
        self.restart.store(true, Ordering::Release);
        stack.wake();
    }

    /// Ask the engine to initiate a new handshake on the session state it
    /// has, as a rekey does: the cookie, the packets waiting for a session
    /// and the current session, if it has one, all stay. `stack` is the
    /// engine's stack, rung so the engine acts on the next pass.
    pub(crate) fn rekey(&self, stack: &StackShared) {
        self.rekey.store(true, Ordering::Release);
        stack.wake();
    }

    /// Wait until a handshake beyond the first `after` has established a
    /// session, or the engine stops, or `deadline` passes. Whether there was
    /// such a handshake.
    pub(crate) async fn await_handshake_after(
        &self,
        after: u64,
        deadline: tokio::time::Instant,
    ) -> bool {
        let waited = tokio::time::timeout_at(deadline, async {
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                // Registered before the check, so a handshake between the
                // check and the wait still wakes it.
                changed.as_mut().enable();
                if self.handshakes() > after {
                    return true;
                }
                if self.is_stopped() {
                    return false;
                }
                changed.await;
            }
        })
        .await;
        waited.unwrap_or(false)
    }

    /// Make every recorded time read `by` older.
    #[cfg(test)]
    pub(crate) fn age(&self, by: Duration) {
        *self.skew.lock().expect("tunnel clock skew") += by;
    }

    /// Ask the engine to forget its sessions and keys, as gotatun does once
    /// a session has gone unrenewed past its expiry, without initiating.
    #[cfg(test)]
    pub(crate) fn forget(&self, stack: &StackShared) {
        self.forget.store(true, Ordering::Release);
        stack.wake();
    }

    fn handshook(&self) {
        *self.last_handshake.lock().expect("tunnel handshake time") =
            Some(std::time::Instant::now());
        #[cfg(test)]
        {
            *self.skew.lock().expect("tunnel clock skew") = Duration::ZERO;
        }
        self.handshakes.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_waiters();
    }

    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        self.changed.notify_waiters();
    }
}

/// Marks the engine's status stopped when the engine ends, however it ends:
/// returning, panicking or its task being aborted.
struct StopStatusOnExit(Arc<EngineStatus>);

impl Drop for StopStatusOnExit {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// One tunnel's engine. Built by [`Engine::new`], run by [`Engine::run`].
pub(crate) struct Engine {
    tunn: Tunn,
    rate_limiter: Arc<RateLimiter>,
    index_table: IndexTable,
    config: EngineConfig,
    send: TunnelSocket,
    recv: TunnelSocket,
    mtu: MtuWatcher,
    status: Arc<EngineStatus>,
    /// Scratch the socket reuses across batched sends.
    send_buf: <TunnelSocket as UdpSend>::SendManyBuf,
    /// When the last handshake initiation went out, until its response.
    initiated: Option<std::time::Instant>,
    /// The round trip the last answered initiation measured.
    round_trip: Option<Duration>,
    /// Whether the current [`Tunn`] took in a cookie reply: the peer is
    /// under load and answers only an initiation that carries the cookie.
    cookie: bool,
    /// Whether this pass took in anything the peer authenticated.
    heard: bool,
    /// When a session gotatun gave up on is to be handshaken for again; see
    /// [`Engine::run_timers`].
    revive_at: Option<tokio::time::Instant>,
}

impl Engine {
    /// An engine for the tunnel `config` describes, on the socket halves
    /// `send` and `recv`.
    pub(crate) fn new(
        config: EngineConfig,
        send: TunnelSocket,
        recv: TunnelSocket,
        status: Arc<EngineStatus>,
    ) -> Self {
        let public_key = PublicKey::from(&config.private_key);
        let rate_limiter = Arc::new(RateLimiter::new(&public_key, HANDSHAKE_RATE_LIMIT));
        let index_table = IndexTable::from_os_rng();
        let tunn = fresh_tunn(&config, &index_table, &rate_limiter);
        Self {
            tunn,
            rate_limiter,
            index_table,
            mtu: MtuWatcher::new(config.mtu),
            config,
            send,
            recv,
            status,
            send_buf: Default::default(),
            initiated: None,
            round_trip: None,
            cookie: false,
            heard: false,
            revive_at: None,
        }
    }

    /// Initiate a new handshake on the current [`Tunn`], as
    /// [`EngineStatus::rekey`] asks. gotatun starts a new handshake whatever
    /// state it is in, an expired one included, and keeps the current session
    /// until the new one replaces it.
    fn rekey(&mut self, wire: &mut Vec<(Packet, SocketAddr)>) {
        if let Some(initiation) = self.tunn.format_handshake_initiation(true) {
            let initiation = WgKind::HandshakeInit(initiation);
            self.note_sent(&initiation);
            wire.push((initiation.into(), self.config.endpoint));
        }
    }

    /// Initiate afresh, as [`EngineStatus::restart`] asks.
    ///
    /// Without a cookie in hand the handshake state is dropped and a new
    /// [`Tunn`] initiates, as if the engine had just been built. A peer that
    /// answered with a cookie is under load and answers only an initiation
    /// that carries it, and the cookie lives in the [`Tunn`]: dropping that
    /// would earn another cookie, and the answer would wait for gotatun's own
    /// retry. So with a cookie the current [`Tunn`] sends a new initiation
    /// instead, with a new ephemeral key, a later timestamp and the cookie.
    fn restart(&mut self, wire: &mut Vec<(Packet, SocketAddr)>) {
        if self.cookie
            && let Some(initiation) = self.tunn.format_handshake_initiation(true)
        {
            let initiation = WgKind::HandshakeInit(initiation);
            self.note_sent(&initiation);
            wire.push((initiation.into(), self.config.endpoint));
            return;
        }
        self.tunn = fresh_tunn(&self.config, &self.index_table, &self.rate_limiter);
        self.cookie = false;
        self.initiate(wire);
    }

    /// Note an outgoing handshake initiation, whose response measures the
    /// round trip.
    fn note_sent(&mut self, packet: &WgKind) {
        if matches!(packet, WgKind::HandshakeInit(_)) {
            self.initiated = Some(std::time::Instant::now());
        }
    }

    /// Run until `shutdown` is notified, the socket closes for good or the
    /// task is aborted. The stack is marked stopped however this ends.
    pub(crate) async fn run(mut self, shared: Arc<StackShared>, shutdown: Arc<Notify>) {
        let _stop = shared.stop_on_exit();
        let _stop_status = StopStatusOnExit(Arc::clone(&self.status));
        let mut pool = PacketBufPool::new(RECEIVE_BUFFERS);
        let mut recv_batch = RecvBatch::default();
        let mut datagrams: Vec<(Packet, SocketAddr)> = Vec::with_capacity(RECEIVE_BUFFERS);
        let mut inbound: Vec<Packet<Ip>> = Vec::with_capacity(PACKET_QUEUE_DEPTH);
        let mut outbound: Vec<Packet<Ip>> = Vec::with_capacity(PACKET_QUEUE_DEPTH);
        let mut wire: Vec<(Packet, SocketAddr)> = Vec::with_capacity(PACKET_QUEUE_DEPTH);
        let mut chunk: Vec<(Packet, SocketAddr)> = Vec::new();
        let mut woken = Vec::new();
        let timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(timer);
        let mut next_tick = tokio::time::Instant::now() + TIMER_TICK;
        let mut arrivals = ArrivalRate::new(tokio::time::Instant::now());
        // While it runs, only the receive waits; timers, sends and the stack
        // carry on.
        let rest_timer = tokio::time::sleep(Duration::ZERO);
        tokio::pin!(rest_timer);
        let mut resting = false;
        let mut rest = ReceiveRest::new();

        self.initiate(&mut wire);
        loop {
            if self.status.restart.swap(false, Ordering::AcqRel) {
                self.restart(&mut wire);
            }
            #[cfg(test)]
            if self.status.forget.swap(false, Ordering::AcqRel) {
                self.tunn.reset();
            }
            if self.status.rekey.swap(false, Ordering::AcqRel) {
                self.rekey(&mut wire);
            }
            let now = tokio::time::Instant::now();
            if now >= next_tick {
                next_tick = now + TIMER_TICK;
                self.run_timers(now, &mut wire);
            }

            let delay =
                shared.run_pass(&mut woken, |stack| stack.pass(&mut inbound, &mut outbound));
            // A full queue means the stack had more to send than one pass
            // takes: go round again at once rather than wait.
            let more = outbound.len() >= PACKET_QUEUE_DEPTH;
            // Each batch leaves as soon as it is encrypted, so the far end, or
            // the carrier's engine on its own thread, starts on the first
            // packets while the rest are still being encrypted. How large a
            // batch is: `TunnelSocket::stream_batch`.
            let mut sent = 0;
            for packet in outbound.drain(..) {
                self.encrypt(packet, &mut wire);
                if wire.len() >= self.send.stream_batch(sent) {
                    sent += wire.len();
                    self.flush(&mut wire, &mut chunk).await;
                }
            }
            self.flush(&mut wire, &mut chunk).await;

            let woken = shared.notified();
            let stopped = shutdown.notified();
            tokio::pin!(woken, stopped);
            let immediate = more || delay.is_some_and(|delay| delay.is_zero());
            let wake_at = match delay {
                Some(delay) => next_tick.min(now + delay),
                None => next_tick,
            };
            timer.as_mut().reset(wake_at);

            let turn = tokio::select! {
                biased;
                () = &mut stopped => break,
                read = self.recv.recv_many_from(&mut recv_batch, &mut pool, &mut datagrams),
                    if !resting => Turn::Read(read),
                () = &mut rest_timer, if resting => Turn::Rested,
                () = &mut woken => Turn::Other,
                () = &mut timer => Turn::Other,
                () = tokio::task::yield_now(), if immediate => Turn::Other,
            };
            // Only a socket closed for good ends the engine. Any other error
            // costs that read, and the receive rests before the next.
            let received = match turn {
                Turn::Read(Ok(())) => {
                    rest.recovered();
                    true
                }
                Turn::Read(Err(error)) if closed_for_good(&error, &self.recv) => {
                    tracing::debug!(%error, "the tunnel's UDP socket closed");
                    break;
                }
                Turn::Read(Err(error)) => {
                    let pause = rest.rest(&error, shared.config().proxy_config_id.as_str());
                    rest_timer
                        .as_mut()
                        .reset(tokio::time::Instant::now() + pause);
                    resting = true;
                    false
                }
                Turn::Rested => {
                    resting = false;
                    false
                }
                Turn::Other => false,
            };
            // A short read on a busy link waits a hold for the rest of the
            // link's datagrams to queue behind it: see `RECEIVE_HOLD`. The
            // hold blocks the thread, because tokio's timer counts whole
            // milliseconds; the thread runs only this tunnel, and a shutdown
            // waits at most one hold.
            if received
                && self.config.own_thread
                && holds(datagrams.len(), self.round_trip)
                && arrivals.busy(tokio::time::Instant::now())
            {
                std::thread::sleep(RECEIVE_HOLD);
            }
            // Decrypt what was read, then read again: whatever arrived while
            // those were decrypted joins the same pass, up to what one pass
            // hands the stack. Each pass costs a stack poll, an ACK and a
            // wake of every reader it fed, so the fuller the pass the less
            // each datagram costs.
            let mut taken = 0;
            loop {
                taken += datagrams.len();
                for (datagram, source) in datagrams.drain(..) {
                    self.receive(datagram, source, &mut inbound, &mut wire);
                }
                if !received || taken >= PACKET_QUEUE_DEPTH {
                    break;
                }
                let read = match self
                    .recv
                    .recv_queued(&mut recv_batch, &mut pool, &mut datagrams)
                {
                    Some(read) => Some(read),
                    None => poll_now(self.recv.recv_many_from(
                        &mut recv_batch,
                        &mut pool,
                        &mut datagrams,
                    )),
                };
                // An error here stops the drain; the next turn's read meets
                // whatever follows it and decides.
                if matches!(read, Some(Err(_))) {
                    rest.note();
                }
                if !matches!(read, Some(Ok(()))) || datagrams.is_empty() {
                    break;
                }
            }
            arrivals.note(taken, tokio::time::Instant::now());
            if std::mem::take(&mut self.heard) {
                self.status.heard.fetch_add(1, Ordering::AcqRel);
            }
        }

        let (dropped, overrun) = shared.peek_stack(|stack| stack.drop_counts());
        tracing::debug!(
            proxy_config_id = shared.config().proxy_config_id.as_str(),
            dropped,
            overrun,
            "tunnel engine stopped"
        );
    }

    /// Send the probe, which the [`Tunn`] queues while it initiates a
    /// handshake.
    fn initiate(&mut self, wire: &mut Vec<(Packet, SocketAddr)>) {
        let probe = (self.config.probe)();
        self.encrypt(probe, wire);
    }

    /// Run the protocol timers once: keepalives, rekeys, handshake retries
    /// and the expiry of old sessions.
    ///
    /// gotatun gives a handshake up after `REKEY_ATTEMPT_TIME` of unanswered
    /// retries, and a session after three times `REJECT_AFTER_TIME` without
    /// a new one. From then on its timers do nothing at all, persistent
    /// keepalives included, until a packet is sent. A tunnel with a
    /// persistent keepalive keeps trying instead, as kernel WireGuard's
    /// keepalive does: once per keepalive interval it initiates a new
    /// handshake on the same [`Tunn`], so a peer that comes back is reached
    /// again without anything having to be sent through the tunnel first.
    fn run_timers(&mut self, now: tokio::time::Instant, wire: &mut Vec<(Packet, SocketAddr)>) {
        match self.tunn.update_timers() {
            Ok(Some(packet)) => {
                self.revive_at = None;
                self.note_sent(&packet);
                wire.push((packet.into(), self.config.endpoint));
            }
            Ok(None) => self.revive_at = None,
            Err(WireGuardError::ConnectionExpired) => {
                let Some(interval) = self.config.persistent_keepalive.filter(|secs| *secs > 0)
                else {
                    return;
                };
                let due = *self
                    .revive_at
                    .get_or_insert(now + Duration::from_secs(u64::from(interval)));
                if now >= due {
                    self.revive_at = None;
                    self.rekey(wire);
                }
            }
            Err(error) => tracing::debug!(?error, "the tunnel's timers failed"),
        }
    }

    /// Encrypt one packet the stack composed onto `wire`, or start a
    /// handshake and hold it until there is a session.
    fn encrypt(&mut self, packet: Packet<Ip>, wire: &mut Vec<(Packet, SocketAddr)>) {
        if !packet
            .destination()
            .is_some_and(|destination| self.allowed(destination))
        {
            return;
        }
        if let Some(packet) = self
            .tunn
            .handle_outgoing_packet(packet.into(), Some(&mut self.mtu))
        {
            self.note_sent(&packet);
            wire.push((packet.into(), self.config.endpoint));
        }
    }

    /// Take in one datagram: decrypted IP packets go to `inbound`, anything
    /// the protocol answers with goes to `wire`.
    fn receive(
        &mut self,
        datagram: Packet,
        source: SocketAddr,
        inbound: &mut Vec<Packet<Ip>>,
        wire: &mut Vec<(Packet, SocketAddr)>,
    ) {
        let message = match self.rate_limiter.verify_packet(source, datagram) {
            Ok(message) => message,
            Err(TunnResult::WriteToNetwork(cookie)) => {
                wire.push((cookie.into(), source));
                return;
            }
            Err(_) => return,
        };
        let handshake = matches!(message, WgKind::HandshakeInit(_) | WgKind::HandshakeResp(_));
        let response = matches!(message, WgKind::HandshakeResp(_));
        let cookie = matches!(message, WgKind::CookieReply(_));
        match self.tunn.handle_incoming_packet(message) {
            // gotatun answers an accepted cookie reply with `Done`, and one
            // it could not open with `Err`.
            TunnResult::Done if cookie => {
                self.cookie = true;
                self.heard = true;
            }
            TunnResult::Done | TunnResult::Err(_) => {}
            TunnResult::WriteToNetwork(answer) => {
                self.heard = true;
                if handshake {
                    self.status.handshook();
                }
                if response && let Some(initiated) = self.initiated.take() {
                    self.round_trip = Some(initiated.elapsed());
                }
                wire.push((answer.into(), source));
                for queued in self.tunn.get_queued_packets(&mut self.mtu) {
                    wire.push((queued.into(), source));
                }
            }
            TunnResult::WriteToTunnel(packet) => {
                self.heard = true;
                // An empty packet is a keepalive.
                if packet.is_empty() {
                    return;
                }
                let Ok(packet) = packet.try_into_ip() else {
                    return;
                };
                if packet.source().is_some_and(|source| self.allowed(source)) {
                    inbound.push(packet);
                }
            }
        }
    }

    fn allowed(&self, address: IpAddr) -> bool {
        self.config
            .allowed
            .iter()
            .any(|network| network.contains(address))
    }

    /// Write everything on `wire` to the socket, in order, as few calls as the
    /// socket allows. A datagram the socket refuses is lost, as it would be
    /// on any link.
    async fn flush(
        &mut self,
        wire: &mut Vec<(Packet, SocketAddr)>,
        chunk: &mut Vec<(Packet, SocketAddr)>,
    ) {
        let most = self.send.max_number_of_packets_to_send().max(1);
        let mut pending = wire.drain(..).peekable();
        while pending.peek().is_some() {
            chunk.clear();
            chunk.extend(pending.by_ref().take(most));
            if let Err(error) = self.send.send_many_to(&mut self.send_buf, chunk).await {
                tracing::trace!(%error, "the tunnel's UDP socket refused a send");
            }
        }
        chunk.clear();
    }
}

fn fresh_tunn(
    config: &EngineConfig,
    index_table: &IndexTable,
    rate_limiter: &Arc<RateLimiter>,
) -> Tunn {
    Tunn::new(
        config.private_key.clone(),
        config.peer_public_key,
        config.preshared_key,
        config.persistent_keepalive,
        index_table.clone(),
        Arc::clone(rate_limiter),
    )
}

/// Whether a pass that read `read` datagrams may wait [`RECEIVE_HOLD`] for
/// more, over a tunnel whose last handshake took `round_trip`. Whether the
/// link is busy enough is [`ArrivalRate::busy`].
fn holds(read: usize, round_trip: Option<Duration>) -> bool {
    read < HOLD_BELOW
        && round_trip.is_some_and(|round_trip| round_trip >= RECEIVE_HOLD * HOLD_ROUND_TRIP_SHARE)
}

/// How fast datagrams have lately arrived, judged once per [`RATE_WINDOW`],
/// and when they last did.
struct ArrivalRate {
    /// When the window being counted began.
    since: tokio::time::Instant,
    /// Datagrams taken in since then.
    count: u128,
    /// The last judgement.
    busy: bool,
    /// When the last pass that took datagrams in finished.
    last: Option<tokio::time::Instant>,
}

impl ArrivalRate {
    fn new(now: tokio::time::Instant) -> Self {
        Self {
            since: now,
            count: 0,
            busy: false,
            last: None,
        }
    }

    /// Count in the `taken` datagrams of a pass that finished at `now`.
    fn note(&mut self, taken: usize, now: tokio::time::Instant) {
        if taken > 0 {
            self.count += taken as u128;
            self.last = Some(now);
        }
    }

    /// Whether the link brought at least [`HOLD_GATHERS`] datagrams per
    /// [`RECEIVE_HOLD`] over the last full window, and the pass before this
    /// read took datagrams in less than a hold ago. A read after any pause,
    /// such as the answer to a request or the start of a connection's next
    /// window, is taken at once.
    fn busy(&mut self, now: tokio::time::Instant) -> bool {
        let elapsed = now.duration_since(self.since);
        if elapsed >= RATE_WINDOW {
            self.busy = self.count * RECEIVE_HOLD.as_nanos() >= HOLD_GATHERS * elapsed.as_nanos();
            self.since = now;
            self.count = 0;
        }
        self.busy
            && self
                .last
                .is_some_and(|last| now.duration_since(last) <= RECEIVE_HOLD)
    }
}

/// Poll `future` once, without waiting: its output if it is ready now.
fn poll_now<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut context) {
        Poll::Ready(output) => Some(output),
        Poll::Pending => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAR: Duration = Duration::from_millis(40);

    /// A rate that has just judged a window in which `per_hold` datagrams
    /// came per hold, at `now`.
    fn judged(per_hold: u128, now: tokio::time::Instant) -> ArrivalRate {
        let mut rate = ArrivalRate::new(now - RATE_WINDOW);
        let came = (per_hold * RATE_WINDOW.as_nanos()).div_ceil(RECEIVE_HOLD.as_nanos());
        rate.note(came as usize, now);
        rate.busy(now);
        rate
    }

    #[test]
    fn a_short_read_on_a_far_link_may_be_held() {
        assert!(holds(1, Some(FAR)));
        assert!(holds(HOLD_BELOW - 1, Some(FAR)));
    }

    #[test]
    fn a_burst_is_never_held() {
        assert!(!holds(HOLD_BELOW, Some(FAR)));
    }

    #[test]
    fn a_tunnel_with_a_short_or_unknown_round_trip_never_holds() {
        let near = RECEIVE_HOLD * HOLD_ROUND_TRIP_SHARE - Duration::from_micros(1);
        assert!(!holds(1, Some(near)));
        assert!(!holds(1, None));
        assert!(holds(1, Some(RECEIVE_HOLD * HOLD_ROUND_TRIP_SHARE)));
    }

    #[test]
    fn a_link_that_fills_a_hold_is_busy() {
        let now = tokio::time::Instant::now();
        assert!(judged(HOLD_GATHERS, now).busy(now));
        assert!(judged(HOLD_GATHERS * 10, now).busy(now));
    }

    #[test]
    fn a_link_that_brings_less_than_a_hold_gathers_is_not_busy() {
        let now = tokio::time::Instant::now();
        assert!(!judged(HOLD_GATHERS - 1, now).busy(now));
        assert!(!ArrivalRate::new(now).busy(now), "nothing counted yet");
    }

    #[test]
    fn the_judgement_holds_until_the_window_closes() {
        let now = tokio::time::Instant::now();
        let mut rate = judged(HOLD_GATHERS, now);
        let soon = now + RECEIVE_HOLD / 2;
        rate.note(1, soon);
        assert!(rate.busy(soon + RECEIVE_HOLD / 2), "within the window");
        // A quiet window: the next read is taken at once.
        assert!(!rate.busy(now + RATE_WINDOW * 3));
    }

    #[test]
    fn a_read_after_a_pause_is_taken_at_once() {
        let now = tokio::time::Instant::now();
        let mut rate = judged(HOLD_GATHERS * 10, now);
        assert!(
            rate.busy(now + RECEIVE_HOLD),
            "straight after the last pass"
        );
        assert!(
            !rate.busy(now + RECEIVE_HOLD * 2),
            "a pause of more than a hold"
        );
    }
}
