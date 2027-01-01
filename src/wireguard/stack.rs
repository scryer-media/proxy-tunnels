//! The smoltcp side: one interface, one socket set, one pump task.
//!
//! ## Shape
//!
//! Everything smoltcp owns lives inside a single [`std::sync::Mutex`]. That is
//! deliberate, and it is what makes the socket wrappers real futures:
//!
//! * The **pump** task holds the lock only for the duration of one
//!   `Interface::poll`, which is synchronous and bounded, then releases it and
//!   parks until something happens — an inbound packet, a socket wanting
//!   attention, or smoltcp's own `poll_delay` expiring.
//! * A **socket wrapper** (`poll_read`, `poll_write`, a pending connect)
//!   takes the same lock for a few microseconds, tries the operation, and on
//!   would-block registers a waker for its task on the smoltcp socket. smoltcp
//!   wakes those wakers from inside `poll`, so a reader wakes exactly when its
//!   data arrives. Nothing in this crate polls in a loop.
//! * A stream's read and write do not wait for the lock at all. A pass holds
//!   it for as long as a burst of packets takes, and a task parked on it
//!   holds up a runtime thread, so one that finds it taken gives way and is
//!   woken when it is let go. For the same reason a pass wakes stream tasks
//!   only after it has let go ([`crate::wireguard::wakes`]).
//!
//! No `await` ever happens while the lock is held, so the mutex can never be
//! held across a suspension point and there is no lock ordering to get wrong.
//!
//! ## Time
//!
//! smoltcp counts from an arbitrary origin, so the origin is the moment this
//! stack started. Using a monotonic `std::time::Instant` (rather than the wall
//! clock) means a clock step cannot make TCP think a retransmit timer fired.
//!
//! ## Ports
//!
//! There is no operating system to allocate ephemeral ports, so the stack does
//! it: a rotating counter over the IANA ephemeral range, **started at a
//! per-stack random offset**. The offset matters: a rebuilt tunnel is a new
//! stack talking to the same far side from the same tunnel address, and if
//! every stack began at the same port its first connection would reuse the
//! exact four-tuple the previous stack's first connection left in TIME-WAIT
//! or LAST-ACK on the far side, which answers a fresh SYN on that tuple with
//! silence or a reset. With a cap of at most [`MAX_MAX_SOCKETS`] concurrent sockets
//! against a range of 16384, a port is otherwise reused only after every
//! other one has been, which is longer than any TIME-WAIT this stack can
//! produce.

use std::collections::{HashMap, HashSet};
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use gotatun::packet::{Ip, Packet};
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::{dns, tcp, udp};
use smoltcp::storage::PagePool;
use smoltcp::time::Instant;
use smoltcp::wire::{DnsQueryType, HardwareAddress, IpAddress, IpCidr as SmolCidr};
use tokio::sync::Notify;

use crate::error::{NameFault, SlotFreed, TunnelError};
#[cfg(any(test, feature = "test-support"))]
use crate::wireguard::adapter::{InboundRx, OutboundTx};
use crate::wireguard::capture::Capture;
use crate::wireguard::phy::{Outbound, PACKET_QUEUE_DEPTH, WgPhy};
use crate::wireguard::spec::IpCidr;
use crate::wireguard::tcp::{WgTcpListener, WgTcpStream};
use crate::wireguard::udp::{UdpQueue, WgUdpSocket};
use crate::wireguard::wakes::DeferredWakes;

/// How many sockets one tunnel may have open at once when its spec asks for
/// no other number.
///
/// A TCP socket's buffers hold pages only for the octets in them, so an idle
/// socket holds none and its sizes are the most it can hold. At the plain
/// default sizes that is 128 KiB, so 256 sockets hold at most 32 MiB and 1024
/// at most 128 MiB; on a download-tuned tunnel each holds at most 2 MiB. A
/// socket given sizes of its own ([`TcpBuffers`]) holds at most those, so a
/// tunnel's memory is bounded by its socket count times the sizes its callers
/// chose: the caller bounds it, not this cap. A dial past the cap fails with
/// [`TunnelError::AtCapacity`], which says the tunnel is full rather than
/// broken, so a caller can wait or go elsewhere.
pub const DEFAULT_MAX_SOCKETS: usize = 256;

/// The fewest sockets a tunnel may be capped at.
pub const MIN_MAX_SOCKETS: usize = 16;

/// The most sockets a tunnel may be capped at: at most 512 MiB of TCP
/// buffers at the plain default sizes.
pub const MAX_MAX_SOCKETS: usize = 4096;

/// The cap a tunnel asking for `asked` sockets runs with: `asked`, held
/// between [`MIN_MAX_SOCKETS`] and [`MAX_MAX_SOCKETS`].
pub fn socket_cap(asked: usize) -> usize {
    asked.clamp(MIN_MAX_SOCKETS, MAX_MAX_SOCKETS)
}

/// The most sockets one listener keeps listening at once; a larger backlog
/// asked of [`WgStack::listen`] is held to this, as `listen(2)` holds one to
/// `SOMAXCONN`.
///
/// Each listening socket takes one of the tunnel's socket slots, so the
/// backlog is taken from the cap before any connection arrives; its buffers
/// hold no pages until a connection puts octets in them. 64 is a quarter of
/// [`DEFAULT_MAX_SOCKETS`]: a listener on a default tunnel always leaves three
/// quarters of it for dials and accepted connections, and 64 sockets still
/// take a burst of handshakes that arrive together.
pub const MAX_LISTEN_BACKLOG: usize = 64;

/// Send and receive buffer per TCP socket, each way.
///
/// 64 KiB is the largest window a receiver can advertise without window
/// scaling, and it is enough to keep a long-fat tunnel busy: a 100 ms
/// round trip at 64 KiB per window is ~5 Mbit/s per connection, and our
/// consumers open several.
const TCP_BUFFER_BYTES: usize = 64 * 1024;

/// Send and receive buffer per TCP socket, each way, on a tunnel built with
/// download tuning.
///
/// 1 MiB is a full 16-bit window with a shift of 5, and keeps a few
/// connections busy across a long round trip. It is a default, not a bound:
/// a caller that wants more or less asks for it with [`TcpBuffers`].
const TUNED_TCP_BUFFER_BYTES: usize = 1024 * 1024;

/// The smallest receive or send buffer a TCP socket may be given.
///
/// Below this a buffer holds only a handful of full-sized segments, and a
/// receive window that small keeps even a short round trip from being
/// filled.
pub const MIN_TCP_BUFFER_BYTES: usize = 16 * 1024;

/// The largest receive or send buffer a TCP socket may be given: the largest
/// window TCP can advertise, 65,535 bytes shifted by the largest window
/// scale, 14 (RFC 7323 section 2.3), which is 1,073,725,440 bytes.
///
/// smoltcp derives a socket's window scale from its receive capacity, one
/// step per bit past 16, and refuses a capacity above 1 GiB; a capacity of
/// exactly 1 GiB would take a shift of 15, which RFC 7323 does not allow.
/// Every capacity up to this one takes a shift of 14 or less.
///
/// This bound only keeps the window arithmetic valid. It does not bound
/// memory: a socket's buffers take pages as octets arrive, up to their full
/// size, so the caller that chooses the sizes, times the sockets open,
/// bounds what a tunnel can hold.
pub const MAX_TCP_BUFFER_BYTES: usize = (u16::MAX as usize) << 14;

/// The receive and send buffer sizes of one TCP socket inside a tunnel.
///
/// The receive buffer is the window the far side may fill before it waits,
/// and its size sets the window scale the socket advertises when it
/// connects. The send buffer is how much the socket holds that the far
/// side has not acknowledged yet. A connection that mostly downloads wants
/// the first, one that mostly uploads the second.
///
/// Both are held between [`MIN_TCP_BUFFER_BYTES`] and
/// [`MAX_TCP_BUFFER_BYTES`]. Within those the caller decides: a socket's
/// buffers hold pages only for the octets in them, up to these sizes, so the
/// sizes asked for, times the sockets open, are the most a tunnel can cost.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpBuffers {
    receive: usize,
    send: usize,
}

impl TcpBuffers {
    /// `receive` and `send` bytes, each held to its bounds.
    pub const fn new(receive: usize, send: usize) -> Self {
        Self {
            receive: clamp_buffer(receive),
            send: clamp_buffer(send),
        }
    }

    /// The receive buffer, in bytes.
    pub const fn receive(&self) -> usize {
        self.receive
    }

    /// The send buffer, in bytes.
    pub const fn send(&self) -> usize {
        self.send
    }

    /// What every socket on a stack gets unless it asks for other sizes.
    fn default_for(download_tuning: bool) -> Self {
        let bytes = if download_tuning {
            TUNED_TCP_BUFFER_BYTES
        } else {
            TCP_BUFFER_BYTES
        };
        Self::new(bytes, bytes)
    }
}

/// A bound on the memory a tunnel's TCP socket buffers hold, for a caller
/// that budgets the tunnel's memory itself.
///
/// Each buffer of each socket may always hold `reserved` bytes of pages, so a
/// socket always makes progress and costs at most [`TcpMemory::socket_bytes`]
/// on its own. Every page past that comes out of `shared` bytes that all the
/// tunnel's sockets draw on. With the shared bytes spent, a socket advertises
/// the window it can still store and takes less from a write, until pages
/// come back. The buffers of `n` open sockets therefore never hold more than
/// `n * socket_bytes() + shared_bytes()`.
///
/// Without one, a socket's buffers are bounded only by their sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TcpMemory {
    reserved_pages: usize,
    shared_pages: usize,
}

impl TcpMemory {
    /// `reserved` bytes for each buffer, rounded up to whole pages and at
    /// least one, and `shared` bytes for them all, rounded down.
    pub const fn new(reserved: usize, shared: usize) -> Self {
        let reserved_pages = reserved.div_ceil(TCP_PAGE_BYTES);
        Self {
            reserved_pages: if reserved_pages == 0 {
                1
            } else {
                reserved_pages
            },
            shared_pages: shared / TCP_PAGE_BYTES,
        }
    }

    /// What each buffer of a socket may always hold, in bytes.
    pub const fn reserved_bytes(&self) -> usize {
        self.reserved_pages * TCP_PAGE_BYTES
    }

    /// What one socket's two buffers may always hold, in bytes.
    pub const fn socket_bytes(&self) -> usize {
        2 * self.reserved_bytes()
    }

    /// What all the tunnel's sockets share past their own, in bytes.
    pub const fn shared_bytes(&self) -> usize {
        self.shared_pages * TCP_PAGE_BYTES
    }
}

const fn clamp_buffer(bytes: usize) -> usize {
    if bytes < MIN_TCP_BUFFER_BYTES {
        MIN_TCP_BUFFER_BYTES
    } else if bytes > MAX_TCP_BUFFER_BYTES {
        MAX_TCP_BUFFER_BYTES
    } else {
        bytes
    }
}

/// How many engine passes' worth of datagrams a socket carrying another
/// tunnel receives.
///
/// The carrier's engine hands this socket up to a whole pass at once, while
/// the carried tunnel's engine, on its own thread, may still be taking in
/// the passes before. One pass deep, a 3-hop download over four connections
/// overflowed it on some runs and fell to half speed on the retransmissions.
/// Eight passes absorbed every burst measured. The queue is allocated when
/// the carried tunnel comes up: 8 x 512 datagrams of up to one MTU.
const TRANSPORT_RECEIVE_PASSES: usize = 8;

/// Datagrams and payload bytes buffered per UDP socket, each way.
const UDP_PACKETS: usize = 32;
const UDP_BUFFER_BYTES: usize = 64 * 1024;

/// How many lookups may be in flight at once on the one shared resolver
/// socket. Each holds up to [`DNS_LIVE_QUERIES`] queries on it, so the socket
/// never holds more than the product; its query list is made that long up
/// front.
const DNS_QUERY_SLOTS: usize = 8;

/// The most queries one unanswered lookup keeps in flight: the first, and a
/// fresh one each [`DNS_FRESH_QUERY_AFTER`] until there are this many.
///
/// smoltcp resends a query 1, 3 and 7 s after it first went out, then gives
/// the server up 10 s after it first went out. A server that has just
/// handshaked a key it had not seen for a while can drop everything through
/// the tunnel for about four seconds, so a lookup asked at once would be
/// answered only by the resend at 7 s. Four queries started a second apart
/// put one datagram on the wire every second for those 10 s (0, 1, 3, 7;
/// 1, 2, 4, 8; 2, 3, 5, 9; 3, 4, 6, 10), so the first one sent after the
/// dark spell is answered. A lookup never answered sends up to 16 datagrams
/// to a server in those 10 s, where one query sent 4.
pub(super) const DNS_LIVE_QUERIES: usize = 4;

/// How long a lookup waits on its queries before it starts a fresh one.
const DNS_FRESH_QUERY_AFTER: Duration = Duration::from_secs(1);

/// Ephemeral port range (RFC 6335).
const EPHEMERAL_FIRST: u16 = 49152;
const EPHEMERAL_LAST: u16 = 65535;

/// Counts stacks ever started in this process; part of each stack's seed.
static STACKS_STARTED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// How long a closed socket may linger with nothing heard for what it still
/// has to send, before its slot is reclaimed by force.
///
/// A graceful close needs a round trip for the FIN and its acknowledgement.
/// Past this, the connection is not coming back and holding the slot only
/// starves new dials. A far side that is still acknowledging what was queued
/// starts the time again, so a slow reader is sent everything, up to
/// [`LINGER_CEILING`].
const LINGER: Duration = Duration::from_secs(10);

/// The longest a closed socket lingers, however steadily the far side takes
/// what was queued: one that takes it a little at a time cannot hold a slot
/// for good.
const LINGER_CEILING: Duration = Duration::from_secs(60);

fn smoltcp_duration(duration: Duration) -> smoltcp::time::Duration {
    smoltcp::time::Duration::from_micros(duration.as_micros() as u64)
}

/// What one stack needs to come up.
#[derive(Clone, Debug)]
pub(crate) struct StackConfig {
    /// The interface's own addresses inside the tunnel.
    pub(crate) addresses: Vec<IpCidr>,
    /// Resolvers reachable through the tunnel. May be empty.
    pub(crate) dns_servers: Vec<IpAddr>,
    /// Link MTU.
    pub(crate) mtu: u16,
    /// For log lines only.
    pub(crate) proxy_config_id: String,
    pub(crate) download_tuning: bool,
    /// How many sockets may be open at once, already held to its bounds.
    pub(crate) max_sockets: usize,
    /// The bound on what the TCP socket buffers hold, if the caller set one.
    pub(crate) tcp_memory: Option<TcpMemory>,
}

impl StackConfig {
    fn has_ipv4(&self) -> bool {
        self.addresses.iter().any(IpCidr::is_ipv4)
    }

    fn has_ipv6(&self) -> bool {
        self.addresses.iter().any(IpCidr::is_ipv6)
    }
}

/// Everything the pump and the socket wrappers share.
pub(crate) struct StackShared {
    inner: Mutex<StackInner>,
    /// The stream wakes a pass raises, held until it has let the lock go.
    wakes: Arc<DeferredWakes>,
    /// Tasks that found the lock taken and gave way instead of parking
    /// their thread on it. Whoever lets the lock go wakes them.
    lock_waiters: Mutex<Vec<Waker>>,
    /// Whether [`Self::lock_waiters`] may hold a task.
    lock_waited: std::sync::atomic::AtomicBool,
    /// Rung by anything that gave smoltcp work to do, so the pump runs a poll
    /// without waiting for its timer.
    wake: Notify,
    open_sockets: Arc<SocketSlots>,
    dns_slots: tokio::sync::Semaphore,
    config: StackConfig,
    /// Set, for good, once the pump has stopped. Nothing moves packets after
    /// that, so every socket wrapper must fail rather than wait.
    stopped: std::sync::atomic::AtomicBool,
    stopped_notify: Notify,
    #[cfg(test)]
    pub(crate) counts: StackCounts,
    /// Run by a new listener after its slots are claimed and before it
    /// takes its port, so a test can bring two listeners to that point
    /// together.
    #[cfg(test)]
    pub(crate) before_listen: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Run by a dropped stream between its two holds of the lock, after it
    /// queued its FIN and before it retires its socket, so a test can act
    /// in that gap.
    #[cfg(test)]
    pub(crate) before_retire: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

/// How often the stack's lock was taken and its pump woken.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct StackCounts {
    pub(crate) locks: std::sync::atomic::AtomicUsize,
    pub(crate) wakes: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
impl StackCounts {
    /// The locks and wakes counted so far.
    pub(crate) fn read(&self) -> (usize, usize) {
        (
            self.locks.load(Ordering::SeqCst),
            self.wakes.load(Ordering::SeqCst),
        )
    }

    fn lock(&self) {
        self.locks.fetch_add(1, Ordering::SeqCst);
    }

    fn wake(&self) {
        self.wakes.fetch_add(1, Ordering::SeqCst);
    }
}

impl StackShared {
    /// Run `f` against the stack, then wake the pump so whatever it queued
    /// actually leaves.
    ///
    /// Every mutation goes through here: forgetting the wake is the one bug
    /// this design can have, so it is not possible to forget it.
    pub(crate) fn with_stack<R>(&self, f: impl FnOnce(&mut StackInner) -> R) -> R {
        let result = self.peek_stack(f);
        self.wake();
        result
    }

    /// Like [`Self::with_stack`], for operations that may or may not have
    /// queued something. The caller rings [`Self::wake`] itself when they did,
    /// which keeps a would-block poll from costing a pointless stack poll.
    pub(crate) fn peek_stack<R>(&self, f: impl FnOnce(&mut StackInner) -> R) -> R {
        #[cfg(test)]
        self.counts.lock();
        let result = {
            let mut inner = self.inner.lock().expect("tunnel stack lock poisoned");
            f(&mut inner)
        };
        self.wake_lock_waiters();
        result
    }

    /// Like [`Self::peek_stack`], for a task's poll: when the lock is taken
    /// the task is not parked on it, which would hold up a runtime thread for
    /// as long as a pass takes. It gets `None`, to answer `Poll::Pending`
    /// with, and is woken when the lock is let go.
    pub(crate) fn try_peek_stack<R>(
        &self,
        context: &Context<'_>,
        f: impl FnOnce(&mut StackInner) -> R,
    ) -> Option<R> {
        let mut inner = match self.try_lock() {
            Some(inner) => inner,
            None => {
                self.lock_waiters
                    .lock()
                    .expect("lock waiters lock poisoned")
                    .push(context.waker().clone());
                self.lock_waited.store(true, Ordering::SeqCst);
                // The holder may have let go before it could see this task
                // waiting, so look once more. A holder still there lets go
                // after the flag was set, and wakes this task.
                self.try_lock()?
            }
        };
        #[cfg(test)]
        self.counts.lock();
        let result = f(&mut inner);
        drop(inner);
        self.wake_lock_waiters();
        Some(result)
    }

    fn try_lock(&self) -> Option<std::sync::MutexGuard<'_, StackInner>> {
        match self.inner.try_lock() {
            Ok(inner) => Some(inner),
            Err(std::sync::TryLockError::WouldBlock) => None,
            Err(std::sync::TryLockError::Poisoned(_)) => panic!("tunnel stack lock poisoned"),
        }
    }

    /// Wake the tasks that gave way to a holder of the lock. Called by every
    /// holder once it has let go.
    fn wake_lock_waiters(&self) {
        if !self.lock_waited.load(Ordering::SeqCst)
            || !self.lock_waited.swap(false, Ordering::SeqCst)
        {
            return;
        }
        let waiters = std::mem::take(
            &mut *self
                .lock_waiters
                .lock()
                .expect("lock waiters lock poisoned"),
        );
        for waiter in waiters {
            waiter.wake();
        }
    }

    /// Run one pass of the stack, `f`, under the lock. The stream tasks it
    /// wakes are woken after the lock is let go: woken under it, each would
    /// run straight into it. `woken` only lends its allocation.
    pub(crate) fn run_pass<R>(
        &self,
        woken: &mut Vec<Waker>,
        f: impl FnOnce(&mut StackInner) -> R,
    ) -> R {
        self.wakes.begin();
        let result = self.peek_stack(f);
        self.wakes.finish(woken);
        result
    }

    pub(crate) fn wakes(&self) -> &Arc<DeferredWakes> {
        &self.wakes
    }

    #[cfg(test)]
    pub(crate) fn run_before_retire(&self) {
        let hook = self
            .before_retire
            .lock()
            .expect("retire hook lock poisoned")
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    #[cfg(test)]
    pub(crate) fn run_before_listen(&self) {
        let hook = self
            .before_listen
            .lock()
            .expect("listen hook lock poisoned")
            .clone();
        if let Some(hook) = hook {
            hook();
        }
    }

    /// Ask the pump for a poll.
    pub(crate) fn wake(&self) {
        #[cfg(test)]
        self.counts.wake();
        self.wake.notify_one();
    }

    pub(crate) fn config(&self) -> &StackConfig {
        &self.config
    }

    /// Resolves at the next [`Self::wake`], or at once for a wake that came
    /// since the last one was taken.
    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wake.notified()
    }

    /// Marks the stack stopped when dropped, however the task holding it
    /// ends, including by abort.
    pub(crate) fn stop_on_exit(self: &Arc<Self>) -> StopOnExit {
        StopOnExit(Arc::clone(self))
    }

    /// Claim one of the stack's socket slots.
    pub(crate) fn claim_socket(&self) -> Result<SocketSlot<'_>, TunnelError> {
        let cap = self.config.max_sockets;
        if self.open_sockets.open.load(Ordering::SeqCst) >= cap {
            self.with_stack(StackInner::make_room);
        }
        let claimed =
            self.open_sockets
                .open
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |open| {
                    (open < cap).then_some(open + 1)
                });
        if claimed.is_err() {
            return Err(TunnelError::AtCapacity {
                open: cap,
                freed: self.open_sockets.freed.clone(),
            });
        }
        Ok(SocketSlot { shared: self })
    }

    pub(crate) fn release_socket(&self) {
        self.open_sockets.release();
    }

    /// Rung each time a socket slot frees.
    pub(crate) fn slot_freed(&self) -> Arc<Notify> {
        self.open_sockets.freed.notify()
    }

    /// Whether the pump has stopped, so no packet will ever move again.
    pub(crate) fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Acquire)
    }

    /// Mark the stack stopped and close every socket on it.
    ///
    /// Closing is what releases waiters: smoltcp wakes a socket's registered
    /// readers and writers when a TCP socket is aborted or a UDP socket is
    /// closed, and each wrapper then sees the stack is gone. Without this a
    /// task blocked on a stopped stack would wait forever, because only the
    /// pump ever wakes it. The flag is set before the lock is taken, so a
    /// wrapper that checks it under the lock either sees it set or registers
    /// its waker before the close wakes it.
    fn stop(&self) {
        self.stopped.store(true, Ordering::Release);
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (_, socket) in inner.sockets.iter_mut() {
                match socket {
                    smoltcp::socket::Socket::Tcp(socket) => socket.abort(),
                    smoltcp::socket::Socket::Udp(socket) => socket.close(),
                    _ => {}
                }
            }
            // Every retired socket is closed now and nothing will poll it
            // again: give back its buffers, and drop its tokens, at once
            // rather than when the last handle on the stack goes.
            let now = inner.now();
            inner.reclaim(now);
        }
        self.stopped_notify.notify_waiters();
    }

    /// Resolves once the stack has stopped.
    pub(crate) async fn wait_stopped(&self) {
        loop {
            let notified = self.stopped_notify.notified();
            tokio::pin!(notified);
            // Registered before the flag is read, so a stop between the two
            // still wakes this waiter.
            notified.as_mut().enable();
            if self.is_stopped() {
                return;
            }
            notified.await;
        }
    }
}

/// Marks the stack stopped however the pump ends, including by abort.
pub(crate) struct StopOnExit(Arc<StackShared>);

impl Drop for StopOnExit {
    fn drop(&mut self) {
        self.0.stop();
    }
}

/// One claimed socket slot, released if the socket is never created.
pub(crate) struct SocketSlot<'a> {
    shared: &'a StackShared,
}

impl SocketSlot<'_> {
    /// The socket now exists and owns the slot until the stack reclaims it.
    pub(crate) fn keep(self) {
        std::mem::forget(self);
    }
}

impl Drop for SocketSlot<'_> {
    fn drop(&mut self) {
        self.shared.release_socket();
    }
}

/// A socket that has been closed and is waiting for its slot to be reclaimed.
struct Closing {
    handle: SocketHandle,
    /// When it is given up on, unless the far side acknowledges more first.
    deadline: Instant,
    /// When it is given up on regardless.
    ceiling: Instant,
    /// The octets it still had to send when last looked at.
    unsent: usize,
    counted: bool,
}

/// The tunnel's claimed socket slots, and the signal each freed one rings.
#[derive(Default)]
pub(crate) struct SocketSlots {
    open: AtomicUsize,
    freed: SlotFreed,
}

impl SocketSlots {
    fn release(&self) {
        self.open.fetch_sub(1, Ordering::SeqCst);
        self.freed.signal();
    }
}

/// Whether `socket` is the empty stand-in an aborter leaves under a living
/// stream's handle. Every real TCP socket has both buffers sized at no less
/// than [`MIN_TCP_BUFFER_BYTES`], so buffers of no size mark the stand-in
/// alone.
pub(crate) fn is_stand_in(socket: &tcp::Socket<'_>) -> bool {
    socket.recv_capacity() == 0 && socket.send_capacity() == 0
}

/// A value held beside a socket's buffers and dropped once they are freed.
pub(crate) type FreedToken = Box<dyn Send + 'static>;

/// What the stack knows of a socket an aborter was made for.
struct Abortable {
    id: u64,
    /// Its index in `closing`, once its stream has been dropped.
    closing: Option<usize>,
}

/// The size of one page of a TCP socket buffer.
pub const TCP_PAGE_BYTES: usize = 16 * 1024;

/// How many free pages a stack keeps for reuse: 1 MiB at 16 KiB pages, one
/// download-tuned buffer's worth. Enough that a busy connection's pages cycle
/// through the pool instead of the allocator, and small beside the buffers
/// themselves; a page released past it is freed.
const TCP_FREE_PAGES: usize = 64;

/// The smoltcp state itself. Only ever touched under [`StackShared`]'s lock.
pub(crate) struct StackInner {
    iface: Interface,
    sockets: SocketSet<'static>,
    /// What callers asked to be dropped when a socket's buffers are freed,
    /// by socket. Declared after `sockets`, so a stack dropped whole frees
    /// every socket before it drops a token. Touched only when a token is
    /// handed over and when a socket is removed.
    freed_tokens: HashMap<SocketHandle, FreedToken>,
    /// Each socket a [`crate::wireguard::WgTcpAborter`] was made for: its
    /// identity, so a handle never reaches a later socket that reuses the
    /// slot, and its place in `closing` once its stream is dropped, so an
    /// abort finds it without a scan. Filled only when an aborter is made;
    /// emptied with the socket.
    abort_ids: HashMap<SocketHandle, Abortable>,
    next_abort_id: u64,
    phy: WgPhy,
    dns: Option<SocketHandle>,
    started: std::time::Instant,
    next_port: u16,
    closing: Vec<Closing>,
    open_sockets: Arc<SocketSlots>,
    /// What a TCP socket that asks for no sizes of its own gets.
    tcp_buffers: TcpBuffers,
    /// Free pages for this stack's TCP socket buffers, which hold pages only
    /// for the octets in them.
    page_pool: PagePool,
    /// The pages each buffer may always hold: see [`TcpMemory`].
    tcp_reserved_pages: usize,
    /// The ports listeners on this stack hold, each for as long as its
    /// listener lives, whether or not a socket is listening on it now.
    listen_ports: HashSet<u16>,
    /// The ports UDP sockets on this stack hold, each for as long as its
    /// socket lives.
    udp_ports: HashSet<u16>,
    /// Set by a test whose stack must run its protocol timers (DNS and TCP
    /// retransmits) on the paused tokio clock: when this stack's clock read
    /// zero on that clock.
    #[cfg(test)]
    tokio_started: Option<tokio::time::Instant>,
}

impl StackInner {
    /// smoltcp's clock: microseconds since this stack started.
    pub(crate) fn now(&self) -> Instant {
        #[cfg(test)]
        let elapsed = match self.tokio_started {
            Some(started) => started.elapsed(),
            None => self.started.elapsed(),
        };
        #[cfg(not(test))]
        let elapsed = self.started.elapsed();
        Instant::from_micros(i64::try_from(elapsed.as_micros()).unwrap_or(i64::MAX))
    }

    /// Whether the TCP buffers of this stack live under a
    /// [`TcpMemory`] bound.
    pub(crate) fn tcp_memory_bounded(&self) -> bool {
        self.tcp_reserved_pages > 0
    }

    pub(crate) fn sockets_mut(&mut self) -> &mut SocketSet<'static> {
        &mut self.sockets
    }

    /// The socket set and the interface context together, which is what
    /// `connect` and `start_query` both need.
    pub(crate) fn socket_and_context(
        &mut self,
    ) -> (&mut SocketSet<'static>, &mut smoltcp::iface::Context) {
        (&mut self.sockets, self.iface.context())
    }

    /// A TCP socket with `buffers`, or with the stack's default sizes.
    ///
    /// Nagle is off, as on the crate's OS sockets: a small write leaves at
    /// once instead of waiting for the peer to acknowledge the one before it.
    pub(crate) fn add_tcp_socket(&mut self, buffers: Option<TcpBuffers>) -> SocketHandle {
        let buffers = buffers.unwrap_or(self.tcp_buffers);
        let mut socket = tcp::Socket::new(
            tcp::SocketBuffer::with_reserve(
                buffers.receive(),
                &self.page_pool,
                self.tcp_reserved_pages,
            ),
            tcp::SocketBuffer::with_reserve(
                buffers.send(),
                &self.page_pool,
                self.tcp_reserved_pages,
            ),
        );
        socket.set_nagle_enabled(false);
        self.sockets.add(socket)
    }

    /// A UDP socket with room for `packets` datagrams and `bytes` of payload
    /// in each direction.
    pub(crate) fn add_udp_socket_sized(
        &mut self,
        receive: UdpQueue,
        send: UdpQueue,
    ) -> SocketHandle {
        let buffer = |queue: UdpQueue| {
            udp::PacketBuffer::new(
                vec![udp::PacketMetadata::EMPTY; queue.packets],
                vec![0u8; queue.bytes],
            )
        };
        let socket = udp::Socket::new(buffer(receive), buffer(send));
        self.sockets.add(socket)
    }

    /// The next ephemeral port to try.
    pub(crate) fn next_ephemeral_port(&mut self) -> u16 {
        let port = self.next_port;
        self.next_port = if port == EPHEMERAL_LAST {
            EPHEMERAL_FIRST
        } else {
            port + 1
        };
        port
    }

    /// Take `port` for a new listener, or with `0` a free port in the
    /// ephemeral range, starting from a random one. Checking and taking
    /// happen under the one lock, so two listeners never hold one port.
    pub(crate) fn take_listen_port(&mut self, port: u16) -> Result<u16, TunnelError> {
        let port = if port != 0 {
            if self.listen_ports.contains(&port) {
                return Err(TunnelError::Engine(crate::EngineFault::ListenPortTaken {
                    port,
                }));
            }
            port
        } else {
            let span = u64::from(EPHEMERAL_LAST - EPHEMERAL_FIRST) + 1;
            let start = std::hash::BuildHasher::hash_one(
                &std::collections::hash_map::RandomState::new(),
                std::time::Instant::now(),
            ) % span;
            (0..span)
                .map(|step| EPHEMERAL_FIRST + ((start + step) % span) as u16)
                .find(|port| !self.listen_ports.contains(port))
                .ok_or_else(|| TunnelError::Engine(crate::EngineFault::NoListenPort))?
        };
        self.listen_ports.insert(port);
        Ok(port)
    }

    /// Give back a port a listener held.
    pub(crate) fn release_listen_port(&mut self, port: u16) {
        self.listen_ports.remove(&port);
    }

    /// Take `port` for a new UDP socket, or with `0` the next ephemeral port
    /// no UDP socket holds. smoltcp lets any number of UDP sockets bind one
    /// port and hands each datagram to the first, so a port another socket
    /// on this stack holds is refused here rather than silently shared.
    pub(crate) fn take_udp_port(&mut self, port: u16) -> Result<u16, TunnelError> {
        let port = if port != 0 {
            if self.udp_ports.contains(&port) {
                return Err(TunnelError::Engine(crate::EngineFault::UdpPortTaken {
                    port,
                }));
            }
            port
        } else {
            let span = usize::from(EPHEMERAL_LAST - EPHEMERAL_FIRST) + 1;
            let mut free = None;
            for _ in 0..span {
                let port = self.next_ephemeral_port();
                if !self.udp_ports.contains(&port) {
                    free = Some(port);
                    break;
                }
            }
            free.ok_or_else(|| TunnelError::Engine(crate::EngineFault::NoUdpPort))?
        };
        self.udp_ports.insert(port);
        Ok(port)
    }

    /// Give back a port a UDP socket held.
    pub(crate) fn release_udp_port(&mut self, port: u16) {
        self.udp_ports.remove(&port);
    }

    /// Hand a closed socket back for reclamation.
    ///
    /// The socket is *not* removed here: a graceful close still has a FIN to
    /// send and an acknowledgement to wait for, and removing it now would
    /// abandon both. The pump reclaims it once smoltcp says it is closed, or
    /// after [`LINGER`] if the far side never answers.
    pub(crate) fn retire(&mut self, handle: SocketHandle, counted: bool) {
        let now = self.now();
        self.closing.push(Closing {
            handle,
            deadline: now + smoltcp_duration(LINGER),
            ceiling: now + smoltcp_duration(LINGER_CEILING),
            unsent: self.sockets.get::<tcp::Socket>(handle).send_queue(),
            counted,
        });
        // Free when no aborter was ever made, which is the common case.
        if !self.abort_ids.is_empty()
            && let Some(abortable) = self.abort_ids.get_mut(&handle)
        {
            abortable.closing = Some(self.closing.len() - 1);
        }
    }

    /// Take `closing[index]` out, keeping the index an aborter's socket
    /// records right for the entry moved into its place.
    fn take_closing(&mut self, index: usize) -> Closing {
        let taken = self.closing.swap_remove(index);
        if !self.abort_ids.is_empty()
            && let Some(moved) = self.closing.get(index)
            && let Some(abortable) = self.abort_ids.get_mut(&moved.handle)
        {
            abortable.closing = Some(index);
        }
        taken
    }

    /// Remove a socket immediately, for one that never reached a peer.
    pub(crate) fn discard(&mut self, handle: SocketHandle) {
        self.remove_socket(handle);
    }

    /// Remove a socket nobody holds any more, resetting whatever connection
    /// it has: one a listener never handed out, a dial given up on, or a
    /// close the far side never finished. On a stopped stack nothing is
    /// sent. Its tokens are dropped here, as [`Self::discard`] drops them.
    pub(crate) fn discard_reset(&mut self, handle: SocketHandle, stopped: bool) {
        let send = self.abort_socket(handle, stopped);
        let socket = self.sockets.remove(handle);
        drop(self.free_reset(handle, socket, send));
    }

    /// Hold `token` until `handle`'s socket is removed and its buffers are
    /// freed, then drop it. A socket given a second token holds both. A
    /// socket already reset by an aborter has no buffers left: its token is
    /// handed back, for the caller to drop once the lock is released.
    #[must_use = "a token handed back is dropped by the caller, outside the lock"]
    pub(crate) fn hold_until_freed(
        &mut self,
        handle: SocketHandle,
        token: FreedToken,
    ) -> Option<FreedToken> {
        if self.was_reset(handle) {
            return Some(token);
        }
        let token = match self.freed_tokens.remove(&handle) {
            Some(held) => Box::new((held, token)),
            None => token,
        };
        self.freed_tokens.insert(handle, token);
        None
    }

    /// Reclaim, now, every retired socket that has finished closing.
    pub(crate) fn reclaim_finished(&mut self) {
        let now = self.now();
        self.reclaim(now);
    }

    /// The one way a socket leaves the set. smoltcp hands the removed socket
    /// back by value and both its buffers are owned vectors, so dropping it
    /// frees them; only then is the socket's token dropped. The handle may
    /// be reused by the next socket added, so its token goes with it.
    fn remove_socket(&mut self, handle: SocketHandle) {
        drop(self.sockets.remove(handle));
        drop(self.freed_tokens.remove(&handle));
        self.abort_ids.remove(&handle);
    }

    /// The identity an aborter for `handle`'s socket checks, made on first
    /// use and kept until the socket leaves the set.
    pub(crate) fn abort_id(&mut self, handle: SocketHandle) -> u64 {
        if let Some(abortable) = self.abort_ids.get(&handle) {
            return abortable.id;
        }
        let id = self.next_abort_id;
        self.next_abort_id += 1;
        self.abort_ids
            .insert(handle, Abortable { id, closing: None });
        id
    }

    /// Whether `handle`'s socket is the empty stand-in a reset through an
    /// aborter leaves for a stream still alive. A real TCP socket never has
    /// empty buffers: both are at least [`MIN_TCP_BUFFER_BYTES`].
    pub(crate) fn was_reset(&mut self, handle: SocketHandle) -> bool {
        is_stand_in(self.sockets.get_mut::<tcp::Socket>(handle))
    }

    /// Reset the socket of a stream that is going away with this call, and
    /// free it whole, now: buffers and slot. A socket already reset through
    /// an aborter only has its stand-in removed. Returns the socket's
    /// tokens, for the caller to drop once the lock is released.
    #[must_use = "the tokens are dropped by the caller, outside the lock"]
    pub(crate) fn reset_owned(
        &mut self,
        handle: SocketHandle,
        stopped: bool,
    ) -> Option<FreedToken> {
        if self.was_reset(handle) {
            self.remove_socket(handle);
            return None;
        }
        let send = self.abort_socket(handle, stopped);
        let socket = self.sockets.remove(handle);
        self.open_sockets.release();
        self.free_reset(handle, socket, send)
    }

    /// Reset the socket an aborter made with `id` points at, if it is still
    /// that socket and still holds its buffers, and free them now; on a
    /// stopped stack nothing is sent. A stream still alive keeps an empty
    /// stand-in under its handle, so its reads and writes fail rather than
    /// reach another socket; one already dropped and lingering is removed
    /// whole. Returns whether anything was reset, and the socket's tokens,
    /// for the caller to drop once the lock is released.
    #[must_use = "the tokens are dropped by the caller, outside the lock"]
    pub(crate) fn reset_by_aborter(
        &mut self,
        handle: SocketHandle,
        id: u64,
        stopped: bool,
    ) -> (bool, Option<FreedToken>) {
        let closing = match self.abort_ids.get(&handle) {
            Some(abortable) if abortable.id == id => abortable.closing,
            _ => return (false, None),
        };
        if self.was_reset(handle) {
            return (false, None);
        }
        let send = self.abort_socket(handle, stopped);
        let token = match closing {
            Some(index) => {
                let closing = self.take_closing(index);
                debug_assert!(closing.handle == handle);
                let socket = self.sockets.remove(handle);
                if closing.counted {
                    self.open_sockets.release();
                }
                self.free_reset(handle, socket, send)
            }
            None => {
                let stand_in = tcp::Socket::new(
                    tcp::SocketBuffer::new(Vec::new()),
                    tcp::SocketBuffer::new(Vec::new()),
                );
                let socket =
                    std::mem::replace(self.sockets.get_mut::<tcp::Socket>(handle), stand_in);
                // A living stream always holds a slot; its drop will not
                // release it again.
                self.open_sockets.release();
                self.free_reset(handle, smoltcp::socket::Socket::Tcp(socket), send)
            }
        };
        (true, token)
    }

    /// Abort `handle`'s socket, which wakes every task parked on it, and say
    /// whether it still owes the far side a reset. A connection already in
    /// TIME-WAIT has finished both ways and is owed nothing, and a stopped
    /// stack sends nothing again.
    fn abort_socket(&mut self, handle: SocketHandle, stopped: bool) -> bool {
        let socket = self.sockets.get_mut::<tcp::Socket>(handle);
        let finished = socket.state() == tcp::State::TimeWait;
        socket.abort();
        !finished && !stopped
    }

    /// Send the reset an aborted socket owes, if `send`, then free the socket
    /// and hand back its tokens. The socket is polled for egress alone, out
    /// of the set, so no other socket is touched; the reset lands in the
    /// link's outbound queue and the caller wakes the pump to carry it. A
    /// full link drops it, and the far side's next segment, meeting no
    /// socket, is answered with a reset instead.
    fn free_reset(
        &mut self,
        handle: SocketHandle,
        socket: smoltcp::socket::Socket<'static>,
        send: bool,
    ) -> Option<FreedToken> {
        if send {
            let now = self.now();
            let mut alone = SocketSet::new(Vec::with_capacity(1));
            alone.add(socket);
            self.iface.poll_egress(now, &mut self.phy, &mut alone);
            drop(alone);
        } else {
            drop(socket);
        }
        self.abort_ids.remove(&handle);
        self.freed_tokens.remove(&handle)
    }

    pub(crate) fn dns_socket(&mut self) -> Option<(&mut dns::Socket<'static>, SocketHandle)> {
        let handle = self.dns?;
        Some((self.sockets.get_mut::<dns::Socket>(handle), handle))
    }

    /// One pass for the engine: hand the interface every packet in
    /// `inbound`, poll once, and move every packet the poll composed to
    /// `outbound`. Returns how long the engine may sleep.
    pub(crate) fn pass(
        &mut self,
        inbound: &mut Vec<Packet<Ip>>,
        outbound: &mut Vec<Packet<Ip>>,
    ) -> Option<Duration> {
        for packet in inbound.drain(..) {
            self.phy.push_inbound(packet);
        }
        let delay = self.poll();
        self.phy.take_outbound(outbound);
        delay
    }

    /// Packets the link discarded in each direction.
    pub(crate) fn drop_counts(&self) -> (u64, u64) {
        self.phy.drop_counts()
    }

    /// One poll of the whole stack. Returns how long the pump may sleep.
    fn poll(&mut self) -> Option<Duration> {
        let now = self.now();
        self.iface.poll(now, &mut self.phy, &mut self.sockets);
        self.reclaim(now);
        let protocol_delay = self
            .iface
            .poll_delay(now, &self.sockets)
            .map(|delay| Duration::from_micros(delay.total_micros()));
        let linger_delay = self
            .closing
            .iter()
            .map(|closing| Duration::from_micros((closing.deadline - now).total_micros()))
            .min();
        match (protocol_delay, linger_delay) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Free the slots, and the buffers, of sockets that finished closing.
    ///
    /// A retired socket in TIME-WAIT has finished: both FINs were sent and
    /// acknowledged, every byte either way was delivered, and nobody reads
    /// the socket any more. Holding it for smoltcp's ten seconds of
    /// TIME-WAIT would keep both its buffers for nothing. Removing it only
    /// changes the answer to a FIN the far side sends again because our last
    /// acknowledgement was lost: a reset instead of a second acknowledgement,
    /// for a connection the far side has already seen complete. A dialled
    /// socket's four-tuple does not come back soon enough to meet the old
    /// connection's late segments, because a stack reuses a port only after
    /// every other one in the ephemeral range. Every other closing state
    /// still has something to deliver and keeps its socket until it finishes
    /// or its [`LINGER`] runs out. The linger starts again each time the far
    /// side acknowledges some of what was queued, up to [`LINGER_CEILING`].
    /// One whose linger runs out is reset, so the far side does not keep a
    /// connection this side has let go of. A stopped stack sends nothing:
    /// stopping aborted every socket, so each is closed here and none is
    /// reset.
    ///
    /// Returns whether a slot was freed.
    fn reclaim(&mut self, now: Instant) -> bool {
        let mut freed = false;
        let mut index = 0;
        while index < self.closing.len() {
            let Closing {
                handle,
                mut deadline,
                ceiling,
                unsent,
                counted,
            } = self.closing[index];
            // Read, not borrowed to change: a socket borrowed to change is
            // polled again at once, and this runs after every poll.
            let socket = self.sockets.get::<tcp::Socket>(handle);
            let finished = matches!(socket.state(), tcp::State::Closed | tcp::State::TimeWait);
            if !finished {
                let queued = socket.send_queue();
                if queued < unsent {
                    // The far side took some more: it is still there.
                    deadline = (now + smoltcp_duration(LINGER)).min(ceiling);
                    let closing = &mut self.closing[index];
                    closing.deadline = deadline;
                    closing.unsent = queued;
                }
                if now < deadline {
                    index += 1;
                    continue;
                }
            }
            if finished {
                self.remove_socket(handle);
            } else {
                // The far side never finished the close. Take the slot back.
                self.discard_reset(handle, false);
            }
            if counted {
                self.open_sockets.release();
                freed = true;
            }
            self.take_closing(index);
        }
        freed
    }

    /// Free a slot on a full stack for a socket about to be opened: those of
    /// closes that have finished or run out of time, and failing that the
    /// one that has lingered longest, which is reset. A close still waiting
    /// on the far side does not keep a new connection out.
    pub(crate) fn make_room(&mut self) {
        let now = self.now();
        if self.reclaim(now) {
            return;
        }
        let oldest = self
            .closing
            .iter()
            .enumerate()
            .filter(|(_, closing)| closing.counted)
            .min_by_key(|(_, closing)| closing.ceiling)
            .map(|(index, _)| index);
        if let Some(index) = oldest {
            let closing = self.take_closing(index);
            self.discard_reset(closing.handle, false);
            self.open_sockets.release();
        }
    }
}

/// A handle to one tunnel's network stack.
///
/// Cheap to clone; every clone talks to the same interface.
#[derive(Clone)]
pub struct WgStack {
    shared: Arc<StackShared>,
}

impl WgStack {
    /// Build the interface and start its pump on `runtime`, joined to a
    /// gotatun device by the adapter channels.
    ///
    /// Returns the stack and the pump's join handle; dropping the handle's
    /// owner (or notifying `shutdown`) stops the stack, which closes the
    /// adapter channels, which stops the gotatun device.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) fn start(
        config: StackConfig,
        inbound: InboundRx,
        outbound: OutboundTx,
        shutdown: Arc<Notify>,
        runtime: &tokio::runtime::Handle,
    ) -> (WgStack, tokio::task::JoinHandle<()>) {
        let stack = Self::build(config, Outbound::Channel(outbound), None);
        let pump = runtime.spawn(pump(Arc::clone(&stack.shared), inbound, shutdown));
        (stack, pump)
    }

    /// Build the interface with nothing driving it yet. Its composed packets
    /// wait in a queue for the engine that drives it to take.
    #[cfg(test)]
    pub(crate) fn build_for_engine(config: StackConfig) -> WgStack {
        Self::build(config, Outbound::queue(), None)
    }

    /// [`Self::build_for_engine`], with the headers of every packet in both
    /// directions noted in `capture`.
    pub(crate) fn build_for_engine_captured(
        config: StackConfig,
        capture: Option<Capture>,
    ) -> WgStack {
        Self::build(config, Outbound::queue(), capture)
    }

    /// The state the engine driving this stack shares with its sockets.
    pub(crate) fn shared(&self) -> &Arc<StackShared> {
        &self.shared
    }

    fn build(config: StackConfig, outbound: Outbound, capture: Option<Capture>) -> WgStack {
        let mut phy = WgPhy::new(outbound, config.mtu);
        if let Some(capture) = capture {
            phy.capture_into(capture);
        }
        let started = std::time::Instant::now();

        // The seed only has to differ between tunnels so two stacks do not
        // pick the same TCP sequence numbers or source ports; it is not
        // security-relevant (WireGuard's own encryption is). It does have to
        // be genuinely different per stack, though: a rebuilt tunnel runs the
        // same code on the same task, so anything address- or clock-derived
        // repeats, and a repeated seed reuses the four-tuples the previous
        // stack left on the far side. `RandomState` is seeded from the OS once
        // per thread and steps per instance, which is exactly the property
        // needed without pulling in a random-number crate.
        let seed = std::hash::BuildHasher::hash_one(
            &std::collections::hash_map::RandomState::new(),
            (
                STACKS_STARTED.fetch_add(1, Ordering::Relaxed),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|since| since.as_nanos())
                    .unwrap_or_default(),
            ),
        );
        let mut iface_config = Config::new(HardwareAddress::Ip);
        iface_config.random_seed = seed;
        let mut iface = Interface::new(
            iface_config,
            &mut phy,
            Instant::from_micros(i64::try_from(started.elapsed().as_micros()).unwrap_or(0)),
        );

        iface.update_ip_addrs(|addresses| {
            for cidr in &config.addresses {
                let _ = addresses.push(SmolCidr::new(
                    IpAddress::from(cidr.address),
                    cidr.prefix_len,
                ));
            }
        });

        // Default routes for whichever families the interface carries.
        //
        // On `Medium::Ip` a route's gateway is never dialled — there is no
        // link layer and therefore no next hop to address — it only has to
        // exist so smoltcp considers an off-link destination reachable. The
        // interface's own address is used as that placeholder, which keeps
        // the tunnel from inventing an address that is not ours.
        for cidr in &config.addresses {
            match cidr.address {
                IpAddr::V4(address) => {
                    let _ = iface.routes_mut().add_default_ipv4_route(address);
                }
                IpAddr::V6(address) => {
                    let _ = iface.routes_mut().add_default_ipv6_route(address);
                }
            }
        }

        let mut sockets = SocketSet::new(Vec::new());
        let dns = (!config.dns_servers.is_empty()).then(|| {
            let servers: Vec<IpAddress> = config
                .dns_servers
                .iter()
                .copied()
                .map(IpAddress::from)
                .collect();
            let slots: Vec<Option<dns::DnsQuery>> = (0..DNS_QUERY_SLOTS * DNS_LIVE_QUERIES)
                .map(|_| None)
                .collect();
            sockets.add(dns::Socket::new(&servers, slots))
        });

        let open_sockets = Arc::new(SocketSlots::default());
        let shared = Arc::new(StackShared {
            wakes: Arc::new(DeferredWakes::default()),
            lock_waiters: Mutex::new(Vec::new()),
            lock_waited: std::sync::atomic::AtomicBool::new(false),
            inner: Mutex::new(StackInner {
                tcp_buffers: TcpBuffers::default_for(config.download_tuning),
                page_pool: match config.tcp_memory {
                    Some(memory) => {
                        PagePool::with_cap(TCP_PAGE_BYTES, TCP_FREE_PAGES, memory.shared_pages)
                    }
                    None => PagePool::new(TCP_PAGE_BYTES, TCP_FREE_PAGES),
                },
                tcp_reserved_pages: config.tcp_memory.map_or(0, |memory| memory.reserved_pages),
                iface,
                sockets,
                freed_tokens: HashMap::new(),
                abort_ids: HashMap::new(),
                next_abort_id: 0,
                phy,
                dns,
                started,
                next_port: EPHEMERAL_FIRST
                    + (seed % u64::from(EPHEMERAL_LAST - EPHEMERAL_FIRST + 1)) as u16,
                closing: Vec::new(),
                open_sockets: Arc::clone(&open_sockets),
                listen_ports: HashSet::new(),
                udp_ports: HashSet::new(),
                #[cfg(test)]
                tokio_started: None,
            }),
            wake: Notify::new(),
            open_sockets,
            dns_slots: tokio::sync::Semaphore::new(DNS_QUERY_SLOTS),
            config,
            stopped: std::sync::atomic::AtomicBool::new(false),
            stopped_notify: Notify::new(),
            #[cfg(test)]
            counts: StackCounts::default(),
            #[cfg(test)]
            before_listen: Mutex::new(None),
            #[cfg(test)]
            before_retire: Mutex::new(None),
        });

        WgStack { shared }
    }

    /// Open a TCP connection to `remote` through the tunnel.
    pub async fn connect(
        &self,
        remote: SocketAddr,
        timeout: Duration,
    ) -> Result<WgTcpStream, TunnelError> {
        self.connect_sized(remote, timeout, None).await
    }

    /// As [`Self::connect`], for as long as the far side takes.
    #[cfg(any(test, feature = "test-support"))]
    pub(crate) async fn connect_unbounded(
        &self,
        remote: SocketAddr,
    ) -> Result<WgTcpStream, TunnelError> {
        self.open(remote, None, None).await
    }

    /// Open a TCP connection to `remote` through the tunnel, its socket
    /// holding `buffers` instead of the stack's default sizes.
    pub async fn connect_with(
        &self,
        remote: SocketAddr,
        timeout: Duration,
        buffers: TcpBuffers,
    ) -> Result<WgTcpStream, TunnelError> {
        self.connect_sized(remote, timeout, Some(buffers)).await
    }

    pub(crate) async fn connect_sized(
        &self,
        remote: SocketAddr,
        timeout: Duration,
        buffers: Option<TcpBuffers>,
    ) -> Result<WgTcpStream, TunnelError> {
        self.open(remote, Some(timeout), buffers).await
    }

    async fn open(
        &self,
        remote: SocketAddr,
        timeout: Option<Duration>,
        buffers: Option<TcpBuffers>,
    ) -> Result<WgTcpStream, TunnelError> {
        let slot = self.shared.claim_socket()?;
        let stream =
            WgTcpStream::connect(Arc::clone(&self.shared), remote, timeout, buffers).await?;
        slot.keep();
        Ok(stream)
    }

    /// Accept TCP connections on `port` inside the tunnel, on every tunnel
    /// address.
    ///
    /// `0` picks a free port in the ephemeral range. smoltcp lets any number
    /// of sockets listen on one port (that is how the backlog works), so a
    /// port another listener on this stack already holds is refused here
    /// rather than silently shared.
    ///
    /// `backlog` is how many sockets listen at once, held between 1 and
    /// [`MAX_LISTEN_BACKLOG`]. Each takes one of the tunnel's socket slots,
    /// so a backlog the tunnel has no room for fails with
    /// [`TunnelError::AtCapacity`] and listens on nothing.
    pub fn listen(&self, port: u16, backlog: usize) -> Result<WgTcpListener, TunnelError> {
        self.listen_sized(port, backlog, None)
    }

    /// Like [`Self::listen`], every listening socket, and so every connection
    /// it accepts, holding `buffers` instead of the stack's default sizes.
    pub fn listen_with(
        &self,
        port: u16,
        backlog: usize,
        buffers: TcpBuffers,
    ) -> Result<WgTcpListener, TunnelError> {
        self.listen_sized(port, backlog, Some(buffers))
    }

    pub(crate) fn listen_sized(
        &self,
        port: u16,
        backlog: usize,
        buffers: Option<TcpBuffers>,
    ) -> Result<WgTcpListener, TunnelError> {
        let address = self
            .shared
            .config()
            .addresses
            .first()
            .map(|cidr| cidr.address)
            .unwrap_or(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED));
        WgTcpListener::bind(Arc::clone(&self.shared), address, port, backlog, buffers)
    }

    /// Whether a listener on this stack holds `port`.
    pub(crate) fn listening_on(&self, port: u16) -> bool {
        self.shared
            .peek_stack(|stack| stack.listen_ports.contains(&port))
    }

    /// Bind a UDP socket inside the tunnel. `0` picks an ephemeral port.
    pub fn bind_udp(&self, port: u16) -> Result<WgUdpSocket, TunnelError> {
        self.bind_udp_sized(port, UDP_PACKETS, UDP_BUFFER_BYTES)
    }

    /// Bind a UDP socket that carries another tunnel's encrypted packets.
    ///
    /// Sized like the link itself rather than like a DNS socket: each
    /// datagram may be up to this link's MTU, and it sends as many as one
    /// engine pass takes. It receives [`TRANSPORT_RECEIVE_PASSES`] passes'
    /// worth, so a burst on the carried tunnel is absorbed here instead of
    /// being dropped.
    pub fn bind_transport_udp(&self, port: u16) -> Result<WgUdpSocket, TunnelError> {
        let mtu = usize::from(self.shared.config().mtu);
        let send = UdpQueue {
            packets: PACKET_QUEUE_DEPTH,
            bytes: PACKET_QUEUE_DEPTH * mtu,
        };
        let receive = UdpQueue {
            packets: TRANSPORT_RECEIVE_PASSES * send.packets,
            bytes: TRANSPORT_RECEIVE_PASSES * send.bytes,
        };
        self.bind_udp_queues(port, receive, send)
    }

    pub(crate) fn bind_udp_sized(
        &self,
        port: u16,
        packets: usize,
        bytes: usize,
    ) -> Result<WgUdpSocket, TunnelError> {
        let queue = UdpQueue { packets, bytes };
        self.bind_udp_queues(port, queue, queue)
    }

    fn bind_udp_queues(
        &self,
        port: u16,
        receive: UdpQueue,
        send: UdpQueue,
    ) -> Result<WgUdpSocket, TunnelError> {
        if self.shared.is_stopped() {
            return Err(TunnelError::Engine(crate::EngineFault::Stopped));
        }
        let slot = self.shared.claim_socket()?;
        let socket = WgUdpSocket::bind(Arc::clone(&self.shared), port, receive, send)?;
        slot.keep();
        Ok(socket)
    }

    /// The link MTU this stack was built with.
    pub fn mtu(&self) -> u16 {
        self.shared.config().mtu
    }

    /// The bytes of pages this stack's TCP socket buffers hold now.
    pub fn tcp_buffer_bytes(&self) -> usize {
        self.shared
            .peek_stack(|stack| stack.page_pool.pages_held() * TCP_PAGE_BYTES)
    }

    /// How many sockets this stack lets be open at once.
    pub fn max_sockets(&self) -> usize {
        self.shared.config().max_sockets
    }

    /// Whether the stack has stopped, so nothing on it will move again.
    pub fn is_stopped(&self) -> bool {
        self.shared.is_stopped()
    }

    /// Resolve `host` **through the tunnel**, using the configured resolvers.
    ///
    /// The operating system's resolver is never consulted: that is the whole
    /// point of a tunnel, and consulting it would leak the name to whoever
    /// runs the local network and would return addresses that mean something
    /// different on this side.
    ///
    /// IP literals short-circuit. Everything else needs a resolver, and a
    /// tunnel with none configured says so rather than silently falling back.
    pub async fn resolve(&self, host: &str, timeout: Duration) -> Result<Vec<IpAddr>, TunnelError> {
        let host = host.trim().trim_end_matches('.');
        if let Ok(literal) = host.parse::<IpAddr>() {
            return Ok(vec![literal]);
        }
        // A bracketed literal, as it arrives from a URL authority.
        if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'))
            && let Ok(literal) = inner.parse::<IpAddr>()
        {
            return Ok(vec![literal]);
        }

        let lowercase = host.to_ascii_lowercase();
        if lowercase == "localhost" || lowercase.ends_with(".localhost") {
            // Never answer this one locally. An SSH tunnel forwards the name
            // and the far side's `localhost` means the far side; a WireGuard
            // tunnel has no such forwarding, and resolving it here would
            // silently point at *this* machine — the one thing a tunnel exists
            // to avoid.
            return Err(TunnelError::Configuration(
                crate::ConfigFault::LocalhostThroughTunnel,
            ));
        }

        let config = self.shared.config();
        if config.dns_servers.is_empty() {
            return Err(TunnelError::Configuration(crate::ConfigFault::NoDns));
        }

        // Ask for the family the interface can actually source packets from,
        // preferring IPv4 when it has both: a tunnel's v6 address is far more
        // often decorative than routable, and a AAAA answer we cannot reach
        // is worse than no answer.
        let mut order = Vec::with_capacity(2);
        if config.has_ipv4() {
            order.push(DnsQueryType::A);
        }
        if config.has_ipv6() {
            order.push(DnsQueryType::Aaaa);
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mut last_error = None;
        for kind in order {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match self.query(host, kind, remaining).await {
                Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
                Ok(_) => {}
                Err(error) => last_error = Some(error),
            }
        }

        Err(last_error.unwrap_or_else(|| resolve_failure(host, NameFault::NoAddress)))
    }

    async fn query(
        &self,
        host: &str,
        kind: DnsQueryType,
        timeout: Duration,
    ) -> Result<Vec<IpAddr>, TunnelError> {
        let shared = Arc::clone(&self.shared);
        let deadline = tokio::time::Instant::now() + timeout;
        let _permit = tokio::time::timeout_at(deadline, shared.dns_slots.acquire())
            .await
            .map_err(|_| resolve_failure(host, NameFault::SlotTimedOut))?
            .map_err(|_| resolve_failure(host, NameFault::ResolverStopped))?;
        let handle = start_query(&shared, host, kind).map_err(|error| {
            resolve_failure(
                host,
                match error {
                    dns::StartQueryError::NoFreeSlot => NameFault::TooManyQueries,
                    dns::StartQueryError::InvalidName => NameFault::Invalid,
                    dns::StartQueryError::NameTooLong => NameFault::TooLong,
                },
            )
        })?;

        // Every query of this lookup still in flight. Whichever settles
        // first, answer or failure, settles the lookup. The first query is
        // the one that times out first, so a lookup nobody answers fails when
        // and as one query did; a later query only adds chances to be
        // answered.
        let mut queries = QueryGuard {
            shared: &shared,
            handles: vec![handle],
        };
        let mut fresh_at = tokio::time::Instant::now() + DNS_FRESH_QUERY_AFTER;
        let answered = tokio::time::timeout_at(deadline, async {
            loop {
                let room = queries.handles.len() < DNS_LIVE_QUERIES;
                let fresh = async {
                    if room {
                        tokio::time::sleep_until(fresh_at).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    biased;
                    settled = poll_fn(|context| queries.poll_settled(context)) => {
                        return settled;
                    }
                    () = fresh => {
                        fresh_at += DNS_FRESH_QUERY_AFTER;
                        // The first query took the name as it is, so another
                        // fails only for want of a slot, and then the queries
                        // in flight carry on alone.
                        if let Ok(handle) = start_query(&shared, host, kind) {
                            queries.handles.push(handle);
                        }
                    }
                }
            }
        })
        .await;

        // Whether it answered, failed or timed out, every query left in
        // flight is cancelled when `queries` drops; a settled one smoltcp has
        // already freed.
        let outcome = match answered {
            Ok(Ok(addresses)) => Ok(addresses),
            Ok(Err(())) => Err(resolve_failure(host, NameFault::Unknown)),
            Err(_) => Err(resolve_failure(host, NameFault::Unanswered)),
        };
        drop(queries);
        outcome
    }
}

/// Start one query for `host` on the stack's resolver socket.
fn start_query(
    shared: &StackShared,
    host: &str,
    kind: DnsQueryType,
) -> Result<dns::QueryHandle, dns::StartQueryError> {
    shared.with_stack(|stack| {
        let dns_handle = stack.dns.expect("a resolver is configured");
        let (sockets, context) = stack.socket_and_context();
        sockets
            .get_mut::<dns::Socket>(dns_handle)
            .start_query(context, host, kind)
    })
}

/// A name that could not be resolved through the tunnel.
///
/// Reported against the resolver's own port, because that is the hop that
/// failed. [`crate::wireguard::WireGuardTunnelProvider::dial`] re-labels it
/// with the destination the caller actually asked for.
fn resolve_failure(host: &str, fault: NameFault) -> TunnelError {
    TunnelError::Dial {
        host: host.to_string(),
        port: 53,
        cause: crate::DialCause::Name(fault),
    }
}

/// The queries of one lookup still in flight. Cancels every one left when it
/// drops, so a lookup that settled, timed out or was abandoned does not hold
/// the resolver's slots until the process exits.
struct QueryGuard<'a> {
    shared: &'a Arc<StackShared>,
    handles: Vec<dns::QueryHandle>,
}

impl QueryGuard<'_> {
    /// The first of the queries to settle, answered or failed, oldest first
    /// when several have. smoltcp frees a settled query's slot as it hands
    /// the result back, so that handle leaves the list.
    fn poll_settled(
        &mut self,
        context: &mut std::task::Context<'_>,
    ) -> Poll<Result<Vec<IpAddr>, ()>> {
        let handles = &mut self.handles;
        self.shared.peek_stack(|stack| {
            let (socket, _) = stack.dns_socket().expect("a resolver is configured");
            for index in 0..handles.len() {
                let handle = handles[index];
                let settled = match socket.get_query_result(handle) {
                    Ok(addresses) => Ok(addresses.into_iter().map(IpAddr::from).collect()),
                    Err(dns::GetQueryResultError::Pending) => {
                        socket.register_query_waker(handle, context.waker());
                        continue;
                    }
                    Err(dns::GetQueryResultError::Failed) => Err(()),
                };
                handles.remove(index);
                return Poll::Ready(settled);
            }
            Poll::Pending
        })
    }
}

impl Drop for QueryGuard<'_> {
    fn drop(&mut self) {
        if self.handles.is_empty() {
            return;
        }
        let handles = std::mem::take(&mut self.handles);
        self.shared.with_stack(|stack| {
            if let Some((socket, _)) = stack.dns_socket() {
                for handle in handles {
                    socket.cancel_query(handle);
                }
            }
        });
    }
}

/// The one task that drives smoltcp for a gotatun device.
///
/// It never busy-loops: after each poll it parks on whichever of the four
/// things can possibly need it next. Each pass first takes every packet the
/// device has already handed over, so a burst costs one poll rather than one
/// per packet, and the one timer is moved rather than rebuilt.
#[cfg(any(test, feature = "test-support"))]
async fn pump(shared: Arc<StackShared>, mut inbound: InboundRx, shutdown: Arc<Notify>) {
    let _stop = StopOnExit(Arc::clone(&shared));
    let proxy_config_id = shared.config().proxy_config_id.clone();
    let mut batch: Vec<Packet<Ip>> = Vec::with_capacity(PACKET_QUEUE_DEPTH);
    let timer = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(timer);

    let mut woken = Vec::new();

    loop {
        let delay = shared.run_pass(&mut woken, |stack| stack.poll());

        // Take the notification future *before* deciding to sleep: a wake that
        // arrives while we were polling has already left its permit, so it is
        // observed on the next pass rather than lost.
        let woken = shared.wake.notified();
        let stopped = shutdown.notified();
        tokio::pin!(woken, stopped);

        let now = delay.is_some_and(|delay| delay.is_zero());
        let sleeping = delay.is_some() && !now;
        if let Some(delay) = delay.filter(|_| sleeping) {
            timer.as_mut().reset(tokio::time::Instant::now() + delay);
        }

        tokio::select! {
            biased;
            () = &mut stopped => break,
            received = inbound.recv_many(&mut batch, PACKET_QUEUE_DEPTH) => {
                if received == 0 {
                    // The device is gone.
                    break;
                }
            }
            () = &mut woken => {}
            () = &mut timer, if sleeping => {}
            () = tokio::task::yield_now(), if now => {}
        }
        // Whatever else arrived while this task was waking is taken now too,
        // up to what one pass hands the interface.
        while batch.len() < PACKET_QUEUE_DEPTH {
            match inbound.try_recv() {
                Ok(packet) => batch.push(packet),
                Err(_) => break,
            }
        }
        if !batch.is_empty() {
            shared.peek_stack(|stack| {
                for packet in batch.drain(..) {
                    stack.phy.push_inbound(packet);
                }
            });
        }
    }

    let (dropped, overrun) = shared.peek_stack(|stack| stack.phy.drop_counts());
    tracing::debug!(
        proxy_config_id = proxy_config_id.as_str(),
        dropped,
        overrun,
        "tunnel stack stopped"
    );
}

#[cfg(test)]
mod resource_tests {
    use super::*;
    use std::future::Future;

    /// An IPv4 UDP datagram from `10.0.0.2:4000` to `10.0.0.1:port` whose
    /// payload starts with `index`.
    fn udp_datagram(port: u16, index: u32) -> Packet<Ip> {
        use smoltcp::wire::{IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr};
        let mut payload = vec![index as u8; 1200];
        payload[..4].copy_from_slice(&index.to_be_bytes());
        let source = smoltcp::wire::Ipv4Address::new(10, 0, 0, 2);
        let destination = smoltcp::wire::Ipv4Address::new(10, 0, 0, 1);
        let udp = UdpRepr {
            src_port: 4000,
            dst_port: port,
        };
        let ip = Ipv4Repr {
            src_addr: source,
            dst_addr: destination,
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + payload.len(),
            hop_limit: 64,
        };
        let checksums = smoltcp::phy::ChecksumCapabilities::default();
        let mut bytes = vec![0u8; ip.buffer_len() + ip.payload_len];
        let mut packet = Ipv4Packet::new_unchecked(&mut bytes);
        ip.emit(&mut packet, &checksums);
        udp.emit(
            &mut UdpPacket::new_unchecked(packet.payload_mut()),
            &source.into(),
            &destination.into(),
            payload.len(),
            |buffer| buffer.copy_from_slice(&payload),
            &checksums,
        );
        Packet::copy_from(&bytes[..])
            .try_into_ip()
            .expect("an IPv4 datagram")
    }

    /// The carrier's engine can hand a carried tunnel's socket several whole
    /// passes before that tunnel's engine reads any of them; none is lost.
    // A plain test, outside any runtime, so that no task budget makes a
    // ready read look like a waiting one.
    #[test]
    fn a_carried_tunnels_socket_holds_several_passes_before_it_is_read() {
        const PORT: u16 = 51000;
        const PASSES: usize = 3;
        let stack = WgStack::build_for_engine(StackConfig {
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            dns_servers: vec!["10.0.0.2".parse().unwrap()],
            mtu: 1280,
            proxy_config_id: "carried-burst-test".into(),
            download_tuning: false,
            max_sockets: DEFAULT_MAX_SOCKETS,
            tcp_memory: None,
        });
        let socket = stack.bind_transport_udp(PORT).unwrap();
        let mut outbound = Vec::new();
        for pass in 0..PASSES {
            let mut inbound: Vec<Packet<Ip>> = (0..PACKET_QUEUE_DEPTH)
                .map(|at| udp_datagram(PORT, (pass * PACKET_QUEUE_DEPTH + at) as u32))
                .collect();
            stack
                .shared()
                .peek_stack(|inner| inner.pass(&mut inbound, &mut outbound));
            outbound.clear();
        }
        // Every datagram is already queued, so each read completes on its
        // first poll; one that would wait was dropped.
        let mut buffer = vec![0u8; 2048];
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        for index in 0..(PASSES * PACKET_QUEUE_DEPTH) as u32 {
            let read = std::pin::pin!(socket.recv_from(&mut buffer)).poll(&mut context);
            let Poll::Ready(read) = read else {
                panic!("datagram {index} was dropped");
            };
            let (read, from) = read.unwrap();
            assert_eq!(read, 1200);
            assert_eq!(from, SocketAddr::from(([10, 0, 0, 2], 4000)));
            assert_eq!(buffer[..4], index.to_be_bytes(), "datagram {index}");
        }
    }

    /// A stack with no engine, for driving sends and passes by hand.
    fn engine_stack(name: &str) -> WgStack {
        WgStack::build_for_engine(StackConfig {
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            dns_servers: vec!["10.0.0.2".parse().unwrap()],
            mtu: 1280,
            proxy_config_id: name.into(),
            download_tuning: false,
            max_sockets: DEFAULT_MAX_SOCKETS,
            tcp_memory: None,
        })
    }

    /// Payloads of `count` datagrams, each different and of its own length.
    fn payloads(count: usize) -> Vec<Vec<u8>> {
        (0..count)
            .map(|index| {
                let mut payload = vec![index as u8; 100 + index * 7];
                payload[..4].copy_from_slice(&(index as u32).to_be_bytes());
                payload
            })
            .collect()
    }

    /// Run one pass and return each UDP datagram the stack sent: its
    /// destination, source port and payload, in the order sent.
    fn sent_datagrams(stack: &WgStack) -> Vec<(SocketAddr, u16, Vec<u8>)> {
        use smoltcp::wire::{Ipv4Packet, UdpPacket};
        let mut inbound = Vec::new();
        let mut outbound = Vec::new();
        stack
            .shared()
            .peek_stack(|inner| inner.pass(&mut inbound, &mut outbound));
        outbound
            .into_iter()
            .map(|packet| {
                let packet: Packet = packet.into();
                let ip = Ipv4Packet::new_checked(&packet[..]).expect("an IPv4 packet");
                let udp = UdpPacket::new_checked(ip.payload()).expect("a UDP datagram");
                (
                    SocketAddr::new(std::net::IpAddr::V4(ip.dst_addr()), udp.dst_port()),
                    udp.src_port(),
                    udp.payload().to_vec(),
                )
            })
            .collect()
    }

    /// Poll `future` once, outside any runtime; it must finish.
    fn ready<F: Future>(future: F) -> F::Output {
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        match std::pin::pin!(future).poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("the send waited with room in the buffer"),
        }
    }

    /// A batch sent through a socket inside the tunnel leaves the stack as
    /// the same datagrams, bytes and order, as one single send per datagram,
    /// for one hold of the stack's lock and one wake where the single sends
    /// take one of each per datagram.
    #[test]
    fn a_batch_send_leaves_as_the_single_sends_do_for_one_lock_and_one_wake() {
        const COUNT: usize = 40;
        let target = SocketAddr::from(([10, 0, 0, 2], 4000));
        let payloads = payloads(COUNT);
        let datagrams: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();

        let single = engine_stack("single-send-test");
        let single_socket = single.bind_transport_udp(51000).unwrap();
        let before = single.shared().counts.read();
        for datagram in &datagrams {
            ready(single_socket.send_to(datagram, target)).unwrap();
        }
        let after = single.shared().counts.read();
        assert_eq!((after.0 - before.0, after.1 - before.1), (COUNT, COUNT));
        let singles = sent_datagrams(&single);

        let batch = engine_stack("batch-send-test");
        let batch_socket = batch.bind_transport_udp(51000).unwrap();
        let before = batch.shared().counts.read();
        let accepted = ready(batch_socket.send_batch_to(&datagrams, target)).unwrap();
        let after = batch.shared().counts.read();
        assert_eq!(accepted, COUNT);
        assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));
        let batched = sent_datagrams(&batch);

        assert_eq!(singles.len(), COUNT);
        assert_eq!(batched, singles);
        for (index, (to, from_port, payload)) in batched.iter().enumerate() {
            assert_eq!((*to, *from_port), (target, 51000));
            assert_eq!(payload, &payloads[index], "datagram {index}");
        }
    }

    /// A carried tunnel's engine hands a whole flush to its carrier's socket
    /// as one batch: one hold of the carrier's lock and one wake of its
    /// engine for the lot, and every packet leaves in order.
    #[test]
    fn a_carried_tunnels_flush_takes_the_carriers_lock_and_wakes_it_once() {
        use gotatun::udp::UdpSend;
        const COUNT: usize = 40;
        let target = SocketAddr::from(([10, 0, 0, 2], 4000));
        let payloads = payloads(COUNT);
        let carrier = engine_stack("carrier-flush-test");
        let socket: Arc<dyn crate::endpoint::DatagramSocket> =
            Arc::new(carrier.bind_transport_udp(51000).unwrap());
        let carried = crate::wireguard::transport::TunnelSocket::Datagram(socket);
        let mut packets: Vec<(Packet, SocketAddr)> = payloads
            .iter()
            .map(|payload| (Packet::copy_from(&payload[..]), target))
            .collect();

        let before = carrier.shared().counts.read();
        ready(carried.send_many_to(&mut Default::default(), &mut packets)).unwrap();
        let after = carrier.shared().counts.read();

        assert!(packets.is_empty());
        assert_eq!((after.0 - before.0, after.1 - before.1), (1, 1));
        let sent: Vec<Vec<u8>> = sent_datagrams(&carrier)
            .into_iter()
            .map(|(_, _, payload)| payload)
            .collect();
        assert_eq!(sent, payloads);

        // A pass streams its packets into the carrier in batches as large as
        // what it already sent: 1, 1, 2, 4, ... up to one send call's worth.
        let mut sent = 0;
        let mut batches = Vec::new();
        while sent < 300 {
            let batch = carried.stream_batch(sent);
            batches.push(batch);
            sent += batch;
        }
        assert_eq!(batches, [1, 1, 2, 4, 8, 16, 32, 64, 64, 64, 64]);
    }

    fn isolated_stack() -> WgStack {
        let (_, _, inbound, outbound) = crate::wireguard::adapter::ip_channels(1280);
        let (stack, pump) = WgStack::start(
            StackConfig {
                addresses: vec!["10.0.0.1/24".parse().unwrap()],
                dns_servers: vec!["10.0.0.2".parse().unwrap()],
                mtu: 1280,
                proxy_config_id: "resource-test".into(),
                download_tuning: false,
                max_sockets: DEFAULT_MAX_SOCKETS,
                tcp_memory: None,
            },
            inbound,
            outbound,
            Arc::new(Notify::new()),
            &tokio::runtime::Handle::current(),
        );
        pump.abort();
        stack
    }

    async fn poll_pending<F: Future>(future: std::pin::Pin<&mut F>) {
        let mut future = future;
        poll_fn(|cx| {
            assert!(future.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test]
    async fn closing_sockets_retain_capacity_until_reclaimed() {
        let stack = isolated_stack();
        let shared = &stack.shared;
        for _ in 0..DEFAULT_MAX_SOCKETS {
            let slot = shared.claim_socket().unwrap();
            shared.with_stack(|inner| {
                let handle = inner.add_tcp_socket(None);
                let port = inner.next_ephemeral_port();
                let (sockets, context) = inner.socket_and_context();
                sockets
                    .get_mut::<tcp::Socket>(handle)
                    .connect(
                        context,
                        (IpAddress::from(std::net::Ipv4Addr::new(10, 0, 0, 2)), 80),
                        port,
                    )
                    .unwrap();
                inner.retire(handle, true);
            });
            slot.keep();
        }
        shared.peek_stack(|inner| {
            assert_eq!(
                inner.sockets.iter().count(),
                DEFAULT_MAX_SOCKETS + 1,
                "plus the fixed resolver"
            );
            inner.reclaim(inner.now());
            assert_eq!(inner.closing.len(), DEFAULT_MAX_SOCKETS);
        });
        assert_eq!(
            shared.open_sockets.open.load(Ordering::SeqCst),
            DEFAULT_MAX_SOCKETS
        );
        // A new socket on the full stack takes the place of one close still
        // waiting, and only one.
        let slot = shared.claim_socket().unwrap();
        shared.peek_stack(|inner| {
            assert_eq!(inner.closing.len(), DEFAULT_MAX_SOCKETS - 1);
            assert_eq!(inner.sockets.iter().count(), DEFAULT_MAX_SOCKETS);
        });
        assert_eq!(
            shared.open_sockets.open.load(Ordering::SeqCst),
            DEFAULT_MAX_SOCKETS
        );
        drop(slot);
        shared.peek_stack(|inner| {
            inner.reclaim(inner.now() + smoltcp::time::Duration::from_secs(11));
            assert!(inner.closing.is_empty());
            assert_eq!(inner.sockets.iter().count(), 1);
        });
        assert_eq!(shared.open_sockets.open.load(Ordering::SeqCst), 0);
        assert!(shared.claim_socket().is_ok());
    }

    /// A full stack whose sockets are all in use is full: only a close
    /// still waiting gives its slot up.
    #[tokio::test]
    async fn a_full_stack_gives_up_no_socket_in_use() {
        let stack = isolated_stack();
        let shared = &stack.shared;
        let slots: Vec<_> = (0..DEFAULT_MAX_SOCKETS)
            .map(|_| shared.claim_socket().unwrap())
            .collect();
        let sockets = shared.peek_stack(|inner| inner.sockets.iter().count());
        assert!(matches!(
            shared.claim_socket(),
            Err(TunnelError::AtCapacity {
                open: DEFAULT_MAX_SOCKETS,
                ..
            })
        ));
        assert_eq!(
            shared.peek_stack(|inner| inner.sockets.iter().count()),
            sockets
        );
        drop(slots);
    }

    /// A token whose drop is seen through the count of its clones.
    fn token() -> Arc<()> {
        Arc::new(())
    }

    fn held(token: &Arc<()>) -> bool {
        Arc::strong_count(token) > 1
    }

    /// A stack with nothing driving it, built as the engine builds one.
    fn engine_built_stack() -> WgStack {
        WgStack::build_for_engine(StackConfig {
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            dns_servers: Vec::new(),
            mtu: 1280,
            proxy_config_id: "freed-test".into(),
            download_tuning: false,
            max_sockets: DEFAULT_MAX_SOCKETS,
            tcp_memory: None,
        })
    }

    /// Add a TCP socket dialling a peer that never answers, holding `token`.
    fn dialling_socket(inner: &mut StackInner, token: &Arc<()>) -> SocketHandle {
        let handle = inner.add_tcp_socket(None);
        let port = inner.next_ephemeral_port();
        let (sockets, context) = inner.socket_and_context();
        sockets
            .get_mut::<tcp::Socket>(handle)
            .connect(
                context,
                (IpAddress::from(std::net::Ipv4Addr::new(10, 0, 0, 2)), 80),
                port,
            )
            .unwrap();
        assert!(
            inner
                .hold_until_freed(handle, Box::new(Arc::clone(token)))
                .is_none()
        );
        handle
    }

    fn holds(inner: &StackInner, handle: SocketHandle) -> bool {
        inner.sockets.iter().any(|(held, _)| held == handle)
    }

    /// A retired socket whose peer never finishes the close keeps its
    /// token until the linger runs out, and drops it with the socket then.
    #[test]
    fn a_token_waits_out_the_linger_of_a_close_never_finished() {
        let stack = engine_built_stack();
        let token = token();
        stack.shared.peek_stack(|inner| {
            let handle = dialling_socket(inner, &token);
            inner.retire(handle, false);
            let deadline = inner.closing[0].deadline;
            inner.reclaim(inner.now());
            assert!(holds(inner, handle) && held(&token));
            inner.reclaim(deadline - smoltcp::time::Duration::from_micros(1));
            assert!(
                holds(inner, handle),
                "still closing just before the deadline"
            );
            assert!(held(&token), "so the token is still held");
            inner.reclaim(deadline);
            assert!(!holds(inner, handle), "freed at the deadline");
            assert!(!held(&token), "and the token with it");
        });
    }

    /// A discarded socket is freed at once, and every token it held goes
    /// with it.
    #[test]
    fn a_discard_drops_every_token_at_once() {
        let stack = engine_built_stack();
        let first = token();
        let second = token();
        stack.shared.peek_stack(|inner| {
            let handle = dialling_socket(inner, &first);
            assert!(
                inner
                    .hold_until_freed(handle, Box::new(Arc::clone(&second)))
                    .is_none()
            );
            assert!(held(&first) && held(&second), "both held beside the socket");
            inner.discard(handle);
            assert!(!holds(inner, handle));
            assert!(!held(&first) && !held(&second));
            assert!(inner.freed_tokens.is_empty());
        });
    }

    /// A stack dropped with a socket still closing frees the socket and
    /// drops its token; neither is leaked.
    #[test]
    fn dropping_a_stack_with_a_closing_socket_drops_its_token() {
        let stack = engine_built_stack();
        let token = token();
        stack.shared.peek_stack(|inner| {
            let handle = dialling_socket(inner, &token);
            inner.retire(handle, false);
            inner.reclaim(inner.now());
            assert!(holds(inner, handle), "still closing");
        });
        assert!(held(&token));
        drop(stack);
        assert!(!held(&token));
    }

    /// When the engine ends, a socket still closing is freed with its token
    /// at once, not when the last handle on the stack goes.
    #[test]
    fn an_engine_ending_frees_closing_sockets_and_their_tokens() {
        let stack = engine_built_stack();
        let token = token();
        let handle = stack.shared.peek_stack(|inner| {
            let handle = dialling_socket(inner, &token);
            inner.retire(handle, false);
            handle
        });
        assert!(held(&token));
        drop(stack.shared.stop_on_exit());
        stack.shared.peek_stack(|inner| {
            assert!(!holds(inner, handle));
            assert!(inner.closing.is_empty());
        });
        assert!(!held(&token));
    }

    #[tokio::test]
    async fn a_full_tunnel_wakes_its_waiters_when_a_slot_frees() {
        let stack = isolated_stack();
        let shared = &stack.shared;
        let mut slots: Vec<_> = (0..DEFAULT_MAX_SOCKETS)
            .map(|_| shared.claim_socket().unwrap())
            .collect();
        let Err(TunnelError::AtCapacity { freed, .. }) = shared.claim_socket() else {
            panic!("a full tunnel reports AtCapacity");
        };
        let notify = freed.notify();
        let mut woken = std::pin::pin!(notify.notified());
        woken.as_mut().enable();
        poll_fn(|cx| {
            assert!(woken.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(slots.pop());
        woken.await;
        assert!(shared.claim_socket().is_ok());
    }

    #[tokio::test]
    async fn cancelling_pending_tcp_connects_removes_handles_and_slots() {
        let stack = isolated_stack();
        for _ in 0..(DEFAULT_MAX_SOCKETS + 8) {
            let mut dial =
                Box::pin(stack.connect("10.0.0.2:80".parse().unwrap(), Duration::from_secs(30)));
            poll_pending(dial.as_mut()).await;
            assert_eq!(stack.shared.open_sockets.open.load(Ordering::SeqCst), 1);
            drop(dial);
            assert_eq!(stack.shared.open_sockets.open.load(Ordering::SeqCst), 0);
            assert_eq!(
                stack
                    .shared
                    .peek_stack(|inner| inner.sockets.iter().count()),
                1
            );
        }
    }

    #[tokio::test]
    async fn dns_waits_for_capacity_and_cancellation_recovers_every_slot() {
        let stack = isolated_stack();
        let mut queries = Vec::new();
        for _ in 0..DNS_QUERY_SLOTS {
            let mut query = Box::pin(stack.resolve("example.test", Duration::from_secs(30)));
            poll_pending(query.as_mut()).await;
            queries.push(query);
        }
        assert_eq!(stack.shared.dns_slots.available_permits(), 0);
        let mut ninth = Box::pin(stack.resolve("ninth.test", Duration::from_secs(30)));
        poll_pending(ninth.as_mut()).await;
        drop(queries.pop());
        poll_pending(ninth.as_mut()).await;
        assert_eq!(stack.shared.dns_slots.available_permits(), 0);
        drop(ninth);
        drop(queries);
        assert_eq!(stack.shared.dns_slots.available_permits(), DNS_QUERY_SLOTS);
        // All smoltcp handles were cancelled too, so the next batch can start.
        for _ in 0..DNS_QUERY_SLOTS {
            let mut query = Box::pin(stack.resolve("again.test", Duration::from_secs(30)));
            poll_pending(query.as_mut()).await;
        }
        assert_eq!(stack.shared.dns_slots.available_permits(), DNS_QUERY_SLOTS);
    }

    #[tokio::test(start_paused = true)]
    async fn dns_capacity_wait_uses_the_callers_deadline() {
        let stack = isolated_stack();
        let _held = stack
            .shared
            .dns_slots
            .acquire_many(DNS_QUERY_SLOTS as u32)
            .await
            .unwrap();
        let error = stack
            .resolve("example.test", Duration::from_millis(10))
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                TunnelError::Dial {
                    cause: crate::DialCause::Name(crate::NameFault::SlotTimedOut),
                    ..
                }
            ),
            "{error}"
        );
        drop(_held);
        assert_eq!(stack.shared.dns_slots.available_permits(), DNS_QUERY_SLOTS);
    }

    fn stack_with(
        address: &str,
        max_sockets: usize,
        inbound: InboundRx,
        outbound: OutboundTx,
    ) -> (WgStack, tokio::task::JoinHandle<()>) {
        WgStack::start(
            StackConfig {
                addresses: vec![address.parse().unwrap()],
                dns_servers: Vec::new(),
                mtu: 1280,
                proxy_config_id: format!("cap-{address}"),
                download_tuning: false,
                max_sockets,
                tcp_memory: None,
            },
            inbound,
            outbound,
            Arc::new(Notify::new()),
            &tokio::runtime::Handle::current(),
        )
    }

    #[test]
    fn a_tunnels_cap_is_held_to_its_bounds() {
        assert_eq!(socket_cap(0), MIN_MAX_SOCKETS);
        assert_eq!(socket_cap(512), 512);
        assert_eq!(socket_cap(usize::MAX), MAX_MAX_SOCKETS);
    }

    #[tokio::test]
    async fn a_stack_is_full_at_its_own_cap() {
        let (_inbound_tx, inbound) = tokio::sync::mpsc::channel(1);
        let (outbound, _outbound_rx) = tokio::sync::mpsc::channel(1);
        let (stack, pump) = stack_with("10.0.0.1/24", MIN_MAX_SOCKETS, inbound, outbound);
        pump.abort();
        let slots: Vec<_> = (0..MIN_MAX_SOCKETS)
            .map(|_| stack.shared.claim_socket().unwrap())
            .collect();
        assert!(matches!(
            stack.shared.claim_socket(),
            Err(TunnelError::AtCapacity {
                open: MIN_MAX_SOCKETS,
                ..
            })
        ));
        drop(slots);
        assert!(stack.shared.claim_socket().is_ok());
    }

    /// A stack with no engine and no resolver, capped at `max_sockets`.
    fn capped_engine_stack(max_sockets: usize) -> WgStack {
        WgStack::build_for_engine(StackConfig {
            addresses: vec!["10.0.0.1/24".parse().unwrap()],
            dns_servers: Vec::new(),
            mtu: 1280,
            proxy_config_id: "listen-cap-test".into(),
            download_tuning: false,
            max_sockets,
            tcp_memory: None,
        })
    }

    fn open_slots(stack: &WgStack) -> usize {
        stack.shared.open_sockets.open.load(Ordering::SeqCst)
    }

    fn socket_count(stack: &WgStack) -> usize {
        stack
            .shared
            .peek_stack(|inner| inner.sockets.iter().count())
    }

    /// A listener's sockets are charged to the tunnel's cap: a backlog the
    /// cap cannot hold fails as a full tunnel and creates no socket, however
    /// large it is, and one that fits holds a slot per listening socket.
    #[test]
    fn a_listeners_backlog_is_charged_to_the_socket_cap() {
        let stack = capped_engine_stack(MIN_MAX_SOCKETS);
        for backlog in [MIN_MAX_SOCKETS + 1, 100, usize::MAX] {
            let refused = stack.listen(7000, backlog);
            assert!(
                matches!(
                    refused,
                    Err(TunnelError::AtCapacity {
                        open: MIN_MAX_SOCKETS,
                        ..
                    })
                ),
                "a backlog of {backlog} does not fit a cap of {MIN_MAX_SOCKETS}"
            );
            assert_eq!(socket_count(&stack), 0, "backlog {backlog}");
            assert_eq!(open_slots(&stack), 0, "backlog {backlog}");
        }

        let listener = stack.listen(7000, 4).unwrap();
        assert_eq!((open_slots(&stack), socket_count(&stack)), (4, 4));
        // The other twelve slots are what dials and other listeners share.
        let rest = stack.listen(7001, MIN_MAX_SOCKETS - 4).unwrap();
        assert_eq!(open_slots(&stack), MIN_MAX_SOCKETS);
        assert!(matches!(
            stack.shared.claim_socket(),
            Err(TunnelError::AtCapacity { .. })
        ));
        drop((listener, rest));
        assert_eq!((open_slots(&stack), socket_count(&stack)), (0, 0));
    }

    /// A backlog past [`MAX_LISTEN_BACKLOG`] is held to it, and the 16 a
    /// consumer typically asks for fits a default tunnel.
    #[test]
    fn a_listeners_backlog_is_held_to_its_bound() {
        let stack = capped_engine_stack(DEFAULT_MAX_SOCKETS);
        let typical = stack.listen(7000, 16).unwrap();
        assert_eq!((open_slots(&stack), socket_count(&stack)), (16, 16));
        let large = stack.listen(7001, 4 * MAX_LISTEN_BACKLOG).unwrap();
        assert_eq!(open_slots(&stack), 16 + MAX_LISTEN_BACKLOG);
        assert_eq!(socket_count(&stack), 16 + MAX_LISTEN_BACKLOG);
        drop(large);
        let none = stack.listen(7001, 0).unwrap();
        assert_eq!(open_slots(&stack), 17, "a backlog of 0 still listens");
        drop((typical, none));
        assert_eq!((open_slots(&stack), socket_count(&stack)), (0, 0));
    }

    /// Run `listen(port, 2)` on two threads that both reach the point where
    /// a listener takes its port before either goes on.
    fn listen_together(stack: &WgStack, port: u16) -> [Result<WgTcpListener, TunnelError>; 2] {
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let at = Arc::clone(&barrier);
        *stack.shared.before_listen.lock().unwrap() = Some(Arc::new(move || {
            at.wait();
        }));
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| stack.listen(port, 2));
            let second = scope.spawn(|| stack.listen(port, 2));
            [first.join().unwrap(), second.join().unwrap()]
        });
        *stack.shared.before_listen.lock().unwrap() = None;
        results
    }

    /// Two listeners asking for one port at the same moment: one gets it,
    /// the other is refused, and accepted connections are never split
    /// between two listeners.
    #[test]
    fn two_listeners_racing_for_one_port_get_one_listener() {
        let stack = capped_engine_stack(DEFAULT_MAX_SOCKETS);
        let [first, second] = listen_together(&stack, 7000);
        let (listener, refused) = match (first, second) {
            (Ok(listener), Err(refused)) | (Err(refused), Ok(listener)) => (listener, refused),
            (Ok(_), Ok(_)) => panic!("two listeners took port 7000"),
            (Err(first), Err(second)) => panic!("both refused: {first}; {second}"),
        };
        assert_eq!(listener.local_addr().port(), 7000);
        assert!(
            matches!(
                &refused,
                TunnelError::Engine(crate::EngineFault::ListenPortTaken { port: 7000 })
            ),
            "{refused}"
        );
        assert_eq!(open_slots(&stack), 2, "the refused listener holds nothing");
        assert_eq!(socket_count(&stack), 2);
    }

    /// Two listeners asking for any port at the same moment get two
    /// different ports.
    #[test]
    fn two_listeners_racing_for_any_port_get_different_ports() {
        let stack = capped_engine_stack(DEFAULT_MAX_SOCKETS);
        let [first, second] = listen_together(&stack, 0);
        let (first, second) = (first.unwrap(), second.unwrap());
        assert_ne!(first.local_addr().port(), second.local_addr().port());
    }

    /// What one poll of a stack holding `count` idle established TCP
    /// connections costs, on this machine. Two stacks are wired back to back,
    /// one dials the other `count` times, and once every connection is up the
    /// dialling stack is polled under its lock, the pump held off.
    async fn poll_cost(count: usize) -> Duration {
        const PASSES: u32 = 2000;
        let (a_to_b, b_inbound) = tokio::sync::mpsc::channel(PACKET_QUEUE);
        let (b_to_a, a_inbound) = tokio::sync::mpsc::channel(PACKET_QUEUE);
        let (dialler, _a_pump) = stack_with("10.9.0.1/24", MAX_MAX_SOCKETS, a_inbound, a_to_b);
        let (answerer, _b_pump) = stack_with("10.9.0.2/24", MAX_MAX_SOCKETS, b_inbound, b_to_a);
        let mut listener = answerer.listen(80, count.max(1)).unwrap();
        let accepted = tokio::spawn(async move {
            let mut streams = Vec::with_capacity(count);
            while streams.len() < count {
                streams.push(listener.accept().await.unwrap());
            }
            (listener, streams)
        });
        let remote: SocketAddr = "10.9.0.2:80".parse().unwrap();
        let mut dials = tokio::task::JoinSet::new();
        for _ in 0..count {
            let dialler = dialler.clone();
            dials.spawn(async move { dialler.connect(remote, Duration::from_secs(600)).await });
        }
        let mut streams = Vec::with_capacity(count);
        while let Some(dialled) = dials.join_next().await {
            streams.push(dialled.unwrap().unwrap());
        }
        let _answered = accepted.await.unwrap();
        dialler.shared.peek_stack(|inner| {
            inner.poll();
            let started = std::time::Instant::now();
            for _ in 0..PASSES {
                inner.poll();
            }
            started.elapsed() / PASSES
        })
    }

    const PACKET_QUEUE: usize = 8192;

    // Measures, asserts nothing: run it by name with `--ignored`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "a measurement, not a check"]
    async fn poll_cost_per_pass_with_idle_sockets() {
        for count in [0, 256, 1024] {
            let cost = poll_cost(count).await;
            println!("{count} idle sockets: {} ns per poll", cost.as_nanos());
        }
    }
}

#[cfg(test)]
mod link_tests {
    //! Two stacks joined back to back by the adapter channels, with no
    //! device between them: what one stack emits, the other receives.

    use super::*;
    use crate::wireguard::adapter::ip_channels;
    use gotatun::packet::PacketBufPool;
    use gotatun::tun::{IpRecv, IpSend};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const PORT: u16 = 8080;

    struct Pair {
        near: WgStack,
        far: WgStack,
        /// Every SYN that crossed the wire, in order.
        syns: Arc<std::sync::Mutex<Vec<Syn>>>,
        /// While set, the wire drops what it carries, near to far (`[0]`)
        /// or far to near (`[1]`), and keeps both stacks running.
        cuts: [Arc<std::sync::atomic::AtomicBool>; 2],
        /// One permit for every FIN a cut wire dropped.
        lost_fins: Arc<tokio::sync::Semaphore>,
        tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    /// What a SYN, or a SYN-ACK, told the far side about its sender's
    /// receive window.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Syn {
        source_port: u16,
        acknowledges: bool,
        window: u16,
        window_scale: Option<u8>,
    }

    fn syn_in(packet: &[u8]) -> Option<Syn> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{Ipv4Packet, TcpControl, TcpPacket, TcpRepr};
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        let repr = TcpRepr::parse(
            &tcp,
            &ip.src_addr().into(),
            &ip.dst_addr().into(),
            &ChecksumCapabilities::ignored(),
        )
        .ok()?;
        (repr.control == TcpControl::Syn).then_some(Syn {
            source_port: repr.src_port,
            acknowledges: repr.ack_number.is_some(),
            window: repr.window_len,
            window_scale: repr.window_scale,
        })
    }

    impl Drop for Pair {
        fn drop(&mut self) {
            for task in &self.tasks {
                task.abort();
            }
        }
    }

    fn config(address: &str) -> StackConfig {
        StackConfig {
            addresses: vec![address.parse().unwrap()],
            dns_servers: Vec::new(),
            mtu: 1420,
            proxy_config_id: "link-test".into(),
            download_tuning: true,
            max_sockets: DEFAULT_MAX_SOCKETS,
            tcp_memory: None,
        }
    }

    fn pair() -> Pair {
        pair_with_far_cap(DEFAULT_MAX_SOCKETS)
    }

    /// Two stacks back to back, the far one capped at `far_cap` sockets.
    fn pair_with_far_cap(far_cap: usize) -> Pair {
        pair_of(
            config("10.9.0.1/24"),
            StackConfig {
                max_sockets: far_cap,
                ..config("10.9.0.2/24")
            },
        )
    }

    /// Two stacks back to back, built from `near` and `far`.
    fn pair_of(near: StackConfig, far: StackConfig) -> Pair {
        let runtime = tokio::runtime::Handle::current();
        let (near_in, near_out, near_inbound, near_outbound) = ip_channels(1420);
        let (far_in, far_out, far_inbound, far_outbound) = ip_channels(1420);
        let (near, near_pump) = WgStack::start(
            near,
            near_inbound,
            near_outbound,
            Arc::new(Notify::new()),
            &runtime,
        );
        let (far, far_pump) = WgStack::start(
            far,
            far_inbound,
            far_outbound,
            Arc::new(Notify::new()),
            &runtime,
        );
        let syns = Arc::new(std::sync::Mutex::new(Vec::new()));
        let cuts: [Arc<std::sync::atomic::AtomicBool>; 2] = Default::default();
        let lost_fins = Arc::new(tokio::sync::Semaphore::new(0));
        let wire = |mut from: crate::wireguard::adapter::StackToDevice,
                    mut to: crate::wireguard::adapter::DeviceToStack,
                    cut: &Arc<std::sync::atomic::AtomicBool>| {
            let syns = Arc::clone(&syns);
            let cut = Arc::clone(cut);
            let lost_fins = Arc::clone(&lost_fins);
            tokio::spawn(async move {
                let mut pool = PacketBufPool::new(1);
                while let Ok(packets) = from.recv(&mut pool).await {
                    let packets: Vec<_> = packets.collect();
                    for packet in packets {
                        let bytes: gotatun::packet::Packet = packet.into();
                        if cut.load(Ordering::SeqCst) {
                            if tcp_control(&bytes[..]) == Some(smoltcp::wire::TcpControl::Fin) {
                                lost_fins.add_permits(1);
                            }
                            continue;
                        }
                        if let Some(syn) = syn_in(&bytes[..]) {
                            syns.lock().unwrap().push(syn);
                        }
                        let packet = bytes.try_into_ip().expect("an IP packet");
                        if to.send(packet).await.is_err() {
                            return;
                        }
                    }
                }
            })
        };
        Pair {
            tasks: vec![
                near_pump,
                far_pump,
                wire(near_out, far_in, &cuts[0]),
                wire(far_out, near_in, &cuts[1]),
            ],
            near,
            far,
            syns,
            cuts,
            lost_fins,
        }
    }

    fn pattern(length: usize) -> Vec<u8> {
        (0..length).map(|index| (index % 251) as u8).collect()
    }

    /// A reader that stops reading holds the sender at its window; nothing
    /// that arrived is lost, and once it reads again every byte comes, in
    /// order. A full buffer's worth is in flight at once, so the window
    /// offered the whole buffer.
    #[tokio::test]
    async fn a_stalled_reader_loses_nothing_and_its_full_window_is_used() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let body = pattern(5 * 1024 * 1024 + 17);
        let sent = body.clone();
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut stream = pair
            .near
            .connect(
                SocketAddr::from(([10, 9, 0, 2], PORT)),
                // Far above any run; the test runner bounds the test.
                Duration::from_secs(3600),
            )
            .await
            .unwrap();

        // Read nothing until the receive buffer is full to within one
        // segment: the sender has filled the whole window and is waiting on
        // it.
        loop {
            let (queued, capacity) = stream.receive_buffer();
            assert_eq!(capacity, 1024 * 1024);
            if capacity - queued < 1420 {
                break;
            }
            tokio::task::yield_now().await;
        }

        let mut received = Vec::with_capacity(body.len());
        stream.read_to_end(&mut received).await.unwrap();
        assert!(received == body, "every byte, in order");
        server.await.unwrap();
        for stack in [&pair.near, &pair.far] {
            let (_, overrun) = stack.shared.peek_stack(|stack| stack.phy.drop_counts());
            assert_eq!(overrun, 0, "no packet the stack was handed was discarded");
        }
    }

    /// Reads from a buffer that is mostly free do not wake the stack, and
    /// the transfer still completes with every byte.
    #[tokio::test]
    async fn a_reader_keeping_up_moves_every_byte() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let body = pattern(3 * 1024 * 1024 + 5);
        let sent = body.clone();
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            stream.write_all(&sent).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        let mut stream = pair
            .near
            .connect(
                SocketAddr::from(([10, 9, 0, 2], PORT)),
                // Far above any run; the test runner bounds the test.
                Duration::from_secs(3600),
            )
            .await
            .unwrap();
        let mut received = Vec::with_capacity(body.len());
        let mut chunk = vec![0u8; 1500];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            if read == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..read]);
        }
        assert!(received == body, "every byte, in order");
        server.await.unwrap();
    }

    /// Accept one connection on the far stack, send `payload` on it, wait
    /// until the near side acknowledged every byte, then end it with a FIN
    /// (`reset == false`) or an RST (`reset == true`). Returns the near
    /// stream, holding the payload, once its socket has seen the end.
    async fn ended_after(pair: &Pair, payload: &[u8], reset: bool) -> WgTcpStream {
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let sent = payload.to_vec();
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            stream.write_all(&sent).await.unwrap();
            while stream.socket_state().1 != 0 {
                tokio::task::yield_now().await;
            }
            if reset {
                stream.aborter().abort();
            } else {
                stream.shutdown().await.unwrap();
            }
            stream
        });
        let stream = pair
            .near
            .connect(
                SocketAddr::from(([10, 9, 0, 2], PORT)),
                // Far above any run; the test runner bounds the test.
                Duration::from_secs(3600),
            )
            .await
            .unwrap();
        // Keep the far stream alive until the near side saw the end, so its
        // drop cannot add a FIN or an RST of its own.
        let far = server.await.unwrap();
        let ended = if reset {
            tcp::State::Closed
        } else {
            tcp::State::CloseWait
        };
        while stream.socket_state().0 != ended {
            tokio::task::yield_now().await;
        }
        drop(far);
        stream
    }

    /// A FIN after the payload: the reader gets every byte, then a clean end
    /// of stream.
    #[tokio::test]
    async fn a_fin_after_the_payload_is_the_end_of_the_stream() {
        let pair = pair();
        let payload = pattern(3000);
        let mut stream = ended_after(&pair, &payload, false).await;
        let mut received = Vec::new();
        stream.read_to_end(&mut received).await.unwrap();
        assert!(received == payload, "every byte, in order");
        let mut more = [0u8; 16];
        assert_eq!(stream.read(&mut more).await.unwrap(), 0, "still the end");
    }

    /// An RST after the payload: smoltcp keeps the bytes that arrived before
    /// it, so the reader gets those, and then an error. Never an end of
    /// stream, which would pass a cut-off response as a whole one.
    #[tokio::test]
    async fn a_reset_after_the_payload_is_an_error_not_the_end_of_the_stream() {
        let pair = pair();
        let payload = pattern(3000);
        let mut stream = ended_after(&pair, &payload, true).await;
        let mut received = vec![0u8; payload.len()];
        stream.read_exact(&mut received).await.unwrap();
        assert!(received == payload, "the bytes that came before the reset");
        let mut more = [0u8; 16];
        let error = stream
            .read(&mut more)
            .await
            .expect_err("a reset is not the end of the stream");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
        let again = stream.read(&mut more).await.expect_err("still reset");
        assert_eq!(again.kind(), std::io::ErrorKind::ConnectionReset);
    }

    fn open_slots(stack: &WgStack) -> usize {
        stack.shared.open_sockets.open.load(Ordering::SeqCst)
    }

    fn socket_count(stack: &WgStack) -> usize {
        stack
            .shared
            .peek_stack(|inner| inner.sockets.iter().count())
    }

    fn listening_count(stack: &WgStack) -> usize {
        stack.shared.peek_stack(|inner| {
            inner
                .sockets
                .iter()
                .filter(|(_, socket)| match socket {
                    smoltcp::socket::Socket::Tcp(socket) => socket.is_listening(),
                    _ => false,
                })
                .count()
        })
    }

    async fn dial(pair: &Pair) -> WgTcpStream {
        pair.near
            .connect(
                SocketAddr::from(([10, 9, 0, 2], PORT)),
                // Far above any run; the test runner bounds the test.
                Duration::from_secs(3600),
            )
            .await
            .unwrap()
    }

    /// An accepted connection takes over the slot its listening socket held,
    /// and the listener puts a fresh listening socket, with a slot of its
    /// own, in its place: one slot per socket, none counted twice.
    #[tokio::test]
    async fn an_accepted_stream_holds_one_slot_and_its_listener_is_refilled() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 16).unwrap();
        assert_eq!((open_slots(&pair.far), socket_count(&pair.far)), (16, 16));

        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let accepted = accepted.unwrap();
        assert_eq!(open_slots(&pair.far), 17);
        assert_eq!(socket_count(&pair.far), 17);
        assert_eq!(listening_count(&pair.far), 16);

        drop(listener);
        assert_eq!((open_slots(&pair.far), socket_count(&pair.far)), (1, 1));
        drop((accepted, dialled));
    }

    /// On a full tunnel the listener hands out what it accepted and runs
    /// short rather than go past the cap; once a slot frees, a waiting accept
    /// takes it, listens again and accepts the next connection.
    #[tokio::test]
    async fn a_listener_on_a_full_tunnel_runs_short_and_refills_when_a_slot_frees() {
        let pair = pair_with_far_cap(MIN_MAX_SOCKETS);
        let mut listener = pair.far.listen(PORT, MIN_MAX_SOCKETS).unwrap();
        assert_eq!(open_slots(&pair.far), MIN_MAX_SOCKETS);

        let mut far_streams = Vec::new();
        let mut near_streams = Vec::new();
        for _ in 0..MIN_MAX_SOCKETS {
            let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
            far_streams.push(accepted.unwrap());
            near_streams.push(dialled);
        }
        assert_eq!(open_slots(&pair.far), MIN_MAX_SOCKETS);
        assert_eq!(socket_count(&pair.far), MIN_MAX_SOCKETS);
        assert_eq!(listening_count(&pair.far), 0);
        assert!(
            pair.far.listening_on(PORT),
            "a listener holds its port while no socket listens on it"
        );

        let waiting = tokio::spawn(async move {
            let accepted = listener.accept().await;
            (listener, accepted)
        });

        // Free one slot: the near side closes first, so the far socket
        // finishes in LAST-ACK and closes for good.
        let far = far_streams.pop().unwrap();
        drop(near_streams.pop());
        while far.socket_state().0 != tcp::State::CloseWait {
            tokio::task::yield_now().await;
        }
        drop(far);

        while listening_count(&pair.far) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(open_slots(&pair.far), MIN_MAX_SOCKETS);
        let dialled = dial(&pair).await;
        let (_listener, accepted) = waiting.await.unwrap();
        let accepted = accepted.unwrap();
        assert_eq!(open_slots(&pair.far), MIN_MAX_SOCKETS);
        drop((accepted, dialled));
    }

    /// A read into a buffer with no room left completes at once, reading
    /// nothing, as `AsyncRead` requires; it does not wait for bytes it could
    /// not take.
    #[tokio::test]
    async fn a_read_into_a_full_buffer_completes_at_once() {
        use tokio::io::{AsyncRead, ReadBuf};
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();

        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let mut full: [u8; 0] = [];
        let mut buffer = ReadBuf::new(&mut full);
        let read = std::pin::Pin::new(&mut dialled).poll_read(&mut context, &mut buffer);
        assert!(
            matches!(read, Poll::Ready(Ok(()))),
            "a full buffer is ready at once: {read:?}"
        );
        assert_eq!(buffer.filled().len(), 0);
    }

    const KIB: usize = 1024;
    const FAR: SocketAddr = SocketAddr::new(
        std::net::IpAddr::V4(std::net::Ipv4Addr::new(10, 9, 0, 2)),
        PORT,
    );
    // Far above any run; the test runner bounds the test.
    const FOREVER: Duration = Duration::from_secs(3600);

    fn syn_from(pair: &Pair, port: u16, acknowledges: bool) -> Syn {
        let syns = pair.syns.lock().unwrap();
        *syns
            .iter()
            .find(|syn| syn.source_port == port && syn.acknowledges == acknowledges)
            .expect("the SYN crossed the wire")
    }

    /// A dial and a listener that ask for nothing hold the stack's default
    /// sizes, and their handshake offers what a tuned socket always offered:
    /// a full 16-bit window, with a shift of 5.
    #[tokio::test]
    async fn a_default_dial_keeps_the_stacks_sizes_and_window_scale() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let accepted = accepted.unwrap();
        assert_eq!(dialled.buffer_capacities(), (1024 * KIB, 1024 * KIB));
        assert_eq!(accepted.buffer_capacities(), (1024 * KIB, 1024 * KIB));

        let dial_syn = syn_from(&pair, accepted.peer_addr().port(), false);
        assert_eq!(
            (dial_syn.window, dial_syn.window_scale),
            (u16::MAX, Some(5))
        );
        let answer = syn_from(&pair, PORT, true);
        assert_eq!((answer.window, answer.window_scale), (u16::MAX, Some(5)));
    }

    /// A sized dial and a sized listener hold exactly the sizes they asked
    /// for, the listener's idle sockets included, and each handshake offers
    /// the window scale of its own receive buffer: what a stack built with
    /// that buffer as its default offers.
    #[tokio::test]
    async fn a_sized_dial_and_listener_hold_their_sizes_and_scale_to_them() {
        let pair = pair();
        let listened = TcpBuffers::new(128 * KIB, 512 * KIB);
        let mut listener = pair.far.listen_with(PORT, 2, listened).unwrap();
        pair.far.shared.peek_stack(|inner| {
            for (_, socket) in inner.sockets.iter() {
                if let smoltcp::socket::Socket::Tcp(socket) = socket {
                    assert!(socket.is_listening());
                    assert_eq!(
                        (socket.recv_capacity(), socket.send_capacity()),
                        (128 * KIB, 512 * KIB)
                    );
                }
            }
        });
        let dialled_with = TcpBuffers::new(256 * KIB, 64 * KIB);
        let (accepted, dialled) = tokio::join!(
            listener.accept(),
            pair.near.connect_with(FAR, FOREVER, dialled_with)
        );
        let (accepted, dialled) = (accepted.unwrap(), dialled.unwrap());
        assert_eq!(dialled.buffer_capacities(), (256 * KIB, 64 * KIB));
        assert_eq!(accepted.buffer_capacities(), (128 * KIB, 512 * KIB));

        // smoltcp shifts by the bits a capacity takes past 16: 1 MiB takes
        // 21 bits, so 5; 256 KiB takes 19, so 3; 128 KiB takes 18, so 2.
        let dial_syn = syn_from(&pair, accepted.peer_addr().port(), false);
        assert_eq!(
            (dial_syn.window, dial_syn.window_scale),
            (u16::MAX, Some(3))
        );
        let answer = syn_from(&pair, PORT, true);
        assert_eq!((answer.window, answer.window_scale), (u16::MAX, Some(2)));
    }

    /// Sizes outside the bounds are held to them; sizes inside are kept.
    #[test]
    fn asked_sizes_are_held_to_their_bounds() {
        let low = TcpBuffers::new(0, 1);
        assert_eq!(
            (low.receive(), low.send()),
            (MIN_TCP_BUFFER_BYTES, MIN_TCP_BUFFER_BYTES)
        );
        let high = TcpBuffers::new(usize::MAX, MAX_TCP_BUFFER_BYTES + 1);
        assert_eq!(
            (high.receive(), high.send()),
            (MAX_TCP_BUFFER_BYTES, MAX_TCP_BUFFER_BYTES)
        );
        let edges = TcpBuffers::new(MIN_TCP_BUFFER_BYTES, MAX_TCP_BUFFER_BYTES);
        assert_eq!(
            (edges.receive(), edges.send()),
            (MIN_TCP_BUFFER_BYTES, MAX_TCP_BUFFER_BYTES)
        );
        let inside = TcpBuffers::new(200 * KIB + 3, 64 * KIB);
        assert_eq!((inside.receive(), inside.send()), (200 * KIB + 3, 64 * KIB));
        let large = TcpBuffers::new(4 * 1024 * KIB, 64 * 1024 * KIB + 1);
        assert_eq!(
            (large.receive(), large.send()),
            (4 * 1024 * KIB, 64 * 1024 * KIB + 1)
        );
    }

    /// The ceiling is the largest window TCP can advertise, 65,535 << 14,
    /// and it sits just under the 1 GiB smoltcp refuses. The defaults are
    /// their own numbers, not the ceiling.
    #[test]
    fn the_ceiling_is_the_largest_advertisable_window_and_defaults_stay_put() {
        assert_eq!(MAX_TCP_BUFFER_BYTES, 1_073_725_440);
        const { assert!(MAX_TCP_BUFFER_BYTES < 1 << 30) };
        assert_eq!(
            TcpBuffers::default_for(true),
            TcpBuffers::new(1024 * KIB, 1024 * KIB)
        );
        assert_eq!(
            TcpBuffers::default_for(false),
            TcpBuffers::new(64 * KIB, 64 * KIB)
        );
        assert_eq!(MIN_TCP_BUFFER_BYTES, 16 * KIB);
    }

    /// Sizes past the tuned default's 1 MiB are kept on a dial and on a
    /// listener, and each handshake offers the window scale of its own
    /// receive buffer: 4 MiB takes 23 bits, so 7; 16 MiB takes 25, so 9.
    #[tokio::test]
    async fn sizes_past_one_mib_are_kept_on_dial_and_listen() {
        let pair = pair();
        let listened = TcpBuffers::new(16 * 1024 * KIB, 2 * 1024 * KIB);
        let mut listener = pair.far.listen_with(PORT, 1, listened).unwrap();
        let dialled_with = TcpBuffers::new(4 * 1024 * KIB, 64 * KIB);
        let (accepted, dialled) = tokio::join!(
            listener.accept(),
            pair.near.connect_with(FAR, FOREVER, dialled_with)
        );
        let (accepted, dialled) = (accepted.unwrap(), dialled.unwrap());
        assert_eq!(dialled.buffer_capacities(), (4 * 1024 * KIB, 64 * KIB));
        assert_eq!(
            accepted.buffer_capacities(),
            (16 * 1024 * KIB, 2 * 1024 * KIB)
        );

        let dial_syn = syn_from(&pair, accepted.peer_addr().port(), false);
        assert_eq!(
            (dial_syn.window, dial_syn.window_scale),
            (u16::MAX, Some(7))
        );
        let answer = syn_from(&pair, PORT, true);
        assert_eq!((answer.window, answer.window_scale), (u16::MAX, Some(9)));
    }

    /// A dial at the ceiling offers the largest legal window scale, 14, and
    /// a full 16-bit window: the socket is made (smoltcp does not refuse it)
    /// and the handshake stays inside RFC 7323. The buffer's pages are never
    /// written here, so the operating system commits them lazily.
    #[tokio::test]
    async fn a_dial_at_the_ceiling_offers_the_largest_legal_window_scale() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(
            listener.accept(),
            pair.near.connect_with(
                FAR,
                FOREVER,
                TcpBuffers::new(MAX_TCP_BUFFER_BYTES, MIN_TCP_BUFFER_BYTES)
            )
        );
        let (accepted, dialled) = (accepted.unwrap(), dialled.unwrap());
        assert_eq!(
            dialled.buffer_capacities(),
            (MAX_TCP_BUFFER_BYTES, MIN_TCP_BUFFER_BYTES)
        );
        let dial_syn = syn_from(&pair, accepted.peer_addr().port(), false);
        assert_eq!(
            (dial_syn.window, dial_syn.window_scale),
            (u16::MAX, Some(14))
        );
    }

    /// Sized sockets carry a body each way at once, every byte in order, and
    /// a receiver that stops reading is sent its whole receive buffer before
    /// the sender waits: the window it offered is all of the buffer.
    #[tokio::test]
    async fn sized_sockets_move_every_byte_both_ways_and_use_their_whole_window() {
        let pair = pair();
        let mut listener = pair
            .far
            .listen_with(PORT, 1, TcpBuffers::new(192 * KIB, 96 * KIB))
            .unwrap();
        let down = pattern(3 * 1024 * KIB + 11);
        let up: Vec<u8> = pattern(2 * 1024 * KIB + 7).into_iter().rev().collect();
        let (sent_down, expected_up) = (down.clone(), up.clone());
        let server = tokio::spawn(async move {
            let stream = listener.accept().await.unwrap();
            let (mut reader, mut writer) = tokio::io::split(stream);
            let send = async {
                writer.write_all(&sent_down).await.unwrap();
                writer.shutdown().await.unwrap();
            };
            let mut received = Vec::new();
            let receive = reader.read_to_end(&mut received);
            let ((), read) = tokio::join!(send, receive);
            read.unwrap();
            assert!(received == expected_up, "every byte up, in order");
        });
        let stream = pair
            .near
            .connect_with(FAR, FOREVER, TcpBuffers::new(160 * KIB, 48 * KIB))
            .await
            .unwrap();
        loop {
            let (queued, capacity) = stream.receive_buffer();
            assert_eq!(capacity, 160 * KIB);
            if capacity - queued < 1420 {
                break;
            }
            tokio::task::yield_now().await;
        }
        let (mut reader, mut writer) = tokio::io::split(stream);
        let send = async {
            writer.write_all(&up).await.unwrap();
            writer.shutdown().await.unwrap();
        };
        let mut received = Vec::new();
        let receive = reader.read_to_end(&mut received);
        let ((), read) = tokio::join!(send, receive);
        read.unwrap();
        assert!(received == down, "every byte down, in order");
        server.await.unwrap();
    }

    /// A socket that closed first and reached TIME-WAIT has delivered every
    /// byte both ways. Once its stream is dropped, its buffers and its slot
    /// are given back at the next reclaim, not after TIME-WAIT's wait.
    #[tokio::test]
    async fn a_finished_socket_gives_its_buffers_back_without_waiting_out_time_wait() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        drop(listener);
        let sockets_before = socket_count(&pair.near);

        dialled.write_all(b"the last request").await.unwrap();
        dialled.shutdown().await.unwrap();
        let mut request = Vec::new();
        accepted.read_to_end(&mut request).await.unwrap();
        assert_eq!(request, b"the last request");
        accepted.shutdown().await.unwrap();
        while dialled.socket_state().0 != tcp::State::TimeWait {
            tokio::task::yield_now().await;
        }

        drop(dialled);
        pair.near.shared.with_stack(|inner| {
            inner.reclaim(inner.now());
            assert!(inner.closing.is_empty(), "nothing left to linger");
        });
        assert_eq!(socket_count(&pair.near), sockets_before - 1);
        assert_eq!(open_slots(&pair.near), 0);
        drop(accepted);
    }

    fn held(token: &Arc<()>) -> bool {
        Arc::strong_count(token) > 1
    }

    /// A dialled stream's token outlives the stream while its socket is
    /// still in the set, and is dropped by the reclaim that frees the socket
    /// once the close finished, long before the linger.
    #[tokio::test]
    async fn a_finished_close_drops_the_token_before_the_linger() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        drop(listener);
        let token = Arc::new(());
        dialled.hold_until_freed(Arc::clone(&token));
        let sockets_before = socket_count(&pair.near);

        dialled.shutdown().await.unwrap();
        accepted.read_to_end(&mut Vec::new()).await.unwrap();
        accepted.shutdown().await.unwrap();
        while dialled.socket_state().0 != tcp::State::TimeWait {
            tokio::task::yield_now().await;
        }

        // The current-thread runtime runs no pump between these lines.
        drop(dialled);
        pair.near.shared.peek_stack(|inner| {
            assert_eq!(inner.closing.len(), 1, "retired, not yet reclaimed");
            assert_eq!(inner.sockets.iter().count(), sockets_before);
            assert!(held(&token), "the socket is still in the set");
            let linger_ends = inner.closing[0].deadline;
            let now = inner.now();
            assert!(now < linger_ends);
            inner.reclaim(now);
            assert_eq!(inner.sockets.iter().count(), sockets_before - 1);
        });
        assert!(!held(&token), "dropped with the socket, before the linger");
        drop(accepted);
    }

    /// An accepted stream's token is held through its close and dropped by
    /// the pump in the same pass that frees the socket, never before.
    #[tokio::test]
    async fn an_accepted_streams_token_drops_when_its_socket_is_freed() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let accepted = accepted.unwrap();
        // The listener's pool socket is discarded with it, and its refill
        // with it; neither is the accepted socket.
        drop(listener);
        let token = Arc::new(());
        accepted.hold_until_freed(Arc::clone(&token));
        let sockets_before = socket_count(&pair.far);
        assert_eq!(sockets_before, 1, "only the accepted socket");

        drop(accepted);
        assert!(held(&token), "retired, not freed");
        dialled.read_to_end(&mut Vec::new()).await.unwrap();
        dialled.shutdown().await.unwrap();
        loop {
            // Read together under the lock, so the pump cannot run between.
            let (sockets, still_held) = pair
                .far
                .shared
                .peek_stack(|inner| (inner.sockets.iter().count(), held(&token)));
            assert_eq!(
                still_held,
                sockets == sockets_before,
                "the token is held exactly while its socket is in the set"
            );
            if !still_held {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(open_slots(&pair.far), 0);
    }

    /// A stream dropped after its stack stopped is freed at once, token and
    /// all: nothing will ever poll that stack again.
    #[tokio::test]
    async fn a_stream_dropped_after_its_stack_stopped_drops_its_token_at_once() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();
        let token = Arc::new(());
        dialled.hold_until_freed(Arc::clone(&token));
        let sockets_before = socket_count(&pair.near);

        pair.near.shared.stop();
        assert!(held(&token), "the stream still holds its socket");
        assert_eq!(socket_count(&pair.near), sockets_before);
        drop(dialled);
        assert!(!held(&token));
        assert_eq!(socket_count(&pair.near), sockets_before - 1);
        assert_eq!(open_slots(&pair.near), 0);
    }

    /// Counts the drops of the tokens it hands out, so a test sees a token
    /// dropped exactly once.
    #[derive(Clone, Default)]
    struct Drops(Arc<AtomicUsize>);

    struct Counted(Arc<AtomicUsize>);

    impl Drop for Counted {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    impl Drops {
        fn token(&self) -> Counted {
            Counted(Arc::clone(&self.0))
        }

        fn count(&self) -> usize {
            self.0.load(Ordering::SeqCst)
        }
    }

    /// Stop the far stack's pump and wait until it has stopped: from then on
    /// the far side answers nothing.
    async fn silence_far(pair: &Pair) {
        pair.tasks[1].abort();
        pair.far.shared.wait_stopped().await;
    }

    /// Nothing an aborted socket held is left in the stack's books.
    fn no_trace_left(stack: &WgStack) {
        stack.shared.peek_stack(|inner| {
            assert!(inner.closing.is_empty(), "nothing lingering");
            assert!(inner.freed_tokens.is_empty(), "no token kept");
            assert!(inner.abort_ids.is_empty(), "no identity kept");
        });
    }

    /// Two stacks back to back whose clocks both run on the paused tokio
    /// clock, so nothing a test asserts depends on real time.
    fn paused_pair() -> Pair {
        let pair = pair();
        for stack in [&pair.near, &pair.far] {
            stack.shared.with_stack(|inner| {
                inner.tokio_started = Some(tokio::time::Instant::now() - inner.started.elapsed());
            });
        }
        pair
    }

    fn half_open_count(stack: &WgStack) -> usize {
        stack.shared.peek_stack(|inner| {
            inner
                .sockets
                .iter()
                .filter(|(_, socket)| match socket {
                    smoltcp::socket::Socket::Tcp(socket) => {
                        socket.state() == smoltcp::socket::tcp::State::SynReceived
                    }
                    _ => false,
                })
                .count()
        })
    }

    /// A peer that asks to connect and then vanishes does not keep the
    /// listener's socket: once the handshake has gone unanswered for
    /// [`HANDSHAKE_TIMEOUT`] the socket listens again. With a backlog of one,
    /// a socket kept half-open would leave the listener deaf for good.
    #[tokio::test(start_paused = true)]
    async fn a_handshake_never_finished_gives_the_listeners_socket_back() {
        use crate::wireguard::tcp::HANDSHAKE_TIMEOUT;
        let pair = paused_pair();
        let listener = pair.far.listen(PORT, 1).unwrap();
        assert_eq!(socket_count(&pair.far), 1);
        assert_eq!(open_slots(&pair.far), 1);
        // Nothing the far side says reaches the dialler, so its handshake
        // never finishes. Both stacks keep running.
        pair.cuts[1].store(true, Ordering::SeqCst);
        let near = pair.near.clone();
        let dialling = tokio::spawn(async move { near.connect(FAR, FOREVER).await.map(|_| ()) });
        while half_open_count(&pair.far) == 0 {
            tokio::task::yield_now().await;
        }
        // The dialler vanishes: nothing more of it, its reset included,
        // reaches the far side.
        pair.cuts[0].store(true, Ordering::SeqCst);
        dialling.abort();
        assert_eq!(listening_count(&pair.far), 0, "the one socket is taken");

        let accepting = tokio::spawn(async move {
            let mut listener = listener;
            listener.accept().await.unwrap()
        });
        // One poll of the far stack just short of the limit, so the check
        // below sees what smoltcp decided at that moment.
        tokio::time::advance(HANDSHAKE_TIMEOUT - Duration::from_millis(1)).await;
        pair.far.shared.with_stack(|inner| {
            inner.poll();
        });
        assert_eq!(half_open_count(&pair.far), 1, "kept until the time is up");
        assert_eq!(listening_count(&pair.far), 0);

        // At the limit the far pump's own timer closes it, and the waiting
        // accept puts it back to listening.
        tokio::time::advance(Duration::from_millis(1)).await;
        while listening_count(&pair.far) == 0 {
            tokio::task::yield_now().await;
        }
        assert_eq!(half_open_count(&pair.far), 0);
        assert_eq!(socket_count(&pair.far), 1, "the same socket, no new one");
        assert_eq!(open_slots(&pair.far), 1, "no new slot");
        assert!(!accepting.is_finished(), "nothing was accepted");

        // The listener hears again: a later dial is accepted.
        pair.cuts[0].store(false, Ordering::SeqCst);
        pair.cuts[1].store(false, Ordering::SeqCst);
        let (accepted, mut dialled) = tokio::join!(accepting, dial(&pair));
        let mut accepted = accepted.unwrap();
        dialled.write_all(b"heard").await.unwrap();
        let mut heard = [0u8; 5];
        accepted.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"heard");
    }

    /// The handshake's time limit ends with the handshake: an accepted
    /// connection that then says nothing for far longer stays open.
    #[tokio::test(start_paused = true)]
    async fn an_accepted_connection_outlives_the_handshake_time() {
        use crate::wireguard::tcp::HANDSHAKE_TIMEOUT;
        let pair = paused_pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();

        // Twenty times the limit in half-limit steps, with nothing said
        // either way; each step polls the far stack at that moment, so a
        // limit still set on the socket would close it at the second step.
        for _ in 0..20 {
            tokio::time::advance(HANDSHAKE_TIMEOUT / 2).await;
            pair.far.shared.with_stack(|inner| {
                inner.poll();
            });
            assert_eq!(accepted.socket_state().0, tcp::State::Established);
        }
        dialled.write_all(b"still here").await.unwrap();
        let mut heard = [0u8; 10];
        accepted.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"still here");
    }

    /// Move the paused clock on by `total` in steps of `step`, letting both
    /// stacks' pumps run after each, until `done` says so.
    async fn advance_until(total: Duration, step: Duration, mut done: impl FnMut() -> bool) {
        let mut moved = Duration::ZERO;
        while moved < total && !done() {
            tokio::time::advance(step).await;
            tokio::task::yield_now().await;
            moved += step;
        }
    }

    /// A watched connection that carries nothing for far longer than its
    /// bound stays open, because the far end answers its probes.
    #[tokio::test(start_paused = true)]
    async fn a_watched_silent_connection_whose_far_end_answers_stays_open() {
        use crate::wireguard::tcp::KEEPALIVE_TIMEOUT;
        let pair = paused_pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        dialled.set_keepalive(true);

        advance_until(KEEPALIVE_TIMEOUT * 15, Duration::from_millis(500), || {
            dialled.socket_state().0 != tcp::State::Established
        })
        .await;
        assert_eq!(dialled.socket_state().0, tcp::State::Established);
        dialled.write_all(b"still here").await.unwrap();
        let mut heard = [0u8; 10];
        accepted.read_exact(&mut heard).await.unwrap();
        assert_eq!(&heard, b"still here");
        accepted.write_all(b"and here").await.unwrap();
        let mut back = [0u8; 8];
        dialled.read_exact(&mut back).await.unwrap();
        assert_eq!(&back, b"and here");
    }

    /// A watched connection whose far end stops answering fails its pending
    /// read once the far end has gone unheard for the bound.
    #[tokio::test(start_paused = true)]
    async fn a_watched_connection_whose_far_end_goes_quiet_fails_its_read_in_the_bound() {
        use crate::wireguard::tcp::KEEPALIVE_TIMEOUT;
        let pair = paused_pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();
        dialled.set_keepalive(true);
        // Nothing the far side says reaches the dialler from now on.
        pair.cuts[1].store(true, Ordering::SeqCst);
        let last_heard = tokio::time::Instant::now();

        let reading = tokio::spawn(async move {
            let mut buffer = [0u8; 16];
            let read = dialled.read(&mut buffer).await;
            (
                read.map_err(|error| error.kind()),
                tokio::time::Instant::now(),
            )
        });
        let step = Duration::from_millis(100);
        advance_until(KEEPALIVE_TIMEOUT * 15, step, || reading.is_finished()).await;
        let (read, failed_at) = reading.await.unwrap();
        assert_eq!(read, Err(std::io::ErrorKind::ConnectionReset));
        let after = failed_at - last_heard;
        assert!(
            after >= KEEPALIVE_TIMEOUT && after <= KEEPALIVE_TIMEOUT + step * 2,
            "ended {after:?} after the far end was last heard"
        );
    }

    /// Without the watch, the same silence leaves the connection open and
    /// its read waiting, as before.
    #[tokio::test(start_paused = true)]
    async fn an_unwatched_connection_whose_far_end_goes_quiet_stays_open() {
        use crate::wireguard::tcp::KEEPALIVE_TIMEOUT;
        let pair = paused_pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, mut dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();
        pair.cuts[1].store(true, Ordering::SeqCst);
        let state = |dialled: &WgTcpStream| dialled.socket_state().0;

        let mut buffer = [0u8; 16];
        {
            let reading = dialled.read(&mut buffer);
            tokio::pin!(reading);
            assert!(futures_poll_once(reading.as_mut()).await.is_none());
            advance_until(KEEPALIVE_TIMEOUT * 15, Duration::from_millis(500), || false).await;
            assert!(
                futures_poll_once(reading.as_mut()).await.is_none(),
                "the read still waits"
            );
        }
        assert_eq!(state(&dialled), tcp::State::Established);
    }

    /// Poll `future` once: its output if it is ready, `None` if it waits.
    async fn futures_poll_once<F: std::future::Future + Unpin>(future: F) -> Option<F::Output> {
        let mut future = future;
        std::future::poll_fn(|context| {
            std::task::Poll::Ready(match std::pin::Pin::new(&mut future).poll(context) {
                std::task::Poll::Ready(output) => Some(output),
                std::task::Poll::Pending => None,
            })
        })
        .await
    }

    /// A UDP socket bound on a named port holds that port, and a datagram
    /// another stack sends to that port arrives on it.
    #[tokio::test(start_paused = true)]
    async fn a_datagram_sent_to_a_named_port_arrives_on_the_socket_bound_there() {
        const NAMED: u16 = 6881;
        let pair = paused_pair();
        let bound = pair.far.bind_transport_udp(NAMED).unwrap();
        assert_eq!(bound.local_port(), NAMED);
        let sender = pair.near.bind_udp(0).unwrap();
        let to = SocketAddr::new(FAR.ip(), NAMED);
        sender.send_to(b"unsolicited", to).await.unwrap();
        let mut heard = [0u8; 32];
        let (read, from) = bound.recv_from(&mut heard).await.unwrap();
        assert_eq!(&heard[..read], b"unsolicited");
        assert_eq!(
            from,
            SocketAddr::new("10.9.0.1".parse().unwrap(), sender.local_port())
        );
    }

    /// A DNS query for `name`'s IPv4 addresses.
    fn dns_query(name: &str) -> Vec<u8> {
        let mut query = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        for label in name.split('.') {
            query.push(label.len() as u8);
            query.extend_from_slice(label.as_bytes());
        }
        query.extend_from_slice(&[0, 0, 1, 0, 1]);
        query
    }

    /// A datagram larger than the test peer's resolver reads costs that
    /// datagram only: the resolver answers the query after it.
    #[tokio::test]
    async fn the_test_resolver_goes_on_after_an_oversized_datagram() {
        let pair = pair_of(
            StackConfig {
                mtu: 3000,
                ..config("10.9.0.1/24")
            },
            StackConfig {
                mtu: 3000,
                ..config("10.9.0.2/24")
            },
        );
        let queries = Arc::new(std::sync::Mutex::new(Vec::new()));
        let resolver = pair.far.bind_udp(53).unwrap();
        let client = pair.near.bind_udp(0).unwrap();
        let to = SocketAddr::new(FAR.ip(), 53);
        // Both are queued before the resolver reads either.
        client.send_to(&[0; 2000], to).await.unwrap();
        client
            .send_to(&dns_query("origin.tunnel.test"), to)
            .await
            .unwrap();
        let serving = tokio::spawn(crate::wireguard::test_peer::serve_dns_on(
            resolver,
            HashMap::from([(
                "origin.tunnel.test".to_string(),
                vec!["10.9.0.2".parse().unwrap()],
            )]),
            Arc::clone(&queries),
        ));

        let mut answer = [0; 512];
        let (read, from) = client.recv_from(&mut answer).await.unwrap();
        assert_eq!(from, to);
        assert!(answer[..read].ends_with(&[10, 9, 0, 2]));
        assert_eq!(*queries.lock().unwrap(), ["origin.tunnel.test"]);
        serving.abort();
    }

    /// The two ends of a receive are told apart by type: one datagram that
    /// did not fit, and the tunnel's stop.
    #[tokio::test]
    async fn an_oversized_datagram_is_told_apart_from_a_stopped_tunnel() {
        use crate::wireguard::udp::UdpFault;

        let pair = pair();
        let bound = pair.far.bind_udp(6881).unwrap();
        let sender = pair.near.bind_udp(0).unwrap();
        let to = SocketAddr::new(FAR.ip(), 6881);
        sender.send_to(b"too long", to).await.unwrap();
        sender.send_to(b"fits", to).await.unwrap();

        let mut heard = [0u8; 4];
        assert_eq!(
            bound.recv_datagram(&mut heard).await,
            Err(UdpFault::Truncated)
        );
        let (read, _) = bound.recv_datagram(&mut heard).await.unwrap();
        assert_eq!(&heard[..read], b"fits");

        sender.send_to(b"too long", to).await.unwrap();
        let error = bound.recv_from(&mut heard).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(
            std::io::Error::from(UdpFault::Stopped).kind(),
            std::io::ErrorKind::BrokenPipe
        );

        let nowhere = SocketAddr::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 6881);
        let error = sender.send_to(b"lost", nowhere).await.unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            error.get_ref().unwrap().downcast_ref(),
            Some(&UdpFault::Unaddressable)
        );
    }

    /// Sends `text` through `socket` and waits until the echo behind it has
    /// been heard at `client`, inside the tunnel.
    async fn relayed_echo(
        socket: &tokio::net::UdpSocket,
        echo: &tokio::net::UdpSocket,
        client: &WgUdpSocket,
        text: &[u8],
    ) {
        socket.send(text).await.unwrap();
        let mut heard = [0u8; 16];
        let (read, from) = echo.recv_from(&mut heard).await.unwrap();
        echo.send_to(&heard[..read], from).await.unwrap();
        let (read, _) = client.recv_datagram(&mut heard).await.unwrap();
        assert_eq!(&heard[..read], text);
    }

    /// The inside source the relay tests number `index`.
    fn relay_source(index: usize) -> SocketAddr {
        SocketAddr::new("10.9.0.1".parse().unwrap(), index as u16 + 1)
    }

    /// The test peer's relay carries a bounded number of sources. At the
    /// bound an answered one not used since gives way too, and one whose
    /// answers ended is opened again.
    #[tokio::test]
    async fn the_test_relay_bounds_its_associations() {
        use crate::wireguard::test_peer::{MAX_RELAY_ASSOCIATIONS, RelayAssociations};

        let pair = pair();
        let inside = Arc::new(pair.far.bind_udp(0).unwrap());
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let source = relay_source;
        let client = pair.near.bind_udp(source(0).port()).unwrap();

        let mut relay = RelayAssociations::new();
        let answered = relay.socket_for(source(0), target, &inside).await.unwrap();
        relayed_echo(&answered, &echo, &client, b"asked").await;
        let first = relay.socket_for(source(1), target, &inside).await.unwrap();
        for index in 2..=MAX_RELAY_ASSOCIATIONS {
            let opened = relay.socket_for(source(index), target, &inside).await;
            assert!(opened.is_some());
        }
        let mut carried: std::collections::HashSet<_> =
            (1..=MAX_RELAY_ASSOCIATIONS).map(source).collect();
        assert_eq!(relay.sources(), carried, "the answered one gave way");

        relay.end_answers_of(source(1)).await;
        carried.remove(&source(1));
        assert_eq!(relay.sources(), carried);
        let again = relay.socket_for(source(1), target, &inside).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &again));
        carried.insert(source(1));
        assert_eq!(relay.sources(), carried);
    }

    /// A source past the bound is served, and the one association that ends
    /// for it is the least recently used: a datagram from the source and an
    /// answer from the target both count as use.
    #[tokio::test]
    async fn a_source_past_the_test_relays_bound_replaces_the_least_recently_used() {
        use crate::wireguard::test_peer::{MAX_RELAY_ASSOCIATIONS, RelayAssociations};

        let pair = pair();
        let inside = Arc::new(pair.far.bind_udp(0).unwrap());
        let echo = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = echo.local_addr().unwrap();
        let source = relay_source;

        let mut relay = RelayAssociations::new();
        let mut sockets = Vec::new();
        for index in 0..MAX_RELAY_ASSOCIATIONS {
            sockets.push(
                relay
                    .socket_for(source(index), target, &inside)
                    .await
                    .unwrap(),
            );
        }
        let asked = relay.socket_for(source(0), target, &inside).await.unwrap();
        assert!(Arc::ptr_eq(&asked, &sockets[0]));
        let answered = pair.near.bind_udp(source(1).port()).unwrap();
        relayed_echo(&sockets[1], &echo, &answered, b"answered").await;

        let newest = source(MAX_RELAY_ASSOCIATIONS);
        let client = pair.near.bind_udp(newest.port()).unwrap();
        let socket = relay.socket_for(newest, target, &inside).await.unwrap();
        relayed_echo(&socket, &echo, &client, b"newest").await;
        let mut carried: std::collections::HashSet<_> =
            (0..=MAX_RELAY_ASSOCIATIONS).map(source).collect();
        carried.remove(&source(2));
        assert_eq!(relay.sources(), carried);
    }

    /// A UDP port is held by one socket at a time: a second bind there is
    /// refused, the port is free again once its socket is dropped, and a
    /// port chosen for `0` skips one a named bind holds.
    #[tokio::test]
    async fn a_udp_port_is_held_by_one_socket_at_a_time() {
        let pair = pair();
        let stack = &pair.far;
        let held = stack.shared.peek_stack(|inner| inner.next_port);
        let first = stack.bind_udp(held).unwrap();
        let sockets = socket_count(stack);
        let slots = open_slots(stack);
        assert!(
            stack.bind_transport_udp(held).is_err(),
            "a held port is not shared"
        );
        assert_eq!(
            socket_count(stack),
            sockets,
            "a refused bind keeps no socket"
        );
        assert_eq!(open_slots(stack), slots, "a refused bind keeps no slot");

        let ephemeral = stack.bind_udp(0).unwrap();
        assert_ne!(ephemeral.local_port(), held, "0 skips a held port");
        assert!((EPHEMERAL_FIRST..=EPHEMERAL_LAST).contains(&ephemeral.local_port()));

        drop(first);
        let again = stack.bind_udp(held).unwrap();
        assert_eq!(again.local_port(), held, "a dropped socket frees its port");
    }

    /// With the far side silent, a graceful drop holds its token until the
    /// linger runs out, while an abort drops its token before it returns,
    /// with no clock moved and nothing heard from the far side. Both stacks
    /// run on the paused clock, so a stalled runner cannot move the linger.
    #[tokio::test(start_paused = true)]
    async fn an_abort_frees_an_idle_stream_at_once_where_a_drop_lingers() {
        let pair = paused_pair();
        let mut listener = pair.far.listen(PORT, 2).unwrap();
        let sockets_before = socket_count(&pair.near);
        let (first, dropped) = tokio::join!(listener.accept(), dial(&pair));
        let (second, aborted) = tokio::join!(listener.accept(), dial(&pair));
        let (_first, _second) = (first.unwrap(), second.unwrap());
        let (graceful, reset) = (Drops::default(), Drops::default());
        dropped.hold_until_freed(graceful.token());
        aborted.hold_until_freed(reset.token());
        silence_far(&pair).await;
        assert_eq!(socket_count(&pair.near), sockets_before + 2);
        assert_eq!(open_slots(&pair.near), 2);

        let linger = smoltcp::time::Duration::from_micros(LINGER.as_micros() as u64);
        drop(dropped);
        let linger_ends = pair.near.shared.peek_stack(|inner| {
            assert_eq!(inner.closing.len(), 1);
            let linger_ends = inner.closing[0].deadline;
            assert_eq!(linger_ends - inner.now(), linger, "the clock stands still");
            inner.reclaim(linger_ends - smoltcp::time::Duration::from_micros(1));
            assert_eq!(inner.closing.len(), 1, "held until the linger ends");
            linger_ends
        });
        assert_eq!(graceful.count(), 0, "a dropped stream keeps its bytes");

        aborted.abort();
        assert_eq!(reset.count(), 1, "freed before abort returned");
        pair.near.shared.peek_stack(|inner| {
            assert_eq!(linger_ends - inner.now(), linger, "with no clock moved");
        });
        assert_eq!(
            socket_count(&pair.near),
            sockets_before + 1,
            "only the dropped one"
        );
        assert_eq!(open_slots(&pair.near), 1);
        assert_eq!(graceful.count(), 0, "the lingering one is untouched");
    }

    /// The far side, still listening, sees the abort as a reset: its read
    /// fails, where a FIN would have ended its stream cleanly. Nothing of
    /// the aborted socket is left on the near stack.
    #[tokio::test]
    async fn an_abort_sends_the_far_side_a_reset_not_a_fin() {
        let pair = pair();
        let sockets_before = socket_count(&pair.near);
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        let drops = Drops::default();
        dialled.hold_until_freed(drops.token());

        dialled.abort();
        assert_eq!(drops.count(), 1);
        assert_eq!(socket_count(&pair.near), sockets_before);
        assert_eq!(open_slots(&pair.near), 0);
        no_trace_left(&pair.near);

        let error = accepted
            .read(&mut [0u8; 16])
            .await
            .expect_err("a reset, not the end of the stream");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A dropped stream whose close the far side never answers is reset when
    /// its linger runs out. The far side, waiting to read with nothing of
    /// its own to send, sees the connection end rather than holding it for
    /// good.
    #[tokio::test(start_paused = true)]
    async fn a_linger_that_runs_out_resets_the_far_side() {
        let pair = paused_pair();
        let sockets_before = socket_count(&pair.near);
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        let drops = Drops::default();
        dialled.hold_until_freed(drops.token());

        // Nothing of the close reaches the far side.
        pair.cuts[0].store(true, Ordering::SeqCst);
        drop(dialled);
        // The next FIN is a second away on the paused clock.
        pair.lost_fins.acquire().await.expect("open").forget();
        pair.cuts[0].store(false, Ordering::SeqCst);

        pair.near.shared.with_stack(|inner| {
            assert_eq!(inner.closing.len(), 1, "still lingering");
            let deadline = inner.closing[0].deadline;
            inner.reclaim(deadline);
        });
        assert_eq!(drops.count(), 1);
        assert_eq!(socket_count(&pair.near), sockets_before);
        assert_eq!(open_slots(&pair.near), 0);
        no_trace_left(&pair.near);

        let error = accepted
            .read(&mut [0u8; 16])
            .await
            .expect_err("a reset, not a connection held for good");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A close still waiting on the far side leaves the stack asleep until
    /// its next timer; it does not ask to be polled again at once.
    #[tokio::test(start_paused = true)]
    async fn a_lingering_close_lets_the_stack_sleep() {
        let pair = paused_pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();
        pair.cuts[0].store(true, Ordering::SeqCst);
        drop(dialled);

        let delay = pair.near.shared.with_stack(|inner| {
            // The first poll sends the FIN, if the pump has not yet.
            inner.poll();
            assert_eq!(inner.closing.len(), 1, "still lingering");
            inner.poll()
        });
        assert!(
            delay.is_some_and(|delay| !delay.is_zero()),
            "asked to be polled after {delay:?}"
        );
    }

    /// A closed stream with more queued than the far side has taken, sent
    /// off down a connection with a slow reader at its end: the stream it
    /// was dropped from, the far side's window full, and the clock moved.
    async fn dropped_with_a_backlog(pair: &Pair) -> (WgTcpStream, usize) {
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(pair));
        let mut dialled = dialled;
        // More than the far side's buffer holds: the rest waits in ours.
        let sent = TUNED_TCP_BUFFER_BYTES + TUNED_TCP_BUFFER_BYTES / 2;
        dialled.write_all(&vec![7u8; sent]).await.unwrap();
        drop(dialled);
        (accepted.unwrap(), sent)
    }

    fn linger_ends(stack: &WgStack) -> Option<Instant> {
        stack
            .shared
            .peek_stack(|inner| inner.closing.first().map(|closing| closing.deadline))
    }

    /// Move the clock to just short of the linger's end, have the far side
    /// read `bytes`, and wait until the near side has seen more of its
    /// backlog acknowledged and put its linger off.
    async fn read_late(pair: &Pair, accepted: &mut WgTcpStream, bytes: usize) {
        let before = linger_ends(&pair.near);
        tokio::time::advance(LINGER - Duration::from_secs(1)).await;
        accepted.read_exact(&mut vec![0u8; bytes]).await.unwrap();
        while linger_ends(&pair.near) == before {
            tokio::task::yield_now().await;
        }
    }

    /// A dropped stream whose far side is still taking what was queued is
    /// not cut off when the linger would have run out: the far side reads
    /// every byte and then the end of the stream.
    #[tokio::test(start_paused = true)]
    async fn a_close_still_being_acknowledged_outlives_the_linger() {
        let pair = paused_pair();
        let (mut accepted, sent) = dropped_with_a_backlog(&pair).await;
        let first = TUNED_TCP_BUFFER_BYTES / 2;
        read_late(&pair, &mut accepted, first).await;
        // Past where the linger first stood.
        tokio::time::advance(LINGER - Duration::from_secs(1)).await;

        let mut rest = Vec::new();
        accepted.read_to_end(&mut rest).await.unwrap();
        assert_eq!(first + rest.len(), sent);
        assert!(rest.iter().all(|byte| *byte == 7));
    }

    /// A far side that takes what was queued a little at a time does not
    /// hold the slot for good: at the ceiling the close is given up on and
    /// reset, whatever is still queued.
    #[tokio::test(start_paused = true)]
    async fn a_close_acknowledged_slowly_ends_at_the_ceiling() {
        let pair = paused_pair();
        let (mut accepted, _) = dropped_with_a_backlog(&pair).await;
        let ceiling = pair
            .near
            .shared
            .peek_stack(|inner| inner.closing[0].ceiling);
        // Six reads nine seconds apart: the last puts the linger off to the
        // ceiling and no further.
        for _ in 0..6 {
            read_late(&pair, &mut accepted, 64 * 1024).await;
        }
        assert_eq!(linger_ends(&pair.near), Some(ceiling));
        pair.near.shared.peek_stack(|inner| {
            let unsent = inner.closing[0].unsent;
            assert!(unsent > 0, "still something queued");
        });

        tokio::time::advance(LINGER).await;
        while linger_ends(&pair.near).is_some() {
            tokio::task::yield_now().await;
        }
        let error = accepted
            .read_to_end(&mut Vec::new())
            .await
            .expect_err("a reset, not the end of the stream");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A listener dropped while holding a connection nobody accepted resets
    /// it: the dialler, waiting to read, sees the connection end.
    #[tokio::test]
    async fn a_dropped_listener_resets_a_connection_nobody_accepted() {
        let pair = pair();
        let listener = pair.far.listen(PORT, 1).unwrap();
        let mut dialled = dial(&pair).await;
        let established = |stack: &WgStack| {
            stack.shared.peek_stack(|inner| {
                inner.sockets.iter().any(|(_, socket)| match socket {
                    smoltcp::socket::Socket::Tcp(socket) => {
                        socket.state() == tcp::State::Established
                    }
                    _ => false,
                })
            })
        };
        while !established(&pair.far) {
            tokio::task::yield_now().await;
        }

        drop(listener);
        assert_eq!(socket_count(&pair.far), 0);
        assert_eq!(open_slots(&pair.far), 0);

        let error = dialled
            .read(&mut [0u8; 16])
            .await
            .expect_err("a reset, not a connection held for good");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// A stream the far side already ended, by FIN or by reset, is freed
    /// once by an abort; an aborter used afterwards finds nothing to do.
    #[tokio::test]
    async fn an_abort_after_the_far_side_ended_frees_once() {
        for reset in [false, true] {
            let pair = pair();
            let sockets_before = socket_count(&pair.near);
            let stream = ended_after(&pair, b"done", reset).await;
            let drops = Drops::default();
            stream.hold_until_freed(drops.token());
            let aborter = stream.aborter();

            stream.abort();
            assert_eq!(drops.count(), 1, "reset {reset}");
            aborter.abort();
            assert_eq!(drops.count(), 1, "freed once, reset {reset}");
            assert_eq!(socket_count(&pair.near), sockets_before);
            assert_eq!(open_slots(&pair.near), 0);
            no_trace_left(&pair.near);
        }
    }

    /// An aborter used while another task is parked in a read wakes that
    /// read with an error and drops the token at once, with the far side
    /// silent. The living stream then fails every read, write and flush,
    /// drops a token handed to it at once, and its drop frees nothing more.
    #[tokio::test]
    async fn an_aborter_wakes_a_parked_read_and_frees_at_once() {
        let pair = pair();
        let sockets_before = socket_count(&pair.near);
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();
        let drops = Drops::default();
        dialled.hold_until_freed(drops.token());
        let aborter = dialled.aborter();
        silence_far(&pair).await;

        let (parked_tx, parked) = tokio::sync::oneshot::channel();
        let reader = tokio::spawn(async move {
            let mut stream = dialled;
            let mut parked_tx = Some(parked_tx);
            let mut buffer = [0u8; 16];
            let result = {
                let mut read = std::pin::pin!(stream.read(&mut buffer));
                std::future::poll_fn(|context| {
                    let poll = read.as_mut().poll(context);
                    if poll.is_pending()
                        && let Some(parked_tx) = parked_tx.take()
                    {
                        let _ = parked_tx.send(());
                    }
                    poll
                })
                .await
            };
            (stream, result)
        });
        parked.await.unwrap();

        aborter.abort();
        assert_eq!(drops.count(), 1, "freed before abort returned");
        assert_eq!(open_slots(&pair.near), 0, "the slot is back");

        let (mut stream, result) = reader.await.unwrap();
        let aborted = std::io::ErrorKind::ConnectionAborted;
        assert_eq!(result.expect_err("woken with an error").kind(), aborted);
        let read = stream.read(&mut [0u8; 16]).await;
        assert_eq!(read.expect_err("still aborted").kind(), aborted);
        let write = stream.write(b"x").await;
        assert_eq!(write.expect_err("writes fail").kind(), aborted);
        let flush = stream.flush().await;
        assert_eq!(flush.expect_err("flushes fail").kind(), aborted);
        let shutdown = stream.shutdown().await;
        assert_eq!(shutdown.expect_err("shutdowns fail").kind(), aborted);
        let write = stream.write(b"x").await;
        assert_eq!(write.expect_err("after a shutdown too").kind(), aborted);
        assert_eq!(
            stream.read(&mut []).await.unwrap(),
            0,
            "an empty read is Ok"
        );

        let late = Drops::default();
        stream.hold_until_freed(late.token());
        assert_eq!(late.count(), 1, "no buffers left to wait for");
        aborter.abort();
        assert_eq!(drops.count(), 1, "a second abort does nothing");

        assert_eq!(socket_count(&pair.near), sockets_before + 1, "the stand-in");
        drop(stream);
        assert_eq!(socket_count(&pair.near), sockets_before);
        assert_eq!(open_slots(&pair.near), 0, "not released twice");
        assert_eq!(drops.count(), 1);
        no_trace_left(&pair.near);
    }

    /// Streams dropped gracefully whose far side never finishes the close
    /// are freed by their aborters at once, instead of at the linger's end,
    /// in any order, each one alone, while the rest keep lingering.
    #[tokio::test]
    async fn an_aborter_frees_a_lingering_stream_at_once() {
        let pair = pair();
        let sockets_before = socket_count(&pair.near);
        let mut listener = pair.far.listen(PORT, 3).unwrap();
        let mut accepted = Vec::new();
        let mut lingering = Vec::new();
        for _ in 0..3 {
            let (far, near) = tokio::join!(listener.accept(), dial(&pair));
            accepted.push(far.unwrap());
            let drops = Drops::default();
            near.hold_until_freed(drops.token());
            lingering.push((near.aborter(), drops));
            drop(near);
        }
        silence_far(&pair).await;
        pair.near
            .shared
            .peek_stack(|inner| assert_eq!(inner.closing.len(), 3, "all lingering"));
        let counts = |lingering: &[(crate::wireguard::WgTcpAborter, Drops)]| -> Vec<usize> {
            lingering.iter().map(|(_, drops)| drops.count()).collect()
        };
        assert_eq!(counts(&lingering), [0, 0, 0]);

        // The first closing entry goes; the last moves into its place.
        lingering[0].0.abort();
        assert_eq!(counts(&lingering), [1, 0, 0]);
        // The moved one is still found where it now is.
        lingering[2].0.abort();
        assert_eq!(counts(&lingering), [1, 0, 1]);
        assert_eq!(socket_count(&pair.near), sockets_before + 1);
        assert_eq!(open_slots(&pair.near), 1);
        pair.near.shared.peek_stack(|inner| {
            assert_eq!(inner.closing.len(), 1, "the middle one lingers on");
            // The one left still reclaims at its own deadline.
            let deadline = inner.closing[0].deadline;
            inner.reclaim(deadline);
        });
        assert_eq!(counts(&lingering), [1, 1, 1]);
        assert_eq!(socket_count(&pair.near), sockets_before);
        assert_eq!(open_slots(&pair.near), 0);
        no_trace_left(&pair.near);
        for (aborter, _) in &lingering {
            aborter.abort();
        }
        assert_eq!(counts(&lingering), [1, 1, 1], "each freed once");
    }

    /// An aborter whose socket is gone never touches the stream that takes
    /// the same slot of the socket set next, before or after that stream
    /// makes an aborter of its own.
    #[tokio::test]
    async fn an_aborter_never_reaches_a_socket_that_reuses_its_slot() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, first) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        let first_drops = Drops::default();
        first.hold_until_freed(first_drops.token());
        let stale = first.aborter();
        let slot = first.socket_handle();

        // A graceful close the far side finishes, so the pump frees it.
        drop(first);
        accepted.read_to_end(&mut Vec::new()).await.unwrap();
        accepted.shutdown().await.unwrap();
        while first_drops.count() == 0 {
            tokio::task::yield_now().await;
        }
        drop(accepted);

        let (accepted, mut second) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        assert_eq!(second.socket_handle(), slot, "the slot was reused");
        let second_drops = Drops::default();
        second.hold_until_freed(second_drops.token());

        stale.abort();
        let own = second.aborter();
        stale.abort();
        assert_eq!(second_drops.count(), 0, "the new stream is untouched");
        assert_eq!(first_drops.count(), 1);
        assert!(matches!(second.socket_state().0, tcp::State::Established));
        second.write_all(b"ping").await.unwrap();
        let mut ping = [0u8; 4];
        accepted.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");

        own.abort();
        assert_eq!(second_drops.count(), 1, "its own aborter still works");
    }

    /// On a tunnel that has stopped, an aborter still frees the socket's
    /// buffers, its slot and its token at once, sending nothing; the living
    /// stream fails and its drop frees nothing more. The aborter keeps
    /// nothing alive: once the tunnel is dropped it does nothing.
    #[tokio::test]
    async fn an_aborter_frees_on_a_stopped_tunnel_and_outlives_a_dropped_one() {
        let mut pair = pair();
        let sockets_before = socket_count(&pair.near);
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let _accepted = accepted.unwrap();
        let mut dialled = dialled;
        let drops = Drops::default();
        dialled.hold_until_freed(drops.token());
        let aborter = dialled.aborter();
        let near = Arc::downgrade(&pair.near.shared);

        pair.near.shared.stop();
        aborter.abort();
        assert_eq!(drops.count(), 1, "freed on a stopped tunnel");
        assert_eq!(open_slots(&pair.near), 0);
        assert_eq!(socket_count(&pair.near), sockets_before + 1, "the stand-in");
        let read = dialled.read(&mut [0u8; 16]).await;
        assert_eq!(
            read.expect_err("aborted").kind(),
            std::io::ErrorKind::ConnectionAborted
        );
        drop(dialled);
        assert_eq!(drops.count(), 1, "once");
        assert_eq!(socket_count(&pair.near), sockets_before);
        assert_eq!(open_slots(&pair.near), 0);
        no_trace_left(&pair.near);

        let tasks = std::mem::take(&mut pair.tasks);
        for task in &tasks {
            task.abort();
        }
        for task in tasks {
            let _ = task.await;
        }
        drop(listener);
        drop(pair);
        assert!(near.upgrade().is_none(), "the aborter kept nothing alive");
        aborter.abort();
        assert_eq!(drops.count(), 1);
    }

    /// An aborter fired in the gap a stream's drop leaves between its two
    /// holds of the lock, after the FIN was queued and before the socket is
    /// retired, frees the socket once; the retire then finds the stand-in
    /// and only removes it.
    #[tokio::test]
    async fn an_aborter_fired_inside_a_drop_frees_once() {
        let pair = pair();
        let sockets_before = socket_count(&pair.near);
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let mut accepted = accepted.unwrap();
        let drops = Drops::default();
        dialled.hold_until_freed(drops.token());
        let aborter = dialled.aborter();
        let fired = Arc::new(AtomicUsize::new(0));
        let hook = {
            let fired = Arc::clone(&fired);
            let drops = drops.clone();
            move || {
                aborter.abort();
                assert_eq!(drops.count(), 1, "freed inside the gap");
                fired.fetch_add(1, Ordering::SeqCst);
            }
        };
        *pair.near.shared.before_retire.lock().unwrap() = Some(Arc::new(hook));

        drop(dialled);
        *pair.near.shared.before_retire.lock().unwrap() = None;
        assert_eq!(fired.load(Ordering::SeqCst), 1);
        assert_eq!(drops.count(), 1, "freed once");
        assert_eq!(socket_count(&pair.near), sockets_before);
        assert_eq!(open_slots(&pair.near), 0, "released once");
        no_trace_left(&pair.near);
        let error = accepted
            .read(&mut [0u8; 16])
            .await
            .expect_err("the reset outran the FIN");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// Records, at its drop, whether the stack's lock was free.
    struct LockProbe {
        stack: std::sync::Weak<StackShared>,
        seen: Arc<Mutex<Vec<bool>>>,
    }

    impl Drop for LockProbe {
        fn drop(&mut self) {
            let free = self
                .stack
                .upgrade()
                .is_some_and(|stack| stack.inner.try_lock().is_ok());
            self.seen.lock().unwrap().push(free);
        }
    }

    /// Both aborts, and a token handed over after an aborter fired, drop
    /// their tokens with the stack's lock released, so a token's drop may
    /// call into the tunnel. The probe is shown to see the lock held when
    /// it is: the linger's reclaim drops its token under the lock.
    #[tokio::test]
    async fn an_abort_drops_tokens_outside_the_stack_lock() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 4).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let probe = || LockProbe {
            stack: Arc::downgrade(&pair.near.shared),
            seen: Arc::clone(&seen),
        };
        let mut streams = Vec::new();
        let mut far = Vec::new();
        for _ in 0..4 {
            let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
            far.push(accepted.unwrap());
            dialled.hold_until_freed(probe());
            streams.push(dialled);
        }
        let control = streams.pop().unwrap();
        let lingering = streams.pop().unwrap();
        let living = streams.pop().unwrap();
        let owned = streams.pop().unwrap();
        silence_far(&pair).await;

        owned.abort();
        let living_aborter = living.aborter();
        living_aborter.abort();
        living.hold_until_freed(probe());
        let lingering_aborter = lingering.aborter();
        drop(lingering);
        lingering_aborter.abort();
        assert_eq!(
            *seen.lock().unwrap(),
            [true; 4],
            "every drop outside the lock"
        );

        // The control: a stream left to its linger, reclaimed under the lock.
        drop(control);
        pair.near.shared.peek_stack(|inner| {
            let deadline = inner.closing[0].deadline;
            inner.reclaim(deadline);
        });
        assert_eq!(
            *seen.lock().unwrap(),
            [true, true, true, true, false],
            "the probe sees a held lock"
        );
        drop((living, far));
    }

    /// The tag of one TCP segment's control field, if `packet` is TCP.
    fn tcp_control(packet: &[u8]) -> Option<smoltcp::wire::TcpControl> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{Ipv4Packet, TcpPacket, TcpRepr};
        let ip = Ipv4Packet::new_checked(packet).ok()?;
        let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
        TcpRepr::parse(
            &tcp,
            &ip.src_addr().into(),
            &ip.dst_addr().into(),
            &ChecksumCapabilities::ignored(),
        )
        .ok()
        .map(|repr| repr.control)
    }

    /// Drive two engine-built stacks back to back as the engine does: a
    /// `pass` on each, handing each the other's outbound packets, waking on
    /// either stack's wake or its next protocol timer.
    async fn drive_engines(near: WgStack, far: WgStack) {
        let (mut to_far, mut to_near) = (Vec::new(), Vec::new());
        let mut woken = Vec::new();
        loop {
            let near_woken = near.shared.notified();
            let far_woken = far.shared.notified();
            tokio::pin!(near_woken, far_woken);
            near_woken.as_mut().enable();
            far_woken.as_mut().enable();
            let near_delay = near
                .shared
                .run_pass(&mut woken, |inner| inner.pass(&mut to_near, &mut to_far));
            let far_delay = far
                .shared
                .run_pass(&mut woken, |inner| inner.pass(&mut to_far, &mut to_near));
            if !to_near.is_empty() || !to_far.is_empty() {
                tokio::task::yield_now().await;
                continue;
            }
            let due = [near_delay, far_delay].into_iter().flatten().min();
            tokio::select! {
                () = &mut near_woken => {}
                () = &mut far_woken => {}
                () = tokio::time::sleep(due.unwrap_or_default()), if due.is_some() => {}
            }
        }
    }

    /// On the production path, a stack whose packets wait in the outbound
    /// queue for the engine, the reset an abort composes is in that queue
    /// when the abort returns, leaves it on the engine's next `pass`, and
    /// resets the far side's connection.
    #[tokio::test]
    async fn an_abort_on_an_engine_driven_stack_leaves_on_the_next_pass() {
        let near = WgStack::build_for_engine(config("10.9.0.1/24"));
        let far = WgStack::build_for_engine(config("10.9.0.2/24"));
        let driver = tokio::spawn(drive_engines(near.clone(), far.clone()));
        let mut listener = far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(
            listener.accept(),
            near.connect(
                SocketAddr::from(([10, 9, 0, 2], PORT)),
                // Far above any run; the test runner bounds the test.
                Duration::from_secs(3600),
            )
        );
        let (mut accepted, dialled) = (accepted.unwrap(), dialled.unwrap());
        driver.abort();
        let _ = driver.await;
        let drops = Drops::default();
        dialled.hold_until_freed(drops.token());

        dialled.abort();
        assert_eq!(drops.count(), 1);
        let mut to_far = Vec::new();
        near.shared
            .peek_stack(|inner| inner.pass(&mut Vec::new(), &mut to_far));
        let mut carried = Vec::new();
        let mut resets = 0;
        for packet in to_far {
            let bytes: gotatun::packet::Packet = packet.into();
            if tcp_control(&bytes[..]) == Some(smoltcp::wire::TcpControl::Rst) {
                resets += 1;
            }
            carried.push(bytes.try_into_ip().expect("an IP packet"));
        }
        assert_eq!(resets, 1, "one reset left the queue on the pass");
        far.shared
            .peek_stack(|inner| inner.pass(&mut carried, &mut Vec::new()));

        let mut buffer = [0u8; 16];
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        let read = std::pin::pin!(accepted.read(&mut buffer)).poll(&mut context);
        let Poll::Ready(Err(error)) = read else {
            panic!("the far side was not reset: {read:?}");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset);
    }

    /// Two engine-built stacks with one connection between them, as
    /// (near, far, dialled on near, accepted on far), and nothing driving
    /// either stack any more.
    async fn engine_pair() -> (WgStack, WgStack, WgTcpStream, WgTcpStream) {
        let near = WgStack::build_for_engine(config("10.9.0.1/24"));
        let far = WgStack::build_for_engine(config("10.9.0.2/24"));
        let driver = tokio::spawn(drive_engines(near.clone(), far.clone()));
        let mut listener = far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(
            listener.accept(),
            near.connect(
                SocketAddr::from(([10, 9, 0, 2], PORT)),
                // Far above any run; the test runner bounds the test.
                Duration::from_secs(3600),
            )
        );
        driver.abort();
        let _ = driver.await;
        (near, far, dialled.unwrap(), accepted.unwrap())
    }

    /// A task waker that records, at each wake, whether the stack's lock
    /// was free.
    struct WokenWith {
        stack: std::sync::Weak<StackShared>,
        lock_free: Mutex<Vec<bool>>,
    }

    impl std::task::Wake for WokenWith {
        fn wake(self: Arc<Self>) {
            let free = self
                .stack
                .upgrade()
                .is_some_and(|stack| stack.inner.try_lock().is_ok());
            self.lock_free.lock().unwrap().push(free);
        }
    }

    /// A reader waiting on its socket is woken by the pass that brings its
    /// bytes only once that pass has let the stack's lock go. The probe is
    /// shown to see the lock held when it is: a poll outside `run_pass`
    /// wakes the reader under the lock.
    #[tokio::test]
    async fn a_pass_wakes_a_waiting_reader_after_it_lets_the_lock_go() {
        let (near, far, mut dialled, mut accepted) = engine_pair().await;
        let probe = Arc::new(WokenWith {
            stack: Arc::downgrade(&far.shared),
            lock_free: Mutex::new(Vec::new()),
        });
        let waker = Waker::from(Arc::clone(&probe));
        let mut context = Context::from_waker(&waker);
        let mut idle = Context::from_waker(Waker::noop());
        let (mut to_far, mut woken) = (Vec::new(), Vec::new());
        let mut buffer = [0u8; 16];

        for deferred in [true, false] {
            let read = std::pin::pin!(accepted.read(&mut buffer)).poll(&mut context);
            assert!(read.is_pending(), "nothing sent yet: {read:?}");
            let written = std::pin::pin!(dialled.write(b"x")).poll(&mut idle);
            assert!(matches!(written, Poll::Ready(Ok(1))), "{written:?}");
            near.shared
                .run_pass(&mut woken, |inner| inner.pass(&mut Vec::new(), &mut to_far));
            let before = probe.lock_free.lock().unwrap().len();
            if deferred {
                far.shared
                    .run_pass(&mut woken, |inner| inner.pass(&mut to_far, &mut Vec::new()));
            } else {
                far.shared
                    .peek_stack(|inner| inner.pass(&mut to_far, &mut Vec::new()));
            }
            assert_eq!(
                probe.lock_free.lock().unwrap()[before..],
                [deferred],
                "one wake, with the lock free only after a pass that defers"
            );
            let read = std::pin::pin!(accepted.read(&mut buffer)).poll(&mut context);
            assert!(matches!(read, Poll::Ready(Ok(1))), "{read:?}");
        }
    }

    /// A read or a write that finds the stack's lock taken does not park its
    /// thread on it: it answers pending, and is woken when the lock is let
    /// go.
    #[tokio::test]
    async fn a_poll_that_finds_the_lock_taken_gives_way_and_is_woken() {
        use crate::wireguard::wakes::tests::Counted;
        let (_near, far, _dialled, mut accepted) = engine_pair().await;
        let (reader, read_waker) = Counted::pair();
        let (writer, write_waker) = Counted::pair();
        let mut buffer = [0u8; 16];

        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let shared = Arc::clone(&far.shared);
        let holder = std::thread::spawn(move || {
            shared.peek_stack(|_| {
                entered_tx.send(()).unwrap();
                release_rx.recv().unwrap();
            });
        });
        entered_rx.recv().unwrap();
        let (locks, _) = far.shared.counts.read();

        let read =
            std::pin::pin!(accepted.read(&mut buffer)).poll(&mut Context::from_waker(&read_waker));
        assert!(read.is_pending(), "{read:?}");
        let written =
            std::pin::pin!(accepted.write(b"x")).poll(&mut Context::from_waker(&write_waker));
        assert!(written.is_pending(), "{written:?}");
        assert_eq!((reader.count(), writer.count()), (0, 0));
        assert_eq!(far.shared.counts.read().0, locks, "neither took the lock");

        release_tx.send(()).unwrap();
        holder.join().unwrap();
        assert_eq!((reader.count(), writer.count()), (1, 1));

        // With the lock free both go ahead, and nobody is left to wake.
        let written =
            std::pin::pin!(accepted.write(b"x")).poll(&mut Context::from_waker(&write_waker));
        assert!(matches!(written, Poll::Ready(Ok(1))), "{written:?}");
        let read =
            std::pin::pin!(accepted.read(&mut buffer)).poll(&mut Context::from_waker(&read_waker));
        assert!(read.is_pending(), "nothing was sent: {read:?}");
        far.shared.peek_stack(|_| ());
        assert_eq!((reader.count(), writer.count()), (1, 1));
    }

    /// Every tunnel TCP socket, dialled or accepted, has Nagle off, so a
    /// small write never waits for an earlier one to be acknowledged.
    #[tokio::test]
    async fn a_tunnel_tcp_socket_has_nagle_off_on_both_ends() {
        let pair = pair();
        let mut listener = pair.far.listen(PORT, 1).unwrap();
        let (accepted, dialled) = tokio::join!(listener.accept(), dial(&pair));
        let accepted = accepted.unwrap();
        for stack in [&pair.near, &pair.far] {
            stack.shared.with_stack(|inner| {
                let mut seen = 0;
                for (_, socket) in inner.sockets.iter() {
                    if let smoltcp::socket::Socket::Tcp(socket) = socket {
                        seen += 1;
                        assert!(!socket.nagle_enabled());
                    }
                }
                assert!(seen > 0, "the stack holds this connection's socket");
            });
        }
        drop((accepted, dialled));
    }

    const RESOLVED: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 9, 0, 77);

    /// A resolver on the far stack that drops every query reaching it
    /// before `dark` has passed (forever with `None`), and with
    /// `only_first` answers only the transaction it saw first. It records
    /// when each query reached it, on the tokio clock, and its transaction.
    struct DarkResolver {
        queries: Arc<std::sync::Mutex<Vec<(Duration, u16)>>>,
        task: tokio::task::JoinHandle<()>,
    }

    impl DarkResolver {
        fn start(far: &WgStack, dark: Option<Duration>, only_first: bool) -> Self {
            let socket = far.bind_udp(53).unwrap();
            let names = std::collections::HashMap::from([(
                "dark.test".to_string(),
                vec![std::net::IpAddr::V4(RESOLVED)],
            )]);
            let queries = Arc::new(std::sync::Mutex::new(Vec::new()));
            let seen = Arc::clone(&queries);
            let opened = tokio::time::Instant::now();
            let task = tokio::spawn(async move {
                let mut buffer = vec![0u8; 1500];
                loop {
                    let Ok((read, from)) = socket.recv_from(&mut buffer).await else {
                        return;
                    };
                    let query = &buffer[..read];
                    let txid = u16::from_be_bytes([query[0], query[1]]);
                    let at = tokio::time::Instant::now() - opened;
                    let first = {
                        let mut seen = seen.lock().unwrap();
                        seen.push((at, txid));
                        seen[0].1
                    };
                    if dark.is_none_or(|dark| at < dark) || (only_first && txid != first) {
                        continue;
                    }
                    let (_, answer) =
                        crate::wireguard::test_peer::build_dns_answer(query, &names).unwrap();
                    let _ = socket.send_to(&answer, from).await;
                }
            });
            Self { queries, task }
        }

        fn queries(&self) -> Vec<(Duration, u16)> {
            self.queries.lock().unwrap().clone()
        }
    }

    impl Drop for DarkResolver {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Two stacks back to back, the near one resolving through a resolver
    /// on the far one, both running their protocol timers on the paused
    /// tokio clock.
    fn resolving_pair() -> Pair {
        let pair = pair_of(
            StackConfig {
                dns_servers: vec![FAR.ip()],
                ..config("10.9.0.1/24")
            },
            config("10.9.0.2/24"),
        );
        for stack in [&pair.near, &pair.far] {
            stack.shared.with_stack(|inner| {
                inner.tokio_started = Some(tokio::time::Instant::now() - inner.started.elapsed());
            });
        }
        pair
    }

    /// A lookup that has ended left none of its queries behind: smoltcp has
    /// no resend due on a stack that holds only its resolver, and every
    /// lookup slot is free.
    fn no_query_is_left_behind(stack: &WgStack) {
        let resend_due = stack.shared.with_stack(|inner| {
            let now = inner.now();
            inner.iface.poll_delay(now, &inner.sockets)
        });
        assert_eq!(resend_due, None);
        assert_eq!(stack.shared.dns_slots.available_permits(), DNS_QUERY_SLOTS);
    }

    /// A lookup through a path that drops everything for `dark`: how long
    /// it took on the tokio clock, and what the resolver saw.
    async fn resolve_through_a_dark_spell(
        dark: Option<Duration>,
        only_first: bool,
        budget: Duration,
    ) -> (
        Result<Vec<std::net::IpAddr>, TunnelError>,
        Duration,
        Vec<(Duration, u16)>,
    ) {
        let pair = resolving_pair();
        let resolver = DarkResolver::start(&pair.far, dark, only_first);
        let started = tokio::time::Instant::now();
        let resolved = pair.near.resolve("dark.test", budget).await;
        let took = tokio::time::Instant::now() - started;
        no_query_is_left_behind(&pair.near);
        (resolved, took, resolver.queries())
    }

    async fn answered_within_a_second_of(dark: Duration) -> Vec<(Duration, u16)> {
        let (resolved, took, queries) =
            resolve_through_a_dark_spell(Some(dark), false, Duration::from_secs(30)).await;
        assert_eq!(resolved.unwrap(), vec![std::net::IpAddr::V4(RESOLVED)]);
        assert!(
            took >= dark && took <= dark + Duration::from_secs(1),
            "answered {took:?} into a lookup dark for {dark:?}: {queries:?}"
        );
        queries
    }

    /// A path dark for half a second: the resend or the fresh query at 1 s
    /// is answered.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_dark_for_half_a_second_is_answered_at_one_second() {
        answered_within_a_second_of(Duration::from_millis(500)).await;
    }

    /// A path dark for 2.5 s: a query goes out every second, so one is
    /// answered by 3.5 s, not on smoltcp's resend at 7 s.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_dark_for_two_and_a_half_seconds_is_answered_within_a_second() {
        answered_within_a_second_of(Duration::from_millis(2500)).await;
    }

    /// A path dark for 4.2 s, as a cold server is: the queries already in
    /// flight keep one datagram a second on the wire, so one is answered
    /// by 5.2 s, and the lookup never held more than its four queries.
    #[tokio::test(start_paused = true)]
    async fn a_lookup_dark_for_four_seconds_is_answered_within_a_second() {
        let queries = answered_within_a_second_of(Duration::from_millis(4200)).await;
        let mut transactions: Vec<u16> = queries.iter().map(|(_, txid)| *txid).collect();
        transactions.sort_unstable();
        transactions.dedup();
        assert!(transactions.len() <= DNS_LIVE_QUERIES, "{queries:?}");
    }

    /// An answer to the first query, arriving after later ones went out, is
    /// taken: the earlier queries stay able to answer.
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_to_an_older_query_is_taken() {
        let dark = Duration::from_millis(2500);
        let (resolved, took, queries) =
            resolve_through_a_dark_spell(Some(dark), true, Duration::from_secs(30)).await;
        assert_eq!(resolved.unwrap(), vec![std::net::IpAddr::V4(RESOLVED)]);
        let first = queries[0].1;
        assert!(
            queries.iter().any(|(_, txid)| *txid != first),
            "later queries went out: {queries:?}"
        );
        // The first query's own resend at 3 s is the one answered.
        assert_eq!(took, Duration::from_secs(3), "{queries:?}");
    }

    /// A lookup nobody answers ends at its budget, with the error a single
    /// query gave.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_lookup_ends_at_its_budget_as_before() {
        let budget = Duration::from_secs(6);
        let (resolved, took, _) = resolve_through_a_dark_spell(None, false, budget).await;
        let error = resolved.unwrap_err();
        assert!(
            matches!(
                error,
                TunnelError::Dial {
                    cause: crate::DialCause::Name(crate::NameFault::Unanswered),
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!(took, budget);
    }

    /// A lookup nobody answers with a budget past smoltcp's ten seconds a
    /// server ends when its first query is given up, as a single query
    /// was: that query last went out at 7 s and smoltcp looks at it again
    /// only when its next resend is due, 8 s later, and finds its server's
    /// time up. Before then it sent 16 queries where one sent 4.
    #[tokio::test(start_paused = true)]
    async fn an_unanswered_lookup_past_smoltcps_server_timeout_fails_as_before() {
        let (resolved, took, queries) =
            resolve_through_a_dark_spell(None, false, Duration::from_secs(60)).await;
        let error = resolved.unwrap_err();
        assert!(
            matches!(
                error,
                TunnelError::Dial {
                    cause: crate::DialCause::Name(crate::NameFault::Unknown),
                    ..
                }
            ),
            "{error}"
        );
        assert_eq!(took, Duration::from_secs(15), "{queries:?}");
        assert_eq!(queries.len(), 16, "{queries:?}");
    }

    #[test]
    fn only_a_narrow_window_needs_a_wake() {
        use crate::wireguard::tcp::window_was_narrow;
        assert!(!window_was_narrow(1024, 0));
        assert!(!window_was_narrow(1024, 512));
        assert!(window_was_narrow(1024, 513));
        assert!(window_was_narrow(1024, 1024));
    }
}
