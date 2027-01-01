//! Tokio-shaped TCP over the tunnel's smoltcp stack.
//!
//! [`WgTcpStream`] is an ordinary [`AsyncRead`] + [`AsyncWrite`], which is all
//! [`crate::TunnelStream`] asks for, so a WireGuard dial drops into the SOCKS5
//! front and every consumer above it without any of them learning a new type.
//!
//! Every operation follows the same three steps: take the stack lock, try the
//! smoltcp call, and on would-block register *this task's* waker on the socket
//! before returning `Pending`. smoltcp wakes those wakers from the stack pump,
//! so a blocked reader costs nothing until its bytes arrive.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};
use std::time::Duration;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::tcp;
use smoltcp::wire::IpEndpoint;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::error::TunnelError;
use crate::wireguard::stack::{
    MAX_LISTEN_BACKLOG, StackInner, StackShared, TcpBuffers, is_stand_in,
};
use crate::wireguard::wakes::StreamWake;

/// A TCP connection to something on the far side of the tunnel.
pub struct WgTcpStream {
    shared: Arc<StackShared>,
    handle: SocketHandle,
    peer: SocketAddr,
    /// Set once `poll_shutdown` (or a fatal error) has closed our half, so a
    /// second shutdown is a no-op rather than a state-machine violation.
    shut_down: bool,
    /// Set once a read saw the far side's FIN. Only then is the end of the
    /// connection an end of stream; any other end is an error.
    fin_seen: bool,
    /// Set by [`Self::abort`], which has freed the socket already, so the
    /// drop that follows does nothing.
    released: bool,
    /// The wakers this stream's socket holds, one for each direction.
    recv_wake: StreamWake,
    send_wake: StreamWake,
}

/// A handle that resets one [`WgTcpStream`]'s connection, made by
/// [`WgTcpStream::aborter`].
///
/// It is cheap to clone, can be sent to any task, and holds the tunnel
/// weakly, so it never keeps the tunnel, the socket or its buffers alive.
#[derive(Clone, Debug)]
pub struct WgTcpAborter {
    shared: Weak<StackShared>,
    handle: SocketHandle,
    /// Which socket this handle was made for: the stack forgets it when the
    /// socket leaves, so a later socket given the same slot is never reset.
    id: u64,
}

impl WgTcpAborter {
    /// Reset the connection and free its socket's buffers now.
    ///
    /// The far side is sent a reset (RST), not a FIN. Before this returns,
    /// both buffers are freed, the socket slot is given back, and every
    /// token passed to [`WgTcpStream::hold_until_freed`] is dropped, on the
    /// calling thread and after the tunnel's lock is released, with no
    /// linger and nothing waited for from the far side. Unsent and unread
    /// data is discarded.
    ///
    /// A stream still alive stays a valid value. From now on every read,
    /// write, flush and shutdown on it fails with
    /// [`io::ErrorKind::ConnectionAborted`], and a task parked in one is
    /// woken to see that; only a read into an empty buffer still returns
    /// `Ok` at once, as it does on any stream. Its socket is replaced by an
    /// empty stand-in that holds no buffers and no socket slot, so it does
    /// not count against the tunnel's socket cap, but it stays in the
    /// tunnel's socket set until the stream is dropped: drop an aborted
    /// stream promptly. Dropping it frees nothing more.
    ///
    /// A stream already dropped and still closing is freed at once instead
    /// of at the end of its linger.
    ///
    /// On a tunnel that has stopped the socket is freed all the same, and
    /// nothing is sent: nothing leaves a stopped tunnel.
    ///
    /// Prefer this to dropping the stream when nothing is left to deliver,
    /// such as an idle connection whose memory is wanted back, or when the
    /// stream is owned by code that will not drop it now.
    ///
    /// Calling it again, or after the socket was freed by any path, does
    /// nothing, and it never touches a later socket that takes the same
    /// place in the tunnel. Once the tunnel itself is dropped it does
    /// nothing.
    pub fn abort(&self) {
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        let (handle, id) = (self.handle, self.id);
        // The stop flag is read under the lock, as a stream's drop reads it.
        let (reset, tokens) =
            shared.peek_stack(|stack| stack.reset_by_aborter(handle, id, shared.is_stopped()));
        if reset {
            // The reset is queued on the link; the pump carries it.
            shared.wake();
        }
        // Outside the lock, so a token's drop may call into this tunnel.
        drop(tokens);
    }
}

/// Why a connection through the tunnel failed, carried as the I/O error's
/// source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum TcpFault {
    /// Reset through a [`WgTcpAborter`].
    #[error("this tunnel connection was aborted")]
    Aborted,
    #[error("the tunnel stopped before this connection finished")]
    Stopped,
    #[error("the tunnel connection was reset before the far side finished sending")]
    Reset,
    #[error("this tunnel connection has been shut down")]
    ShutDown,
    #[error("the far side closed this tunnel connection")]
    ClosedByPeer,
    #[error("the tunnel connection closed before everything was sent")]
    ClosedUnsent,
}

impl From<TcpFault> for io::Error {
    fn from(fault: TcpFault) -> Self {
        let kind = match fault {
            TcpFault::Aborted | TcpFault::Stopped => io::ErrorKind::ConnectionAborted,
            TcpFault::Reset => io::ErrorKind::ConnectionReset,
            TcpFault::ShutDown | TcpFault::ClosedByPeer | TcpFault::ClosedUnsent => {
                io::ErrorKind::BrokenPipe
            }
        };
        Self::new(kind, fault)
    }
}

fn aborted() -> io::Error {
    TcpFault::Aborted.into()
}

impl WgTcpStream {
    /// The bytes waiting in the receive buffer, and the buffer's capacity.
    #[cfg(test)]
    pub(crate) fn receive_buffer(&self) -> (usize, usize) {
        self.shared.peek_stack(|stack| {
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(self.handle);
            (socket.recv_queue(), socket.recv_capacity())
        })
    }

    /// The receive and send buffers' capacities.
    #[cfg(test)]
    pub(crate) fn buffer_capacities(&self) -> (usize, usize) {
        self.shared.peek_stack(|stack| {
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(self.handle);
            (socket.recv_capacity(), socket.send_capacity())
        })
    }

    /// The socket's TCP state and the bytes not yet acknowledged by the peer.
    #[cfg(test)]
    pub(crate) fn socket_state(&self) -> (tcp::State, usize) {
        self.shared.peek_stack(|stack| {
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(self.handle);
            (socket.state(), socket.send_queue())
        })
    }

    /// The stack's handle for this stream's socket.
    #[cfg(test)]
    pub(crate) fn socket_handle(&self) -> SocketHandle {
        self.handle
    }

    /// A detached handle that can reset this connection from anywhere, even
    /// while the stream itself is owned by other code. See [`WgTcpAborter`].
    ///
    /// The handle holds the tunnel weakly: it keeps neither the tunnel, the
    /// socket nor its buffers alive. Every handle made for one stream points
    /// at that stream's socket and no other.
    pub fn aborter(&self) -> WgTcpAborter {
        let handle = self.handle;
        let id = self.shared.peek_stack(|stack| stack.abort_id(handle));
        WgTcpAborter {
            shared: Arc::downgrade(&self.shared),
            handle,
            id,
        }
    }

    /// Watch this connection for a far end that has gone, or stop watching.
    ///
    /// Off unless called. When on, a connection that has been silent for 10
    /// seconds is probed, and probed again every 10 seconds while it stays
    /// silent. A far end that answers keeps the connection open however long
    /// it carries nothing. One that has not been heard from for 40 seconds
    /// ends the connection: a pending read fails with
    /// [`io::ErrorKind::ConnectionReset`] and a write with
    /// [`io::ErrorKind::BrokenPipe`]. Up to three probes go unanswered
    /// before that, so a lost probe or answer alone never ends a healthy
    /// connection.
    ///
    /// `false` turns both the probes and the 40 second bound off again.
    pub fn set_keepalive(&self, enabled: bool) {
        let (interval, timeout) = if enabled {
            (Some(KEEPALIVE_INTERVAL), Some(KEEPALIVE_TIMEOUT))
        } else {
            (None, None)
        };
        let handle = self.handle;
        self.shared.with_stack(|stack| {
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(handle);
            socket.set_keep_alive(interval.map(smoltcp_duration));
            socket.set_timeout(timeout.map(smoltcp_duration));
        });
    }

    /// Reset this connection and free its socket now, consuming the stream.
    ///
    /// The far side is sent a reset (RST), not a FIN, and the socket leaves
    /// the tunnel's stack before this returns: both buffers are freed, the
    /// socket slot is given back, and every token passed to
    /// [`Self::hold_until_freed`] is dropped, with no linger and nothing
    /// waited for from the far side. Anything written and not yet
    /// acknowledged, and anything received and not yet read, is discarded.
    ///
    /// Prefer this to dropping the stream when nothing is left to deliver,
    /// such as an idle connection whose memory is wanted back: a dropped
    /// stream closes gracefully, and its buffers stay held until the far
    /// side finishes the close or ten seconds pass. Drop it instead when
    /// the far side must see a clean end, as after a complete request.
    ///
    /// Every token passed to [`Self::hold_until_freed`] is dropped on the
    /// calling thread, after the tunnel's lock is released and before this
    /// returns. On a stopped tunnel nothing is sent, and the socket is still
    /// freed.
    pub fn abort(mut self) {
        self.released = true;
        let handle = self.handle;
        let shared = &self.shared;
        // Read under the lock, as `Drop` does.
        let tokens = shared.with_stack(|stack| stack.reset_owned(handle, shared.is_stopped()));
        // Outside the lock, so a token's drop may call into this tunnel.
        drop(tokens);
    }

    /// Dial `remote` and wait for the connection to establish, on a socket
    /// holding `buffers`, or the stack's default sizes.
    ///
    /// The caller has already claimed a socket slot; on any failure the socket
    /// is removed immediately rather than retired, because a connection that
    /// never opened has nothing to flush.
    ///
    /// With no `timeout` it waits for as long as the far side takes.
    pub(crate) async fn connect(
        shared: Arc<StackShared>,
        remote: SocketAddr,
        timeout: Option<Duration>,
        buffers: Option<TcpBuffers>,
    ) -> Result<WgTcpStream, TunnelError> {
        let endpoint = IpEndpoint::from(remote);
        let (handle, started) = shared.with_stack(|stack| {
            let handle = stack.add_tcp_socket(buffers);
            let local_port = stack.next_ephemeral_port();
            let (sockets, context) = stack.socket_and_context();
            let started = sockets
                .get_mut::<tcp::Socket>(handle)
                .connect(context, endpoint, local_port);
            (handle, started)
        });

        if let Err(error) = started {
            shared.with_stack(|stack| stack.discard(handle));
            return Err(TunnelError::Dial {
                host: remote.ip().to_string(),
                port: remote.port(),
                cause: match error {
                    tcp::ConnectError::Unaddressable => crate::DialCause::Unaddressable,
                    tcp::ConnectError::InvalidState => crate::DialCause::NoSocket,
                },
            });
        }

        // Own the allocated handle before the first await. Outer timeouts or
        // task cancellation must remove it as well as release the caller's slot.
        let mut pending = PendingConnect {
            shared: Arc::clone(&shared),
            handle: Some(handle),
        };
        let opened = std::future::poll_fn(|context| {
            shared.peek_stack(|stack| {
                let socket = stack.sockets_mut().get_mut::<tcp::Socket>(handle);
                match socket.state() {
                    // Still shaking hands.
                    tcp::State::SynSent | tcp::State::SynReceived => {
                        socket.register_send_waker(context.waker());
                        Poll::Pending
                    }
                    // Refused, or reset before it ever opened.
                    tcp::State::Closed | tcp::State::TimeWait => Poll::Ready(false),
                    _ => Poll::Ready(true),
                }
            })
        });
        let established = match timeout {
            Some(timeout) => tokio::time::timeout(timeout, opened).await,
            None => Ok(opened.await),
        };
        pending.handle = None;

        match established {
            Ok(true) => Ok(WgTcpStream {
                recv_wake: StreamWake::new(shared.wakes()),
                send_wake: StreamWake::new(shared.wakes()),
                shared,
                handle,
                peer: remote,
                shut_down: false,
                fin_seen: false,
                released: false,
            }),
            Ok(false) => {
                shared.with_stack(|stack| stack.discard(handle));
                Err(TunnelError::Dial {
                    host: remote.ip().to_string(),
                    port: remote.port(),
                    cause: crate::DialCause::Refused,
                })
            }
            Err(_) => {
                // An answer may have arrived as the time ran out: reset it.
                shared.with_stack(|stack| stack.discard_reset(handle, shared.is_stopped()));
                Err(TunnelError::Dial {
                    host: remote.ip().to_string(),
                    port: remote.port(),
                    cause: crate::DialCause::ConnectSilent,
                })
            }
        }
    }

    /// Adopt a socket that a listener has already seen become established,
    /// and whose socket slot the listener has already claimed.
    pub(crate) fn from_accepted(
        shared: Arc<StackShared>,
        handle: SocketHandle,
        peer: SocketAddr,
    ) -> Self {
        Self {
            recv_wake: StreamWake::new(shared.wakes()),
            send_wake: StreamWake::new(shared.wakes()),
            shared,
            handle,
            peer,
            shut_down: false,
            fin_seen: false,
            released: false,
        }
    }

    /// The far-side address this stream is connected to.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer
    }

    /// Hand the tunnel `token`, to be dropped the moment this stream's
    /// socket leaves the tunnel's stack and both its buffers are freed.
    ///
    /// Dropping the stream does not free the socket: the tunnel keeps it
    /// until the close finishes, or until a linger of ten seconds runs out
    /// if the far side never finishes it. The token is dropped then, or
    /// when the tunnel stops, or when the stack is dropped, or when the
    /// connection is aborted, whichever comes first, and never while the
    /// buffers still exist. A caller that budgets socket memory puts its
    /// permit here and hands the bytes back exactly when they are gone. A
    /// stream given a second token holds both.
    ///
    /// Where the token is dropped depends on what freed the socket:
    ///
    /// - a close that finished, or a linger that ran out: on the tunnel's
    ///   engine thread, with the tunnel's stack lock held;
    /// - a task opening a socket on a full tunnel, which frees finished
    ///   closes first, or failing that the close that has lingered longest:
    ///   on that task's thread, with the lock held;
    /// - the tunnel stopping, or a stream dropped after it stopped: on the
    ///   thread that stops it or drops the stream, with the lock held;
    /// - the stack itself being dropped: on the thread that drops the last
    ///   handle on it, with no lock held;
    /// - [`Self::abort`] or [`WgTcpAborter::abort`]: on the calling thread,
    ///   after the lock is released and before the call returns;
    /// - a token handed to a stream whose connection an aborter already
    ///   reset: at once, on the calling thread, with no lock held, before
    ///   this returns.
    ///
    /// Because some of these paths hold the lock, a token's drop must be
    /// quick, must not block, and must not call into this tunnel: no
    /// stream, listener, aborter or stack method, which would deadlock on
    /// that lock. Waking a task or giving back to a counter is fine.
    pub fn hold_until_freed<T: Send + 'static>(&self, token: T) {
        let handle = self.handle;
        let refused = self
            .shared
            .peek_stack(|stack| stack.hold_until_freed(handle, Box::new(token)));
        // Outside the lock: the buffers were already freed by an aborter.
        drop(refused);
    }

    fn close_half(&mut self) {
        if self.shut_down {
            return;
        }
        self.shut_down = true;
        let handle = self.handle;
        self.shared.with_stack(|stack| {
            stack.sockets_mut().get_mut::<tcp::Socket>(handle).close();
        });
    }
}

impl Drop for WgTcpStream {
    fn drop(&mut self) {
        if self.released {
            // `abort` freed the socket, its slot and its tokens already.
            return;
        }
        // Close rather than abort: a consumer that drops a stream after a
        // complete HTTP response should still send its FIN, or the far side
        // logs a reset for every request. The pump reclaims the socket once
        // the close finishes, or gives up on it after the linger window.
        self.close_half();
        #[cfg(test)]
        self.shared.run_before_retire();
        // Every stream holds one of the stack's socket slots, dialled or
        // accepted; reclaiming the socket frees it.
        let handle = self.handle;
        let shared = &self.shared;
        shared.with_stack(|stack| {
            if stack.was_reset(handle) {
                // An aborter freed the buffers, the slot and the tokens; only
                // the empty stand-in is left to remove.
                stack.discard(handle);
                return;
            }
            stack.retire(handle, true);
            // A stopped stack is never polled again, and stopping closed
            // this socket, so it is freed now rather than when the last
            // handle on the stack goes. Read under the lock: a stop that
            // takes the lock after this reclaims the socket itself.
            if shared.is_stopped() {
                stack.reclaim_finished();
            }
        });
    }
}

struct PendingConnect {
    shared: Arc<StackShared>,
    handle: Option<SocketHandle>,
}

impl Drop for PendingConnect {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let shared = &self.shared;
            // An answer may have arrived just before the dial was dropped.
            shared.with_stack(|stack| stack.discard_reset(handle, shared.is_stopped()));
        }
    }
}

/// Whether a read must ask the stack to tell the peer the receive window
/// opened, given the buffer's capacity and the bytes queued before the read.
///
/// The read wakes the pump only while less than half the buffer was free.
/// Every byte that arrives is acknowledged by a poll anyway, and smoltcp
/// sends a window update on its own only once the window doubled, so a
/// wake after a read from a mostly empty buffer moves no segment. While at
/// least half the buffer is free the window the peer holds is at least a
/// quarter of the buffer: the last waking read left at least half free, and
/// the poll it caused advertised that or kept a window no less than half of
/// it. So the sender is never held below a quarter of the buffer by a read
/// that did not wake.
pub(crate) fn window_was_narrow(capacity: usize, queued: usize) -> bool {
    capacity.saturating_sub(queued) < capacity / 2
}

impl AsyncRead for WgTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // A buffer with no room reads nothing, at once: there is nothing to
        // wait for, and smoltcp would report the empty read as no data.
        if buffer.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        let handle = this.handle;
        let fin_seen = &mut this.fin_seen;
        let shared = &this.shared;
        let recv_wake = &this.recv_wake;
        let Some(read) = shared.try_peek_stack(context, |stack| {
            let bounded = stack.tcp_memory_bounded();
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(handle);
            // Only these states follow a FIN from the far side. smoltcp
            // forgets the FIN when it leaves TIME-WAIT, so remember it here.
            if matches!(
                socket.state(),
                tcp::State::CloseWait
                    | tcp::State::LastAck
                    | tcp::State::Closing
                    | tcp::State::TimeWait
            ) {
                *fin_seen = true;
            }
            let narrow = window_was_narrow(socket.recv_capacity(), socket.recv_queue());
            match socket.recv_slice(buffer.initialize_unfilled()) {
                Ok(0) => {
                    socket.register_recv_waker(recv_wake.aim(context.waker()));
                    Poll::Pending
                }
                // Under a memory bound the window is as wide as the pages the
                // buffer can have, however empty it is, so there the read
                // wakes the pump whenever the stack has an update to send.
                Ok(read) => Poll::Ready(Ok((
                    read,
                    narrow || (bounded && socket.window_update_due()),
                ))),
                // The far side sent its FIN and every byte before it has been
                // read: the stream is complete.
                Err(tcp::RecvError::Finished) => {
                    *fin_seen = true;
                    Poll::Ready(Ok((0, false)))
                }
                // Reset through an aborter: whatever was unread is gone.
                Err(tcp::RecvError::InvalidState) if is_stand_in(socket) => {
                    Poll::Ready(Err(aborted()))
                }
                Err(tcp::RecvError::InvalidState) if *fin_seen => Poll::Ready(Ok((0, false))),
                // The connection ended without a FIN: reset by the far side,
                // timed out, or torn down with the tunnel. What arrived may be
                // cut short, so this is never an end of stream.
                Err(tcp::RecvError::InvalidState) => Poll::Ready(Err(if shared.is_stopped() {
                    TcpFault::Stopped.into()
                } else {
                    TcpFault::Reset.into()
                })),
            }
        }) else {
            return Poll::Pending;
        };

        match read {
            Poll::Ready(Ok((read, narrow))) => {
                if read > 0 {
                    buffer.advance(read);
                    // Consuming bytes opened the receive window; the peer only
                    // learns that when the stack next polls. That matters only
                    // while the window is narrow: see `window_was_narrow`.
                    if narrow {
                        this.shared.wake();
                    }
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for WgTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let handle = this.handle;
        if this.shut_down {
            // An abort outranks a local shutdown, as it does everywhere.
            let reset = this.shared.peek_stack(|stack| stack.was_reset(handle));
            return Poll::Ready(Err(if reset {
                aborted()
            } else {
                TcpFault::ShutDown.into()
            }));
        }
        let send_wake = &this.send_wake;
        let Some(written) = this.shared.try_peek_stack(context, |stack| {
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(handle);
            if !socket.may_send() {
                if is_stand_in(socket) {
                    return Poll::Ready(Err(aborted()));
                }
                return Poll::Ready(Err(TcpFault::ClosedByPeer.into()));
            }
            match socket.send_slice(data) {
                Ok(0) => {
                    socket.register_send_waker(send_wake.aim(context.waker()));
                    Poll::Pending
                }
                Ok(written) => Poll::Ready(Ok(written)),
                Err(tcp::SendError::InvalidState) => {
                    Poll::Ready(Err(TcpFault::ClosedByPeer.into()))
                }
            }
        }) else {
            return Poll::Pending;
        };
        if matches!(written, Poll::Ready(Ok(_))) {
            // The bytes are in the send buffer; only a poll turns them into
            // segments on the wire.
            this.shared.wake();
        }
        written
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let handle = this.handle;
        this.shared.peek_stack(|stack| {
            let socket = stack.sockets_mut().get_mut::<tcp::Socket>(handle);
            // Reset through an aborter: what was queued was discarded, so
            // it was never flushed.
            if is_stand_in(socket) {
                return Poll::Ready(Err(aborted()));
            }
            if socket.send_queue() == 0 {
                return Poll::Ready(Ok(()));
            }
            if !socket.may_send() && socket.state() == tcp::State::Closed {
                // Nothing will ever drain: the connection is gone.
                return Poll::Ready(Err(TcpFault::ClosedUnsent.into()));
            }
            socket.register_send_waker(this.send_wake.aim(context.waker()));
            Poll::Pending
        })
    }

    fn poll_shutdown(self: Pin<&mut Self>, _context: &mut Context<'_>) -> Poll<io::Result<()>> {
        // A half-close: our FIN goes out, the far side may keep sending, and
        // reads keep working. That is what `AsyncWrite::shutdown` means, and
        // it is what a SOCKS5 relay needs when one direction finishes first.
        let this = self.get_mut();
        let handle = this.handle;
        let first = !this.shut_down;
        this.shut_down = true;
        // One hold of the lock: refuse an aborted connection, or queue the
        // FIN the first time.
        let reset = this.shared.peek_stack(|stack| {
            if stack.was_reset(handle) {
                return true;
            }
            if first {
                stack.sockets_mut().get_mut::<tcp::Socket>(handle).close();
            }
            false
        });
        if reset {
            return Poll::Ready(Err(aborted()));
        }
        if first {
            // The FIN is queued; only a poll sends it.
            this.shared.wake();
        }
        Poll::Ready(Ok(()))
    }
}

/// Accepts TCP connections arriving through the tunnel.
///
/// smoltcp has no listen backlog: a listening socket *becomes* the
/// connection. A backlog here is therefore a small pool of sockets all
/// listening on the same port. Every socket in the pool holds one of the
/// tunnel's socket slots, as a dialled connection does, so neither a large
/// backlog nor a flood of inbound peers can open more sockets than the cap,
/// each holding the sizes the listener was given. An accepted connection keeps the slot its socket held, and the
/// listener claims a new slot for the socket that takes its place. On a full
/// tunnel that replacement waits: the pool runs short and refills as slots
/// free, and a connection that arrives while no socket listens is refused.
///
/// The listener lives and dies with its stack: once the stack stops, every
/// pending and later [`WgTcpListener::accept`] fails.
pub struct WgTcpListener {
    shared: Arc<StackShared>,
    local: SocketAddr,
    /// The pool. Each socket in it holds one socket slot.
    listening: Vec<SocketHandle>,
    /// How many sockets the pool keeps listening while the tunnel has room.
    backlog: usize,
    /// The buffers every socket in the pool holds, or `None` for the
    /// stack's default sizes.
    buffers: Option<TcpBuffers>,
}

impl WgTcpListener {
    /// Listen on `port` (`0` for a free ephemeral one) on every tunnel
    /// address with `backlog` sockets, held between 1 and
    /// [`MAX_LISTEN_BACKLOG`], each holding `buffers` or the stack's default
    /// sizes. The listener reports `address` and the port.
    ///
    /// Every socket's slot is claimed before any socket exists, so a backlog
    /// the tunnel cannot hold fails whole and allocates nothing. The port is
    /// taken and its sockets made under one hold of the stack's lock, so two
    /// listeners can never both take one port.
    pub(crate) fn bind(
        shared: Arc<StackShared>,
        address: IpAddr,
        port: u16,
        backlog: usize,
        buffers: Option<TcpBuffers>,
    ) -> Result<Self, TunnelError> {
        if shared.is_stopped() {
            return Err(stopped());
        }
        let backlog = backlog.clamp(1, MAX_LISTEN_BACKLOG);
        let mut slots = Vec::with_capacity(backlog);
        for _ in 0..backlog {
            slots.push(shared.claim_socket()?);
        }
        #[cfg(test)]
        shared.run_before_listen();
        let (port, listening) = shared.with_stack(|stack| {
            let port = stack.take_listen_port(port)?;
            let mut listening = Vec::with_capacity(backlog);
            for _ in 0..backlog {
                match listen_on(stack, port, buffers) {
                    Ok(handle) => listening.push(handle),
                    Err(error) => {
                        for handle in listening {
                            stack.discard(handle);
                        }
                        stack.release_listen_port(port);
                        return Err(error);
                    }
                }
            }
            Ok((port, listening))
        })?;
        for slot in slots {
            slot.keep();
        }
        Ok(Self {
            shared,
            local: SocketAddr::new(address, port),
            listening,
            backlog,
            buffers,
        })
    }

    /// Bring the pool back to its backlog, as far as the tunnel has room.
    fn refill(&mut self) {
        let port = self.local.port();
        let buffers = self.buffers;
        while self.listening.len() < self.backlog {
            let Ok(slot) = self.shared.claim_socket() else {
                return;
            };
            match self
                .shared
                .with_stack(|stack| listen_on(stack, port, buffers))
            {
                Ok(handle) => {
                    slot.keep();
                    self.listening.push(handle);
                }
                Err(_) => return,
            }
        }
    }

    /// The tunnel address and port this listener accepts on.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// Wait for the next connection.
    ///
    /// Fails once the tunnel's stack has stopped: no packet will ever reach
    /// the listener again, so waiting would be waiting forever.
    pub async fn accept(&mut self) -> Result<WgTcpStream, TunnelError> {
        let port = self.local.port();
        loop {
            if self.shared.is_stopped() {
                return Err(stopped());
            }
            let notify = self.shared.slot_freed();
            let freed = notify.notified();
            tokio::pin!(freed);
            // Registered before the claim, so a slot freed in between still
            // wakes this accept.
            freed.as_mut().enable();
            self.refill();
            if !self.listening.is_empty() {
                break;
            }
            // Nothing listens until the tunnel has room for a socket again.
            tokio::select! {
                () = freed => {}
                () = self.shared.wait_stopped() => {}
            }
        }

        let ready = std::future::poll_fn(|context| {
            self.shared.peek_stack(|stack| {
                if self.shared.is_stopped() {
                    return Poll::Ready(Err(stopped()));
                }
                for (index, handle) in self.listening.iter().enumerate() {
                    let socket = stack.sockets_mut().get_mut::<tcp::Socket>(*handle);
                    // `is_active` would also report a half-open
                    // `SynReceived`, and handing that to a reader would
                    // look like an immediate end of stream. Wait for the
                    // handshake to finish.
                    if socket.may_send() || socket.may_recv() {
                        // The handshake is done, and its time limit with it.
                        socket.set_timeout(None);
                        let peer = socket.remote_endpoint();
                        return Poll::Ready(Ok((index, peer)));
                    }
                    if socket.state() == tcp::State::Closed {
                        // A connection that was reset before it was taken,
                        // or whose handshake ran out of time, leaves its
                        // socket closed; put it back to work.
                        let _ = socket.listen(port);
                    }
                    socket.register_recv_waker(context.waker());
                    socket.register_send_waker(context.waker());
                }
                Poll::Pending
            })
        })
        .await;

        let (index, peer) = ready?;
        // The socket's slot passes to the stream; the one that takes its
        // place in the pool claims its own.
        let handle = self.listening.swap_remove(index);
        self.refill();

        let peer = peer
            .map(|endpoint| SocketAddr::new(endpoint.addr.into(), endpoint.port))
            .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 0)));
        Ok(WgTcpStream::from_accepted(
            Arc::clone(&self.shared),
            handle,
            peer,
        ))
    }
}

impl Drop for WgTcpListener {
    fn drop(&mut self) {
        let handles = std::mem::take(&mut self.listening);
        let released = handles.len();
        let port = self.local.port();
        let shared = &self.shared;
        shared.with_stack(|stack| {
            // A connection that opened and was never accepted is reset, so
            // its dialler does not keep it.
            for handle in handles {
                stack.discard_reset(handle, shared.is_stopped());
            }
            stack.release_listen_port(port);
        });
        for _ in 0..released {
            self.shared.release_socket();
        }
    }
}

/// How long a listener's socket waits for a peer to finish the handshake it
/// began. A peer that is there answers within a round trip, and the reply is
/// sent again after 1, 3, 7 and 15 seconds; one that has said nothing by now
/// has gone, and its socket listens again. Without this a half-open socket
/// is never given back, and a pool of them leaves the listener deaf.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(20);

/// How long a watched connection may be silent before it is probed, and how
/// often it is probed while it stays silent ([`WgTcpStream::set_keepalive`]).
pub(crate) const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);

/// How long after the far end was last heard a watched connection ends.
/// Counted from the last packet received, so the probes' answers keep a
/// healthy connection inside it.
pub(crate) const KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(40);

fn smoltcp_duration(duration: Duration) -> smoltcp::time::Duration {
    smoltcp::time::Duration::from_micros(duration.as_micros() as u64)
}

fn stopped() -> TunnelError {
    TunnelError::Engine(crate::EngineFault::Stopped)
}

/// Add one socket listening on `port`, holding `buffers` or the stack's
/// default sizes.
fn listen_on(
    stack: &mut StackInner,
    port: u16,
    buffers: Option<TcpBuffers>,
) -> Result<SocketHandle, TunnelError> {
    let handle = stack.add_tcp_socket(buffers);
    let socket = stack.sockets_mut().get_mut::<tcp::Socket>(handle);
    // Counted from the peer's last packet, so it runs only once a peer has
    // begun a handshake; `accept` lifts it as it hands the socket out.
    socket.set_timeout(Some(smoltcp::time::Duration::from_micros(
        HANDSHAKE_TIMEOUT.as_micros() as u64,
    )));
    match socket.listen(port) {
        Ok(()) => Ok(handle),
        Err(_) => {
            stack.discard(handle);
            Err(TunnelError::Engine(crate::EngineFault::Listen { port }))
        }
    }
}
