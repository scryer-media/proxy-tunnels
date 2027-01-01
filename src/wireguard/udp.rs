//! Tokio-shaped UDP over the tunnel's smoltcp stack.
//!
//! Datagrams matter for two reasons. The obvious one is that DNS is UDP, and
//! DNS has to traverse the tunnel or the whole exercise leaks names to the
//! local network. The less obvious one is that the tunnel's *own* resolver
//! socket is not this type — smoltcp's DNS socket owns that — so this exists
//! for callers with their own datagram protocol, and for the test peer, which
//! answers DNS with it.
//!
//! There is deliberately no UDP path through the SOCKS5 front: that front is
//! CONNECT-only, and UDP ASSOCIATE stays unimplemented.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;

use smoltcp::iface::SocketHandle;
use smoltcp::socket::udp;
use smoltcp::wire::IpEndpoint;

use crate::endpoint::DatagramSocket;
use crate::error::TunnelError;
use crate::wireguard::stack::StackShared;

/// Why a datagram could not be sent or received.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum UdpFault {
    /// Every later send and receive fails the same way.
    #[error("the tunnel has stopped")]
    Stopped,
    /// That datagram is gone; the next receive takes the one after it.
    #[error("the datagram did not fit in the supplied buffer")]
    Truncated,
    /// Nothing was sent.
    #[error("the tunnel has no address in that destination's family")]
    Unaddressable,
}

impl From<UdpFault> for io::Error {
    fn from(fault: UdpFault) -> Self {
        let kind = match fault {
            UdpFault::Stopped => io::ErrorKind::BrokenPipe,
            UdpFault::Truncated => io::ErrorKind::InvalidData,
            UdpFault::Unaddressable => io::ErrorKind::InvalidInput,
        };
        Self::new(kind, fault)
    }
}

/// A UDP socket bound inside the tunnel.
pub struct WgUdpSocket {
    shared: Arc<StackShared>,
    handle: SocketHandle,
    local_port: u16,
    /// smoltcp keeps one waker per direction per socket, and registering a
    /// second replaces the first. Two tasks waiting on the same direction
    /// would therefore strand one of them forever, so each direction admits
    /// one waiter at a time. A tunnel carried by this socket sends from
    /// several tasks at once (packets, handshakes, keepalives), which is
    /// exactly that case.
    send_lock: tokio::sync::Mutex<()>,
    recv_lock: tokio::sync::Mutex<()>,
}

/// How much one direction of a UDP socket inside the tunnel queues.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UdpQueue {
    /// Datagrams.
    pub(crate) packets: usize,
    /// Payload bytes, all datagrams together.
    pub(crate) bytes: usize,
}

impl WgUdpSocket {
    /// Bind `port`, or an ephemeral port when it is `0`, queueing up to
    /// `receive` arriving and `send` departing datagrams. A port another UDP
    /// socket on this stack holds is refused.
    pub(crate) fn bind(
        shared: Arc<StackShared>,
        port: u16,
        receive: UdpQueue,
        send: UdpQueue,
    ) -> Result<Self, TunnelError> {
        let (handle, local_port) = shared.with_stack(|stack| {
            let local_port = stack.take_udp_port(port)?;
            let handle = stack.add_udp_socket_sized(receive, send);
            let bound = stack
                .sockets_mut()
                .get_mut::<udp::Socket>(handle)
                .bind(local_port);
            if bound.is_err() {
                stack.discard(handle);
                stack.release_udp_port(local_port);
                return Err(TunnelError::Engine(crate::EngineFault::UdpBind {
                    port: local_port,
                }));
            }
            Ok((handle, local_port))
        })?;

        Ok(Self {
            shared,
            handle,
            local_port,
            send_lock: tokio::sync::Mutex::new(()),
            recv_lock: tokio::sync::Mutex::new(()),
        })
    }

    /// The port this socket is bound to inside the tunnel.
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Send one datagram to `remote`.
    ///
    /// Waits for room in the send buffer rather than failing, so a caller
    /// sending faster than the link drains is slowed instead of dropped.
    pub async fn send_to(&self, data: &[u8], remote: SocketAddr) -> io::Result<()> {
        self.send_batch_to(&[data], remote).await.map(|_| ())
    }

    /// Send several datagrams to `remote`, in order, with the semantics of
    /// [`DatagramSocket::send_batch_to`].
    ///
    /// The whole batch is queued under one hold of the stack's lock and
    /// followed by one wake of the stack, where single sends take the lock
    /// and wake the stack once per datagram. Only when the send buffer fills
    /// part way does the socket wake the stack for what it queued so far and
    /// wait for room, as single sends would.
    pub async fn send_batch_to(
        &self,
        datagrams: &[&[u8]],
        remote: SocketAddr,
    ) -> io::Result<usize> {
        if datagrams.is_empty() {
            return Ok(0);
        }
        let endpoint = IpEndpoint::from(remote);
        let handle = self.handle;
        let _sending = self.send_lock.lock().await;
        let mut sent = 0;
        std::future::poll_fn(|context| {
            let (progressed, outcome) = self.shared.peek_stack(|stack| {
                let before = sent;
                if self.shared.is_stopped() {
                    return (false, Poll::Ready(Err(UdpFault::Stopped.into())));
                }
                let socket = stack.sockets_mut().get_mut::<udp::Socket>(handle);
                while let Some(datagram) = datagrams.get(sent) {
                    match socket.send_slice(datagram, endpoint) {
                        Ok(()) => sent += 1,
                        Err(udp::SendError::BufferFull) => {
                            socket.register_send_waker(context.waker());
                            return (sent > before, Poll::Pending);
                        }
                        Err(udp::SendError::Unaddressable) => {
                            return (
                                sent > before,
                                Poll::Ready(Err(UdpFault::Unaddressable.into())),
                            );
                        }
                    }
                }
                (sent > before, Poll::Ready(Ok(())))
            });
            if progressed {
                self.shared.wake();
            }
            match outcome {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(())) => Poll::Ready(Ok(sent)),
                Poll::Ready(Err(_)) if sent > 0 => Poll::Ready(Ok(sent)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            }
        })
        .await
    }

    /// Receive one datagram, returning how much was written and who sent it.
    ///
    /// A datagram larger than `data` is dropped and reported as
    /// [`io::ErrorKind::InvalidData`]; the socket goes on receiving.
    pub async fn recv_from(&self, data: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        self.recv_datagram(data).await.map_err(io::Error::from)
    }

    /// [`WgUdpSocket::recv_from`], for a caller that goes on after a datagram
    /// too large for its buffer and ends with the tunnel.
    pub(crate) async fn recv_datagram(
        &self,
        data: &mut [u8],
    ) -> Result<(usize, SocketAddr), UdpFault> {
        let handle = self.handle;
        let _receiving = self.recv_lock.lock().await;
        std::future::poll_fn(|context| {
            self.shared.peek_stack(|stack| {
                if self.shared.is_stopped() {
                    return Poll::Ready(Err(UdpFault::Stopped));
                }
                let socket = stack.sockets_mut().get_mut::<udp::Socket>(handle);
                match socket.recv_slice(data) {
                    Ok((read, metadata)) => Poll::Ready(Ok((
                        read,
                        SocketAddr::new(metadata.endpoint.addr.into(), metadata.endpoint.port),
                    ))),
                    Err(udp::RecvError::Exhausted) => {
                        socket.register_recv_waker(context.waker());
                        Poll::Pending
                    }
                    Err(udp::RecvError::Truncated) => Poll::Ready(Err(UdpFault::Truncated)),
                }
            })
        })
        .await
    }
}

#[async_trait::async_trait]
impl DatagramSocket for WgUdpSocket {
    async fn send_to(&self, data: &[u8], target: SocketAddr) -> io::Result<()> {
        WgUdpSocket::send_to(self, data, target).await
    }

    async fn send_batch_to(&self, datagrams: &[&[u8]], target: SocketAddr) -> io::Result<usize> {
        WgUdpSocket::send_batch_to(self, datagrams, target).await
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        WgUdpSocket::recv_from(self, buffer).await
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.shared
            .config()
            .addresses
            .first()
            .map(|cidr| SocketAddr::new(cidr.address, self.local_port))
    }

    fn link_mtu(&self) -> Option<u16> {
        Some(self.shared.config().mtu)
    }

    fn is_closed(&self) -> bool {
        self.shared.is_stopped()
    }

    async fn closed(&self) {
        self.shared.wait_stopped().await;
    }
}

impl Drop for WgUdpSocket {
    fn drop(&mut self) {
        let handle = self.handle;
        self.shared.with_stack(|stack| {
            stack.sockets_mut().get_mut::<udp::Socket>(handle).close();
            // Unlike TCP there is nothing to flush and no close to complete,
            // so the socket goes straight back.
            stack.discard(handle);
            stack.release_udp_port(self.local_port);
        });
        self.shared.release_socket();
    }
}
