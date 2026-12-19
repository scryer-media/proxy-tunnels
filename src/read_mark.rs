//! Receive low-water marks for endpoint sockets.
use crate::TunnelStream;
use std::{
    ffi::c_int,
    io,
    pin::Pin,
    sync::{Arc, Weak},
    task::{Context, Poll, ready},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
};

/// Holds an endpoint stream back from being reported readable until its
/// reader can use what is buffered.
///
/// One made by [`marked`] refers to the stream's socket without keeping it
/// open: once the stream is dropped, the socket closes and
/// [`set`](Self::set) does nothing. One made by [`new`](Self::new) hands
/// each mark to its stream.
#[derive(Clone)]
pub struct ReadMark(Target);

#[derive(Clone)]
enum Target {
    Socket(Weak<TcpStream>),
    Stream(Arc<dyn Fn(usize) + Send + Sync>),
}

impl std::fmt::Debug for ReadMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Target::Socket(_) => "ReadMark(socket)",
            Target::Stream(_) => "ReadMark(stream)",
        })
    }
}

impl ReadMark {
    /// A mark for a stream that buffers in process: `set` is called with
    /// each mark, already raised to at least 1. It must not block.
    pub fn new(set: impl Fn(usize) + Send + Sync + 'static) -> Self {
        Self(Target::Stream(Arc::new(set)))
    }

    /// Do not report the stream readable until `bytes` are buffered, or it
    /// ends or fails. A `bytes` of 0 counts as 1.
    ///
    /// Advisory: when the mark cannot be set, the stream wakes its reader as
    /// it would without one.
    pub fn set(&self, bytes: usize) {
        let bytes = bytes.max(1);
        let socket = match &self.0 {
            Target::Stream(set) => return set(bytes),
            Target::Socket(socket) => socket,
        };
        let Some(socket) = socket.upgrade() else {
            return;
        };
        let bytes = c_int::try_from(bytes).unwrap_or(c_int::MAX);
        if let Err(error) = set_receive_low_water(&socket, bytes) {
            tracing::trace!(%error, bytes, "the receive low-water mark was not set");
        }
    }
}

/// `SOL_SOCKET` and `SO_RCVLOWAT` on the platforms whose values are known.
#[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
const RECEIVE_LOW_WATER: Option<(c_int, c_int)> = Some((0xffff, 0x1004));
#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(any(
        target_arch = "mips",
        target_arch = "mips32r6",
        target_arch = "mips64",
        target_arch = "mips64r6",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "sparc",
        target_arch = "sparc64"
    ))
))]
const RECEIVE_LOW_WATER: Option<(c_int, c_int)> = Some((1, 18));
#[cfg(not(any(
    target_vendor = "apple",
    target_os = "freebsd",
    all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips32r6",
            target_arch = "mips64",
            target_arch = "mips64r6",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    )
)))]
const RECEIVE_LOW_WATER: Option<(c_int, c_int)> = None;

/// Whether a socket here can take a [`ReadMark`].
pub(crate) const MARKABLE: bool = RECEIVE_LOW_WATER.is_some();

#[cfg(unix)]
fn set_receive_low_water(socket: &TcpStream, bytes: c_int) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let Some((level, name)) = RECEIVE_LOW_WATER else {
        return Err(io::ErrorKind::Unsupported.into());
    };
    unsafe extern "C" {
        fn setsockopt(
            fd: c_int,
            level: c_int,
            name: c_int,
            value: *const std::ffi::c_void,
            len: u32,
        ) -> c_int;
    }
    // SAFETY: the caller holds `socket`, so its descriptor is open for the
    // call; the value is one live c_int, and its size is passed with it.
    let status = unsafe {
        setsockopt(
            socket.as_raw_fd(),
            level,
            name,
            (&raw const bytes).cast(),
            std::mem::size_of::<c_int>() as u32,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(unix))]
fn set_receive_low_water(_socket: &TcpStream, _bytes: c_int) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Boxes `stream` for an [`EndpointStream`](crate::endpoint::EndpointStream),
/// with a [`ReadMark`] for it where the platform has a receive low-water
/// mark; elsewhere the stream is boxed as it is and the mark is `None`.
///
/// No socket option is changed here. [`ReadMark::set`] is advisory: a mark
/// that cannot be set leaves the stream waking its reader as it would
/// without one.
pub fn marked(stream: TcpStream) -> (Box<dyn TunnelStream>, Option<ReadMark>) {
    if !MARKABLE {
        return (Box::new(stream), None);
    }
    let (stream, mark) = MarkedTcpStream::new(stream);
    (Box::new(stream), Some(mark))
}

/// A TCP stream whose socket a [`ReadMark`] can reach. Reads and writes go
/// straight to the socket.
struct MarkedTcpStream(Arc<TcpStream>);

impl MarkedTcpStream {
    fn new(socket: TcpStream) -> (Self, ReadMark) {
        let socket = Arc::new(socket);
        let mark = ReadMark(Target::Socket(Arc::downgrade(&socket)));
        (Self(socket), mark)
    }
}

/// Waits for readiness, then runs `io` once; a `WouldBlock` (which clears
/// the readiness) waits again.
fn retry<T>(
    cx: &mut Context<'_>,
    mut ready: impl FnMut(&mut Context<'_>) -> Poll<io::Result<()>>,
    mut io: impl FnMut() -> io::Result<T>,
) -> Poll<io::Result<T>> {
    loop {
        ready!(ready(cx))?;
        match io() {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            done => return Poll::Ready(done),
        }
    }
}

impl AsyncRead for MarkedTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Reads into the unfilled part without initialising it first; the
        // read advances `buf` by the bytes it wrote.
        let socket = &self.0;
        ready!(retry(
            cx,
            |cx| socket.poll_read_ready(cx),
            || socket.try_read_buf(buf)
        ))?;
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for MarkedTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let socket = &self.0;
        retry(
            cx,
            |cx| socket.poll_write_ready(cx),
            || socket.try_write(buf),
        )
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let socket = &self.0;
        retry(
            cx,
            |cx| socket.poll_write_ready(cx),
            || socket.try_write_vectored(bufs),
        )
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(socket2::SockRef::from(&*self.0).shutdown(std::net::Shutdown::Write))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endpoint::{EndpointTransport, SystemEndpointTransport};
    use std::{
        mem::MaybeUninit,
        sync::atomic::{AtomicUsize, Ordering},
        task::Wake,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// i2pd's write size for a 16 KiB block.
    const PIECE: usize = 1812;
    const BLOCK: usize = 16 * 1024;

    impl ReadMark {
        fn socket(&self) -> Option<Arc<TcpStream>> {
            match &self.0 {
                Target::Socket(socket) => socket.upgrade(),
                Target::Stream(_) => None,
            }
        }
    }

    #[test]
    fn a_mark_made_for_a_stream_hands_it_each_mark_raised_to_one() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let mark = ReadMark::new({
            let seen = Arc::clone(&seen);
            move |bytes| seen.lock().unwrap().push(bytes)
        });
        mark.clone().set(0);
        mark.set(16384);
        assert_eq!(*seen.lock().unwrap(), [1, 16384]);
    }

    /// Counts its wakes and signals each one.
    #[derive(Default)]
    struct Wakes {
        count: AtomicUsize,
        signal: tokio::sync::Notify,
    }

    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.count.fetch_add(1, Ordering::SeqCst);
            self.signal.notify_one();
        }
    }

    impl Wakes {
        fn count(&self) -> usize {
            self.count.load(Ordering::SeqCst)
        }
    }

    /// A marked stream to a loopback listener, and the listener's end.
    async fn pair() -> (Box<dyn TunnelStream>, ReadMark, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (accepted, connected) = tokio::join!(
            listener.accept(),
            SystemEndpointTransport.connect_marked("127.0.0.1", port)
        );
        let (far, _) = accepted.unwrap();
        far.set_nodelay(true).unwrap();
        let (endpoint, mark) = connected.unwrap();
        (endpoint.stream, mark.expect("a mark on this platform"), far)
    }

    /// A loopback stream marked through [`marked`], and the listener's end.
    async fn direct_pair() -> (Box<dyn TunnelStream>, ReadMark, TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (accepted, connected) = tokio::join!(listener.accept(), TcpStream::connect(address));
        let (far, _) = accepted.unwrap();
        far.set_nodelay(true).unwrap();
        let (stream, mark) = marked(connected.unwrap());
        (stream, mark.expect("a mark on this platform"), far)
    }

    fn poll_read(
        stream: &mut Box<dyn TunnelStream>,
        wakes: &Arc<Wakes>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let waker = std::task::Waker::from(wakes.clone());
        Pin::new(&mut **stream).poll_read(&mut Context::from_waker(&waker), buf)
    }

    /// Blocks until `bytes` are buffered on the marked socket, without
    /// taking them. With the mark above `bytes`, a blocking peek of exactly
    /// `bytes` returns only once all of them are there.
    fn wait_until_buffered(mark: &ReadMark, bytes: usize) {
        let socket = mark.socket().unwrap();
        let socket = socket2::SockRef::from(&*socket);
        socket.set_nonblocking(false).unwrap();
        let mut peeked = vec![MaybeUninit::uninit(); bytes];
        let got = socket.peek(&mut peeked).unwrap();
        socket.set_nonblocking(true).unwrap();
        assert_eq!(got, bytes);
    }

    fn block() -> Vec<u8> {
        (0..BLOCK).map(|i| (i % 251) as u8).collect()
    }

    /// A block written in i2pd's pieces wakes a reader marked at the block
    /// size once, with every piece in the socket before the next is written
    /// and the runtime polling its I/O between pieces.
    #[tokio::test]
    async fn a_mark_at_the_block_size_wakes_the_reader_once_per_block() {
        if !MARKABLE {
            return;
        }
        let (mut stream, mark, mut far) = direct_pair().await;
        mark.set(BLOCK);
        let wakes = Arc::new(Wakes::default());
        let mut storage = vec![0; BLOCK];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(poll_read(&mut stream, &wakes, &mut buf).is_pending());

        let data = block();
        let pieces: Vec<&[u8]> = data.chunks(PIECE).collect();
        let (last, first) = pieces.split_last().unwrap();
        let mut written = 0;
        for piece in first {
            far.write_all(piece).await.unwrap();
            written += piece.len();
            wait_until_buffered(&mark, written);
            tokio::task::yield_now().await;
            assert_eq!(wakes.count(), 0, "woken with {written} bytes buffered");
        }
        far.write_all(last).await.unwrap();
        wakes.signal.notified().await;
        assert_eq!(wakes.count(), 1);
        assert!(poll_read(&mut stream, &wakes, &mut buf).is_ready());
        assert_eq!(buf.filled(), &data[..]);
    }

    /// The same pieces wake a reader marked at 1 for each piece.
    #[tokio::test]
    async fn a_mark_at_one_wakes_the_reader_per_piece() {
        if !MARKABLE {
            return;
        }
        let (mut stream, mark, mut far) = pair().await;
        mark.set(1);
        let wakes = Arc::new(Wakes::default());
        let mut storage = vec![0; BLOCK];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(poll_read(&mut stream, &wakes, &mut buf).is_pending());

        let data = block();
        for piece in data.chunks(PIECE) {
            let want = buf.filled().len() + piece.len();
            far.write_all(piece).await.unwrap();
            // The last read was pending, so each piece needs a wake.
            while buf.filled().len() < want {
                wakes.signal.notified().await;
                while buf.remaining() > 0 {
                    match poll_read(&mut stream, &wakes, &mut buf) {
                        Poll::Ready(read) => read.unwrap(),
                        Poll::Pending => break,
                    }
                }
            }
        }
        assert_eq!(buf.filled(), &data[..]);
        assert!(wakes.count() > 1, "woken {} times", wakes.count());
    }

    /// A read into an uninitialised buffer larger than the data initialises
    /// only the bytes it read.
    #[tokio::test]
    async fn a_read_leaves_the_unfilled_tail_uninitialised() {
        if !MARKABLE {
            return;
        }
        let (mut stream, _mark, mut far) = direct_pair().await;
        far.write_all(b"from the far side").await.unwrap();
        let mut storage = [MaybeUninit::uninit(); 4096];
        let mut buf = ReadBuf::uninit(&mut storage);
        std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_read(cx, &mut buf))
            .await
            .unwrap();
        assert_eq!(buf.filled(), b"from the far side");
        assert_eq!(buf.initialized().len(), buf.filled().len());
    }

    /// The end of the stream below the mark wakes the reader, which reads
    /// the bytes and then the end.
    #[tokio::test]
    async fn the_end_below_the_mark_wakes_the_reader() {
        if !MARKABLE {
            return;
        }
        let (mut stream, mark, mut far) = pair().await;
        mark.set(BLOCK);
        let wakes = Arc::new(Wakes::default());
        let mut storage = vec![0; BLOCK];
        let mut buf = ReadBuf::new(&mut storage);
        assert!(poll_read(&mut stream, &wakes, &mut buf).is_pending());

        far.write_all(b"short of the mark").await.unwrap();
        far.shutdown().await.unwrap();
        wakes.signal.notified().await;
        let Poll::Ready(read) = poll_read(&mut stream, &wakes, &mut buf) else {
            panic!("the woken read is not ready");
        };
        read.unwrap();
        assert_eq!(buf.filled(), b"short of the mark");
        let Poll::Ready(read) = poll_read(&mut stream, &wakes, &mut buf) else {
            panic!("the end is not ready");
        };
        read.unwrap();
        assert_eq!(buf.filled(), b"short of the mark");
    }

    /// Bytes go both ways unchanged, a write past the send buffer is taken
    /// in part, vectored writes keep their order, and shutting down the
    /// write side ends the peer's read.
    #[tokio::test]
    async fn the_marked_stream_carries_bytes_both_ways() {
        if !MARKABLE {
            return;
        }
        let (mut stream, _mark, mut far) = pair().await;
        far.write_all(b"from the far side").await.unwrap();
        let mut answer = [0; 17];
        stream.read_exact(&mut answer).await.unwrap();
        assert_eq!(&answer, b"from the far side");

        let big: Vec<u8> = (0..32 << 20).map(|i: usize| (i % 253) as u8).collect();
        let first = std::future::poll_fn(|cx| Pin::new(&mut *stream).poll_write(cx, &big))
            .await
            .unwrap();
        assert!(first > 0 && first < big.len(), "took {first} bytes");

        let reader = tokio::spawn(async move {
            let mut received = Vec::new();
            far.read_to_end(&mut received).await.unwrap();
            received
        });
        stream.write_all(&big[first..]).await.unwrap();
        assert!(stream.is_write_vectored());
        let parts: [&[u8]; 3] = [b"one", b"two", b"three"];
        let mut slices: Vec<io::IoSlice<'_>> = parts.iter().map(|p| io::IoSlice::new(p)).collect();
        let mut slices = &mut slices[..];
        while !slices.is_empty() {
            let wrote = stream.write_vectored(slices).await.unwrap();
            io::IoSlice::advance_slices(&mut slices, wrote);
        }
        stream.shutdown().await.unwrap();

        let received = reader.await.unwrap();
        assert_eq!(received.len(), big.len() + 11);
        assert!(received[..big.len()] == big[..]);
        assert_eq!(&received[big.len()..], b"onetwothree");
    }

    /// Dropping the stream closes the socket while a mark is still held,
    /// and the mark then does nothing.
    #[tokio::test]
    async fn dropping_the_stream_closes_the_socket_under_a_live_mark() {
        if !MARKABLE {
            return;
        }
        let (stream, mark, mut far) = direct_pair().await;
        let kept = mark.clone();
        drop(mark);
        drop(stream);
        let mut byte = [0; 1];
        assert_eq!(far.read(&mut byte).await.unwrap(), 0);
        assert!(kept.socket().is_none());
        kept.set(BLOCK);
    }
}
