//! Bytes from a hostile proxy: cut short, oversized, or cut very fine.
use super::{tests::*, *};
use bytes::Buf;
use h3::{
    error::{Code, ConnectionError, ErrorCause, FrameKind, LocalError},
    quic::{
        self, ConnectionErrorIncoming, RecvStream as _, StreamErrorIncoming, StreamId, WriteBuf,
    },
};
use std::{
    cell::Cell,
    collections::VecDeque,
    pin::pin,
    rc::Rc,
    sync::atomic::AtomicUsize,
    task::{Context, Poll, Waker},
};
use tokio::io::AsyncReadExt;

/// The vendored buffer has no dependents here but these tests, which reach it
/// by path because the crate keeps it private.
#[rustfmt::skip]
#[allow(dead_code, clippy::all)]
#[path = "../../vendor/h3/src/buf.rs"]
mod vendored_buf;

/// A control stream's type and an empty SETTINGS frame.
const CONTROL: &[u8] = &[0x00, 0x04, 0x00];
/// HEADERS holding `:status: 103`, from the QPACK static table.
const STATUS_103: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd8];
/// HEADERS holding `:status: 200`, from the QPACK static table.
const STATUS_200: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];
/// HEADERS holding an empty field section, so no `:status`.
const NO_STATUS: &[u8] = &[0x01, 0x02, 0x00, 0x00];
/// The length 65537, one more than a frame that is held whole may declare.
const TOO_LONG: &[u8] = &[0x80, 0x01, 0x00, 0x01];

// ---- A real QUIC peer that writes raw bytes ----

fn provider_for(server: &quinn::Endpoint) -> Http3TunnelProvider {
    let spec = Http3TunnelSpec {
        proxy_config_id: "raw-peer".into(),
        revision: "1".into(),
        host: "127.0.0.1".into(),
        port: server.local_addr().unwrap().port(),
        credentials: None,
        request_timeout: LONGEST_DEADLINE,
    };
    Http3TunnelProvider::with_root_certificates(spec, roots()).unwrap()
}

#[derive(Default)]
struct RawPeer {
    control: Vec<u8>,
    end_control: bool,
    response: Vec<u8>,
    end_response: bool,
}

impl RawPeer {
    /// Serves one connection, then returns the code the client closed it with.
    fn start(self) -> (Http3TunnelProvider, JoinHandle<Option<u64>>) {
        let endpoint = server_endpoint();
        let provider = provider_for(&endpoint);
        let task = tokio::spawn(async move {
            let connection = endpoint.accept().await.unwrap().await.unwrap();
            let mut control = connection.open_uni().await.unwrap();
            // The client may close at any byte; the close code is the result.
            let _ = control.write_all(&self.control).await;
            if self.end_control {
                let _ = control.finish();
            }
            let request = connection.accept_bi().await;
            let _held = match request {
                Ok((mut send, receive)) => {
                    let _ = send.write_all(&self.response).await;
                    if self.end_response {
                        let _ = send.finish();
                    }
                    Some((send, receive))
                }
                Err(_) => None,
            };
            match connection.closed().await {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    Some(close.error_code.into_inner())
                }
                _ => None,
            }
        });
        (provider, task)
    }

    fn answering(response: &[&[u8]], end_response: bool) -> Self {
        Self {
            control: CONTROL.to_vec(),
            response: response.concat(),
            end_response,
            ..Self::default()
        }
    }
}

#[tokio::test]
async fn data_cut_short_by_the_peer_is_an_error() {
    let (provider, peer) = RawPeer::answering(&[STATUS_200, &[0x00, 0x01]], true).start();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    assert!(stream.read(&mut [0; 8]).await.is_err());
    assert!(stream.read(&mut [0; 8]).await.is_err());
    assert_eq!(peer.await.unwrap(), Some(Code::H3_FRAME_ERROR.value()));
    provider.shutdown().await;
}

/// An empty DATA frame is no end: only the end of the stream is.
#[tokio::test]
async fn empty_data_frames_do_not_end_the_body() {
    let (provider, peer) = RawPeer::answering(
        &[
            STATUS_200,
            &[0x00, 0x00],
            b"\x00\x03abc",
            &[0x00, 0x00, 0x00, 0x00],
            b"\x00\x03def",
            &[0x00, 0x00],
        ],
        true,
    )
    .start();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    let mut body = Vec::new();
    stream.read_to_end(&mut body).await.unwrap();
    assert_eq!(body, b"abcdef");
    provider.shutdown().await;
    peer.await.unwrap();
}

#[tokio::test]
async fn bytes_before_the_cut_are_delivered_first() {
    let (provider, peer) = RawPeer::answering(&[STATUS_200, &[0x00, 0x05], b"abc"], true).start();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    let mut bytes = [0; 3];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"abc");
    assert!(stream.read(&mut [0; 8]).await.is_err());
    assert_eq!(peer.await.unwrap(), Some(Code::H3_FRAME_ERROR.value()));
    provider.shutdown().await;
}

// Each stream is ended after the frame header, so a client that waited for the
// payload would close with another code.
#[tokio::test]
async fn oversized_control_frames_are_refused_from_their_header() {
    for ty in [0x03, 0x04, 0x05, 0x07, 0x0d] {
        let peer = RawPeer {
            control: [CONTROL, &[ty], TOO_LONG].concat(),
            end_control: true,
            ..RawPeer::default()
        };
        let (provider, peer) = peer.start();
        // The session may already be closing when this returns.
        let _ = provider.prepare().await;
        assert_eq!(
            peer.await.unwrap(),
            Some(Code::H3_EXCESSIVE_LOAD.value()),
            "frame type {ty:#x}"
        );
        provider.shutdown().await;
    }
}

#[tokio::test]
async fn oversized_response_headers_are_refused_from_their_header() {
    let (provider, peer) = RawPeer::answering(&[&[0x01], TOO_LONG], true).start();
    assert!(matches!(
        provider.dial("destination.invalid", 563).await,
        Err(TunnelError::Http3Connect {
            cause: crate::Http3Cause::Response,
            ..
        })
    ));
    assert_eq!(peer.await.unwrap(), Some(Code::H3_EXCESSIVE_LOAD.value()));
    provider.shutdown().await;
}

#[tokio::test]
async fn oversized_frames_after_connect_are_refused_from_their_header() {
    let (provider, peer) = RawPeer::answering(&[STATUS_200, &[0x01], TOO_LONG], true).start();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    assert!(stream.read(&mut [0; 8]).await.is_err());
    assert_eq!(peer.await.unwrap(), Some(Code::H3_EXCESSIVE_LOAD.value()));
    provider.shutdown().await;
}

#[tokio::test]
async fn a_control_frame_too_short_for_its_field_is_malformed() {
    for ty in [0x03, 0x05, 0x07, 0x0d] {
        let peer = RawPeer {
            control: [CONTROL, &[ty, 0x00]].concat(),
            end_control: true,
            ..RawPeer::default()
        };
        let (provider, peer) = peer.start();
        let _ = provider.prepare().await;
        assert_eq!(
            peer.await.unwrap(),
            Some(Code::H3_FRAME_ERROR.value()),
            "frame type {ty:#x}"
        );
        provider.shutdown().await;
    }
}

/// The malformed section arrives with the interim one, on a stream left open.
#[tokio::test]
async fn a_malformed_buffered_response_is_a_dial_error() {
    let (provider, peer) = RawPeer::answering(&[STATUS_103, NO_STATUS], false).start();
    assert!(matches!(
        provider.dial("destination.invalid", 563).await,
        Err(TunnelError::Http3Connect {
            cause: crate::Http3Cause::Response,
            ..
        })
    ));
    provider.shutdown().await;
    peer.await.unwrap();
}

#[tokio::test]
async fn stopping_a_stream_while_it_is_read_reaches_the_peer() {
    const CODE: u64 = 0x10c;
    let server = server_endpoint();
    let address = server.local_addr().unwrap();
    let provider = provider_for(&server);
    let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let stopped = tokio::sync::Notify::new();

    let peer = async {
        let connection = server.accept().await.unwrap().await.unwrap();
        let mut send = connection.open_uni().await.unwrap();
        send.write_all(b"a").await.unwrap();
        stopped.notified().await;
        send.write_all(b"b").await.unwrap();
        send.stopped().await.unwrap().map(|code| code.into_inner())
    };
    let reader = async {
        let connection = client
            .connect_with(provider.config.clone(), address, "127.0.0.1")
            .unwrap()
            .await
            .unwrap();
        let mut connection = h3_quinn::Connection::new(connection);
        let mut receive =
            poll_fn(|cx| quic::Connection::<Bytes>::poll_accept_recv(&mut connection, cx))
                .await
                .unwrap();
        let first = poll_fn(|cx| receive.poll_data(cx)).await.unwrap();
        assert_eq!(first.as_deref(), Some(&b"a"[..]));
        let id = receive.recv_id();
        // Nothing more was sent, so this read now holds the stream.
        poll_fn(|cx| {
            assert!(receive.poll_data(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        assert_eq!(receive.recv_id(), id);
        receive.stop_sending(CODE);
        stopped.notify_one();
        poll_fn(|cx| receive.poll_data(cx)).await.unwrap();
        (connection, receive)
    };
    let (code, _held) = tokio::join!(peer, reader);
    assert_eq!(code, Some(CODE));
}

// ---- A scripted transport, which counts what the client reads and keeps ----

/// Counts the received chunks that are still alive.
struct Chunk {
    bytes: Vec<u8>,
    alive: Arc<AtomicUsize>,
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        self.alive.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct StreamScript {
    chunks: VecDeque<Bytes>,
    ended: bool,
    /// Once the chunks are read, the transport fails for a cause of its own.
    failed: bool,
    pulled: usize,
}

/// A stream whose receive side plays a script and whose send side discards.
#[derive(Clone, Default)]
struct ScriptedStream {
    script: Arc<Mutex<StreamScript>>,
    alive: Arc<AtomicUsize>,
}

impl ScriptedStream {
    fn push(&self, bytes: &[u8]) {
        self.alive.fetch_add(1, Ordering::SeqCst);
        let chunk = Bytes::from_owner(Chunk {
            bytes: bytes.to_vec(),
            alive: self.alive.clone(),
        });
        self.script.lock().unwrap().chunks.push_back(chunk);
    }

    fn end(&self) {
        self.script.lock().unwrap().ended = true;
    }

    fn pulled(&self) -> usize {
        self.script.lock().unwrap().pulled
    }

    /// Chunks the client has read and still keeps.
    fn kept(&self) -> usize {
        self.alive.load(Ordering::SeqCst) - self.script.lock().unwrap().chunks.len()
    }
}

impl quic::RecvStream for ScriptedStream {
    type Buf = Bytes;

    fn poll_data(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<Option<Bytes>, StreamErrorIncoming>> {
        let mut script = self.script.lock().unwrap();
        match script.chunks.pop_front() {
            Some(chunk) => {
                script.pulled += 1;
                Poll::Ready(Ok(Some(chunk)))
            }
            None if script.failed => Poll::Ready(Err(StreamErrorIncoming::Unknown(Box::new(
                std::io::Error::from(std::io::ErrorKind::Other),
            )))),
            None if script.ended => Poll::Ready(Ok(None)),
            None => Poll::Pending,
        }
    }

    fn stop_sending(&mut self, _: u64) {}

    fn recv_id(&self) -> StreamId {
        StreamId::try_from(0).unwrap()
    }
}

impl quic::SendStream<Bytes> for ScriptedStream {
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn send_data<T: Into<WriteBuf<Bytes>>>(&mut self, _: T) -> Result<(), StreamErrorIncoming> {
        Ok(())
    }

    fn poll_finish(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        Poll::Ready(Ok(()))
    }

    fn reset(&mut self, _: u64) {}

    fn send_id(&self) -> StreamId {
        StreamId::try_from(0).unwrap()
    }
}

impl quic::BidiStream<Bytes> for ScriptedStream {
    type SendStream = Self;
    type RecvStream = Self;

    fn split(self) -> (Self, Self) {
        (self.clone(), self)
    }
}

/// A connection with one peer control stream and one request stream.
#[derive(Clone, Default)]
struct ScriptedConnection {
    control: ScriptedStream,
    request: ScriptedStream,
    control_accepted: Arc<AtomicBool>,
    request_accepted: Arc<AtomicBool>,
    closed: Arc<Mutex<Option<Code>>>,
}

impl quic::OpenStreams<Bytes> for ScriptedConnection {
    type BidiStream = ScriptedStream;
    type SendStream = ScriptedStream;

    fn poll_open_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<ScriptedStream, StreamErrorIncoming>> {
        Poll::Ready(Ok(self.request.clone()))
    }

    fn poll_open_send(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<ScriptedStream, StreamErrorIncoming>> {
        Poll::Ready(Ok(ScriptedStream::default()))
    }

    fn close(&mut self, code: Code, _: &[u8]) {
        self.closed.lock().unwrap().get_or_insert(code);
    }
}

impl quic::Connection<Bytes> for ScriptedConnection {
    type RecvStream = ScriptedStream;
    type OpenStreams = Self;

    fn poll_accept_recv(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<ScriptedStream, ConnectionErrorIncoming>> {
        if self.control_accepted.swap(true, Ordering::SeqCst) {
            return Poll::Pending;
        }
        Poll::Ready(Ok(self.control.clone()))
    }

    fn poll_accept_bidi(
        &mut self,
        _: &mut Context<'_>,
    ) -> Poll<Result<ScriptedStream, ConnectionErrorIncoming>> {
        if self.request_accepted.swap(true, Ordering::SeqCst) {
            return Poll::Pending;
        }
        Poll::Ready(Ok(self.request.clone()))
    }

    fn opener(&self) -> Self {
        self.clone()
    }
}

/// Polls once. Nothing wakes a script, so what is pending now stays pending.
pub(super) fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    pin!(future).poll(&mut Context::from_waker(Waker::noop()))
}

fn ready<F: Future>(future: F) -> F::Output {
    match poll_once(future) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("the script has all this needs"),
    }
}

type ScriptedRequest = h3::client::RequestStream<ScriptedStream, Bytes>;

struct ScriptedClient {
    peer: ScriptedConnection,
    driver: h3::client::Connection<ScriptedConnection, Bytes>,
    request: ScriptedRequest,
    _sender: h3::client::SendRequest<ScriptedConnection, Bytes>,
}

impl ScriptedClient {
    fn connect() -> Self {
        let peer = ScriptedConnection::default();
        peer.control.push(CONTROL);
        // The client opens the request stream; the peer opens none.
        peer.request_accepted.store(true, Ordering::SeqCst);
        let mut builder = h3::client::builder();
        builder.max_field_section_size(MAX_RESPONSE_HEADERS);
        let (driver, mut sender) = ready(builder.build(peer.clone())).unwrap();
        let request = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("destination.invalid:563")
            .version(http::Version::HTTP_3)
            .body(())
            .unwrap();
        let request = ready(sender.send_request(request)).unwrap();
        Self {
            peer,
            driver,
            request,
            _sender: sender,
        }
    }

    /// Lets the driver read all there is. Returns whether it goes on.
    fn drive(&mut self) -> bool {
        poll_once(poll_fn(|cx| self.driver.poll_close(cx))).is_pending()
    }

    fn closed_with(&self) -> Option<Code> {
        *self.peer.closed.lock().unwrap()
    }

    fn respond(&mut self) {
        self.peer.request.push(STATUS_200);
        assert_eq!(ready(self.request.recv_response()).unwrap().status(), 200);
    }

    fn data(&mut self) -> Option<Bytes> {
        ready(self.request.recv_data())
            .unwrap()
            .map(|mut data| data.copy_to_bytes(data.remaining()))
    }
}

#[test]
fn tiny_data_frames_are_read_no_faster_than_they_are_consumed() {
    const FRAMES: usize = 200;
    let mut client = ScriptedClient::connect();
    client.respond();
    for chunk in 0..100u8 {
        let frames: Vec<u8> = (0..FRAMES).flat_map(|_| [0x00, 0x01, chunk]).collect();
        client.peer.request.push(&frames);
    }
    for chunk in 0..3u8 {
        for _ in 0..FRAMES {
            assert_eq!(client.data().as_deref(), Some(&[chunk][..]));
            // The response, and the chunks the bytes so far came in.
            assert_eq!(client.peer.request.pulled(), 2 + usize::from(chunk));
        }
    }
    assert!(client.peer.request.kept() <= 1);
}

/// An unknown frame of 1200 chunks of 1000 bytes: its header, then a chunk.
const UNKNOWN_HEADER: &[u8] = &[0x21, 0x80, 0x12, 0x4f, 0x80];
const UNKNOWN_CHUNKS: usize = 1200;

fn push_unknown_frame(stream: &ScriptedStream) {
    stream.push(UNKNOWN_HEADER);
    for _ in 0..UNKNOWN_CHUNKS {
        stream.push(&[0; 1000]);
    }
}

#[test]
fn unknown_frames_are_discarded_as_they_arrive() {
    let mut client = ScriptedClient::connect();

    push_unknown_frame(&client.peer.control);
    assert!(client.drive());
    assert_eq!(client.peer.control.kept(), 0);

    push_unknown_frame(&client.peer.request);
    assert!(poll_once(client.request.recv_response()).is_pending());
    assert_eq!(client.peer.request.kept(), 0);
    client.respond();

    push_unknown_frame(&client.peer.request);
    assert!(poll_once(client.request.recv_data()).is_pending());
    assert_eq!(client.peer.request.kept(), 0);
    client.peer.request.push(b"\x00\x04next");
    assert_eq!(client.data().as_deref(), Some(&b"next"[..]));

    // One that never completes: 4 GiB declared, then the end of the stream.
    client
        .peer
        .request
        .push(&[0x21, 0xc0, 0, 0, 1, 0, 0, 0, 0, 0xff]);
    client.peer.request.end();
    assert!(matches!(
        poll_once(client.request.recv_data()),
        Poll::Ready(Err(_))
    ));
    assert!(!client.drive());
    assert_eq!(
        *client.peer.closed.lock().unwrap(),
        Some(Code::H3_FRAME_ERROR)
    );
}

#[test]
fn an_unknown_frame_cut_short_is_malformed() {
    let mut client = ScriptedClient::connect();
    client.respond();
    client.peer.request.push(&[0x21, 0x04, 0x00]);
    client.peer.request.end();
    assert!(ready(client.request.recv_data()).is_err());
    assert!(!client.drive());
    assert_eq!(client.closed_with(), Some(Code::H3_FRAME_ERROR));
}

#[test]
fn frames_of_other_types_are_skipped_whole() {
    let mut client = ScriptedClient::connect();
    client.respond();
    // Type 22, which nothing defines, and 95, which is reserved.
    for header in [&[0x16, 0x06][..], &[0x40, 0x5f, 0x06]] {
        client.peer.request.push(&[header, &[0; 6]].concat());
        client.peer.request.push(b"\x00\x04next");
        assert_eq!(client.data().as_deref(), Some(&b"next"[..]));
    }
}

/// 65536 bytes are waited for; one more is refused from the header alone.
#[test]
fn the_payload_bound_is_exact() {
    const LARGEST: &[u8] = &[0x80, 0x01, 0x00, 0x00];
    for ty in [0x03, 0x04, 0x05, 0x07, 0x0d] {
        let mut client = ScriptedClient::connect();
        client.peer.control.push(&[&[ty], LARGEST].concat());
        assert!(client.drive(), "frame type {ty:#x}");
        let mut client = ScriptedClient::connect();
        client.peer.control.push(&[&[ty], TOO_LONG].concat());
        assert!(!client.drive(), "frame type {ty:#x}");
        assert_eq!(
            client.closed_with(),
            Some(Code::H3_EXCESSIVE_LOAD),
            "frame type {ty:#x}"
        );
    }
    let mut client = ScriptedClient::connect();
    client.peer.request.push(&[&[0x01], LARGEST].concat());
    assert!(poll_once(client.request.recv_response()).is_pending());
    let mut client = ScriptedClient::connect();
    client.peer.request.push(&[&[0x01], TOO_LONG].concat());
    assert!(ready(client.request.recv_response()).is_err());
    assert!(!client.drive());
    assert_eq!(client.closed_with(), Some(Code::H3_EXCESSIVE_LOAD));
}

#[test]
fn asking_for_trailers_inside_a_data_frame_is_an_error() {
    let mut client = ScriptedClient::connect();
    client.respond();
    client.peer.request.push(b"\x00\x04ab");
    assert_eq!(client.data().as_deref(), Some(&b"ab"[..]));
    assert!(ready(client.request.recv_trailers()).is_err());
    let error = ready(poll_fn(|cx| client.driver.poll_close(cx)));
    assert!(matches!(local_cause(&error), ErrorCause::UnreadPayload));
    assert_eq!(client.closed_with(), Some(Code::H3_FRAME_UNEXPECTED));
}

/// Why this end closed the connection.
fn local_cause(error: &ConnectionError) -> &ErrorCause {
    match error {
        ConnectionError::Local {
            error: LocalError::Application { reason, .. },
            ..
        } => reason,
        other => panic!("closed by this end: {other:?}"),
    }
}

#[test]
fn a_frame_out_of_place_is_named_by_type() {
    let mut client = ScriptedClient::connect();
    // The server's MAX_PUSH_ID, which only a client sends.
    client.peer.control.push(&[0x0d, 0x01, 0x05]);
    let error = ready(poll_fn(|cx| client.driver.poll_close(cx)));
    let cause = local_cause(&error);
    assert!(matches!(
        cause,
        ErrorCause::NotForClient(FrameKind::MaxPushId { id: 5 })
    ));
    assert_eq!(
        cause.to_string(),
        "on client control stream: MaxPushId(push 5)"
    );
}

#[test]
fn a_transport_failure_h3_has_no_name_for_keeps_its_source() {
    let mut client = ScriptedClient::connect();
    client.peer.control.script.lock().unwrap().failed = true;
    let error = ready(poll_fn(|cx| client.driver.poll_close(cx)));
    let ErrorCause::ControlStream(source) = local_cause(&error) else {
        panic!("the control stream failed: {error:?}");
    };
    assert!(source.downcast_ref::<std::io::Error>().is_some());
    assert_eq!(client.closed_with(), Some(Code::H3_CLOSED_CRITICAL_STREAM));
}

#[test]
fn an_incomplete_frame_cut_fine_keeps_few_chunks() {
    let mut client = ScriptedClient::connect();
    // 64 KiB of HEADERS, the most that is held, one byte at a time.
    client.peer.request.push(&[0x01, 0x80, 0x01, 0x00, 0x00]);
    for _ in 0..4096 {
        client.peer.request.push(&[0]);
    }
    assert!(poll_once(client.request.recv_response()).is_pending());
    assert!(client.peer.request.kept() <= 2);
}

#[test]
fn reading_on_after_data_behind_trailers_stays_an_error() {
    let mut client = ScriptedClient::connect();
    client.respond();
    client
        .peer
        .request
        .push(&[NO_STATUS, b"\x00\x05late!"].concat());
    assert_eq!(client.data(), None);
    assert!(ready(client.request.recv_trailers()).is_err());
    assert!(ready(client.request.recv_trailers()).is_err());
    assert!(!client.drive());
    assert_eq!(
        *client.peer.closed.lock().unwrap(),
        Some(Code::H3_FRAME_UNEXPECTED)
    );
}

#[test]
fn a_request_without_headers_does_not_hold_up_a_server_shutdown() {
    let peer = ScriptedConnection::default();
    // The client's GOAWAY: the server ends once its requests have.
    peer.control.push(&[CONTROL, &[0x07, 0x01, 0x00]].concat());
    peer.request.end();
    let mut server: h3::server::Connection<ScriptedConnection, Bytes> =
        ready(h3::server::builder().build(peer)).unwrap();
    let resolver = ready(server.accept()).unwrap().expect("one request");
    assert!(poll_once(server.accept()).is_pending());
    assert!(ready(resolver.resolve_request()).is_err());
    assert!(ready(server.accept()).unwrap().is_none());
}

/// A chunk that counts how often its length is asked for.
struct CountedLength(Rc<Cell<usize>>);

impl Buf for CountedLength {
    fn remaining(&self) -> usize {
        self.0.set(self.0.get() + 1);
        1
    }

    fn chunk(&self) -> &[u8] {
        &[0]
    }

    fn advance(&mut self, _: usize) {}
}

#[test]
fn buffered_length_does_not_visit_the_chunks() {
    let asked = Rc::new(Cell::new(0));
    let mut buffer = vendored_buf::BufList::new();
    for _ in 0..1000 {
        buffer.push(CountedLength(asked.clone()));
    }
    asked.set(0);
    assert_eq!(buffer.remaining(), 1000);
    assert_eq!(buffer.cursor().remaining(), 1000);
    assert_eq!(asked.get(), 0);
}
