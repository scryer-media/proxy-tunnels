use super::*;
use bytes::Buf;
use std::sync::atomic::AtomicUsize;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    task::JoinSet,
};

use super::{
    peer_tests::poll_once,
    stream::{TunnelStreamFault, WRITE_CHUNK},
};
use crate::test_support::ClockHold;

const CA: &[u8] = include_bytes!("../../tests/fixtures/http3/ca.der");
const CERT: &[u8] = include_bytes!("../../tests/fixtures/http3/server.der");
const KEY: &[u8] = include_bytes!("../../tests/fixtures/http3/server-key.der");

/// Connections one fixture serves at a time. A test opens up to five.
const MAX_FIXTURE_CONNECTIONS: usize = 16;
/// Requests one fixture connection serves at a time: what a provider may open.
const MAX_FIXTURE_REQUESTS: usize = MAX_STREAMS;
/// Destinations one fixture records. A test reads back up to twenty.
const MAX_RECORDED_AUTHORITIES: usize = 256;

/// Bytes one stream takes from a client before the fixture reads any.
const FIXTURE_STREAM_WINDOW: usize = 1024 * 1024;
/// The dial budget where none is under test: the longest a spec may ask for.
pub(super) const LONGEST_DEADLINE: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
enum Mode {
    Echo,
    Refuse(u16),
    Informational(Option<u16>),
    Hang,
    Reset,
    Trailers,
    LargeHeaders,
    AfterFin,
    NoRead,
    Goaway,
}

struct Fixture {
    endpoint: quinn::Endpoint,
    task: JoinHandle<()>,
    /// Destinations asked for with the right credentials.
    authorities: Arc<Mutex<Vec<String>>>,
    /// Requests refused for their credentials.
    rejected: Arc<AtomicUsize>,
    connections: Arc<AtomicUsize>,
    cancelled: Arc<AtomicUsize>,
    /// Signalled each time `authorities`, `rejected` or `cancelled` changes.
    changed: Arc<tokio::sync::Notify>,
}

pub(super) fn roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(CA.to_vec()))
        .unwrap();
    roots
}

/// A QUIC server on loopback with the fixture certificate.
pub(super) fn server_endpoint() -> quinn::Endpoint {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![rustls::pki_types::CertificateDer::from(CERT.to_vec())],
        rustls::pki_types::PrivateKeyDer::Pkcs8(KEY.to_vec().into()),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let mut config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams((MAX_FIXTURE_REQUESTS as u32).into());
    transport.stream_receive_window((FIXTURE_STREAM_WINDOW as u32).into());
    // Nothing here reads datagrams, so none may be queued.
    transport.datagram_receive_buffer_size(None);
    config.transport_config(Arc::new(transport));
    config.max_incoming(MAX_FIXTURE_CONNECTIONS);
    quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap()
}

impl Fixture {
    async fn start(mode: Mode) -> Self {
        let endpoint = server_endpoint();
        let server = endpoint.clone();
        let authorities = Arc::new(Mutex::new(Vec::new()));
        let rejected = Arc::new(AtomicUsize::new(0));
        let connections = Arc::new(AtomicUsize::new(0));
        let cancelled = Arc::new(AtomicUsize::new(0));
        let changed = Arc::new(tokio::sync::Notify::new());
        let recorded = authorities.clone();
        let rejections = rejected.clone();
        let count = connections.clone();
        let cancellations = cancelled.clone();
        let signal = changed.clone();
        let task = tokio::spawn(async move {
            let admitted = Arc::new(Semaphore::new(MAX_FIXTURE_CONNECTIONS));
            let mut tasks = JoinSet::new();
            loop {
                let incoming = tokio::select! {
                    incoming = server.accept() => incoming,
                    Some(_) = tasks.join_next() => continue,
                };
                let Some(incoming) = incoming else { break };
                // Held from before the handshake until the connection is done.
                let Ok(permit) = admitted.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let recorded = recorded.clone();
                let rejections = rejections.clone();
                let count = count.clone();
                let cancellations = cancellations.clone();
                let signal = signal.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    let Ok(connection) = incoming.await else {
                        return;
                    };
                    count.fetch_add(1, Ordering::SeqCst);
                    let Ok(mut h3) = h3::server::builder()
                        .build(h3_quinn::Connection::new(connection))
                        .await
                    else {
                        return;
                    };
                    let mut streams = JoinSet::new();
                    loop {
                        let accepted = tokio::select! {
                            accepted = h3.accept(), if streams.len() < MAX_FIXTURE_REQUESTS => accepted,
                            Some(_) = streams.join_next() => continue,
                        };
                        let Ok(Some(resolver)) = accepted else { break };
                        if matches!(mode, Mode::Goaway) {
                            h3.shutdown(1).await.unwrap();
                        }
                        let recorded = recorded.clone();
                        let rejections = rejections.clone();
                        let cancellations = cancellations.clone();
                        let signal = signal.clone();
                        streams.spawn(async move {
                            let (request, mut stream) = resolver.resolve_request().await?;
                            assert_eq!(request.method(), http::Method::CONNECT);
                            assert!(request.uri().scheme().is_none());
                            assert!(request.uri().path_and_query().is_none());
                            let expected =
                                Http3ProxyCredentials::new("fixture".into(), "fixture-only".into())
                                    .unwrap()
                                    .header();
                            if request.headers().get(http::header::PROXY_AUTHORIZATION)
                                != Some(&expected)
                            {
                                rejections.fetch_add(1, Ordering::SeqCst);
                                signal.notify_waiters();
                                stream
                                    .send_response(
                                        http::Response::builder().status(407).body(()).unwrap(),
                                    )
                                    .await?;
                                stream.finish().await?;
                                return Ok::<_, h3::error::StreamError>(());
                            }
                            {
                                let mut recorded = recorded.lock().unwrap();
                                if recorded.len() < MAX_RECORDED_AUTHORITIES {
                                    recorded.push(request.uri().authority().unwrap().to_string());
                                }
                            }
                            signal.notify_waiters();
                            if matches!(mode, Mode::Informational(_)) {
                                for status in [100, 103] {
                                    stream
                                        .send_response(
                                            http::Response::builder()
                                                .status(status)
                                                .body(())
                                                .unwrap(),
                                        )
                                        .await?;
                                }
                            }
                            if matches!(mode, Mode::Hang | Mode::Informational(None)) {
                                if stream.recv_data().await.is_err() {
                                    cancellations.fetch_add(1, Ordering::SeqCst);
                                    signal.notify_waiters();
                                }
                                return Ok(());
                            }
                            let mut response = http::Response::builder().status(
                                if let Mode::Refuse(status) | Mode::Informational(Some(status)) =
                                    mode
                                {
                                    status
                                } else {
                                    200
                                },
                            );
                            if matches!(mode, Mode::LargeHeaders) {
                                response = response.header("x-padding", "x".repeat(32 * 1024));
                            }
                            stream.send_response(response.body(()).unwrap()).await?;
                            match mode {
                                Mode::Refuse(_) | Mode::LargeHeaders => {
                                    stream.finish().await?;
                                }
                                Mode::Reset => {
                                    // Wait for DATA to prove the client accepted the response;
                                    // an immediate QUIC reset can discard unsent headers.
                                    let _ = stream.recv_data().await?;
                                    stream.stop_stream(h3::error::Code::H3_CONNECT_ERROR);
                                }
                                Mode::Trailers => {
                                    stream.send_trailers(http::HeaderMap::new()).await?;
                                }
                                Mode::AfterFin => {
                                    while stream.recv_data().await?.is_some() {}
                                    stream.send_data(Bytes::from_static(b"after-fin")).await?;
                                    stream.finish().await?;
                                }
                                Mode::NoRead => {
                                    std::future::pending::<()>().await;
                                }
                                Mode::Echo | Mode::Goaway | Mode::Informational(Some(200)) => {
                                    while let Some(mut data) = stream.recv_data().await? {
                                        stream
                                            .send_data(data.copy_to_bytes(data.remaining()))
                                            .await?;
                                    }
                                    stream.finish().await?;
                                }
                                Mode::Informational(Some(_)) => {
                                    stream.finish().await?;
                                }
                                Mode::Hang | Mode::Informational(None) => unreachable!(),
                            }
                            Ok(())
                        });
                    }
                });
            }
        });
        Self {
            endpoint,
            task,
            authorities,
            rejected,
            connections,
            cancelled,
            changed,
        }
    }

    /// Waits until `condition` holds. The fixture signals each change to what
    /// the condition reads, and the wait registers before each check.
    async fn wait_until(&self, mut condition: impl FnMut() -> bool) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if condition() {
                return;
            }
            changed.await;
        }
    }

    fn spec(&self) -> Http3TunnelSpec {
        Http3TunnelSpec {
            proxy_config_id: "h3-fixture".into(),
            revision: "1".into(),
            host: "127.0.0.1".into(),
            port: self.endpoint.local_addr().unwrap().port(),
            credentials: Some(
                Http3ProxyCredentials::new("fixture".into(), "fixture-only".into()).unwrap(),
            ),
            request_timeout: LONGEST_DEADLINE,
        }
    }

    fn provider(&self) -> Http3TunnelProvider {
        Http3TunnelProvider::with_root_certificates(self.spec(), roots()).unwrap()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.endpoint.close(0u32.into(), b"fixture stopped");
        self.task.abort();
    }
}

/// The fault an I/O error from a tunnel stream carries.
fn stream_fault(error: &std::io::Error) -> Option<TunnelStreamFault> {
    error.get_ref()?.downcast_ref().copied()
}

/// Dials a fixture that never gives a final response, and lets only the dial's
/// deadline end it. The handshake comes first, on a budget of its own, and the
/// clock stands still from then until the request is at the proxy.
async fn dial_past_its_deadline(
    fixture: &Fixture,
    provider: &Http3TunnelProvider,
) -> Result<Box<dyn TunnelStream>, TunnelError> {
    provider
        .session(tokio::time::Instant::now() + LONGEST_DEADLINE)
        .await
        .unwrap();
    tokio::time::pause();
    let hold = ClockHold::new();
    let (result, ()) = tokio::join!(provider.dial("pending.invalid", 563), async {
        fixture
            .wait_until(|| !fixture.authorities.lock().unwrap().is_empty())
            .await;
        drop(hold);
    });
    tokio::time::resume();
    result
}

async fn echo(provider: &Http3TunnelProvider, host: &str) {
    let mut stream = provider.dial(host, 563).await.unwrap();
    stream.write_all(b"article payload").await.unwrap();
    stream.flush().await.unwrap();
    let mut answer = [0; 15];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"article payload");
}

#[tokio::test]
async fn caller_bound_udp_carries_http3_traffic() {
    let fixture = Fixture::start(Mode::Echo).await;
    let factory = Arc::new(crate::endpoint::RecordingUdpFactory::default());
    let provider = fixture.provider().with_udp_factory(factory.clone());
    let mut stream = provider.dial("bound.invalid", 563).await.unwrap();
    stream.write_all(b"bound payload").await.unwrap();
    stream.flush().await.unwrap();
    let mut bytes = [0; 13];
    stream.read_exact(&mut bytes).await.unwrap();
    assert_eq!(&bytes, b"bound payload");
    {
        let addresses = factory.0.lock().unwrap();
        assert_eq!(addresses.len(), 1);
        assert_eq!(provider.source_address(), Some(addresses[0]));
    }
    provider.shutdown().await;
}

#[tokio::test]
async fn informational_responses_wait_for_final_connect_status() {
    let fixture = Fixture::start(Mode::Informational(Some(200))).await;
    let provider = fixture.provider();
    echo(&provider, "informational.invalid").await;
    provider.shutdown().await;

    let fixture = Fixture::start(Mode::Informational(Some(407))).await;
    let provider = fixture.provider();
    assert!(matches!(
        provider.dial("refused.invalid", 563).await,
        Err(TunnelError::Http3ProxyStatus { status: 407 })
    ));
    provider.shutdown().await;
}

#[tokio::test]
async fn informational_responses_do_not_extend_the_dial_deadline() {
    let fixture = Fixture::start(Mode::Informational(None)).await;
    let mut spec = fixture.spec();
    spec.request_timeout = Duration::from_millis(300);
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots()).unwrap();
    let result = dial_past_its_deadline(&fixture, &provider).await;
    assert!(matches!(result, Err(TunnelError::Http3Connect { cause, .. }) if is_deadline(cause)));
    fixture
        .wait_until(|| fixture.cancelled.load(Ordering::SeqCst) == 1)
        .await;
    assert_eq!(provider.permits.available_permits(), MAX_STREAMS);
    provider.shutdown().await;
}

/// Binds loopback sockets, and stops the clock from the bind for `hold_from`
/// on, so no deadline overtakes that address's handshake.
struct HoldingUdpFactory {
    hold_from: SocketAddr,
    hold: Mutex<Option<ClockHold>>,
}

impl crate::endpoint::UdpSocketFactory for HoldingUdpFactory {
    fn bind(&self, peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        if peer == self.hold_from {
            *self.hold.lock().unwrap() = Some(ClockHold::new());
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// The paused clock runs while the first address says nothing, so only its
/// share of the deadline ends that attempt.
#[tokio::test]
async fn blackholed_first_proxy_address_leaves_time_for_reachable_address() {
    // Supply the resolver result directly, without changing the host resolver.
    let blackhole = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let fixture = Fixture::start(Mode::Echo).await;
    let reachable = fixture.endpoint.local_addr().unwrap();
    let factory = Arc::new(HoldingUdpFactory {
        hold_from: reachable,
        hold: Mutex::new(None),
    });
    let provider = fixture.provider().with_udp_factory(factory.clone());
    let addresses = [blackhole.local_addr().unwrap(), reachable];
    tokio::time::pause();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    {
        let _connecting = provider.connect_lock.lock().await;
        provider
            .connect_addresses(&provider.spec.host, &addresses, deadline)
            .await
            .expect("first address must not consume the whole deadline");
    }
    let mut packet = [0; 2048];
    blackhole
        .recv_from(&mut packet)
        .await
        .expect("first address was attempted");
    echo(&provider, "never-resolve-locally.invalid").await;
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    tokio::time::resume();
    factory.hold.lock().unwrap().take();
    provider.shutdown().await;
}

#[tokio::test]
async fn forwards_names_and_ipv6_without_destination_dns_and_reuses_session() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = fixture.provider();
    echo(&provider, "never-resolve-locally.invalid").await;
    echo(&provider, "2001:db8::123").await;
    assert_eq!(
        *fixture.authorities.lock().unwrap(),
        ["never-resolve-locally.invalid:563", "[2001:db8::123]:563"]
    );
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    provider.shutdown().await;
}

#[tokio::test]
async fn concurrent_streams_are_independent() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = Arc::new(fixture.provider());
    let mut jobs = JoinSet::new();
    for index in 0..20 {
        let provider = provider.clone();
        jobs.spawn(async move {
            echo(&provider, &format!("destination-{index}.invalid")).await;
        });
    }
    while let Some(result) = jobs.join_next().await {
        result.unwrap();
    }
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.authorities.lock().unwrap().len(), 20);
    provider.shutdown().await;
}

#[tokio::test]
async fn verifies_untrusted_certificate_and_hostname() {
    let fixture = Fixture::start(Mode::Echo).await;
    let public = Http3TunnelProvider::new(fixture.spec()).unwrap();
    assert!(matches!(
        public.dial("destination.invalid", 563).await,
        Err(TunnelError::Http3Tls { .. })
    ));
    assert!(fixture.authorities.lock().unwrap().is_empty());
    public.shutdown().await;
    // The fixture does not serve this IP's name; connect_with can separate the
    // UDP endpoint and TLS name to prove the configured verifier checks names.
    let provider = fixture.provider();
    let endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let result = endpoint
        .connect_with(
            provider.config.clone(),
            fixture.endpoint.local_addr().unwrap(),
            "wrong.invalid",
        )
        .unwrap()
        .await;
    assert!(result.is_err());
    assert!(fixture.authorities.lock().unwrap().is_empty());
}

#[tokio::test]
async fn authentication_and_http_errors_do_not_retry_or_follow_redirects() {
    let fixture = Fixture::start(Mode::Echo).await;
    let mut spec = fixture.spec();
    spec.credentials = None;
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots()).unwrap();
    assert!(matches!(
        provider.dial("destination.invalid", 563).await,
        Err(TunnelError::Http3ProxyStatus { status: 407 })
    ));
    assert_eq!(fixture.rejected.load(Ordering::SeqCst), 1);
    assert!(fixture.authorities.lock().unwrap().is_empty());
    provider.shutdown().await;
    for status in [101, 302, 403, 502] {
        let fixture = Fixture::start(Mode::Refuse(status)).await;
        let provider = fixture.provider();
        assert!(
            matches!(provider.dial("destination.invalid", 563).await, Err(TunnelError::Http3ProxyStatus { status: actual }) if actual == status)
        );
        assert_eq!(fixture.authorities.lock().unwrap().len(), 1);
        provider.shutdown().await;
    }
}

#[tokio::test]
async fn dial_timeout_resets_request_and_releases_admission() {
    let fixture = Fixture::start(Mode::Hang).await;
    let mut spec = fixture.spec();
    spec.request_timeout = Duration::from_millis(150);
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots()).unwrap();
    let result = dial_past_its_deadline(&fixture, &provider).await;
    assert!(matches!(result, Err(TunnelError::Http3Connect { cause, .. }) if is_deadline(cause)));
    assert_eq!(provider.permits.available_permits(), MAX_STREAMS);
    fixture
        .wait_until(|| fixture.cancelled.load(Ordering::SeqCst) == 1)
        .await;
    provider.shutdown().await;
}

#[tokio::test]
async fn cancelling_dial_resets_only_its_stream() {
    let fixture = Fixture::start(Mode::Hang).await;
    let provider = Arc::new(fixture.provider());
    let cloned = provider.clone();
    let task = tokio::spawn(async move { cloned.dial("destination.invalid", 563).await });
    fixture
        .wait_until(|| !fixture.authorities.lock().unwrap().is_empty())
        .await;
    task.abort();
    let _ = task.await;
    fixture
        .wait_until(|| fixture.cancelled.load(Ordering::SeqCst) == 1)
        .await;
    assert_eq!(provider.permits.available_permits(), MAX_STREAMS);
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    provider.shutdown().await;
}

#[tokio::test]
async fn shutdown_revokes_streams_pending_dials_and_future_dials() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = Arc::new(fixture.provider());
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    let session = provider.sessions.lock().unwrap().current.clone().unwrap();
    provider.shutdown().await;
    assert!(stream.read_u8().await.is_err());
    assert!(stream.write_all(b"no").await.is_err());
    assert!(provider.dial("destination.invalid", 563).await.is_err());
    assert!(session.writers.lock().unwrap().is_empty());
    assert!(session.driver.lock().unwrap().is_none());
    assert!(session.endpoint.lock().unwrap().is_none());
    let fixture = Fixture::start(Mode::Hang).await;
    let provider = Arc::new(fixture.provider());
    let cloned = provider.clone();
    let task = tokio::spawn(async move { cloned.dial("destination.invalid", 563).await });
    fixture
        .wait_until(|| !fixture.authorities.lock().unwrap().is_empty())
        .await;
    provider.shutdown().await;
    assert!(task.await.unwrap().is_err());
}

#[tokio::test]
async fn dropping_provider_revokes_retained_streams() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = fixture.provider();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    drop(provider);
    assert!(stream.write_all(b"no").await.is_err());
    assert!(stream.read_u8().await.is_err());
}

#[tokio::test]
async fn write_half_close_preserves_response_reading() {
    let fixture = Fixture::start(Mode::AfterFin).await;
    let provider = fixture.provider();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    stream.write_all(b"request").await.unwrap();
    stream.flush().await.unwrap();
    stream.shutdown().await.unwrap();
    let late = stream.write_all(b"late").await.unwrap_err();
    assert_eq!(late.kind(), std::io::ErrorKind::BrokenPipe);
    assert_eq!(stream_fault(&late), Some(TunnelStreamFault::WriteClosed));
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    assert_eq!(response, b"after-fin");
    provider.shutdown().await;
}

#[tokio::test]
async fn resets_and_illegal_trailers_are_errors_not_clean_eof() {
    for (mode, kind, fault) in [
        (
            Mode::Reset,
            std::io::ErrorKind::ConnectionReset,
            TunnelStreamFault::Closed,
        ),
        (
            Mode::Trailers,
            std::io::ErrorKind::InvalidData,
            TunnelStreamFault::Trailers,
        ),
    ] {
        let fixture = Fixture::start(mode).await;
        let provider = fixture.provider();
        let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
        if matches!(mode, Mode::Reset) {
            stream.write_all(b"reset now").await.unwrap();
        }
        let error = stream.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(error.kind(), kind);
        assert_eq!(stream_fault(&error), Some(fault));
        provider.shutdown().await;
    }
}

#[tokio::test]
async fn response_headers_are_bounded() {
    let fixture = Fixture::start(Mode::LargeHeaders).await;
    let provider = fixture.provider();
    assert!(provider.dial("destination.invalid", 563).await.is_err());
    provider.shutdown().await;
}

#[tokio::test]
async fn writes_apply_backpressure_and_cancel_promptly() {
    let fixture = Fixture::start(Mode::NoRead).await;
    let provider = fixture.provider();
    let mut stream = provider.dial("destination.invalid", 563).await.unwrap();
    // The proxy reads nothing. The stream takes what the proxy's window holds
    // whole, a chunk the writer has sent part of, and one in the queue. That
    // one cannot leave the queue, so the next write waits.
    for _ in 0..FIXTURE_STREAM_WINDOW / WRITE_CHUNK + 1 {
        stream.write_all(&[0; WRITE_CHUNK]).await.unwrap();
    }
    assert!(poll_once(stream.write(&[0])).is_pending());
    provider.shutdown().await;
    assert!(stream.flush().await.is_err());
}

#[tokio::test]
async fn admission_is_bounded_and_waiting_can_be_cancelled() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = fixture.provider();
    let permit = provider
        .permits
        .clone()
        .acquire_many_owned(MAX_STREAMS as u32)
        .await
        .unwrap();
    assert!(poll_once(provider.dial("destination.invalid", 563)).is_pending());
    assert!(fixture.authorities.lock().unwrap().is_empty());
    drop(permit);
    echo(&provider, "destination.invalid").await;
    provider.shutdown().await;
}

#[test]
fn credentials_are_redacted_and_inputs_cannot_inject_authorities() {
    let credentials =
        Http3ProxyCredentials::new("fixture-user".into(), "fixture-secret".into()).unwrap();
    assert!(!format!("{credentials:?}").contains("fixture-secret"));
    assert!(!format!("{:?}", credentials.header()).contains("Zml4"));
    for invalid in [
        "",
        "bad\r\nhost",
        "https://example.org",
        "user@example.org",
        "example.org:443",
        "example.org/path",
        "example.org?query",
    ] {
        assert!(spec::authority(invalid, 563).is_err(), "{invalid:?}");
    }
    assert!(Http3ProxyCredentials::new("user:other".into(), "test".into()).is_err());
    assert!(spec::authority("example.org", 0).is_err());
}

#[tokio::test]
async fn connection_loss_is_reported_and_next_dial_reconnects() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = fixture.provider();
    let mut old = provider.dial("old.invalid", 563).await.unwrap();
    let session = provider.sessions.lock().unwrap().current.clone().unwrap();
    session
        .connection
        .close(0u32.into(), b"fixture connection loss");
    assert!(old.read_u8().await.is_err());
    echo(&provider, "recovered.invalid").await;
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 2);
    provider.shutdown().await;
}

#[tokio::test]
async fn goaway_keeps_existing_streams_and_reconnects_for_later_dials() {
    let fixture = Fixture::start(Mode::Goaway).await;
    let provider = fixture.provider();
    let mut old = provider.dial("old.invalid", 563).await.unwrap();
    goaway_received(&provider).await;
    echo(&provider, "recovered.invalid").await;
    old.write_all(b"still alive").await.unwrap();
    let mut data = [0; 11];
    old.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"still alive");
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 2);
    provider.shutdown().await;
}

/// Sends probe requests on the current session until one is refused because
/// the client has taken in the server's GOAWAY: from then on the session
/// still looks usable, but opens no new stream. A probe sent before that is
/// answered or rejected by the server, and its stream is dropped.
async fn goaway_received(provider: &Http3TunnelProvider) -> Arc<Session> {
    let session = provider.sessions.lock().unwrap().current.clone().unwrap();
    let mut sender = session.sender.clone();
    loop {
        let probe = http::Request::builder()
            .method(http::Method::CONNECT)
            .uri("probe.invalid:563")
            .version(http::Version::HTTP_3)
            .body(())
            .unwrap();
        let Ok(mut request) = sender.send_request(probe).await else {
            return session;
        };
        let _ = request.recv_response().await;
    }
}

#[tokio::test]
async fn a_dial_that_meets_a_session_past_goaway_uses_a_new_one() {
    let fixture = Fixture::start(Mode::Goaway).await;
    let provider = fixture.provider();
    // Held, so the first connection stays open while it drains.
    let _old = provider.dial("old.invalid", 563).await.unwrap();
    let first = goaway_received(&provider).await;
    assert!(first.usable());

    let mut stream = provider.dial("next.invalid", 563).await.unwrap();
    stream.write_all(b"next payload").await.unwrap();
    stream.flush().await.unwrap();
    let mut answer = [0; 12];
    stream.read_exact(&mut answer).await.unwrap();
    assert_eq!(&answer, b"next payload");
    assert!(first.retiring.load(Ordering::Acquire));
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 2);
    let authorities = fixture.authorities.lock().unwrap().clone();
    assert_eq!(
        authorities.first().map(String::as_str),
        Some("old.invalid:563")
    );
    assert_eq!(
        authorities.last().map(String::as_str),
        Some("next.invalid:563")
    );
    assert_eq!(
        authorities
            .iter()
            .filter(|authority| authority.as_str() == "next.invalid:563")
            .count(),
        1
    );
    provider.shutdown().await;
}

#[tokio::test]
async fn a_full_provider_wakes_its_waiters_when_a_draining_session_closes() {
    let fixture = Fixture::start(Mode::Goaway).await;
    let provider = fixture.provider();
    // Each GOAWAY session keeps its one stream and drains, so held streams
    // fill the session limit.
    let mut held = Vec::new();
    while held.len() < MAX_SESSIONS {
        held.push(provider.dial("held.invalid", 563).await.unwrap());
        goaway_received(&provider).await;
    }
    let Err(TunnelError::AtCapacity { open, freed }) = provider.dial("full.invalid", 563).await
    else {
        panic!("a full provider reports AtCapacity");
    };
    assert_eq!(open, MAX_SESSIONS);
    let notify = freed.notify();
    let mut woken = std::pin::pin!(notify.notified());
    woken.as_mut().enable();
    poll_fn(|cx| {
        assert!(woken.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    })
    .await;
    drop(held.remove(0));
    woken.await;
    echo(&provider, "room.invalid").await;
    provider.shutdown().await;
}

#[tokio::test]
async fn dropping_a_pending_read_does_not_interrupt_another_stream() {
    let fixture = Fixture::start(Mode::Echo).await;
    let provider = fixture.provider();
    let mut old = provider.dial("old.invalid", 563).await.unwrap();
    // Nothing was written, so the echo has nothing to answer with.
    assert!(poll_once(old.read_u8()).is_pending());
    drop(old);
    echo(&provider, "alive.invalid").await;
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    provider.shutdown().await;
}

#[tokio::test]
async fn concurrent_shutdown_cannot_leave_registered_writers() {
    for _ in 0..10 {
        let fixture = Fixture::start(Mode::Echo).await;
        let provider = Arc::new(fixture.provider());
        let session = provider
            .session(tokio::time::Instant::now() + provider.spec.request_timeout)
            .await
            .unwrap();
        let mut tasks = JoinSet::new();
        for _ in 0..20 {
            let provider = provider.clone();
            tasks.spawn(async move { provider.dial("race.invalid", 563).await });
        }
        tokio::task::yield_now().await;
        provider.shutdown().await;
        while let Some(result) = tasks.join_next().await {
            if let Ok(mut stream) = result.unwrap() {
                assert!(stream.read_u8().await.is_err());
            }
        }
        assert!(session.writers.lock().unwrap().is_empty());
        assert!(session.driver.lock().unwrap().is_none());
    }
}

#[tokio::test]
async fn authenticated_socks_front_uses_http3_and_revision_change_revokes_it() {
    use crate::{NoopTunnelObserver, Socks5Credentials, TunnelRegistry};
    let fixture = Fixture::start(Mode::Echo).await;
    let registry = TunnelRegistry::with_handle(tokio::runtime::Handle::current());
    let make = || Ok(Arc::new(fixture.provider()) as Arc<dyn TunnelProvider>);
    let front = registry
        .ensure_tunnel_with(
            "h3",
            "1",
            LONGEST_DEADLINE,
            Arc::new(NoopTunnelObserver),
            Socks5Credentials::new("local".into(), "local-only".into()).unwrap(),
            make,
        )
        .unwrap();
    let mut socket = tokio::net::TcpStream::connect(front.addr).await.unwrap();
    socket.write_all(&[5, 1, 2]).await.unwrap();
    let mut reply = [0; 2];
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [5, 2]);
    socket
        .write_all(b"\x01\x05local\x0alocal-only")
        .await
        .unwrap();
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply, [1, 0]);
    let host = b"no-local-dns.invalid";
    let mut request = vec![5, 1, 0, 3, host.len() as u8];
    request.extend_from_slice(host);
    request.extend_from_slice(&563u16.to_be_bytes());
    socket.write_all(&request).await.unwrap();
    let mut reply = [0; 10];
    socket.read_exact(&mut reply).await.unwrap();
    assert_eq!(reply[1], 0);
    socket.write_all(b"article").await.unwrap();
    let mut payload = [0; 7];
    socket.read_exact(&mut payload).await.unwrap();
    assert_eq!(&payload, b"article");
    assert_eq!(
        *fixture.authorities.lock().unwrap(),
        ["no-local-dns.invalid:563"]
    );
    registry
        .ensure_tunnel_with(
            "h3",
            "2",
            LONGEST_DEADLINE,
            Arc::new(NoopTunnelObserver),
            front.credentials,
            make,
        )
        .unwrap();
    assert!(socket.read_u8().await.is_err());
    registry.stop_all();
}

#[tokio::test]
async fn unreachable_udp_proxy_never_uses_tcp_or_direct_destination() {
    // A UDP socket that never answers QUIC, and a TCP listener on its port
    // that sees any fallback. UDP binds first: the machine holds far more
    // UDP sockets than TCP listeners, so a port the kernel picked for UDP is
    // far likelier to be free for TCP than the other way round. It is not
    // certain to be: the port may be taken, or, on Windows, sit in a range
    // TCP may not bind. Then another UDP port is picked.
    let (_proxy_udp, proxy_addr, proxy_tcp) = loop {
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = udp.local_addr().unwrap();
        if let Ok(tcp) = tokio::net::TcpListener::bind(addr).await {
            break (udp, addr, tcp);
        }
    };
    let destination = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let provider = Http3TunnelProvider::new(Http3TunnelSpec {
        proxy_config_id: "no-fallback".into(),
        revision: "1".into(),
        host: "127.0.0.1".into(),
        port: proxy_addr.port(),
        credentials: None,
        request_timeout: Duration::from_millis(100),
    })
    .unwrap();
    assert!(
        provider
            .dial("127.0.0.1", destination.local_addr().unwrap().port())
            .await
            .is_err()
    );
    // A connection made by the dial would be in the listener's backlog.
    for listener in [proxy_tcp, destination] {
        let refused = listener.into_std().unwrap().accept().unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::WouldBlock);
    }
    provider.shutdown().await;
}

#[tokio::test]
async fn a_proxy_named_by_host_is_resolved_by_the_injected_resolver() {
    let fixture = Fixture::start(Mode::Echo).await;
    let mut spec = fixture.spec();
    spec.host = "localhost".into();
    let resolver = crate::endpoint::RecordingResolver::answering(IpAddr::from([127, 0, 0, 1]));
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots())
        .unwrap()
        .with_endpoint_resolver(resolver.clone());
    echo(&provider, "destination.invalid").await;
    assert_eq!(resolver.asked(), vec!["localhost".to_string()]);
    provider.shutdown().await;
}

#[tokio::test]
async fn a_proxy_written_as_an_address_is_never_resolved() {
    let fixture = Fixture::start(Mode::Echo).await;
    let resolver = crate::endpoint::RecordingResolver::answering(IpAddr::from([127, 0, 0, 1]));
    let provider = fixture.provider().with_endpoint_resolver(resolver.clone());
    echo(&provider, "destination.invalid").await;
    assert!(resolver.asked().is_empty());
    provider.shutdown().await;
}

/// Never answers its first lookup, then answers every later one with a
/// fixed address. Says when the first lookup arrived.
struct StallingResolver {
    calls: AtomicUsize,
    answer: IpAddr,
    stalled: tokio::sync::Notify,
}

#[async_trait::async_trait]
impl crate::endpoint::EndpointResolver for StallingResolver {
    async fn resolve(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
            self.stalled.notify_one();
            std::future::pending::<()>().await;
        }
        Ok(vec![self.answer])
    }
}

/// A lookup that never returns cannot hold `prepare`, or the connect lock
/// behind it, past the request deadline: the prepare holding the lock and
/// one waiting on it both end at their deadline, and a later prepare,
/// whose lookup answers, connects.
///
/// The clock is paused while the lookup stalls, so only the deadlines can
/// end those prepares, and resumed for the real QUIC handshake after them.
#[tokio::test]
async fn a_stalled_endpoint_lookup_ends_at_the_deadline_and_frees_the_lock() {
    let fixture = Fixture::start(Mode::Echo).await;
    let mut spec = fixture.spec();
    spec.host = "localhost".into();
    let resolver = Arc::new(StallingResolver {
        calls: AtomicUsize::new(0),
        answer: IpAddr::from([127, 0, 0, 1]),
        stalled: tokio::sync::Notify::new(),
    });
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots())
        .unwrap()
        .with_endpoint_resolver(resolver.clone());

    tokio::time::pause();
    let holding = provider.prepare();
    let waiting = async {
        resolver.stalled.notified().await;
        provider.prepare().await
    };
    let (holding, waiting) = tokio::join!(holding, waiting);
    tokio::time::resume();
    for result in [holding, waiting] {
        assert!(
            matches!(&result, Err(TunnelError::Http3Connect { cause, .. }) if is_deadline(*cause)),
            "{result:?}"
        );
    }
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 1);
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 0);

    provider
        .prepare()
        .await
        .expect("a lookup that answers connects");
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
    provider.shutdown().await;
}

/// Refuses to bind for an IPv6 peer, as on a host with no IPv6, and binds
/// IPv4 loopback otherwise. Records each peer it was asked to bind for.
#[derive(Default)]
struct NoIpv6UdpFactory(std::sync::Mutex<Vec<SocketAddr>>);

impl crate::endpoint::UdpSocketFactory for NoIpv6UdpFactory {
    fn bind(&self, peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        self.0.lock().unwrap().push(peer);
        if peer.is_ipv6() {
            return Err(std::io::ErrorKind::AddrNotAvailable.into());
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// A proxy address this host cannot bind a socket for is skipped, and the
/// next resolved address connects.
#[tokio::test]
async fn an_unbindable_proxy_address_falls_through_to_the_next() {
    let fixture = Fixture::start(Mode::Echo).await;
    let mut spec = fixture.spec();
    spec.host = "localhost".into();
    let port = spec.port;
    let resolver = Arc::new(crate::endpoint::RecordingResolver {
        answer: vec![
            IpAddr::from(std::net::Ipv6Addr::LOCALHOST),
            IpAddr::from([127, 0, 0, 1]),
        ],
        asked: Default::default(),
    });
    let factory = Arc::new(NoIpv6UdpFactory::default());
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots())
        .unwrap()
        .with_endpoint_resolver(resolver)
        .with_udp_factory(factory.clone());
    echo(&provider, "destination.invalid").await;
    assert_eq!(
        *factory.0.lock().unwrap(),
        vec![
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port)),
            SocketAddr::from(([127, 0, 0, 1], port)),
        ]
    );
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 1);
    provider.shutdown().await;
}

#[tokio::test]
async fn a_proxy_named_by_host_with_no_resolver_is_not_dialled() {
    let fixture = Fixture::start(Mode::Echo).await;
    let mut spec = fixture.spec();
    spec.host = "localhost".into();
    let provider = Http3TunnelProvider::with_root_certificates(spec, roots()).unwrap();
    assert!(matches!(
        provider.dial("destination.invalid", 563).await,
        Err(TunnelError::Http3Connect { .. })
    ));
    assert_eq!(fixture.connections.load(Ordering::SeqCst), 0);
    provider.shutdown().await;
}

fn is_deadline(cause: crate::Http3Cause) -> bool {
    matches!(
        cause,
        crate::Http3Cause::Deadline | crate::Http3Cause::AttemptDeadline
    )
}
