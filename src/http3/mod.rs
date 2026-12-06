//! RFC 9114 CONNECT over authenticated HTTP/3, with no TCP or direct fallback.
mod spec;
mod stream;

pub use spec::{Http3ProxyCredentials, Http3TunnelSpec};

use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use bytes::Bytes;
use tokio::{
    sync::{Semaphore, watch},
    task::JoinHandle,
};

use crate::{SlotFreed, TunnelError, TunnelProvider, TunnelStream};

const MAX_STREAMS: usize = 128;
const MAX_SESSIONS: usize = 4; // Includes connections draining after GOAWAY.
const MAX_RESPONSE_HEADERS: u64 = 16 * 1024;

type Sender = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct PendingRequest(Option<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>>);

impl Drop for PendingRequest {
    fn drop(&mut self) {
        if let Some(request) = &mut self.0 {
            // Dropping the receive half stops it in Quinn, including when its
            // read future owns the stream. h3-quinn's explicit stop can panic
            // in that state; reset the send half and let ownership stop reads.
            request.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

struct Session {
    endpoint: Mutex<Option<quinn::Endpoint>>,
    connection: quinn::Connection,
    sender: Sender,
    retiring: AtomicBool,
    stopped: AtomicBool,
    driver: Mutex<Option<JoinHandle<()>>>,
    writers: Mutex<Vec<JoinHandle<()>>>,
    freed: SlotFreed,
}

impl Session {
    fn usable(&self) -> bool {
        !self.retiring.load(Ordering::Acquire)
            && self.connection.close_reason().is_none()
            && self
                .driver
                .lock()
                .expect("HTTP/3 driver lock")
                .as_ref()
                .is_some_and(|task| !task.is_finished())
    }

    fn stop(&self) -> (Option<quinn::Endpoint>, Vec<JoinHandle<()>>) {
        self.stopped.store(true, Ordering::Release);
        self.connection.close(0u32.into(), b"tunnel stopped");
        let endpoint = self.endpoint.lock().expect("HTTP/3 endpoint lock").take();
        if let Some(endpoint) = &endpoint {
            endpoint.close(0u32.into(), b"tunnel stopped");
        }
        let mut tasks = std::mem::take(&mut *self.writers.lock().expect("HTTP/3 writers lock"));
        if let Some(driver) = self.driver.lock().expect("HTTP/3 driver lock").take() {
            tasks.push(driver);
        }
        for task in &tasks {
            task.abort();
        }
        (endpoint, tasks)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.stop();
        // The session leaves the provider's limit once it is gone.
        self.freed.signal();
    }
}

#[derive(Default)]
struct Sessions {
    current: Option<Arc<Session>>,
    all: Vec<Weak<Session>>,
}

/// Reuses a QUIC connection, with one independent CONNECT stream per dial.
///
/// The default trust store is Mozilla's public roots. Private proxy deployments
/// can supply an explicit root store. Certificate and hostname verification are
/// always enabled; environment proxy variables and 0-RTT are never used.
pub struct Http3TunnelProvider {
    spec: Http3TunnelSpec,
    config: quinn::ClientConfig,
    udp_factory: Arc<dyn crate::endpoint::UdpSocketFactory>,
    endpoint_resolver: Option<Arc<dyn crate::endpoint::EndpointResolver>>,
    source: Mutex<Option<SocketAddr>>,
    sessions: Mutex<Sessions>,
    connect_lock: tokio::sync::Mutex<()>,
    permits: Arc<Semaphore>,
    stop: watch::Sender<bool>,
    freed: SlotFreed,
}

impl Http3TunnelProvider {
    pub fn new(spec: Http3TunnelSpec) -> Result<Self, TunnelError> {
        let roots =
            rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_root_certificates(spec, roots)
    }

    pub fn with_root_certificates(
        spec: Http3TunnelSpec,
        roots: rustls::RootCertStore,
    ) -> Result<Self, TunnelError> {
        spec.validate()?;
        if roots.is_empty() {
            return Err(TunnelError::Configuration(
                "HTTP/3 proxy trust store is empty".into(),
            ));
        }
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TunnelError::Configuration("HTTP/3 requires TLS 1.3".into()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        tls.enable_early_data = false;
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
            .map_err(|_| TunnelError::Configuration("could not configure HTTP/3 TLS".into()))?;
        let mut transport = quinn::TransportConfig::default();
        transport.stream_receive_window((2u32 * 1024 * 1024).into());
        transport.receive_window((32u32 * 1024 * 1024).into());
        transport.send_window(32 * 1024 * 1024);
        transport.max_concurrent_bidi_streams(0u32.into());
        transport.max_concurrent_uni_streams(16u32.into());
        transport.keep_alive_interval(Some(Duration::from_secs(15)));
        transport.max_idle_timeout(Some(
            Duration::from_secs(90).try_into().expect("bounded timeout"),
        ));
        let mut config = quinn::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(Self {
            spec,
            config,
            udp_factory: Arc::new(crate::endpoint::SystemUdpSocketFactory),
            endpoint_resolver: None,
            source: Mutex::new(None),
            sessions: Mutex::new(Sessions::default()),
            connect_lock: tokio::sync::Mutex::new(()),
            permits: Arc::new(Semaphore::new(MAX_STREAMS)),
            stop: watch::channel(false).0,
            freed: SlotFreed::default(),
        })
    }

    /// Resolve the proxy's name with `resolver`. A proxy written as an
    /// address is never resolved, and with no resolver only an address is
    /// dialled.
    pub fn with_endpoint_resolver(
        mut self,
        resolver: Arc<dyn crate::endpoint::EndpointResolver>,
    ) -> Self {
        self.endpoint_resolver = Some(resolver);
        self
    }

    pub fn with_udp_factory(mut self, factory: Arc<dyn crate::endpoint::UdpSocketFactory>) -> Self {
        self.udp_factory = factory;
        self
    }

    fn connect_error(&self, detail: &str) -> TunnelError {
        TunnelError::Http3Connect {
            host: self.spec.host.clone(),
            port: self.spec.port,
            detail: detail.into(),
        }
    }

    /// The current session, or a new one connected by `deadline`. Waiting
    /// for the connect lock and resolving the proxy's name count against the
    /// same deadline as the handshake.
    async fn session(&self, deadline: tokio::time::Instant) -> Result<Arc<Session>, TunnelError> {
        let _connecting = tokio::time::timeout_at(deadline, self.connect_lock.lock())
            .await
            .map_err(|_| self.connect_error("HTTP/3 dial deadline exceeded"))?;
        {
            let mut sessions = self.sessions.lock().expect("HTTP/3 sessions lock");
            if let Some(session) = &sessions.current
                && session.usable()
            {
                return Ok(session.clone());
            }
            sessions.current = None;
            sessions.all.retain(|session| session.strong_count() != 0);
            if sessions.all.len() >= MAX_SESSIONS {
                return Err(TunnelError::AtCapacity {
                    open: MAX_SESSIONS,
                    freed: self.freed.clone(),
                });
            }
        }
        let host = self.spec.host.trim_start_matches('[').trim_end_matches(']');
        // Only the proxy's own name is resolved here. CONNECT destinations never are.
        let addresses: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![SocketAddr::new(ip, self.spec.port)]
        } else {
            let Some(resolver) = &self.endpoint_resolver else {
                return Err(
                    self.connect_error("proxy endpoint is a name and no resolver was given for it")
                );
            };
            tokio::time::timeout_at(deadline, resolver.resolve(host))
                .await
                .map_err(|_| self.connect_error("HTTP/3 dial deadline exceeded"))?
                .map_err(|_| self.connect_error("proxy endpoint DNS lookup failed"))?
                .into_iter()
                .take(8)
                .map(|ip| SocketAddr::new(ip, self.spec.port))
                .collect()
        };
        self.connect_addresses(host, &addresses, deadline).await
    }

    // Called under connect_lock after checking the session limit.
    async fn connect_addresses(
        &self,
        host: &str,
        addresses: &[SocketAddr],
        deadline: tokio::time::Instant,
    ) -> Result<Arc<Session>, TunnelError> {
        let mut last = self.connect_error("proxy endpoint has no addresses");
        for (index, &address) in addresses.iter().enumerate() {
            // Share the remaining dial budget so one unresponsive address cannot
            // starve later resolver results. A lone address keeps the full budget.
            let now = tokio::time::Instant::now();
            let remaining = deadline.saturating_duration_since(now);
            if remaining.is_zero() {
                return Err(self.connect_error("HTTP/3 dial deadline exceeded"));
            }
            let attempt_deadline = now + remaining / (addresses.len() - index) as u32;
            // A socket this host cannot open for one address (no IPv6 route,
            // say) is that address's failure, not the proxy's: try the next.
            let Ok(socket) = self.udp_factory.bind(address) else {
                last = self.connect_error("could not bind QUIC UDP socket");
                continue;
            };
            let source = socket
                .local_addr()
                .ok()
                .filter(|addr| !addr.ip().is_unspecified());
            let Ok(endpoint) = quinn::Endpoint::new(
                quinn::EndpointConfig::default(),
                None,
                socket,
                Arc::new(quinn::TokioRuntime),
            ) else {
                last = self.connect_error("could not create QUIC endpoint");
                continue;
            };
            let connecting = endpoint
                .connect_with(self.config.clone(), address, host)
                .map_err(|_| self.connect_error("invalid QUIC endpoint configuration"))?;
            let connection = match tokio::time::timeout_at(attempt_deadline, connecting).await {
                Ok(Ok(connection)) => connection,
                Ok(Err(quinn::ConnectionError::TransportError(error)))
                    if (0x100..=0x1ff).contains(&u64::from(error.code)) =>
                {
                    endpoint.close(0u32.into(), b"TLS failed");
                    return Err(TunnelError::Http3Tls {
                        host: self.spec.host.clone(),
                        port: self.spec.port,
                    });
                }
                Ok(Err(_)) => {
                    endpoint.close(0u32.into(), b"handshake failed");
                    last = self.connect_error("QUIC handshake failed");
                    continue;
                }
                Err(_) => {
                    endpoint.close(0u32.into(), b"address attempt timed out");
                    last = self.connect_error("QUIC address attempt deadline exceeded");
                    continue;
                }
            };
            *self.source.lock().expect("HTTP/3 source") = source;
            let mut builder = h3::client::builder();
            let initializing = builder
                .max_field_section_size(MAX_RESPONSE_HEADERS)
                .build(h3_quinn::Connection::new(connection.clone()));
            let (mut driver, sender) =
                match tokio::time::timeout_at(attempt_deadline, initializing).await {
                    Ok(Ok(initialized)) => initialized,
                    _ => {
                        endpoint.close(0u32.into(), b"HTTP/3 initialization failed");
                        last = self.connect_error("HTTP/3 initialization failed or timed out");
                        continue;
                    }
                };
            let task = tokio::spawn(async move {
                let _ = poll_fn(|cx| driver.poll_close(cx)).await;
            });
            let session = Arc::new(Session {
                endpoint: Mutex::new(Some(endpoint)),
                connection,
                sender,
                retiring: AtomicBool::new(false),
                stopped: AtomicBool::new(false),
                driver: Mutex::new(Some(task)),
                writers: Mutex::new(Vec::new()),
                freed: self.freed.clone(),
            });
            let mut sessions = self.sessions.lock().expect("HTTP/3 sessions lock");
            if *self.stop.borrow() {
                return Err(self.connect_error("provider stopped"));
            }
            sessions.all.push(Arc::downgrade(&session));
            sessions.current = Some(session.clone());
            return Ok(session);
        }
        Err(last)
    }

    fn stop_sessions(&self) -> Vec<Arc<Session>> {
        self.stop.send_replace(true);
        self.permits.close();
        let mut state = self.sessions.lock().expect("HTTP/3 sessions lock");
        let sessions = state
            .all
            .drain(..)
            .filter_map(|session| session.upgrade())
            .collect();
        state.current = None;
        sessions
    }
}

#[async_trait::async_trait]
impl TunnelProvider for Http3TunnelProvider {
    async fn prepare(&self) -> Result<(), TunnelError> {
        self.session(tokio::time::Instant::now() + self.spec.request_timeout)
            .await
            .map(|_| ())
    }

    fn source_address(&self) -> Option<SocketAddr> {
        *self.source.lock().expect("HTTP/3 source")
    }

    async fn dial(&self, host: &str, port: u16) -> Result<Box<dyn TunnelStream>, TunnelError> {
        let authority = spec::authority(host, port)?;
        let mut stop = self.stop.subscribe();
        if *stop.borrow() {
            return Err(self.connect_error("provider stopped"));
        }
        let deadline = tokio::time::Instant::now() + self.spec.request_timeout;
        let dial = async {
            let permit = self
                .permits
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| self.connect_error("provider stopped"))?;
            let connect_request = || {
                let mut request = http::Request::builder()
                    .method(http::Method::CONNECT)
                    .uri(authority.as_str())
                    .version(http::Version::HTTP_3);
                if let Some(credentials) = &self.spec.credentials {
                    request =
                        request.header(http::header::PROXY_AUTHORIZATION, credentials.header());
                }
                request
                    .body(())
                    .map_err(|_| TunnelError::Configuration("invalid CONNECT request".into()))
            };
            let mut session = self.session(deadline).await?;
            let mut repeated = false;
            let request = loop {
                let mut sender = session.sender.clone();
                match sender.send_request(connect_request()?).await {
                    Ok(request) => break request,
                    Err(_) => {
                        session.retiring.store(true, Ordering::Release);
                        if repeated {
                            return Err(
                                self.connect_error("HTTP/3 connection cannot open a new stream")
                            );
                        }
                        // A session past GOAWAY still looks usable until a
                        // request is refused. Nothing reached the proxy, so
                        // the request goes once more on a new session.
                        repeated = true;
                        session = self.session(deadline).await?;
                    }
                }
            };
            let mut pending = PendingRequest(Some(request));
            let response = loop {
                let response = pending
                    .0
                    .as_mut()
                    .expect("pending request")
                    .recv_response()
                    .await
                    .map_err(|_| self.connect_error("invalid or interrupted CONNECT response"))?;
                // HTTP/3 permits interim headers, but never Switching Protocols.
                // All header sections remain within the original dial deadline.
                if !response.status().is_informational()
                    || response.status() == http::StatusCode::SWITCHING_PROTOCOLS
                {
                    break response;
                }
            };
            if !response.status().is_success() {
                return Err(TunnelError::Http3ProxyStatus {
                    status: response.status().as_u16(),
                });
            }
            let stream = stream::Http3Stream::new(
                pending.0.take().expect("accepted request"),
                session,
                permit,
            )
            .map_err(|_| self.connect_error("provider stopped"))?;
            Ok(Box::new(stream) as Box<dyn TunnelStream>)
        };
        tokio::select! {
            biased;
            _ = stop.changed() => Err(self.connect_error("provider stopped")),
            result = tokio::time::timeout_at(deadline, dial) => result.unwrap_or_else(|_| Err(self.connect_error("HTTP/3 dial deadline exceeded"))),
        }
    }

    async fn retire(&self) {
        let _connecting = self.connect_lock.lock().await;
        let sessions: Vec<_> = {
            let mut state = self.sessions.lock().expect("HTTP/3 sessions lock");
            let sessions = state.all.drain(..).filter_map(|s| s.upgrade()).collect();
            state.current = None;
            sessions
        };
        for session in sessions {
            let (endpoint, tasks) = session.stop();
            for task in tasks {
                let _ = task.await;
            }
            if let Some(endpoint) = endpoint {
                endpoint.wait_idle().await;
            }
        }
    }

    async fn shutdown(&self) {
        let stopped: Vec<_> = self
            .stop_sessions()
            .iter()
            .map(|session| session.stop())
            .collect();
        for (endpoint, tasks) in stopped {
            for task in tasks {
                let _ = task.await;
            }
            if let Some(endpoint) = endpoint {
                let _ = tokio::time::timeout(Duration::from_secs(5), endpoint.wait_idle()).await;
            }
        }
    }

    fn describe(&self) -> String {
        format!(
            "HTTP/3 CONNECT proxy at {}:{}",
            self.spec.host, self.spec.port
        )
    }
}

impl Drop for Http3TunnelProvider {
    fn drop(&mut self) {
        for session in self.stop_sessions() {
            session.stop();
        }
    }
}

#[cfg(test)]
mod tests;
