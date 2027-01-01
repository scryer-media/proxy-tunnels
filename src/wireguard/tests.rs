//! End-to-end tests for the WireGuard engine, against a real second device.
//!
//! Every test here talks to [`WireGuardTestPeer`]: a second gotatun device on
//! a real loopback UDP socket, with its own smoltcp stack answering TCP and
//! DNS. So a passing test means a real Noise handshake completed, real
//! ChaCha20-Poly1305 packets crossed a real socket, and a real userspace TCP
//! connection carried bytes — not that a mock was satisfied.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::error::TunnelError;
use crate::provider::{NoopTunnelObserver, TunnelObserver, TunnelProvider, TunnelStream};
use crate::registry::TunnelRegistry;
use crate::test_support::ClockHold;
use crate::wireguard::spec::public_key_of;
use crate::wireguard::test_peer::{
    TEST_PEER_ADDRESS, WireGuardTestPeer, WireGuardTestPeerOptions, test_key, test_preshared_key,
};
use crate::wireguard::{WireGuardTunnelProvider, parse_key};

/// Records what the engine reported.
#[derive(Default)]
struct RecordingObserver {
    successes: Mutex<Vec<String>>,
    failures: Mutex<Vec<(String, TunnelError)>>,
    pins: Mutex<Vec<String>>,
}

impl TunnelObserver for RecordingObserver {
    fn tunnel_dial_failed(&self, proxy_config_id: &str, error: &TunnelError) {
        self.failures
            .lock()
            .expect("failures")
            .push((proxy_config_id.to_string(), error.clone()));
    }
    fn tunnel_dial_succeeded(&self, proxy_config_id: &str) {
        self.successes
            .lock()
            .expect("successes")
            .push(proxy_config_id.to_string());
    }
    fn host_key_pinned(&self, proxy_config_id: &str, fingerprint: &str) {
        self.pins
            .lock()
            .expect("pins")
            .push(format!("{proxy_config_id}: {fingerprint}"));
    }
}

async fn http_get_through(stream: &mut Box<dyn TunnelStream>, host: &str) -> String {
    stream
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .expect("request");
    stream.flush().await.expect("flush");
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.expect("response");
    String::from_utf8_lossy(&answer).to_string()
}

#[tokio::test]
async fn a_handshake_completes_against_a_real_peer() {
    let peer = WireGuardTestPeer::start().await;
    let observer = Arc::new(RecordingObserver::default());
    let spec = peer.client_spec("proxy-handshake");
    let our_public_key = spec.public_key();

    let handshake =
        WireGuardTunnelProvider::handshake(spec, Arc::clone(&observer) as Arc<dyn TunnelObserver>)
            .await
            .expect("the handshake completes");

    assert_eq!(handshake.endpoint, peer.endpoint().to_string());
    assert_eq!(
        handshake.peer_public_key,
        public_key_of(&crate::wireguard::test_peer::test_peer_private_key())
    );
    assert_eq!(handshake.our_public_key, our_public_key);
    assert!(handshake.handshake_at > Duration::ZERO);
    assert!(
        observer.pins.lock().expect("pins").is_empty(),
        "WireGuard has no trust-on-first-use step, so nothing may be pinned"
    );
}

/// Readiness must not depend on the keepalive: with it off, nothing but the
/// bring-up probe packet makes gotatun initiate, so this is the test that
/// proves the probe works.
#[tokio::test]
async fn a_handshake_completes_with_the_keepalive_switched_off() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-no-keepalive");
    spec.persistent_keepalive = None;

    let handshake = WireGuardTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
        .await
        .expect("the probe packet must make the device initiate");
    assert!(handshake.handshake_at > Duration::ZERO);
}

/// The registry drops providers from whatever thread called it — a config
/// update on the blocking plugin worker, `stop_all` on the main thread at
/// shutdown — and none of those has a tokio runtime current. gotatun only
/// stops a device on drop when one is, so the tunnel has to enter its own
/// runtime first. This proves the drop neither panics nor leaks: after it,
/// every task the tunnel started ends, so nothing is left to send.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropping_a_tunnel_from_a_plain_thread_still_stops_the_device() {
    let peer = WireGuardTestPeer::start().await;
    let baseline = alive_tasks();
    let provider = Arc::new(WireGuardTunnelProvider::new(
        peer.client_spec("proxy-thread-drop"),
        Arc::new(NoopTunnelObserver),
    ));
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");
    let _ = http_get_through(&mut stream, "origin.tunnel.test").await;
    drop(stream);

    let moved = Arc::clone(&provider);
    drop(provider);
    std::thread::spawn(move || drop(moved))
        .join()
        .expect("dropping off-runtime must not panic");

    until_tasks_return_to(baseline).await;

    let before = peer.requests().len();
    let second = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-thread-drop-2"),
        Arc::new(NoopTunnelObserver),
    );
    let mut stream = second
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("a new tunnel to the same peer still works after the old one was dropped");
    let _ = http_get_through(&mut stream, "origin.tunnel.test").await;
    assert_eq!(peer.requests().len(), before + 1);
}

#[tokio::test]
async fn caller_bound_udp_carries_wireguard_traffic() {
    let peer = WireGuardTestPeer::start().await;
    let factory = Arc::new(crate::endpoint::RecordingUdpFactory::default());
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("bound-wireguard"),
        Arc::new(NoopTunnelObserver),
    )
    .with_udp_factory(factory.clone());
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .unwrap();
    let response = http_get_through(&mut stream, "origin.tunnel.test").await;
    assert!(response.ends_with("through the tunnel"));
    {
        let addresses = factory.0.lock().unwrap();
        assert_eq!(addresses.len(), 1);
        assert_eq!(provider.source_address(), Some(addresses[0]));
    }
    provider.shutdown().await;
}

#[tokio::test]
async fn a_dial_by_address_carries_bytes_end_to_end() {
    let peer = WireGuardTestPeer::start().await;
    let observer = Arc::new(RecordingObserver::default());
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-dial"),
        Arc::clone(&observer) as Arc<dyn TunnelObserver>,
    );

    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");
    let response = http_get_through(&mut stream, "origin.tunnel.test").await;

    assert!(response.contains("200 OK"), "{response}");
    assert!(response.ends_with("through the tunnel"), "{response}");
    assert_eq!(peer.requests(), vec!["GET / HTTP/1.1".to_string()]);
    assert_eq!(
        observer.successes.lock().expect("successes").as_slice(),
        ["proxy-dial".to_string()]
    );
    assert!(
        peer.dns_queries().is_empty(),
        "an address literal must not be looked up"
    );
}

#[tokio::test]
async fn an_endpoint_name_is_resolved_by_the_injected_resolver() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-endpoint-name");
    let address = spec.endpoint_host.parse::<IpAddr>().expect("peer address");
    spec.endpoint_host = "vpn.endpoint.test".to_string();
    let resolver = crate::endpoint::RecordingResolver::answering(address);
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
        .with_endpoint_resolver(resolver.clone());

    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");
    let response = http_get_through(&mut stream, "origin.tunnel.test").await;

    assert!(response.contains("200 OK"), "{response}");
    assert_eq!(resolver.asked(), vec!["vpn.endpoint.test".to_string()]);
}

tokio::task_local! {
    static CALLER: &'static str;
}

/// Answers every name with one address, and keeps what [`CALLER`] was on
/// the task that asked.
struct AskedBy {
    address: IpAddr,
    callers: std::sync::Mutex<Vec<Option<&'static str>>>,
}

#[async_trait::async_trait]
impl crate::endpoint::EndpointResolver for AskedBy {
    async fn resolve(&self, _host: &str) -> std::io::Result<Vec<IpAddr>> {
        self.callers
            .lock()
            .expect("callers")
            .push(CALLER.try_with(|caller| *caller).ok());
        Ok(vec![self.address])
    }
}

/// A bring-up runs on a task of its own, so the resolver sees none of the
/// starting caller's task-local state unless a scope carries it over; with
/// one, it sees the state of the caller that started the bring-up.
#[tokio::test]
async fn a_bring_up_scope_carries_the_starting_callers_task_state_to_the_resolver() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-bring-up-scope");
    let address = spec.endpoint_host.parse::<IpAddr>().expect("peer address");
    spec.endpoint_host = "vpn.endpoint.test".to_string();
    let provider_with = |scope: Option<super::BringUpScope>| {
        let resolver = Arc::new(AskedBy {
            address,
            callers: std::sync::Mutex::new(Vec::new()),
        });
        let provider = WireGuardTunnelProvider::new(spec.clone(), Arc::new(NoopTunnelObserver))
            .with_endpoint_resolver(resolver.clone());
        let provider = match scope {
            Some(scope) => provider.with_bring_up_scope(scope),
            None => provider,
        };
        (provider, resolver)
    };

    let (bare, asked) = provider_with(None);
    CALLER
        .scope(
            "first",
            bare.dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port()),
        )
        .await
        .expect("dial");
    assert_eq!(*asked.callers.lock().expect("callers"), [None]);
    bare.shutdown().await;

    let carry: super::BringUpScope = Arc::new(|work| match CALLER.try_with(|caller| *caller) {
        Ok(caller) => Box::pin(CALLER.scope(caller, work)),
        Err(_) => work,
    });
    let (scoped, asked) = provider_with(Some(carry));
    CALLER
        .scope(
            "first",
            scoped.dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port()),
        )
        .await
        .expect("dial");
    assert_eq!(*asked.callers.lock().expect("callers"), [Some("first")]);
    scoped.shutdown().await;
}

#[tokio::test]
async fn an_endpoint_written_as_an_address_is_never_resolved() {
    let peer = WireGuardTestPeer::start().await;
    let resolver = crate::endpoint::RecordingResolver::answering(IpAddr::V4(Ipv4Addr::LOCALHOST));
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-endpoint-address"),
        Arc::new(NoopTunnelObserver),
    )
    .with_endpoint_resolver(resolver.clone());

    provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");

    assert!(resolver.asked().is_empty());
}

#[tokio::test]
async fn an_endpoint_name_with_no_resolver_is_not_dialled() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-endpoint-unresolved");
    spec.endpoint_host = "vpn.endpoint.test".to_string();
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));

    let error = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .err()
        .expect("a name with no resolver must not dial");

    assert!(
        matches!(error, TunnelError::WireGuardConnect { .. }),
        "{error:?}"
    );
}

#[tokio::test]
#[expect(
    clippy::disallowed_methods,
    reason = "proves the host resolver cannot answer the tunnel's name"
)]
async fn a_dial_by_name_resolves_through_the_tunnel() {
    let peer = WireGuardTestPeer::start().await;
    let provider =
        WireGuardTunnelProvider::new(peer.client_spec("proxy-dns"), Arc::new(NoopTunnelObserver));

    // `origin.tunnel.test` exists only in the peer's table. The operating
    // system cannot resolve it, so a successful dial is proof the query
    // travelled through the tunnel.
    let mut stream = provider
        .dial("origin.tunnel.test", peer.http_port())
        .await
        .expect("dial by name");
    let response = http_get_through(&mut stream, "origin.tunnel.test").await;
    assert!(response.contains("200 OK"), "{response}");

    assert_eq!(
        peer.dns_queries(),
        vec!["origin.tunnel.test".to_string()],
        "the peer's resolver must be the one that answered"
    );
    assert!(
        tokio::net::lookup_host(("origin.tunnel.test", 80))
            .await
            .is_err(),
        "the operating system must not be able to resolve this name at all"
    );
}

#[tokio::test]
async fn a_name_the_peer_does_not_know_fails_with_the_resolver_saying_so() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-nxdomain"),
        Arc::new(NoopTunnelObserver),
    );

    let error = provider
        .dial("absent.tunnel.test", 80)
        .await
        .err()
        .expect("an unknown name must not dial");
    let TunnelError::Dial { host, port, cause } = &error else {
        panic!("expected a dial failure, got {error}");
    };
    assert_eq!(host, "absent.tunnel.test");
    assert_eq!(*port, 80, "the caller's port, not the resolver's");
    assert_eq!(*cause, crate::DialCause::Name(crate::NameFault::Unknown));
}

#[tokio::test(start_paused = true)]
async fn a_wrong_peer_public_key_fails_inside_the_timeout() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-badkey");
    spec.peer_public_key = public_key_bytes(&public_key_of(&test_key(200)));
    spec.request_timeout = Duration::from_secs(2);

    let started = tokio::time::Instant::now();
    let error = WireGuardTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
        .await
        .expect_err("a peer that cannot answer must not connect");
    let elapsed = started.elapsed();

    assert!(
        matches!(
            error,
            TunnelError::WireGuardConnect {
                cause: crate::WireGuardCause::NoHandshake { .. },
                ..
            }
        ),
        "expected a WireGuard connect failure, got {error}"
    );
    // On the paused clock, so this is the budget the call kept to.
    assert!(
        elapsed < Duration::from_secs(6),
        "the failure must land inside the budget, took {elapsed:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn a_mismatched_preshared_key_fails_inside_the_timeout() {
    // The peer requires a preshared key; the client offers none.
    let peer = WireGuardTestPeer::start_with(WireGuardTestPeerOptions {
        preshared_key: Some(test_preshared_key()),
        ..WireGuardTestPeerOptions::default()
    })
    .await;
    let mut spec = peer.client_spec("proxy-badpsk");
    spec.preshared_key = None;
    spec.request_timeout = Duration::from_secs(2);

    let error = WireGuardTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
        .await
        .expect_err("a mismatched preshared key must not connect");
    assert!(
        matches!(error, TunnelError::WireGuardConnect { .. }),
        "expected a WireGuard connect failure, got {error}"
    );

    // And the matching key does connect, so the failure above was the key and
    // not the fixture. The relay keeps the paused clock from running past the
    // peer's answer.
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 0).await;
    let spec = relayed_spec(&peer, &relay, "proxy-goodpsk");
    assert_eq!(spec.preshared_key, Some(test_preshared_key()));
    WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
        .with_udp_factory(client)
        .probe_handshake()
        .await
        .expect("the matching preshared key connects");
}

#[tokio::test(start_paused = true)]
async fn an_unreachable_endpoint_fails_rather_than_hanging_on_the_first_dial() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-unreachable");
    // A port nothing is bound to.
    spec.endpoint_port = {
        let probe = std::net::UdpSocket::bind(("127.0.0.1", 0)).expect("a free port");
        probe.local_addr().expect("addr").port()
    };
    spec.request_timeout = Duration::from_secs(2);
    let observer = Arc::new(RecordingObserver::default());

    let provider =
        WireGuardTunnelProvider::new(spec, Arc::clone(&observer) as Arc<dyn TunnelObserver>);
    let error = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), 80)
        .await
        .err()
        .expect("an unreachable endpoint must not dial");
    assert!(
        matches!(error, TunnelError::WireGuardConnect { .. }),
        "{error}"
    );
    assert_eq!(
        observer.failures.lock().expect("failures").len(),
        1,
        "the failure must reach the observer"
    );

    // The provider is not poisoned: the next dial tries again rather than
    // reporting a cached failure.
    let error = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), 80)
        .await
        .err()
        .expect("still unreachable");
    assert!(
        matches!(error, TunnelError::WireGuardConnect { .. }),
        "{error}"
    );
    assert_eq!(observer.failures.lock().expect("failures").len(), 2);
}

#[tokio::test]
async fn a_closed_port_on_the_far_side_is_refused_without_taking_the_tunnel_down() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-refused"),
        Arc::new(NoopTunnelObserver),
    );

    let error = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), 9)
        .await
        .err()
        .expect("a closed port must not dial");
    assert!(
        matches!(error, TunnelError::Dial { .. }),
        "expected a dial failure, got {error}"
    );

    // The same tunnel still works, so a bad destination cost no reconnect.
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("second dial");
    let response = http_get_through(&mut stream, "origin.tunnel.test").await;
    assert!(response.ends_with("through the tunnel"), "{response}");
}

#[tokio::test]
async fn a_tunnel_with_no_resolver_says_so_instead_of_asking_this_machine() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-nodns");
    spec.dns_servers.clear();
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));

    let error = provider
        .dial("example.test", 80)
        .await
        .err()
        .expect("a name without a resolver must not dial");
    assert_eq!(error, TunnelError::Configuration(crate::ConfigFault::NoDns));
    assert!(peer.dns_queries().is_empty());
}

#[tokio::test]
async fn localhost_is_refused_rather_than_pointed_at_this_machine() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-localhost"),
        Arc::new(NoopTunnelObserver),
    );

    for name in ["localhost", "LocalHost", "service.localhost"] {
        let error = provider
            .dial(name, 80)
            .await
            .err()
            .expect("localhost must never resolve locally");
        assert_eq!(
            error,
            TunnelError::Configuration(crate::ConfigFault::LocalhostThroughTunnel),
            "{name}"
        );
    }
}

#[tokio::test]
async fn the_socks5_front_carries_bytes_through_a_wireguard_tunnel() {
    let peer = WireGuardTestPeer::start().await;
    let registry = TunnelRegistry::with_handle(tokio::runtime::Handle::current());
    let observer = Arc::new(RecordingObserver::default());

    let front = registry
        .ensure_wireguard_tunnel(
            peer.client_spec("proxy-socks"),
            Arc::clone(&observer) as Arc<dyn TunnelObserver>,
            test_front_credentials(),
        )
        .expect("the front starts");
    assert!(front.addr.ip().is_loopback(), "{front:?}");

    let destination = SocketAddr::new(IpAddr::V4(TEST_PEER_ADDRESS), peer.http_port());
    let response = socks5_get(front, destination).await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.ends_with("through the tunnel"), "{response}");
    assert_eq!(peer.requests(), vec!["GET / HTTP/1.1".to_string()]);

    registry.stop("proxy-socks");
}

#[tokio::test]
async fn the_socks5_front_resolves_names_on_the_far_side() {
    let peer = WireGuardTestPeer::start().await;
    let registry = TunnelRegistry::with_handle(tokio::runtime::Handle::current());

    let front = registry
        .ensure_wireguard_tunnel(
            peer.client_spec("proxy-socks-dns"),
            Arc::new(NoopTunnelObserver),
            test_front_credentials(),
        )
        .expect("the front starts");

    let response = socks5_get_by_name(front, "origin.tunnel.test", peer.http_port()).await;
    assert!(response.contains("200 OK"), "{response}");
    assert_eq!(peer.dns_queries(), vec!["origin.tunnel.test".to_string()]);

    registry.stop("proxy-socks-dns");
}

#[tokio::test]
async fn tearing_a_tunnel_down_leaves_nothing_running() {
    let peer = WireGuardTestPeer::start().await;
    let baseline = alive_tasks();
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-teardown"),
        Arc::new(NoopTunnelObserver),
    );
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");
    let _ = http_get_through(&mut stream, "origin.tunnel.test").await;
    drop(stream);
    drop(provider);

    until_tasks_return_to(baseline).await;
}

#[tokio::test]
async fn a_dropped_stream_does_not_leak_its_socket_slot() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-slots"),
        Arc::new(NoopTunnelObserver),
    );

    // More dials than the stack has socket slots, one at a time. If a closed
    // socket did not give its slot back this would fail well before the end.
    for _ in 0..(crate::wireguard::DEFAULT_MAX_SOCKETS + 8) {
        let mut stream = provider
            .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
            .await
            .expect("dial");
        let response = http_get_through(&mut stream, "origin.tunnel.test").await;
        assert!(response.contains("200 OK"), "{response}");
    }
}

/// The peer's logs keep the latest of what its services were asked: request
/// lines up to the byte bound, looked-up names up to the entry bound.
#[tokio::test]
async fn the_peers_histories_are_bounded() {
    use crate::test_support::{HISTORY_BYTES, HISTORY_ENTRIES};

    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-histories"),
        Arc::new(NoopTunnelObserver),
    );
    // Short enough that the request is one segment, so the peer reads the
    // whole line at once.
    let line = |number: usize| format!("GET /{number:08}{} HTTP/1.1", "x".repeat(1000));
    let kept = HISTORY_BYTES / line(0).len();
    for number in 0..kept + 2 {
        let mut stream = provider
            .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
            .await
            .expect("dial");
        stream
            .write_all(format!("{}\r\n\r\n", line(number)).as_bytes())
            .await
            .expect("request");
        stream.read_to_end(&mut Vec::new()).await.expect("response");
    }
    let requests = peer.requests();
    assert_eq!(requests.len(), kept);
    assert_eq!(requests[0], line(2));
    assert_eq!(requests[kept - 1], line(kept + 1));

    let name = |number: usize| format!("absent-{number}.tunnel.test");
    for number in 0..HISTORY_ENTRIES + 2 {
        provider
            .resolve_host(&name(number))
            .await
            .expect_err("the peer knows no such name");
    }
    let queries = peer.dns_queries();
    assert_eq!(queries.len(), HISTORY_ENTRIES);
    assert!(!queries.contains(&name(0)) && !queries.contains(&name(1)));
    assert_eq!(queries[HISTORY_ENTRIES - 1], name(HISTORY_ENTRIES + 1));
}

/// macOS can give a dual-stack socket a port another program's IPv4 socket
/// holds, and that socket then takes every IPv4 datagram for the port. A
/// tunnel to an IPv4 endpoint whose socket landed there never hears its
/// peer's answers, so its socket is an IPv4 one, whose port no other IPv4
/// socket holds; an IPv6 endpoint gets an IPv6-only one.
#[tokio::test]
async fn a_tunnel_socket_binds_in_its_endpoints_family_never_dual_stack() {
    use gotatun::udp::{UdpSend as _, UdpTransportFactory as _};

    let mut factory = crate::wireguard::transport::TunnelUdpFactory {
        tuning: false,
        bound: None,
        source: Arc::new(Mutex::new(None)),
        datagram: None,
    };
    let endpoint = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51820);
    let (send, _recv) = factory
        .bind(&crate::wireguard::os_socket_params(endpoint))
        .await
        .expect("bind");
    let local = send.local_addr().expect("local address").expect("bound");
    assert_eq!(local.ip(), IpAddr::V4(Ipv4Addr::UNSPECIFIED), "{local}");

    let v6 = "[2001:db8::1]:51820".parse().expect("v6 endpoint");
    assert_eq!(
        crate::wireguard::os_socket_params(v6).addr,
        Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
        "an IPv6 endpoint binds an IPv6-only socket"
    );
    let mapped = "[::ffff:192.0.2.1]:51820".parse().expect("mapped endpoint");
    assert_eq!(
        crate::wireguard::os_socket_params(mapped).addr,
        None,
        "only a dual-stack socket reaches an IPv4-mapped endpoint"
    );
}

/// The test peer's socket is an IPv4 loopback socket, for the same reason:
/// a dual-stack one could share its port with another program's IPv4
/// socket, which would take everything a client sends the peer.
#[tokio::test]
async fn the_test_peer_answers_on_an_ipv4_loopback_socket() {
    let peer = WireGuardTestPeer::start().await;
    assert_eq!(peer.endpoint().ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
}

#[tokio::test]
async fn a_listener_inside_the_tunnel_accepts_a_peer_and_carries_bytes_both_ways() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-listen"),
        Arc::new(NoopTunnelObserver),
    );

    let mut listener = provider.listen(0, 4).await.expect("listen");
    let local = listener.local_addr();
    assert_eq!(
        local.ip(),
        IpAddr::V4(crate::wireguard::TEST_CLIENT_ADDRESS),
        "the listener reports the tunnel's own address"
    );
    assert!(
        local.port() >= 49152,
        "port 0 picks an ephemeral port: {local}"
    );

    let (accepted, dialed) = tokio::join!(listener.accept(), peer.dial_client(local.port()));
    let mut accepted = accepted.expect("accept");
    let mut dialed = dialed.expect("the peer dials the client inside the tunnel");
    assert_eq!(accepted.peer_addr().ip(), peer.tunnel_address());

    dialed.write_all(b"from the far side").await.expect("write");
    let mut inbound = [0u8; 17];
    accepted.read_exact(&mut inbound).await.expect("read");
    assert_eq!(&inbound, b"from the far side");

    accepted.write_all(b"answered").await.expect("write back");
    let mut answer = [0u8; 8];
    dialed.read_exact(&mut answer).await.expect("read back");
    assert_eq!(&answer, b"answered");
    provider.shutdown().await;
}

#[tokio::test]
async fn a_listener_takes_the_port_it_is_asked_for_and_refuses_a_second_one_there() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-listen-port"),
        Arc::new(NoopTunnelObserver),
    );

    let listener = provider.listen(6881, 2).await.expect("listen");
    assert_eq!(listener.local_addr().port(), 6881);
    assert!(
        provider.listen(6881, 2).await.is_err(),
        "a port one listener holds is not shared with another"
    );
    drop(listener);
    let again = provider
        .listen(6881, 2)
        .await
        .expect("a dropped listener frees its port");
    assert_eq!(again.local_addr().port(), 6881);
    provider.shutdown().await;
}

#[tokio::test]
async fn a_datagram_socket_takes_the_port_it_is_asked_for_and_refuses_a_second_one_there() {
    use crate::endpoint::DatagramTransport;
    let peer = WireGuardTestPeer::start().await;
    let observer = Arc::new(RecordingObserver::default());
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-bind-port"),
        Arc::clone(&observer) as Arc<dyn TunnelObserver>,
    );

    let socket = provider.bind_datagrams(6881).await.expect("bind");
    assert_eq!(
        socket.local_addr(),
        Some(SocketAddr::new(
            IpAddr::V4(crate::wireguard::TEST_CLIENT_ADDRESS),
            6881
        )),
        "the socket reports the tunnel's address and the port asked for"
    );
    assert!(
        provider.bind_datagrams(6881).await.is_err(),
        "a port one UDP socket holds is not shared with another"
    );
    drop(socket);
    let again = provider
        .bind_datagrams(6881)
        .await
        .expect("a dropped socket frees its port");
    assert_eq!(again.local_addr().map(|local| local.port()), Some(6881));

    for socket in [
        provider.bind_datagrams(0).await.expect("bind 0"),
        provider
            .bind(peer.endpoint())
            .await
            .expect("transport bind"),
    ] {
        let port = socket.local_addr().expect("bound").port();
        assert!(port >= 49152, "port 0 picks an ephemeral port: {port}");
    }
    let successes = observer.successes.lock().expect("successes").clone();
    let failures = observer.failures.lock().expect("failures").clone();
    assert_eq!(
        successes.len(),
        4,
        "every bind that worked is reported: {successes:?}"
    );
    assert_eq!(
        failures.len(),
        1,
        "the refused bind is reported: {failures:?}"
    );
    provider.shutdown().await;
}

#[tokio::test]
async fn the_provider_says_whether_its_current_tunnel_listens_on_a_port() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-listens-on"),
        Arc::new(NoopTunnelObserver),
    );

    assert!(!provider.listens_on(6882).await, "no tunnel, no listener");
    let listener = provider.listen(6882, 2).await.expect("listen");
    assert!(provider.listens_on(6882).await);
    assert!(!provider.listens_on(6883).await);
    drop(listener);
    assert!(
        !provider.listens_on(6882).await,
        "a dropped listener frees its port"
    );

    let _listener = provider.listen(6882, 2).await.expect("listen");
    provider.retire().await;
    assert!(
        !provider.listens_on(6882).await,
        "a retired tunnel's listener is not the current tunnel's"
    );
    provider.shutdown().await;
}

#[tokio::test]
async fn a_listener_whose_tunnel_stopped_fails_its_accept() {
    let peer = WireGuardTestPeer::start().await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-listen-stop"),
        Arc::new(NoopTunnelObserver),
    );

    let mut listener = provider.listen(0, 2).await.expect("listen");
    let pending = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
    provider.retire().await;
    let accepted = pending.await.expect("the accept task ends");
    assert!(
        accepted.is_err(),
        "an accept on a stopped tunnel fails instead of waiting forever"
    );
}

fn public_key_bytes(base64: &str) -> [u8; 32] {
    parse_key(base64).expect("a valid key")
}

/// Drive the loopback SOCKS5 front by address and return the HTTP response.
async fn socks5_get(front: crate::TunnelFront, destination: SocketAddr) -> String {
    let mut socket = authenticated_front(&front).await;

    let mut request = vec![0x05, 0x01, 0x00];
    match destination.ip() {
        IpAddr::V4(address) => {
            request.push(0x01);
            request.extend_from_slice(&address.octets());
        }
        IpAddr::V6(address) => {
            request.push(0x04);
            request.extend_from_slice(&address.octets());
        }
    }
    request.extend_from_slice(&destination.port().to_be_bytes());
    socket.write_all(&request).await.expect("connect request");
    read_socks5_reply(&mut socket).await;
    http_over(socket, &destination.to_string()).await
}

/// Drive the front by *name*, which is what proves resolution happens on the
/// far side: the SOCKS5 front passes the name through unresolved.
async fn socks5_get_by_name(front: crate::TunnelFront, host: &str, port: u16) -> String {
    let mut socket = authenticated_front(&front).await;

    let mut request = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
    request.extend_from_slice(host.as_bytes());
    request.extend_from_slice(&port.to_be_bytes());
    socket.write_all(&request).await.expect("connect request");
    read_socks5_reply(&mut socket).await;
    http_over(socket, host).await
}

fn test_front_credentials() -> crate::Socks5Credentials {
    crate::Socks5Credentials::new("test-user".into(), "test-secret".into()).unwrap()
}

async fn authenticated_front(front: &crate::TunnelFront) -> tokio::net::TcpStream {
    let mut socket = tokio::net::TcpStream::connect(front.addr).await.unwrap();
    socket.write_all(&[5, 1, 2]).await.unwrap();
    let mut answer = [0; 2];
    socket.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [5, 2]);
    socket
        .write_all(b"\x01\x09test-user\x0btest-secret")
        .await
        .unwrap();
    socket.read_exact(&mut answer).await.unwrap();
    assert_eq!(answer, [1, 0]);
    socket
}

async fn read_socks5_reply(socket: &mut tokio::net::TcpStream) {
    let mut header = [0u8; 4];
    socket.read_exact(&mut header).await.expect("reply header");
    assert_eq!(header[0], 0x05);
    assert_eq!(header[1], 0x00, "the front refused the connection");
    let remaining = match header[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut length = [0u8; 1];
            socket.read_exact(&mut length).await.expect("name length");
            usize::from(length[0]) + 2
        }
        other => panic!("unexpected address type {other}"),
    };
    let mut rest = vec![0u8; remaining];
    socket.read_exact(&mut rest).await.expect("reply address");
}

async fn http_over(mut socket: tokio::net::TcpStream, host: &str) -> String {
    socket
        .write_all(
            format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .expect("request");
    let mut answer = Vec::new();
    socket.read_to_end(&mut answer).await.expect("response");
    String::from_utf8_lossy(&answer).to_string()
}

#[tokio::test]
async fn a_stack_with_only_ipv6_refuses_an_ipv4_destination_clearly() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-v6only");
    // Only a v6 interface address, so the stack has no v4 source address to
    // send from. The handshake is unaffected — WireGuard's own transport is
    // the UDP socket underneath, not the tunnel's addressing — so this proves
    // the *stack* refuses the destination, promptly and in words an operator
    // can act on, rather than emitting a packet with no source address or
    // sitting on the dial until the timeout.
    spec.addresses = vec!["fd00::2/128".parse().expect("a v6 address")];
    spec.dns_servers.clear();

    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));
    let error = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .err()
        .expect("a v4 destination is unreachable from a v6-only stack");

    let TunnelError::Dial { host, port, cause } = &error else {
        panic!("expected a dial failure, got {error}");
    };
    assert_eq!(host, &TEST_PEER_ADDRESS.to_string());
    assert_eq!(*port, peer.http_port());
    // The stack's own refusal, not a timeout.
    assert_eq!(*cause, crate::DialCause::Unaddressable);
}

#[tokio::test]
async fn a_misconfigured_spec_fails_before_any_socket_is_opened() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-broken");
    spec.addresses.clear();
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));

    let error = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), 80)
        .await
        .err()
        .expect("a spec with no interface address must not dial");
    assert_eq!(
        error,
        TunnelError::Configuration(crate::ConfigFault::NoAddress)
    );
}

#[tokio::test]
async fn describe_never_leaks_key_material() {
    let peer = WireGuardTestPeer::start().await;
    let spec = peer.client_spec("proxy-describe");
    let private = spec.private_key;
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));

    let described = provider.describe();
    assert!(described.starts_with("wireguard "), "{described}");
    assert!(
        described.contains(&peer.endpoint().to_string()),
        "{described}"
    );
    assert!(
        !described.contains(&public_key_of(&private)),
        "{described} must not carry a key in full"
    );
}

/// Belt and braces: the address constants really do describe a point-to-point
/// link, so a test that "worked" by talking to something on this machine would
/// be visible.
#[test]
fn the_test_addresses_are_private_and_distinct() {
    assert_ne!(TEST_PEER_ADDRESS, Ipv4Addr::LOCALHOST);
    assert!(TEST_PEER_ADDRESS.is_private());
    assert!(crate::wireguard::TEST_CLIENT_ADDRESS.is_private());
    assert_ne!(TEST_PEER_ADDRESS, crate::wireguard::TEST_CLIENT_ADDRESS);
}

/// What a rebuild after a dead engine or carrier does: a new device and a
/// new stack, same key, same peer, same tunnel address, on the same task. The
/// far side still holds the previous stack's connections in their closing
/// states, so this only works if the new stack does not reuse their ports.
#[tokio::test]
async fn a_rebuilt_tunnel_reaches_the_same_peer_again() {
    let peer = WireGuardTestPeer::start().await;
    let baseline = alive_tasks();
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-seq-1"),
        Arc::new(NoopTunnelObserver),
    );
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");
    let _ = http_get_through(&mut stream, "origin.tunnel.test").await;
    drop(stream);
    drop(provider);
    until_tasks_return_to(baseline).await;
    let second = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-seq-2"),
        Arc::new(NoopTunnelObserver),
    );
    let mut stream = second
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("second tunnel");
    let _ = http_get_through(&mut stream, "origin.tunnel.test").await;
}

#[tokio::test]
async fn large_download_drains_after_receive_backpressure() {
    let body: String = (0..40_000)
        .map(|index| {
            format!("{index:08}:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n")
        })
        .collect();
    assert!(body.len() > 2 * 1024 * 1024);
    let peer = WireGuardTestPeer::start_for_downloads(
        WireGuardTestPeerOptions {
            body: body.clone(),
            ..Default::default()
        },
        None,
        Duration::from_millis(10),
        true,
    )
    .await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("download-backpressure"),
        Arc::new(NoopTunnelObserver),
    )
    .with_download_tuning();
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .unwrap();
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    // Let the receiver fill before draining more than two complete windows.
    const WINDOW: usize = 1024 * 1024;
    until_without_time(|| provider.tcp_buffer_bytes() >= WINDOW - crate::wireguard::TCP_PAGE_BYTES)
        .await;
    let mut response = String::new();
    stream.read_to_string(&mut response).await.unwrap();
    assert_eq!(response.split_once("\r\n\r\n").unwrap().1, body);
    drop(stream);
    provider.shutdown().await;
    assert!(
        provider
            .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn downloads_stay_inside_the_tcp_memory_bound() {
    let body: String = (0..40_000)
        .map(|index| {
            format!("{index:08}:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\n")
        })
        .collect();
    assert!(body.len() > 2 * 1024 * 1024);
    let peer = WireGuardTestPeer::start_for_downloads(
        WireGuardTestPeerOptions {
            body: body.clone(),
            ..Default::default()
        },
        None,
        Duration::from_millis(10),
        true,
    )
    .await;
    // One page for each buffer of each socket, and two pages they share.
    let memory = crate::wireguard::TcpMemory::new(1, 2 * crate::wireguard::TCP_PAGE_BYTES);
    let provider = Arc::new(
        WireGuardTunnelProvider::new(
            peer.client_spec("download-memory-bound"),
            Arc::new(NoopTunnelObserver),
        )
        .with_download_tuning()
        .with_tcp_memory(memory),
    );
    // One download at a time: the bound is one socket's own pages and the
    // shared ones, and the second download shows the first gave its back.
    let bound = memory.socket_bytes() + memory.shared_bytes();
    for _ in 0..2 {
        let mut stream = provider
            .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
            .await
            .unwrap();
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: fixture\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        let mut most = 0;
        let mut chunk = vec![0u8; 8 * 1024];
        loop {
            let read = stream.read(&mut chunk).await.unwrap();
            most = most.max(provider.tcp_buffer_bytes());
            if read == 0 {
                break;
            }
            response.extend_from_slice(&chunk[..read]);
        }
        let response = String::from_utf8(response).unwrap();
        assert_eq!(response.split_once("\r\n\r\n").unwrap().1, body);
        assert!(most > 0);
        assert!(most <= bound, "held {most} bytes past the bound of {bound}");
    }
    provider.shutdown().await;
}

/// Every ERROR event a `gotatun` target emits while it is the subscriber.
#[derive(Clone, Default)]
struct GotatunErrors(Arc<Mutex<Vec<String>>>);

impl GotatunErrors {
    fn seen(&self) -> Vec<String> {
        self.0.lock().expect("gotatun errors").clone()
    }
}

/// The `message` field of one event.
struct EventMessage(String);

impl tracing::field::Visit for EventMessage {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl tracing::Subscriber for GotatunErrors {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::ERROR && metadata.target().starts_with("gotatun")
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = EventMessage(String::new());
        event.record(&mut message);
        self.0.lock().expect("gotatun errors").push(format!(
            "{}: {}",
            event.metadata().target(),
            message.0
        ));
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

/// Run `test` on a current-thread runtime that reports gotatun's errors to the
/// [`GotatunErrors`] it is handed. Every task of the tunnel and of the peer
/// runs on this one thread, so every error reaches it, and the scheduling
/// order is the same on every run.
fn with_gotatun_errors<F>(test: impl FnOnce(GotatunErrors) -> F)
where
    F: std::future::Future<Output = ()>,
{
    let errors = GotatunErrors::default();
    let dispatch = tracing::Dispatch::new(errors.clone());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    tracing::dispatcher::with_default(&dispatch, || runtime.block_on(test(errors)));
}

/// Wait until every task spawned since `baseline` was counted has finished,
/// so nothing of a torn-down tunnel is left that could still log.
async fn until_tasks_return_to(baseline: usize) {
    let metrics = tokio::runtime::Handle::current().metrics();
    while metrics.num_alive_tasks() > baseline {
        tokio::task::yield_now().await;
    }
}

fn alive_tasks() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_alive_tasks()
}

/// Retiring a tunnel stops its device before its stack, so gotatun's tasks
/// end on their own cancellation and never see the stack's channels close.
#[test]
fn retiring_a_tunnel_makes_gotatun_log_no_error() {
    with_gotatun_errors(|errors| async move {
        let peer = WireGuardTestPeer::start().await;
        let baseline = alive_tasks();
        let provider = WireGuardTunnelProvider::new(
            peer.client_spec("proxy-retire-quiet"),
            Arc::new(NoopTunnelObserver),
        );
        provider.prepare().await.expect("the tunnel comes up");

        provider.retire().await;
        until_tasks_return_to(baseline).await;

        assert_eq!(errors.seen(), Vec::<String>::new());
    });
}

/// Dropping a tunnel, from a thread with no runtime as the registry does,
/// stops its device before its stack.
#[test]
fn dropping_a_tunnel_makes_gotatun_log_no_error() {
    with_gotatun_errors(|errors| async move {
        let peer = WireGuardTestPeer::start().await;
        let baseline = alive_tasks();
        let provider = WireGuardTunnelProvider::new(
            peer.client_spec("proxy-drop-quiet"),
            Arc::new(NoopTunnelObserver),
        );
        provider.prepare().await.expect("the tunnel comes up");

        std::thread::spawn(move || drop(provider))
            .join()
            .expect("dropping off-runtime must not panic");
        until_tasks_return_to(baseline).await;

        assert_eq!(errors.seen(), Vec::<String>::new());
    });
}

/// A bring-up whose handshake never completes stops the device it built
/// before its stack.
#[test]
fn a_failed_handshake_makes_gotatun_log_no_error() {
    with_gotatun_errors(|errors| async move {
        let peer = WireGuardTestPeer::start().await;
        let baseline = alive_tasks();
        let mut spec = peer.client_spec("proxy-failed-quiet");
        spec.peer_public_key = public_key_bytes(&public_key_of(&test_key(200)));
        spec.request_timeout = Duration::from_secs(1);
        let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));

        let error = provider
            .prepare()
            .await
            .expect_err("a peer that cannot answer must not connect");
        assert!(
            matches!(
                error,
                TunnelError::WireGuardConnect {
                    cause: crate::WireGuardCause::NoHandshake { .. },
                    ..
                }
            ),
            "{error}"
        );
        until_tasks_return_to(baseline).await;

        assert_eq!(errors.seen(), Vec::<String>::new());
    });
}

/// A client's own UDP socket, bound before its tunnel is brought up, so a
/// relay can be told whose datagrams to take. Every bring-up gets a handle to
/// the one socket.
struct ClientSocket {
    socket: std::net::UdpSocket,
    address: SocketAddr,
    binds: std::sync::atomic::AtomicUsize,
}

impl ClientSocket {
    fn bound() -> Arc<Self> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("the client binds");
        socket.set_nonblocking(true).expect("nonblocking");
        let address = socket.local_addr().expect("the client's address");
        Arc::new(Self {
            socket,
            address,
            binds: Default::default(),
        })
    }

    /// How many bring-ups asked for a socket.
    fn binds(&self) -> usize {
        self.binds.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl crate::endpoint::UdpSocketFactory for ClientSocket {
    fn bind(&self, _peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        self.binds.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.socket.try_clone()
    }
}

/// A loopback hop between one client and a peer that records when it first
/// saw an initiation and when it first passed a response on.
struct HandshakeRelay {
    address: SocketAddr,
    initiation_seen: Arc<Mutex<Option<std::time::Instant>>>,
    response_passed: Arc<Mutex<Option<std::time::Instant>>>,
    task: tokio::task::JoinHandle<()>,
}

impl HandshakeRelay {
    async fn start(peer: SocketAddr, client: SocketAddr) -> Self {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the relay binds");
        let address = socket.local_addr().expect("the relay's address");
        let initiation_seen = Arc::new(Mutex::new(None));
        let response_passed = Arc::new(Mutex::new(None));
        let seen = Arc::clone(&initiation_seen);
        let passed = Arc::clone(&response_passed);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_536];
            while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
                let datagram = &buffer[..read];
                let (to, kind, at) = if from == client {
                    (peer, 1, &seen)
                } else if from == peer {
                    (client, 2, &passed)
                } else {
                    continue;
                };
                if datagram.first() == Some(&kind) {
                    at.lock()
                        .expect("handshake times")
                        .get_or_insert_with(std::time::Instant::now);
                }
                let _ = socket.send_to(datagram, to).await;
            }
        });
        Self {
            address,
            initiation_seen,
            response_passed,
            task,
        }
    }

    /// From the first initiation reaching the relay to the first response
    /// leaving it: a span the handshake itself cannot be shorter than.
    fn answered_in(&self) -> Duration {
        let seen = self
            .initiation_seen
            .lock()
            .expect("initiation seen")
            .expect("an initiation crossed the relay");
        let passed = self
            .response_passed
            .lock()
            .expect("response passed")
            .expect("a response crossed the relay");
        passed.duration_since(seen)
    }
}

impl Drop for HandshakeRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// The reported handshake time is measured, not read off gotatun's coarse
/// timers, whose tick is longer than a loopback handshake: it covers the
/// peer's answer as the relay saw it, and lies inside the whole call.
#[tokio::test]
async fn the_handshake_time_is_the_measured_round_trip() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = HandshakeRelay::start(peer.endpoint(), client.address).await;
    let mut spec = peer.client_spec("proxy-handshake-time");
    spec.endpoint_host = relay.address.ip().to_string();
    spec.endpoint_port = relay.address.port();
    // Nothing but the bring-up probe may make the device initiate, so the
    // first initiation the relay sees is the probe's.
    spec.persistent_keepalive = None;
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    let called = std::time::Instant::now();
    let handshake = provider
        .probe_handshake()
        .await
        .expect("the handshake completes through the relay");
    let returned = called.elapsed();

    let answered_in = relay.answered_in();
    assert!(
        handshake.handshake_at >= answered_in,
        "reported {:?}, but the answer alone took {answered_in:?}",
        handshake.handshake_at
    );
    assert!(
        handshake.handshake_at <= returned,
        "reported {:?}, longer than the whole call's {returned:?}",
        handshake.handshake_at
    );
}

/// Which of the client's datagrams an [`InitiationRelay`] passes to the peer.
enum RelayPasses {
    /// Everything after the first `n` handshake initiations.
    AfterInitiations(usize),
    /// Nothing that reaches the relay before this long after it started,
    /// as a server that drops everything for a while after a cold handshake.
    From(Duration),
    /// Only an initiation that carries the cookie of a responder under
    /// load; any other initiation is answered with a cookie reply, as that
    /// responder answers it. Everything else passes.
    UnderLoad(gotatun::noise::rate_limiter::RateLimiter),
}

/// A loopback hop between one client and a peer that passes the client's
/// datagrams as `passes` says, and records on the tokio clock when each
/// handshake initiation reached it.
///
/// While an initiation it passed waits for the peer's handshake response,
/// the relay holds the paused clock still (a [`ClockHold`]), so the answer
/// arrives at the moment it was sent on the tokio clock however long the peer
/// took on the real one.
///
/// The relay's port is open to every local program, so it takes only what the
/// client's own socket and the peer send: no one else can have the clock held.
struct InitiationRelay {
    address: SocketAddr,
    initiations: Arc<Mutex<Vec<tokio::time::Instant>>>,
    task: tokio::task::JoinHandle<()>,
}

/// Most initiations the relay holds the clock for at once: the bring-up's own
/// and its two resends, and gotatun's retry.
const MAX_INITIATION_HOLDS: usize = 4;

impl InitiationRelay {
    async fn start(peer: SocketAddr, client: &ClientSocket, dropped: usize) -> Self {
        Self::start_passing(peer, client, RelayPasses::AfterInitiations(dropped)).await
    }

    async fn start_passing(peer: SocketAddr, client: &ClientSocket, passes: RelayPasses) -> Self {
        let client = client.address;
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the relay binds");
        let address = socket.local_addr().expect("the relay's address");
        let initiations = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&initiations);
        let opened = tokio::time::Instant::now();
        let task = tokio::spawn(async move {
            // One per passed initiation still unanswered; dropped with the
            // task.
            let mut holds = std::collections::VecDeque::new();
            let mut buffer = vec![0u8; 65_536];
            loop {
                let Ok((read, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                let datagram = &buffer[..read];
                if from == client {
                    let initiation = datagram.first() == Some(&1);
                    let mut count = 0;
                    if initiation {
                        let mut seen = seen.lock().expect("initiations");
                        seen.push(tokio::time::Instant::now());
                        count = seen.len();
                    }
                    let pass = match &passes {
                        RelayPasses::AfterInitiations(dropped) => !initiation || count > *dropped,
                        RelayPasses::From(after) => tokio::time::Instant::now() >= opened + *after,
                        RelayPasses::UnderLoad(limiter) => {
                            let packet = gotatun::packet::Packet::copy_from(datagram);
                            match limiter.verify_packet(from, packet) {
                                Ok(_) => true,
                                Err(gotatun::noise::TunnResult::WriteToNetwork(cookie)) => {
                                    let cookie: gotatun::packet::Packet = cookie.into();
                                    let _ = socket.send_to(&cookie[..], from).await;
                                    false
                                }
                                Err(_) => false,
                            }
                        }
                    };
                    if !pass {
                        continue;
                    }
                    if initiation && holds.len() < MAX_INITIATION_HOLDS {
                        holds.push_back(ClockHold::new());
                    }
                    let _ = socket.send_to(datagram, peer).await;
                    continue;
                }
                if from == peer {
                    let _ = socket.send_to(datagram, client).await;
                    // Only a handshake response answers an initiation; the
                    // peer's other datagrams must not free a later hold.
                    if datagram.first() == Some(&2) {
                        holds.pop_front();
                    }
                }
            }
        });
        Self {
            address,
            initiations,
            task,
        }
    }

    fn initiations(&self) -> Vec<tokio::time::Instant> {
        self.initiations.lock().expect("initiations").clone()
    }
}

impl Drop for InitiationRelay {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A first initiation lost on the way is sent again after the bring-up
/// resend, not after gotatun's five-second rekey timeout, and the second one
/// brings the tunnel up.
///
/// The paused clock fires the resend's own timer on time. gotatun's retry
/// timer runs on the real clock, so a bring-up that waited for it would run
/// out its request timeout here instead.
#[tokio::test(start_paused = true)]
async fn a_lost_first_initiation_is_sent_again_after_the_bring_up_resend() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 1).await;
    let mut spec = peer.client_spec("proxy-lost-initiation");
    spec.request_timeout = Duration::from_secs(10);
    spec.endpoint_host = relay.address.ip().to_string();
    spec.endpoint_port = relay.address.port();
    // Nothing but the bring-up probe may make the device initiate.
    spec.persistent_keepalive = None;
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    let started = tokio::time::Instant::now();
    provider
        .prepare()
        .await
        .expect("the second initiation is answered");

    let initiations = relay.initiations();
    assert_eq!(initiations.len(), 2, "{initiations:?}");
    let resent = initiations[1] - started;
    assert!(
        resent >= super::BRING_UP_RESENDS[0] && resent < super::BRING_UP_RESENDS[1],
        "the resend came {resent:?} into the bring-up"
    );
}

/// A client spec that reaches `peer` through `relay`, with nothing but the
/// bring-up probe to make the device initiate.
fn relayed_spec(
    peer: &WireGuardTestPeer,
    relay: &InitiationRelay,
    id: &str,
) -> crate::wireguard::WireGuardSpec {
    let mut spec = peer.client_spec(id);
    spec.endpoint_host = relay.address.ip().to_string();
    spec.endpoint_port = relay.address.port();
    spec.persistent_keepalive = None;
    spec
}

/// A path that passes nothing for `dark` after the bring-up starts: the
/// bring-up's own initiations, when each reached the relay, and how many
/// early resends it made, with whether it came up.
async fn bring_up_through_a_dark_window(
    dark: Duration,
) -> (Vec<Duration>, usize, Result<(), TunnelError>) {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay =
        InitiationRelay::start_passing(peer.endpoint(), &client, RelayPasses::From(dark)).await;
    let mut spec = relayed_spec(&peer, &relay, "proxy-dark-window");
    spec.request_timeout = Duration::from_secs(12);
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    let made_before = super::BRING_UP_RESENDS_MADE.with(std::cell::Cell::get);
    let started = tokio::time::Instant::now();
    let outcome = provider.prepare().await;
    let made = super::BRING_UP_RESENDS_MADE.with(std::cell::Cell::get) - made_before;
    let at = relay
        .initiations()
        .into_iter()
        .map(|reached| reached - started)
        .collect();
    (at, made, outcome)
}

/// A path dark for half a second loses only the first initiation; the
/// resend at 1 s is answered and nothing more is sent.
#[tokio::test(start_paused = true)]
async fn a_path_dark_for_half_a_second_comes_up_on_the_one_second_resend() {
    let (at, made, outcome) = bring_up_through_a_dark_window(Duration::from_millis(500)).await;
    outcome.expect("the resend at 1 s is answered");
    assert_eq!(made, 1);
    assert_eq!(at.len(), 2, "{at:?}");
    assert!(at[0] < Duration::from_millis(500), "{at:?}");
    assert!(
        at[1] >= super::BRING_UP_RESENDS[0] && at[1] < super::BRING_UP_RESENDS[1],
        "{at:?}"
    );
}

/// A path dark for 2.5 s, as a cold server is after its first handshake,
/// loses the first initiation and the one at 1 s; the resend at 4.5 s is
/// answered, before gotatun's own retry would come.
#[tokio::test(start_paused = true)]
async fn a_path_dark_past_the_first_resend_comes_up_on_the_second() {
    let (at, made, outcome) = bring_up_through_a_dark_window(Duration::from_millis(2500)).await;
    outcome.expect("the resend at 4.5 s is answered");
    assert_eq!(made, 2);
    assert_eq!(at.len(), 3, "{at:?}");
    assert!(
        at[1] >= super::BRING_UP_RESENDS[0] && at[1] < Duration::from_millis(2500),
        "{at:?}"
    );
    assert!(
        at[2] >= super::BRING_UP_RESENDS[1] && at[2] < Duration::from_secs(5),
        "{at:?}"
    );
}

/// A path still dark at 4.5 s loses all three early initiations, and the
/// bring-up makes no fourth: from then on only gotatun's own retry, every
/// five seconds, initiates.
#[tokio::test(start_paused = true)]
async fn a_path_dark_past_both_resends_gets_no_further_early_initiation() {
    let (at, made, _outcome) = bring_up_through_a_dark_window(Duration::from_millis(4800)).await;
    assert_eq!(made, 2, "two early resends, never a third");
    assert!(at.len() >= 3, "{at:?}");
    assert!(at[0] < super::BRING_UP_RESENDS[0], "{at:?}");
    assert!(
        at[1] >= super::BRING_UP_RESENDS[0] && at[1] < super::BRING_UP_RESENDS[1],
        "{at:?}"
    );
    assert!(at[2] >= super::BRING_UP_RESENDS[1], "{at:?}");
}

/// A responder under load answers the first initiation with a cookie. The
/// resend at 1 s keeps that cookie, so it is answered, rather than dropping
/// it with the handshake state and earning another cookie.
#[tokio::test(start_paused = true)]
async fn a_resend_after_a_cookie_reply_carries_the_cookie_and_is_answered() {
    let peer = WireGuardTestPeer::start().await;
    let responder_key = gotatun::x25519::PublicKey::from(peer.public_key());
    // A limit of none: every initiation must carry a valid cookie.
    let limiter = gotatun::noise::rate_limiter::RateLimiter::new(&responder_key, 0);
    let client = ClientSocket::bound();
    let relay =
        InitiationRelay::start_passing(peer.endpoint(), &client, RelayPasses::UnderLoad(limiter))
            .await;
    let mut spec = relayed_spec(&peer, &relay, "proxy-cookie");
    spec.request_timeout = Duration::from_secs(12);
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    let started = tokio::time::Instant::now();
    provider
        .prepare()
        .await
        .expect("the resend carries the cookie and is answered");
    let at: Vec<_> = relay
        .initiations()
        .into_iter()
        .map(|reached| reached - started)
        .collect();
    assert_eq!(at.len(), 2, "{at:?}");
    assert!(
        at[1] >= super::BRING_UP_RESENDS[0] && at[1] < super::BRING_UP_RESENDS[1],
        "{at:?}"
    );
}

/// A dial's resolution and its connect share one request timeout: a name
/// that takes a while to resolve leaves its silent address only what is
/// left, so the dial gives up when the budget runs out, not a whole timeout
/// after the answer came.
///
/// The peer holds every packet it receives for a few seconds, so the lookup
/// takes that long; the address it answers is inside the tunnel but not the
/// peer's, so its SYNs are dropped. The clock is paused: the delay and the
/// timeouts run on the tokio clock, and the budget is compared on it.
#[tokio::test(start_paused = true)]
async fn resolution_and_connect_share_one_dial_budget() {
    let mut options = WireGuardTestPeerOptions::default();
    options.names.insert(
        "silent.tunnel.test".to_string(),
        vec![IpAddr::V4(Ipv4Addr::new(10, 63, 0, 9))],
    );
    let peer =
        WireGuardTestPeer::start_for_downloads(options, None, Duration::from_secs(3), false).await;
    let mut spec = peer.client_spec("proxy-shared-budget");
    spec.request_timeout = Duration::from_secs(8);
    let budget = spec.request_timeout;
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));
    provider.prepare().await.expect("the tunnel comes up");

    let started = tokio::time::Instant::now();
    let error = provider
        .dial("silent.tunnel.test", peer.http_port())
        .await
        .err()
        .expect("a silent address must not connect");
    let finished = tokio::time::Instant::now();
    assert!(
        matches!(&error, TunnelError::Dial { cause, .. } if cause.is_silence()),
        "{error}"
    );
    // The answer is held 3 s, so the lookup starts a fresh query each second
    // it waits, up to its limit, every one for the same name.
    let queries = peer.dns_queries();
    assert!(
        !queries.is_empty()
            && queries.len() <= super::stack::DNS_LIVE_QUERIES
            && queries.iter().all(|name| name == "silent.tunnel.test"),
        "{queries:?}"
    );
    assert!(
        finished <= started + budget,
        "the dial ran past its budget on the paused clock"
    );
}

/// Binds every tunnel socket on IPv4 loopback and records the peer it was
/// bound for. A peer outside IPv4 is then unreachable from that socket: its
/// packets go nowhere, so that address never answers.
#[derive(Default)]
struct LoopbackUdpFactory(Mutex<Vec<SocketAddr>>);

impl crate::endpoint::UdpSocketFactory for LoopbackUdpFactory {
    fn bind(&self, peer: SocketAddr) -> std::io::Result<std::net::UdpSocket> {
        self.0.lock().expect("peers").push(peer);
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// An endpoint name whose first address never answers still brings the
/// tunnel up on its second, inside one request timeout, and the second
/// address still has to prove the configured peer key.
///
/// The clock is paused, so the first address's wait runs out on the tokio
/// clock.
#[tokio::test(start_paused = true)]
async fn a_dead_first_endpoint_address_falls_through_to_the_next() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-endpoint-fallback");
    spec.request_timeout = Duration::from_secs(10);
    let live = peer.endpoint();
    let dead = SocketAddr::new(IpAddr::from(std::net::Ipv6Addr::LOCALHOST), live.port());
    spec.endpoint_host = "vpn.endpoint.test".to_string();
    let resolver = Arc::new(crate::endpoint::RecordingResolver {
        answer: vec![dead.ip(), live.ip()],
        asked: Default::default(),
    });
    let factory = Arc::new(LoopbackUdpFactory::default());
    let provider = WireGuardTunnelProvider::new(spec.clone(), Arc::new(NoopTunnelObserver))
        .with_endpoint_resolver(resolver.clone())
        .with_udp_factory(factory.clone());

    provider
        .prepare()
        .await
        .expect("the second address brings the tunnel up");
    assert_eq!(*factory.0.lock().expect("peers"), vec![dead, live]);
    let mut stream = provider
        .dial(&TEST_PEER_ADDRESS.to_string(), peer.http_port())
        .await
        .expect("dial");
    let response = http_get_through(&mut stream, "origin.tunnel.test").await;
    assert!(response.ends_with("through the tunnel"), "{response}");
    provider.shutdown().await;

    // The same two addresses with a peer key the live peer does not hold:
    // neither address can complete a handshake, so nothing comes up.
    spec.peer_public_key = public_key_bytes(&public_key_of(&test_key(200)));
    let factory = Arc::new(LoopbackUdpFactory::default());
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
        .with_endpoint_resolver(resolver)
        .with_udp_factory(factory.clone());
    let error = provider
        .prepare()
        .await
        .expect_err("a wrong peer key must not come up on any address");
    assert!(
        matches!(&error, TunnelError::WireGuardConnect { .. }),
        "{error}"
    );
    assert_eq!(*factory.0.lock().expect("peers"), vec![dead, live]);
}

/// Each address still to try gets an even share of what is left, so a
/// silent one cannot spend the time of those after it.
#[tokio::test(start_paused = true)]
async fn each_address_left_gets_an_even_share_of_the_budget() {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(9);
    assert_eq!(super::share_of(deadline, 3), Duration::from_secs(3));
    assert_eq!(super::share_of(deadline, 1), Duration::from_secs(9));
    assert_eq!(super::share_of(deadline, 0), Duration::from_secs(9));
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(super::share_of(deadline, 2), Duration::ZERO);
}

/// An address inside the tunnel that is not the peer's: the peer's stack
/// drops whatever is sent there without a word.
const SILENT_ADDRESS: Ipv4Addr = Ipv4Addr::new(10, 63, 0, 9);

/// The port inside the peer whose datagrams [`UdpEcho`] answers.
const ECHO_PORT: u16 = 7007;

/// A loopback UDP service that sends every datagram back where it came from.
struct UdpEcho {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl UdpEcho {
    async fn start() -> Self {
        let socket = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("the echo binds");
        let address = socket.local_addr().expect("the echo's address");
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 2048];
            while let Ok((read, from)) = socket.recv_from(&mut buffer).await {
                let _ = socket.send_to(&buffer[..read], from).await;
            }
        });
        Self { address, task }
    }
}

impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A peer that relays its [`ECHO_PORT`] to `echo`.
async fn echo_peer(echo: &UdpEcho, names: &[(&str, Ipv4Addr)]) -> WireGuardTestPeer {
    let mut options = WireGuardTestPeerOptions {
        udp_forward: Some((ECHO_PORT, echo.address)),
        ..WireGuardTestPeerOptions::default()
    };
    for (name, address) in names {
        options
            .names
            .insert((*name).to_string(), vec![IpAddr::V4(*address)]);
    }
    WireGuardTestPeer::start_with(options).await
}

/// Send `payload` from `socket` to the peer's echo and return what came
/// back.
async fn echoed(socket: &Arc<dyn crate::endpoint::DatagramSocket>, payload: &[u8]) -> Vec<u8> {
    let _hold = ClockHold::new();
    let echo = SocketAddr::new(IpAddr::V4(TEST_PEER_ADDRESS), ECHO_PORT);
    socket.send_to(payload, echo).await.expect("send");
    let mut buffer = vec![0u8; 2048];
    let (read, from) = socket.recv_from(&mut buffer).await.expect("receive");
    assert_eq!(from, echo);
    buffer.truncate(read);
    buffer
}

/// The peer connects to `listener` from its side of the tunnel, and a few
/// bytes cross.
async fn accepts_from_the_peer(
    listener: &mut crate::wireguard::WgTcpListener,
    peer: &WireGuardTestPeer,
) {
    let _hold = ClockHold::new();
    let port = listener.local_addr().port();
    let (accepted, dialed) = tokio::join!(listener.accept(), peer.dial_client(port));
    let mut accepted = accepted.expect("accept");
    let mut dialed = dialed.expect("the peer dials the client inside the tunnel");
    dialed.write_all(b"ping").await.expect("write");
    let mut inbound = [0u8; 4];
    accepted.read_exact(&mut inbound).await.expect("read");
    assert_eq!(&inbound, b"ping");
}

/// The provider's current tunnel.
async fn current_tunnel(provider: &WireGuardTunnelProvider) -> Arc<super::WgTunnel> {
    provider.current().expect("a current tunnel")
}

/// A tunnel whose last handshake is older than `RECENT_HANDSHAKE` and that
/// carries nothing back while a dial goes unanswered handshakes again in
/// place: the same tunnel, its stack running, a UDP socket bound before still
/// carrying datagrams, and one new handshake.
#[tokio::test(start_paused = true)]
async fn a_silent_destination_on_an_old_session_keeps_the_tunnel_and_its_sockets() {
    let echo = UdpEcho::start().await;
    let peer = echo_peer(&echo, &[]).await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 0).await;
    let mut spec = relayed_spec(&peer, &relay, "proxy-silent-old-session");
    spec.request_timeout = Duration::from_secs(20);
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    let socket = provider.bind_datagrams(0).await.expect("bind");
    assert_eq!(echoed(&socket, b"before").await, b"before");
    let tunnel = current_tunnel(&provider).await;
    tunnel
        .engine
        .age(super::RECENT_HANDSHAKE + Duration::from_secs(60));
    let handshakes = tunnel.engine.handshakes();

    let error = provider
        .dial(&SILENT_ADDRESS.to_string(), 80)
        .await
        .err()
        .expect("a silent destination must not connect");
    assert!(
        matches!(&error, TunnelError::Dial { cause, .. } if cause.is_silence()),
        "{error}"
    );
    assert!(
        Arc::ptr_eq(&current_tunnel(&provider).await, &tunnel),
        "the tunnel is kept"
    );
    assert!(!tunnel.stack.is_stopped(), "the stack still runs");
    assert_eq!(
        tunnel.engine.handshakes(),
        handshakes + 1,
        "one new handshake on the same engine"
    );
    assert_eq!(
        relay.initiations().len(),
        2,
        "the bring-up's and the new one"
    );
    assert_eq!(echoed(&socket, b"after").await, b"after");
    provider.shutdown().await;
}

/// A dial whose name the tunnel resolved, so the peer answered during it,
/// and whose address then stays silent, is the destination's failure: no
/// new handshake, the same tunnel.
#[tokio::test(start_paused = true)]
async fn a_silent_destination_after_an_answer_through_the_tunnel_costs_no_handshake() {
    let echo = UdpEcho::start().await;
    let peer = echo_peer(&echo, &[("silent.tunnel.test", SILENT_ADDRESS)]).await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 0).await;
    let mut spec = relayed_spec(&peer, &relay, "proxy-silent-after-answer");
    spec.request_timeout = Duration::from_secs(20);
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    provider.prepare().await.expect("the tunnel comes up");
    let tunnel = current_tunnel(&provider).await;
    tunnel
        .engine
        .age(super::RECENT_HANDSHAKE + Duration::from_secs(60));
    let handshakes = tunnel.engine.handshakes();

    let error = provider
        .dial("silent.tunnel.test", 80)
        .await
        .err()
        .expect("a silent destination must not connect");
    assert!(
        matches!(&error, TunnelError::Dial { cause, .. } if cause.is_silence()),
        "{error}"
    );
    assert_eq!(peer.dns_queries(), vec!["silent.tunnel.test".to_string()]);
    assert!(Arc::ptr_eq(&current_tunnel(&provider).await, &tunnel));
    assert_eq!(tunnel.engine.handshakes(), handshakes, "no new handshake");
    assert_eq!(relay.initiations().len(), 1, "only the bring-up's");
    provider.shutdown().await;
}

/// Datagrams another local program sends the relay are not taken for the
/// client's: they count as no initiation, hold no clock, and do not turn the
/// peer's answers away from the client.
#[tokio::test(start_paused = true)]
async fn the_relay_ignores_a_stranger_s_datagrams() {
    let echo = UdpEcho::start().await;
    let peer = echo_peer(&echo, &[]).await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 0).await;
    let spec = relayed_spec(&peer, &relay, "proxy-stranger");
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);
    let socket = provider.bind_datagrams(0).await.expect("bind");

    let stranger = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
    // A bare type byte, an empty datagram, and a data message and a handshake
    // initiation, both well formed.
    let mut data = [0u8; 32];
    data[0] = 4;
    let mut initiation = [0u8; 148];
    initiation[0] = 1;
    for datagram in [&[1][..], &[], &data, &initiation] {
        stranger
            .send_to(datagram, relay.address)
            .expect("the relay's port is open");
    }

    // Queued behind the stranger's, so the relay has seen those by then.
    assert_eq!(echoed(&socket, b"still here").await, b"still here");
    assert_eq!(relay.initiations().len(), 1, "only the bring-up's");
    provider.shutdown().await;
}

/// A session that went unrenewed past WireGuard's expiry, its keys gone as
/// gotatun drops them, is brought back by a new handshake on the same
/// tunnel. A listener and a UDP socket from before keep working, and the
/// listener's port still counts as listened on while the session is out.
#[tokio::test(start_paused = true)]
async fn an_expired_session_handshakes_again_and_keeps_its_listener_and_socket() {
    let echo = UdpEcho::start().await;
    let peer = echo_peer(&echo, &[]).await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 0).await;
    let mut spec = relayed_spec(&peer, &relay, "proxy-expired-session");
    spec.request_timeout = Duration::from_secs(20);
    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);

    let mut listener = provider.listen(0, 2).await.expect("listen");
    let port = listener.local_addr().port();
    let socket = provider.bind_datagrams(0).await.expect("bind");
    accepts_from_the_peer(&mut listener, &peer).await;
    assert_eq!(echoed(&socket, b"before").await, b"before");

    let tunnel = current_tunnel(&provider).await;
    let handshakes = tunnel.engine.handshakes();
    tunnel
        .engine
        .age(super::SESSION_EXPIRY + Duration::from_secs(60));
    tunnel.engine.forget(tunnel.stack.shared());
    assert_eq!(tunnel.health(), super::Health::Stale);
    assert!(
        provider.listens_on(port).await,
        "an expired session keeps its listener"
    );

    provider
        .prepare()
        .await
        .expect("a new handshake brings the session back");
    assert!(
        Arc::ptr_eq(&current_tunnel(&provider).await, &tunnel),
        "the tunnel is kept"
    );
    assert_eq!(tunnel.health(), super::Health::Alive);
    assert_eq!(tunnel.engine.handshakes(), handshakes + 1);
    assert!(!tunnel.stack.is_stopped());
    // The echo first: the peer, as the responder, sends on the new session
    // only once the client's first packets on it have arrived, and still
    // holds the old one, which the client forgot. The echo's answer comes
    // back on the new session, so the peer's dial that follows does too.
    assert_eq!(echoed(&socket, b"after").await, b"after");
    accepts_from_the_peer(&mut listener, &peer).await;
    provider.shutdown().await;
}

/// A peer that no longer answers fails the new handshake with the connect
/// error, and the tunnel stays as it is, for gotatun's own retries and the
/// next request.
#[tokio::test(start_paused = true)]
async fn an_expired_session_whose_peer_is_gone_fails_and_keeps_the_tunnel() {
    let peer = WireGuardTestPeer::start().await;
    let mut spec = peer.client_spec("proxy-expired-peer-gone");
    spec.persistent_keepalive = None;
    spec.request_timeout = Duration::from_secs(4);
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));
    provider.prepare().await.expect("the tunnel comes up");
    let tunnel = current_tunnel(&provider).await;
    drop(peer);

    tunnel
        .engine
        .age(super::SESSION_EXPIRY + Duration::from_secs(60));
    let error = provider
        .prepare()
        .await
        .expect_err("a peer that is gone does not answer");
    assert!(
        matches!(&error, TunnelError::WireGuardConnect { .. }),
        "{error}"
    );
    assert!(Arc::ptr_eq(&current_tunnel(&provider).await, &tunnel));
    assert_eq!(tunnel.health(), super::Health::Stale);
    assert!(!tunnel.stack.is_stopped());
    provider.shutdown().await;
}

/// A tunnel whose engine stopped can never move a packet again: its
/// listener and sockets fail with the stopped tunnel's error, and the next
/// request brings up a new tunnel.
#[tokio::test]
async fn a_tunnel_whose_engine_stopped_fails_its_sockets_and_is_replaced() {
    let echo = UdpEcho::start().await;
    let peer = echo_peer(&echo, &[]).await;
    let provider = WireGuardTunnelProvider::new(
        peer.client_spec("proxy-engine-stopped"),
        Arc::new(NoopTunnelObserver),
    );
    let mut listener = provider.listen(0, 2).await.expect("listen");
    let port = listener.local_addr().port();
    let socket = provider.bind_datagrams(0).await.expect("bind");
    let tunnel = current_tunnel(&provider).await;

    tunnel.pump.abort();
    let accepted = listener.accept().await;
    assert!(
        matches!(
            &accepted,
            Err(TunnelError::Engine(crate::EngineFault::Stopped))
        ),
        "{:?}",
        accepted.err()
    );
    let sent = socket
        .send_to(
            b"after",
            SocketAddr::new(IpAddr::V4(TEST_PEER_ADDRESS), ECHO_PORT),
        )
        .await;
    assert!(
        matches!(
            sent.as_ref()
                .err()
                .and_then(|error| error.get_ref()?.downcast_ref()),
            Some(super::udp::UdpFault::Stopped)
        ),
        "{sent:?}"
    );
    assert_eq!(tunnel.health(), super::Health::Dead);
    assert!(!provider.listens_on(port).await);

    provider.prepare().await.expect("a new tunnel comes up");
    let replaced = current_tunnel(&provider).await;
    assert!(
        !Arc::ptr_eq(&replaced, &tunnel),
        "the stopped tunnel is replaced"
    );
    let socket = provider
        .bind_datagrams(0)
        .await
        .expect("bind on the new tunnel");
    assert_eq!(echoed(&socket, b"again").await, b"again");
    provider.shutdown().await;
}

/// What a [`ScriptedSocket`] hands a read before any real datagram.
#[derive(Clone, Copy, Debug)]
enum Scripted {
    /// A failed read of this kind.
    Error(std::io::ErrorKind),
    /// A datagram that is no WireGuard packet: a good read the engine drops.
    Junk,
}

/// How one read of a [`ScriptedSocket`] ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadEnd {
    Error(std::io::ErrorKind),
    Junk,
    /// A real datagram from the peer.
    Packet,
}

/// A carrier's socket that reaches the peer over loopback UDP, and answers
/// reads with what the test scripted first. It records how each read ended,
/// and when on the tokio clock.
struct ScriptedSocket {
    udp: tokio::net::UdpSocket,
    script: Mutex<std::collections::VecDeque<Scripted>>,
    pushed: tokio::sync::Notify,
    reads: Mutex<Vec<(tokio::time::Instant, ReadEnd)>>,
    read: tokio::sync::Notify,
    closed: std::sync::atomic::AtomicBool,
}

impl ScriptedSocket {
    fn push(&self, entries: &[Scripted]) {
        self.script
            .lock()
            .expect("script")
            .extend(entries.iter().copied());
        self.pushed.notify_waiters();
    }

    fn reads(&self) -> Vec<(tokio::time::Instant, ReadEnd)> {
        self.reads.lock().expect("reads").clone()
    }

    fn record(&self, end: ReadEnd) {
        self.reads
            .lock()
            .expect("reads")
            .push((tokio::time::Instant::now(), end));
        self.read.notify_waiters();
    }

    /// Wait until `count` reads have ended in a scripted entry.
    async fn until_scripted_reads(&self, count: usize) {
        loop {
            let read = self.read.notified();
            tokio::pin!(read);
            read.as_mut().enable();
            let scripted = self
                .reads()
                .iter()
                .filter(|(_, end)| *end != ReadEnd::Packet)
                .count();
            if scripted >= count {
                return;
            }
            read.await;
        }
    }

    /// The instants of the scripted reads, in order.
    fn scripted_at(&self) -> Vec<(tokio::time::Instant, ReadEnd)> {
        self.reads()
            .into_iter()
            .filter(|(_, end)| *end != ReadEnd::Packet)
            .collect()
    }
}

#[async_trait::async_trait]
impl crate::endpoint::DatagramSocket for ScriptedSocket {
    async fn send_to(&self, data: &[u8], target: SocketAddr) -> std::io::Result<()> {
        self.udp.send_to(data, target).await.map(|_| ())
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> std::io::Result<(usize, SocketAddr)> {
        loop {
            let pushed = self.pushed.notified();
            tokio::pin!(pushed);
            pushed.as_mut().enable();
            let next = self.script.lock().expect("script").pop_front();
            match next {
                Some(Scripted::Error(kind)) => {
                    self.record(ReadEnd::Error(kind));
                    return Err(kind.into());
                }
                Some(Scripted::Junk) => {
                    self.record(ReadEnd::Junk);
                    buffer[..4].copy_from_slice(b"junk");
                    return Ok((4, SocketAddr::from((Ipv4Addr::LOCALHOST, 9))));
                }
                None => {}
            }
            tokio::select! {
                read = self.udp.recv_from(buffer) => {
                    self.record(ReadEnd::Packet);
                    return read;
                }
                () = &mut pushed => {}
            }
        }
    }

    fn local_addr(&self) -> Option<SocketAddr> {
        self.udp.local_addr().ok()
    }

    fn link_mtu(&self) -> Option<u16> {
        None
    }

    fn is_closed(&self) -> bool {
        self.closed.load(std::sync::atomic::Ordering::Acquire)
    }

    async fn closed(&self) {
        std::future::pending::<()>().await;
    }
}

/// A carrier that binds one [`ScriptedSocket`] for each bring-up.
#[derive(Default)]
struct ScriptedCarrier(Mutex<Option<Arc<ScriptedSocket>>>);

impl ScriptedCarrier {
    fn socket(&self) -> Arc<ScriptedSocket> {
        self.0
            .lock()
            .expect("socket")
            .clone()
            .expect("a bound socket")
    }
}

#[async_trait::async_trait]
impl crate::endpoint::DatagramTransport for ScriptedCarrier {
    async fn resolve(&self, _host: &str) -> Result<Vec<IpAddr>, TunnelError> {
        unreachable!("an endpoint address needs no resolver")
    }

    async fn bind(
        &self,
        _peer: SocketAddr,
    ) -> Result<Arc<dyn crate::endpoint::DatagramSocket>, TunnelError> {
        let udp = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .map_err(|error| TunnelError::Engine(crate::EngineFault::Socket(error.kind())))?;
        let socket = Arc::new(ScriptedSocket {
            udp,
            script: Mutex::default(),
            pushed: tokio::sync::Notify::new(),
            reads: Mutex::default(),
            read: tokio::sync::Notify::new(),
            closed: std::sync::atomic::AtomicBool::new(false),
        });
        *self.0.lock().expect("socket") = Some(Arc::clone(&socket));
        Ok(socket)
    }
}

/// A tunnel to `peer` carried by a [`ScriptedCarrier`], brought up.
async fn scripted_tunnel(
    peer: &WireGuardTestPeer,
    id: &str,
) -> (WireGuardTunnelProvider, Arc<ScriptedSocket>) {
    let mut spec = peer.client_spec(id);
    spec.persistent_keepalive = None;
    let carrier = Arc::new(ScriptedCarrier::default());
    let provider = WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
        .with_datagram_transport(carrier.clone());
    provider.prepare().await.expect("the tunnel comes up");
    (provider, carrier.socket())
}

/// A receive error that leaves the socket open, as an ICMP report of an
/// unreachable host is, costs that read and a rest: the tunnel stays up,
/// and what the peer sends meanwhile is read once the rest is over.
#[tokio::test(start_paused = true)]
async fn an_unreachable_host_rests_the_receive_and_keeps_the_tunnel() {
    let mut options = WireGuardTestPeerOptions::default();
    options.names.insert(
        "after.tunnel.test".to_string(),
        vec![IpAddr::V4(SILENT_ADDRESS)],
    );
    let peer = WireGuardTestPeer::start_with(options).await;
    let (provider, socket) = scripted_tunnel(&peer, "proxy-receive-unreachable").await;
    let tunnel = current_tunnel(&provider).await;

    socket.push(&[Scripted::Error(std::io::ErrorKind::HostUnreachable)]);
    socket.until_scripted_reads(1).await;
    let failed_at = socket.scripted_at()[0].0;
    let reads_before = socket.reads().len();

    let addresses = provider
        .resolve_host("after.tunnel.test")
        .await
        .expect("the answer is read after the rest");
    assert_eq!(addresses, vec![IpAddr::V4(SILENT_ADDRESS)]);
    let later = &socket.reads()[reads_before..];
    assert!(
        later.iter().any(|(_, end)| *end == ReadEnd::Packet),
        "{later:?}"
    );
    assert!(
        later
            .iter()
            .all(|(at, _)| *at >= failed_at + super::engine::RECEIVE_REST_FIRST),
        "a read came during the rest: {later:?}"
    );
    assert!(!tunnel.engine.is_stopped());
    assert!(!tunnel.stack.is_stopped());
    assert_ne!(tunnel.health(), super::Health::Dead);
    provider.shutdown().await;
}

/// Errors in a row double the rest up to its cap, and a good read starts
/// it again from the first rest.
#[tokio::test(start_paused = true)]
async fn receive_errors_in_a_row_double_the_rest_up_to_the_cap() {
    let peer = WireGuardTestPeer::start().await;
    let (provider, socket) = scripted_tunnel(&peer, "proxy-receive-backoff").await;
    let tunnel = current_tunnel(&provider).await;
    let unreachable = Scripted::Error(std::io::ErrorKind::HostUnreachable);

    socket.push(&[unreachable; 8]);
    socket.push(&[Scripted::Junk]);
    socket.until_scripted_reads(9).await;
    // Read after the junk, so the drain that follows a good read does not
    // take them.
    socket.push(&[unreachable; 2]);
    socket.until_scripted_reads(11).await;

    let at = socket.scripted_at();
    let gaps: Vec<Duration> = at.windows(2).map(|pair| pair[1].0 - pair[0].0).collect();
    let ms = Duration::from_millis;
    assert_eq!(
        gaps[..8],
        [
            ms(100),
            ms(200),
            ms(400),
            ms(800),
            ms(1600),
            ms(3200),
            super::engine::RECEIVE_REST_CAP,
            super::engine::RECEIVE_REST_CAP,
        ],
        "{at:?}"
    );
    assert_eq!(at[8].1, ReadEnd::Junk);
    // After the good read, the next error rests the first rest again.
    assert_eq!(
        at[10].0 - at[9].0,
        super::engine::RECEIVE_REST_FIRST,
        "{at:?}"
    );
    assert!(!tunnel.engine.is_stopped());
    provider.shutdown().await;
}

/// A socket closed for good ends the engine at once: a broken pipe, a
/// socket no longer connected, or a carrier that says it has closed.
#[tokio::test(start_paused = true)]
async fn a_closed_socket_ends_the_engine_at_once() {
    let peer = WireGuardTestPeer::start().await;
    for (index, (kind, closed)) in [
        (std::io::ErrorKind::BrokenPipe, false),
        (std::io::ErrorKind::NotConnected, false),
        (std::io::ErrorKind::Other, true),
    ]
    .into_iter()
    .enumerate()
    {
        let (provider, socket) =
            scripted_tunnel(&peer, &format!("proxy-receive-closed-{index}")).await;
        let tunnel = current_tunnel(&provider).await;
        let started = tokio::time::Instant::now();
        socket
            .closed
            .store(closed, std::sync::atomic::Ordering::Release);
        socket.push(&[Scripted::Error(kind)]);
        tunnel.stack.shared().wait_stopped().await;
        assert_eq!(tokio::time::Instant::now(), started, "{kind:?}");
        assert!(tunnel.engine.is_stopped(), "{kind:?}");
        assert_eq!(socket.scripted_at().len(), 1, "{kind:?}");
        provider.shutdown().await;
    }
}

/// A carried datagram too large for a packet buffer is skipped at once,
/// with no rest, and does not count toward the next rest.
#[tokio::test(start_paused = true)]
async fn an_oversized_carried_datagram_is_skipped_without_a_rest() {
    let peer = WireGuardTestPeer::start().await;
    let (provider, socket) = scripted_tunnel(&peer, "proxy-receive-oversized").await;
    let tunnel = current_tunnel(&provider).await;
    let invalid = Scripted::Error(std::io::ErrorKind::InvalidData);
    let unreachable = Scripted::Error(std::io::ErrorKind::HostUnreachable);

    socket.push(&[invalid, invalid, unreachable, unreachable]);
    socket.until_scripted_reads(4).await;

    let at = socket.scripted_at();
    assert_eq!(at[1].0, at[0].0, "{at:?}");
    assert_eq!(at[2].0, at[0].0, "{at:?}");
    assert_eq!(
        at[3].0 - at[2].0,
        super::engine::RECEIVE_REST_FIRST,
        "{at:?}"
    );
    assert!(!tunnel.engine.is_stopped());
    provider.shutdown().await;
}

/// Wait, without the clock moving, until `done` says so. The loop keeps the
/// runtime busy, so the paused clock cannot advance under it.
async fn until_without_time(mut done: impl FnMut() -> bool) {
    while !done() {
        tokio::task::yield_now().await;
    }
}

/// A provider whose tunnel reaches `peer` through `relay` from `client`'s
/// socket, which counts the bring-ups.
fn counted_provider(
    peer: &WireGuardTestPeer,
    relay: &InitiationRelay,
    client: &Arc<ClientSocket>,
    id: &str,
    request_timeout: Duration,
) -> Arc<WireGuardTunnelProvider> {
    let mut spec = relayed_spec(peer, relay, id);
    spec.request_timeout = request_timeout;
    Arc::new(
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
            .with_udp_factory(Arc::clone(client) as Arc<dyn crate::endpoint::UdpSocketFactory>),
    )
}

/// Callers that arrive while a bring-up is in flight wait for it and take
/// its failure, and a caller after that failure starts a new one at once.
#[tokio::test(start_paused = true)]
async fn callers_share_one_bring_up_and_its_failure_and_the_next_starts_another() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, usize::MAX).await;
    let provider = counted_provider(
        &peer,
        &relay,
        &client,
        "proxy-shared-failure",
        Duration::from_secs(4),
    );

    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let provider = Arc::clone(&provider);
        callers.spawn(async move { provider.prepare().await });
    }
    while let Some(outcome) = callers.join_next().await {
        let error = outcome
            .expect("caller")
            .expect_err("a silent peer does not come up");
        assert!(
            matches!(
                &error,
                TunnelError::WireGuardConnect {
                    cause: crate::WireGuardCause::NoHandshake { .. },
                    ..
                }
            ),
            "every caller gets the bring-up's own failure: {error}"
        );
    }
    assert_eq!(client.binds(), 1, "one bring-up for all eight callers");

    let after = tokio::time::Instant::now();
    let next = {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move { provider.prepare().await })
    };
    until_without_time(|| client.binds() == 2).await;
    assert_eq!(
        tokio::time::Instant::now(),
        after,
        "the next bring-up starts at once"
    );
    next.await.expect("caller").expect_err("still silent");
    provider.shutdown().await;
}

/// Callers that arrive together against a live peer share one tunnel.
#[tokio::test(start_paused = true)]
async fn callers_against_a_live_peer_share_one_tunnel() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 0).await;
    let provider = counted_provider(
        &peer,
        &relay,
        &client,
        "proxy-shared-tunnel",
        Duration::from_secs(10),
    );

    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..8 {
        let provider = Arc::clone(&provider);
        callers.spawn(async move { provider.tunnel().await });
    }
    let mut tunnels = Vec::new();
    while let Some(outcome) = callers.join_next().await {
        tunnels.push(outcome.expect("caller").expect("the tunnel comes up"));
    }
    assert!(
        tunnels
            .iter()
            .all(|tunnel| Arc::ptr_eq(tunnel, &tunnels[0])),
        "every caller has the same tunnel"
    );
    assert!(Arc::ptr_eq(&current_tunnel(&provider).await, &tunnels[0]));
    assert_eq!(client.binds(), 1);
    assert_eq!(relay.initiations().len(), 1);
    provider.shutdown().await;
}

/// A retire during a bring-up returns at once, its waiters fail at once,
/// and nothing the bring-up started is left running.
#[tokio::test(start_paused = true)]
async fn a_retire_during_a_bring_up_ends_it_and_fails_its_waiters() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, usize::MAX).await;
    let provider = counted_provider(
        &peer,
        &relay,
        &client,
        "proxy-retire-bring-up",
        Duration::from_secs(10),
    );
    let baseline = alive_tasks();

    let mut callers = tokio::task::JoinSet::new();
    for _ in 0..4 {
        let provider = Arc::clone(&provider);
        callers.spawn(async move { provider.prepare().await });
    }
    until_without_time(|| !relay.initiations().is_empty()).await;
    let retired_at = tokio::time::Instant::now();
    provider.retire().await;
    assert_eq!(
        tokio::time::Instant::now(),
        retired_at,
        "the retire returns at once"
    );

    while let Some(outcome) = callers.join_next().await {
        let error = outcome.expect("caller").expect_err("retired");
        assert_eq!(error, TunnelError::Engine(crate::EngineFault::Retired));
    }
    assert_eq!(
        tokio::time::Instant::now(),
        retired_at,
        "the waiters fail at once"
    );
    assert!(provider.current().is_none());
    until_tasks_return_to(baseline).await;
    assert_eq!(tokio::time::Instant::now(), retired_at);
    assert_eq!(client.binds(), 1);

    // A retire leaves the provider usable: the next caller starts afresh.
    let next = {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move { provider.prepare().await })
    };
    until_without_time(|| client.binds() == 2).await;
    next.abort();
    provider.shutdown().await;
}

/// A caller whose own deadline comes before the bring-up's fails at that
/// deadline, and the bring-up carries on and comes up for the others.
#[tokio::test(start_paused = true)]
async fn a_caller_with_a_shorter_deadline_fails_at_it_and_the_bring_up_goes_on() {
    let peer = WireGuardTestPeer::start().await;
    // The first initiation is lost; the resend at 1 s is answered.
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, 1).await;
    let provider = counted_provider(
        &peer,
        &relay,
        &client,
        "proxy-short-waiter",
        Duration::from_secs(10),
    );

    let starter = {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move { provider.prepare().await })
    };
    until_without_time(|| client.binds() == 1).await;
    let short = tokio::time::Instant::now() + Duration::from_millis(500);
    let Err(error) = provider.rebuild(None, short).await else {
        panic!("the bring-up is not done by then");
    };
    assert_eq!(tokio::time::Instant::now(), short);
    assert!(
        matches!(
            &error,
            TunnelError::WireGuardConnect {
                cause: crate::WireGuardCause::StillComingUp,
                ..
            }
        ),
        "{error}"
    );

    starter
        .await
        .expect("starter")
        .expect("the bring-up comes up for the caller that waits");
    assert_eq!(client.binds(), 1, "the same bring-up");
    assert!(provider.current().is_some());
    provider.shutdown().await;
}

/// A caller whose future is dropped part way leaves the shared bring-up
/// running for the others, and once that bring-up fails nothing it
/// started is left running.
#[tokio::test(start_paused = true)]
async fn a_dropped_caller_leaves_the_bring_up_to_the_others_and_nothing_behind() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, usize::MAX).await;
    let provider = counted_provider(
        &peer,
        &relay,
        &client,
        "proxy-dropped-caller",
        Duration::from_secs(4),
    );
    let baseline = alive_tasks();

    let dropped = {
        let provider = Arc::clone(&provider);
        tokio::spawn(async move { provider.prepare().await })
    };
    until_without_time(|| !relay.initiations().is_empty()).await;
    dropped.abort();
    assert!(dropped.await.expect_err("aborted").is_cancelled());

    let error = provider
        .prepare()
        .await
        .expect_err("the shared bring-up still fails");
    assert!(
        matches!(
            error,
            TunnelError::WireGuardConnect {
                cause: crate::WireGuardCause::NoHandshake { .. },
                ..
            }
        ),
        "{error}"
    );
    assert_eq!(client.binds(), 1, "joined, not started again");
    until_tasks_return_to(baseline).await;
}

/// A health probe whose future is dropped while its handshake is under way
/// stops the engine it started, with no time passing.
#[tokio::test(start_paused = true)]
async fn a_probe_dropped_part_way_leaves_no_engine_running() {
    let peer = WireGuardTestPeer::start().await;
    let client = ClientSocket::bound();
    let relay = InitiationRelay::start(peer.endpoint(), &client, usize::MAX).await;
    let spec = relayed_spec(&peer, &relay, "proxy-dropped-probe");
    let baseline = alive_tasks();

    let provider =
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver)).with_udp_factory(client);
    let probe = tokio::spawn(async move { provider.probe_handshake().await });
    until_without_time(|| !relay.initiations().is_empty()).await;
    let dropped_at = tokio::time::Instant::now();
    probe.abort();
    assert!(probe.await.expect_err("aborted").is_cancelled());
    until_tasks_return_to(baseline).await;
    assert_eq!(tokio::time::Instant::now(), dropped_at);
}
