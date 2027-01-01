//! Loopback bulk-transfer measurement for the WireGuard path.
//!
//! Two processes on 127.0.0.1. A child process runs the in-process test peer
//! (a second gotatun device and smoltcp stack) with a loopback TCP source and
//! sink behind it. This process is the client: it brings a tunnel up through a
//! caller-bound UDP socket (`with_udp_factory`), the path Weaver uses, and
//! moves bytes through one TCP connection inside the tunnel. Only the client's
//! own costs land in this process, so its CPU time and socket message counts
//! are the client path's alone.
//!
//! Each run prints MB/s, CPU-seconds per GB (process user plus system time,
//! from `getrusage`, and each apart) and UDP datagrams sent and received per
//! MB (the process's socket message counters, which only the tunnel's UDP
//! socket moves). Usage:
//!
//! ```text
//! cargo run --release --features test-support --example wireguard_loopback_bulk -- \
//!     [direct-]download|[direct-]upload MIB STREAMS RUNS [TUNNELS [RATE [DELAY]]]
//! ```
//!
//! `MIB` is the total per run, split evenly over `STREAMS` concurrent
//! connections through the one tunnel. `TUNNELS` (1 to 3, default 1) chains
//! that many tunnels in this process: the outermost rides the caller-bound
//! socket and each further one is carried inside the one before it, as
//! `with_inner_wireguard` builds it. The child then runs one peer per tunnel,
//! each relaying UDP inside its tunnel to the next peer. The `direct-` modes
//! skip the tunnel and move the bytes over loopback TCP, as a floor.
//!
//! `RATE` (MB/s, default 0 = off) puts a paced link between the client and the
//! outermost peer, in the child process: each direction leaves the link one
//! datagram at a time, spaced evenly at `RATE`, and arrives `DELAY` ms later
//! (default 20), as datagrams cross a real link rather than loopback's
//! bursts. A datagram that finds a full second of the link's queue already
//! waiting, or the queue at its fixed size (256 MiB), is dropped. The link
//! carries one client, whose socket is bound before the child starts. The child prints what each direction carried and
//! dropped when it exits, which on Linux is the only count of the client's
//! datagrams (Linux leaves the `getrusage` message counters at zero).
//!
//! Each run also prints the process's voluntary and involuntary context
//! switches per MB.
use std::{
    collections::VecDeque,
    io::{BufRead, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use proxy_tunnels::{
    IpCidr, NoopTunnelObserver, TunnelProvider, WireGuardSpec, WireGuardTunnelProvider,
    endpoint::{SystemUdpSocketFactory, UdpSocketFactory},
    parse_key, public_key_of,
    wireguard::{
        TEST_CLIENT_ADDRESS, TEST_PEER_ADDRESS, TEST_PEER_HTTP_PORT, WireGuardTestPeer,
        WireGuardTestPeerOptions, test_client_private_key, test_key,
    },
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Error = Box<dyn std::error::Error + Send + Sync>;

/// Why a measurement did not start or did not finish.
#[derive(Debug, thiserror::Error)]
enum BulkFault {
    #[error(
        "usage: wireguard_loopback_bulk [direct-]download|[direct-]upload \
         MIB STREAMS RUNS [TUNNELS [RATE [DELAY]]]"
    )]
    Usage,
    #[error("TUNNELS is 1, 2 or 3")]
    Tunnels,
    #[error("mode is [direct-]download or [direct-]upload")]
    Mode,
    #[error("MIB must split evenly over STREAMS")]
    Split,
    #[error("child stdout")]
    ChildStdout,
    #[error("unexpected peer line: {0:?}")]
    PeerLine(String),
    #[error("expected {tunnels} peer ports: {line:?}")]
    PeerPorts { tunnels: usize, line: String },
    #[error("stream ended after {got} of {bytes} bytes")]
    StreamEnded { got: u64, bytes: u64 },
}

const CHUNK: usize = 64 * 1024;

/// The UDP port each relaying peer forwards, on its own tunnel address.
const RELAY_PORT: u16 = 51820;

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if let [command, tunnels, rate, delay, client_port] = args.as_slice()
        && command == "peer"
    {
        let link = Link {
            rate: rate.parse()?,
            delay: delay.parse()?,
        };
        return runtime.block_on(peer(tunnels.parse()?, link, client_port.parse()?));
    }
    let (mode, mib, streams, runs, rest) = match args.as_slice() {
        [mode, mib, streams, runs, rest @ ..] if rest.len() <= 3 => {
            (mode, mib, streams, runs, rest)
        }
        _ => {
            return Err(BulkFault::Usage.into());
        }
    };
    let tunnels: usize = rest.first().map_or(Ok(1), |value| value.parse())?;
    let link = Link {
        rate: rest.get(1).map_or(Ok(0.0), |value| value.parse())?,
        delay: rest.get(2).map_or(Ok(20), |value| value.parse())?,
    };
    if !(1..=3).contains(&tunnels) {
        return Err(BulkFault::Tunnels.into());
    }
    let (upload, direct) = match mode.as_str() {
        "download" => (false, false),
        "upload" => (true, false),
        "direct-download" => (false, true),
        "direct-upload" => (true, true),
        _ => return Err(BulkFault::Mode.into()),
    };
    let bytes = mib.parse::<u64>()? * 1024 * 1024;
    let streams: u64 = streams.parse()?;
    let runs: usize = runs.parse()?;
    if streams == 0 || bytes % streams != 0 {
        return Err(BulkFault::Split.into());
    }
    runtime.block_on(client(upload, direct, bytes, streams, runs, tunnels, link))
}

/// The paced link between the client and the outermost peer.
#[derive(Clone, Copy)]
struct Link {
    /// MB/s each way; 0 is no link, the client reaches the peer directly.
    rate: f64,
    /// One-way delay, ms.
    delay: u64,
}

/// Datagrams one direction of the paced link carried and dropped.
#[derive(Default)]
struct LinkCounts {
    carried: AtomicU64,
    dropped: AtomicU64,
}

/// Start the paced link between `client` and `peer`, which takes datagrams
/// from no one else: the address the client sends to, and each direction's
/// counts (to the peer, then back).
fn start_link(
    link: Link,
    client: SocketAddr,
    peer: SocketAddr,
) -> std::io::Result<(SocketAddr, [Arc<LinkCounts>; 2])> {
    let bind = |connect: SocketAddr| -> std::io::Result<UdpSocket> {
        let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
        socket.set_recv_buffer_size(4 << 20)?;
        socket.set_send_buffer_size(4 << 20)?;
        socket.bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())?;
        socket.connect(&connect.into())?;
        Ok(socket.into())
    };
    let front = bind(client)?;
    let back = bind(peer)?;
    let address = front.local_addr()?;
    let counts = [
        Arc::new(LinkCounts::default()),
        Arc::new(LinkCounts::default()),
    ];
    let rate = link.rate * 1e6;
    let delay = Duration::from_millis(link.delay);

    let (up_from, up_to) = (front.try_clone()?, back.try_clone()?);
    let up_counts = Arc::clone(&counts[0]);
    std::thread::spawn(move || {
        pace(
            &up_from,
            |buffer| up_from.recv(buffer),
            |datagram| {
                let _ = up_to.send(datagram);
            },
            rate,
            delay,
            &up_counts,
        )
    });
    let down_counts = Arc::clone(&counts[1]);
    std::thread::spawn(move || {
        pace(
            &back,
            |buffer| back.recv(buffer),
            |datagram| {
                let _ = front.send(datagram);
            },
            rate,
            delay,
            &down_counts,
        )
    });
    Ok((address, counts))
}

/// Datagrams one direction of the paced link holds: two seconds of full-size
/// ones at about 190 MB/s.
const LINK_QUEUE_PACKETS: usize = 262_144;
/// Bytes one direction of the paced link holds: a full second's queue at
/// 200 MB/s with room for the delay.
const LINK_QUEUE_BYTES: usize = 256 * 1024 * 1024;
/// Least a datagram costs the link, in its rate and in its queue: the IPv4
/// and UDP headers even an empty one has.
const LINK_DATAGRAM_MIN: usize = 28;
/// Datagrams taken in before those that are due are sent on, so a flood one
/// way cannot hold up the queue.
const RECEIVE_BATCH: usize = 64;

/// One direction of the paced link: every datagram `recv` yields leaves the
/// link's one queue at `rate` bytes per second, back to back while the queue
/// holds more, and reaches `send` `delay` after it left. A datagram that
/// finds a full second, [`LINK_QUEUE_PACKETS`] or [`LINK_QUEUE_BYTES`] waiting
/// is dropped. Spins while the queue holds anything, so the spacing is exact
/// to the microsecond rather than to a timer tick, and blocks on `socket`
/// while the queue is empty.
fn pace(
    socket: &UdpSocket,
    mut recv: impl FnMut(&mut [u8]) -> std::io::Result<usize>,
    mut send: impl FnMut(&[u8]),
    rate: f64,
    delay: Duration,
    counts: &LinkCounts,
) -> std::io::Result<()> {
    use std::io::ErrorKind;

    let mut queue: VecDeque<(Instant, Box<[u8]>)> = VecDeque::new();
    let mut queued_bytes = 0;
    let mut buffer = vec![0u8; 65536];
    let mut link_free = Instant::now();
    let mut blocking = false;
    socket.set_nonblocking(true)?;
    loop {
        if queue.is_empty() != blocking {
            blocking = queue.is_empty();
            socket.set_nonblocking(!blocking)?;
        }
        for _ in 0..RECEIVE_BATCH {
            let read = match recv(&mut buffer) {
                Ok(read) => read,
                // The far end's socket is not there yet, or no longer.
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::WouldBlock
                            | ErrorKind::ConnectionRefused
                            | ErrorKind::ConnectionReset
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            let cost = read.max(LINK_DATAGRAM_MIN);
            let now = Instant::now();
            let start = link_free.max(now);
            if start.duration_since(now) > Duration::from_secs(1)
                || queue.len() >= LINK_QUEUE_PACKETS
                || queued_bytes + cost > LINK_QUEUE_BYTES
            {
                counts.dropped.fetch_add(1, Ordering::Relaxed);
            } else {
                link_free = start + Duration::from_secs_f64(cost as f64 / rate);
                queued_bytes += cost;
                queue.push_back((link_free + delay, buffer[..read].into()));
            }
            // The next one may be long in coming; this one is due before.
            if blocking {
                break;
            }
        }
        let now = Instant::now();
        while let Some((_, datagram)) = queue.pop_front_if(|(due, _)| *due <= now) {
            send(&datagram);
            queued_bytes -= datagram.len().max(LINK_DATAGRAM_MIN);
            counts.carried.fetch_add(1, Ordering::Relaxed);
        }
        std::hint::spin_loop();
    }
}

/// The private key of the peer at `level`, 0 being the outermost.
fn peer_key(level: usize) -> [u8; 32] {
    test_key(40 + level as u8)
}

/// Connections the source serves at once: as many as one tunnel holds.
const MAX_SOURCE_CONNECTIONS: usize = proxy_tunnels::MAX_MAX_SOCKETS;
/// Longest a connection may take to say what it wants. The client opens all
/// its streams before it sends the first header.
const HEADER_WAIT: Duration = Duration::from_secs(120);
/// Longest the source waits for one read or write of a transfer to move. A
/// loopback transfer moves many times a second.
const TRANSFER_IDLE: Duration = Duration::from_secs(60);
/// Pause after a failed accept, so a lack of descriptors is not retried in a
/// busy loop.
const ACCEPT_RETRY: Duration = Duration::from_millis(50);

/// Serve every connection `source` accepts until the task is dropped, which
/// ends them all.
async fn serve_source(source: tokio::net::TcpListener) {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        if connections.len() >= MAX_SOURCE_CONNECTIONS {
            connections.join_next().await;
            continue;
        }
        match source.accept().await {
            Ok((connection, _)) => {
                connections.spawn(serve_connection(connection));
            }
            Err(_) => tokio::time::sleep(ACCEPT_RETRY).await,
        }
    }
}

/// What `transfer` moved, or `None` once it failed or stayed idle past
/// [`TRANSFER_IDLE`].
async fn moved<T>(transfer: impl Future<Output = std::io::Result<T>>) -> Option<T> {
    tokio::time::timeout(TRANSFER_IDLE, transfer)
        .await
        .ok()?
        .ok()
}

/// Send `length` bytes and close.
async fn send_bytes(connection: &mut tokio::net::TcpStream, length: u64) -> Option<()> {
    let buffer = vec![0u8; CHUNK];
    let mut left = length;
    while left > 0 {
        let take = left.min(CHUNK as u64) as usize;
        moved(connection.write_all(&buffer[..take])).await?;
        left -= take as u64;
    }
    moved(connection.shutdown()).await
}

/// Read `length` bytes and answer one.
async fn take_bytes(connection: &mut tokio::net::TcpStream, length: u64) -> Option<()> {
    let mut buffer = vec![0u8; CHUNK];
    let mut left = length;
    while left > 0 {
        match moved(connection.read(&mut buffer)).await? {
            0 => return None,
            read => left = left.saturating_sub(read as u64),
        }
    }
    moved(connection.write_all(b"k")).await
}

async fn serve_connection(mut connection: tokio::net::TcpStream) {
    let mut header = [0u8; 9];
    let asked = tokio::time::timeout(HEADER_WAIT, connection.read_exact(&mut header)).await;
    if !matches!(asked, Ok(Ok(_))) {
        return;
    }
    let [kind, length @ ..] = header;
    let length = u64::from_be_bytes(length);
    let _ = if kind == b'D' {
        send_bytes(&mut connection, length).await
    } else {
        take_bytes(&mut connection, length).await
    };
}

/// The far side: `tunnels` test peers. The innermost one's TCP service
/// forwards to a loopback source and sink; each one before it relays UDP on
/// [`RELAY_PORT`] inside its tunnel to the next. Prints the source's port and
/// each peer's endpoint port, outermost first (the paced link's port in
/// place of the outermost peer's when `link` has a rate), then serves until
/// stdin closes. The paced link carries the client at `client_port` only.
async fn peer(tunnels: usize, link: Link, client_port: u16) -> Result<(), Error> {
    let source = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let source_addr = source.local_addr()?;
    tokio::spawn(serve_source(source));
    // Innermost first: each relay needs the endpoint of the peer it feeds.
    let mut peers: Vec<WireGuardTestPeer> = Vec::with_capacity(tunnels);
    for level in (0..tunnels).rev() {
        let options = WireGuardTestPeerOptions {
            private_key: peer_key(level),
            udp_forward: peers.last().map(|next| (RELAY_PORT, next.endpoint())),
            ..WireGuardTestPeerOptions::default()
        };
        let forward = peers.is_empty().then_some(source_addr);
        peers.push(
            WireGuardTestPeer::start_for_downloads(options, forward, Duration::ZERO, true).await,
        );
    }
    let mut ready = format!("READY {}", source_addr.port());
    let mut link_counts = None;
    for (index, peer) in peers.iter().rev().enumerate() {
        let mut endpoint = peer.endpoint();
        if index == 0 && link.rate > 0.0 {
            let (front, counts) = start_link(
                link,
                SocketAddr::from((Ipv4Addr::LOCALHOST, client_port)),
                endpoint,
            )?;
            endpoint = front;
            link_counts = Some(counts);
        }
        ready.push_str(&format!(" {}", endpoint.port()));
    }
    println!("{ready}");
    std::io::stdout().flush()?;
    tokio::task::spawn_blocking(|| {
        let mut sink = String::new();
        while std::io::stdin()
            .read_line(&mut sink)
            .map(|n| n > 0)
            .unwrap_or(false)
        {}
    })
    .await?;
    if let Some([up, down]) = link_counts {
        let load = |count: &AtomicU64| count.load(Ordering::Relaxed);
        eprintln!(
            "LINK up_carried={} up_dropped={} down_carried={} down_dropped={}",
            load(&up.carried),
            load(&up.dropped),
            load(&down.carried),
            load(&down.dropped)
        );
    }
    drop(peers);
    Ok(())
}

/// Gives every session the one socket the paced link knows the client by.
struct BoundSocket(UdpSocket);

impl UdpSocketFactory for BoundSocket {
    fn bind(&self, _peer: SocketAddr) -> std::io::Result<UdpSocket> {
        self.0.try_clone()
    }
}

async fn client(
    upload: bool,
    direct: bool,
    bytes: u64,
    streams: u64,
    runs: usize,
    tunnels: usize,
    link: Link,
) -> Result<(), Error> {
    // The paced link is told whose datagrams to carry, so the client's socket
    // is bound before the link starts. Without one the peer needs no port.
    let linked = if link.rate > 0.0 {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        Some(socket)
    } else {
        None
    };
    let client_port = match &linked {
        Some(socket) => socket.local_addr()?.port(),
        None => 0,
    };
    let mut child = Command::new(std::env::current_exe()?)
        .arg("peer")
        .arg(tunnels.to_string())
        .arg(link.rate.to_string())
        .arg(link.delay.to_string())
        .arg(client_port.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().ok_or(BulkFault::ChildStdout)?)
        .read_line(&mut ready)?;
    let fields: Vec<&str> = ready.split_whitespace().collect();
    let ["READY", source_port, ports @ ..] = fields.as_slice() else {
        return Err(BulkFault::PeerLine(ready).into());
    };
    if ports.len() != tunnels {
        return Err(BulkFault::PeerPorts {
            tunnels,
            line: ready,
        }
        .into());
    }
    let spec = |level: usize, host: String, port: u16| -> Result<WireGuardSpec, Error> {
        Ok(WireGuardSpec {
            proxy_config_id: format!("loopback-bulk-{level}"),
            proxy_name: "loopback bulk".to_string(),
            revision: format!("loopback-bulk-{level}@v1"),
            endpoint_host: host,
            endpoint_port: port,
            private_key: test_client_private_key(),
            peer_public_key: parse_key(&public_key_of(&peer_key(level)))?,
            preshared_key: None,
            addresses: vec![IpCidr::host(IpAddr::V4(TEST_CLIENT_ADDRESS))],
            dns_servers: Vec::new(),
            mtu: proxy_tunnels::DEFAULT_WIREGUARD_MTU,
            persistent_keepalive: Some(proxy_tunnels::DEFAULT_WIREGUARD_KEEPALIVE),
            request_timeout: Duration::from_secs(30),
            max_sockets: proxy_tunnels::DEFAULT_MAX_SOCKETS,
        })
    };
    let sockets: Arc<dyn UdpSocketFactory> = match linked {
        Some(socket) => Arc::new(BoundSocket(socket)),
        None => Arc::new(SystemUdpSocketFactory),
    };
    // The outermost tunnel rides the caller-bound socket; each one after it
    // reaches its peer's endpoint, a relay on the previous peer's tunnel
    // address, through the tunnel before it.
    let mut provider = Arc::new(
        WireGuardTunnelProvider::new(
            spec(0, Ipv4Addr::LOCALHOST.to_string(), ports[0].parse()?)?,
            Arc::new(NoopTunnelObserver),
        )
        .with_download_tuning()
        .with_udp_factory(sockets),
    );
    let mut carriers = Vec::new();
    for level in 1..tunnels {
        let carried = Arc::new(
            WireGuardTunnelProvider::new(
                spec(level, TEST_PEER_ADDRESS.to_string(), RELAY_PORT)?,
                Arc::new(NoopTunnelObserver),
            )
            .with_download_tuning()
            .with_inner_wireguard(Arc::clone(&provider)),
        );
        carriers.push(std::mem::replace(&mut provider, carried));
    }
    let destination = SocketAddr::new(IpAddr::V4(TEST_PEER_ADDRESS), TEST_PEER_HTTP_PORT);

    let source_port: u16 = source_port.parse()?;
    println!(
        "mode,run,MiB,streams,seconds,MB_per_s,cpu_s_per_GB,dgrams_sent_per_MB,dgrams_recv_per_MB,user_s_per_GB,sys_s_per_GB,vcsw_per_MB,ivcsw_per_MB"
    );
    eprintln!("CLIENT_PID {}", std::process::id());
    for run in 1..=runs {
        let share = bytes / streams;
        let mut opened: Vec<(Box<dyn proxy_tunnels::TunnelStream>, [u8; 9])> = Vec::new();
        for _ in 0..streams {
            let stream: Box<dyn proxy_tunnels::TunnelStream> = if direct {
                Box::new(tokio::net::TcpStream::connect((Ipv4Addr::LOCALHOST, source_port)).await?)
            } else {
                provider
                    .dial(&destination.ip().to_string(), destination.port())
                    .await?
            };
            let mut header = [0u8; 9];
            header[0] = if upload { b'U' } else { b'D' };
            header[1..].copy_from_slice(&share.to_be_bytes());
            opened.push((stream, header));
        }

        let before = Usage::now();
        let started = Instant::now();
        let mut transfers = tokio::task::JoinSet::new();
        for (mut stream, header) in opened {
            transfers.spawn(async move {
                stream.write_all(&header).await?;
                transfer(&mut stream, upload, share).await
            });
        }
        while let Some(done) = transfers.join_next().await {
            done??;
        }
        let seconds = started.elapsed().as_secs_f64();
        let after = Usage::now();

        let megabytes = bytes as f64 / 1e6;
        let cpu = after.cpu_seconds - before.cpu_seconds;
        println!(
            "{}{}{},{run},{},{streams},{seconds:.2},{:.1},{:.2},{:.0},{:.0},{:.2},{:.2},{:.1},{:.1}",
            if direct { "direct-" } else { "" },
            if upload { "upload" } else { "download" },
            if tunnels > 1 {
                format!("-x{tunnels}")
            } else {
                String::new()
            },
            bytes / (1024 * 1024),
            megabytes / seconds,
            cpu / (bytes as f64 / 1e9),
            (after.sent - before.sent) as f64 / megabytes,
            (after.received - before.received) as f64 / megabytes,
            (after.user - before.user) / (bytes as f64 / 1e9),
            (after.system - before.system) / (bytes as f64 / 1e9),
            (after.voluntary - before.voluntary) as f64 / megabytes,
            (after.involuntary - before.involuntary) as f64 / megabytes,
        );
    }
    provider.shutdown().await;
    for carrier in carriers.iter().rev() {
        carrier.shutdown().await;
    }
    drop(child.stdin.take());
    child.wait()?;
    Ok(())
}

/// Move `bytes` through `stream` in the run's direction.
async fn transfer(
    stream: &mut Box<dyn proxy_tunnels::TunnelStream>,
    upload: bool,
    bytes: u64,
) -> Result<(), Error> {
    let mut buffer = vec![0u8; CHUNK];
    if upload {
        let mut left = bytes;
        while left > 0 {
            let take = left.min(CHUNK as u64) as usize;
            stream.write_all(&buffer[..take]).await?;
            left -= take as u64;
        }
        stream.flush().await?;
        let mut ack = [0u8; 1];
        stream.read_exact(&mut ack).await?;
    } else {
        let mut got = 0u64;
        while got < bytes {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                return Err(BulkFault::StreamEnded { got, bytes }.into());
            }
            got += read as u64;
        }
    }
    Ok(())
}

/// The process's CPU time and socket message counters.
struct Usage {
    cpu_seconds: f64,
    user: f64,
    system: f64,
    sent: i64,
    received: i64,
    voluntary: i64,
    involuntary: i64,
}

#[cfg(unix)]
#[repr(C)]
#[derive(Default)]
struct Timeval {
    seconds: i64,
    #[cfg(target_vendor = "apple")]
    micros: i32,
    #[cfg(not(target_vendor = "apple"))]
    micros: i64,
}

#[cfg(unix)]
#[repr(C)]
#[derive(Default)]
struct Rusage {
    user: Timeval,
    system: Timeval,
    maxrss: i64,
    ixrss: i64,
    idrss: i64,
    isrss: i64,
    minflt: i64,
    majflt: i64,
    nswap: i64,
    inblock: i64,
    oublock: i64,
    msgsnd: i64,
    msgrcv: i64,
    nsignals: i64,
    nvcsw: i64,
    nivcsw: i64,
}

#[cfg(unix)]
unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
}

#[cfg(not(unix))]
impl Usage {
    /// There is no `getrusage` here, so every counter reads zero.
    fn now() -> Self {
        Self {
            cpu_seconds: 0.0,
            user: 0.0,
            system: 0.0,
            sent: 0,
            received: 0,
            voluntary: 0,
            involuntary: 0,
        }
    }
}

#[cfg(unix)]
impl Usage {
    fn now() -> Self {
        let mut usage = Rusage::default();
        // SAFETY: `usage` is a valid, writable `struct rusage`; 0 is RUSAGE_SELF.
        let status = unsafe { getrusage(0, &mut usage) };
        assert_eq!(status, 0, "getrusage");
        let seconds = |time: &Timeval| time.seconds as f64 + time.micros as f64 / 1e6;
        Self {
            cpu_seconds: seconds(&usage.user) + seconds(&usage.system),
            user: seconds(&usage.user),
            system: seconds(&usage.system),
            sent: usage.msgsnd,
            received: usage.msgrcv,
            voluntary: usage.nvcsw,
            involuntary: usage.nivcsw,
        }
    }
}
