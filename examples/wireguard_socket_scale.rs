//! Socket-count scaling measurement for one WireGuard tunnel.
//!
//! Two processes on 127.0.0.1, as in `wireguard_loopback_bulk`: a child runs
//! the test peer with a loopback TCP source behind it, and this process is the
//! client. The client opens `N` TCP connections through one tunnel. One of
//! them moves `MIB` in bulk; the other `N - 1` are either idle (connected,
//! nothing sent) or trickling (the source writes 1 KiB to each every 100 ms).
//! Only the bulk transfer is timed; CPU time is the client process's user
//! plus system time over that window. Usage:
//!
//! ```text
//! cargo run --release --features test-support,smoltcp/socket-tcp-cubic \
//!     --example wireguard_socket_scale -- \
//!     idle|trickle|upload N MIB RUNS
//! ```
//!
//! `upload` is a bulk upload with `N - 1` idle connections. `BULK=<n>` runs
//! `n` bulk connections at once instead of one, sharing `MIB` evenly, beside
//! the `N - 1` others: a set of busy connections among many quiet ones. With
//! `PROFILE=<file>` set, the first run is sampled by `sample` for
//! `PROFILE_SECONDS` (default 5) while the bulk transfer runs.
use std::{
    io::{BufRead, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    process::{Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use proxy_tunnels::{
    IpCidr, NoopTunnelObserver, TunnelProvider, TunnelStream, WireGuardSpec,
    WireGuardTunnelProvider,
    endpoint::SystemUdpSocketFactory,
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
enum ScaleFault {
    #[error("usage: wireguard_socket_scale idle|trickle|upload N MIB RUNS")]
    Usage,
    #[error("mode is idle, trickle or upload; N is at least 1")]
    Shape,
    #[error("child stdout")]
    ChildStdout,
    #[error("unexpected peer line: {0:?}")]
    PeerLine(String),
    #[error("run {run} passed its bound of {bound:?}")]
    RunBound { run: usize, bound: Duration },
    #[error("a trickling connection ended early")]
    TrickleEnded,
    #[error("stream ended after {got} of {bytes} bytes")]
    StreamEnded { got: u64, bytes: u64 },
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// What the connections beside the bulk ones do, and which way those move.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Idle,
    Trickle,
    Upload,
}

impl std::str::FromStr for Mode {
    type Err = ScaleFault;

    fn from_str(text: &str) -> Result<Self, ScaleFault> {
        match text {
            "idle" => Ok(Self::Idle),
            "trickle" => Ok(Self::Trickle),
            "upload" => Ok(Self::Upload),
            _ => Err(ScaleFault::Shape),
        }
    }
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Idle => "idle",
            Self::Trickle => "trickle",
            Self::Upload => "upload",
        })
    }
}

const CHUNK: usize = 64 * 1024;
const TRICKLE_BYTES: usize = 1024;
const TRICKLE_EVERY: Duration = Duration::from_millis(100);
/// A hang guard on each run; a run that finishes is never near it.
const RUN_BOUND: Duration = Duration::from_secs(300);

fn main() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    if args.first().map(String::as_str) == Some("peer") {
        return runtime.block_on(peer());
    }
    let (mode, n, mib, runs) = match args.as_slice() {
        [mode, n, mib, runs] => (
            mode.parse::<Mode>()?,
            n.parse::<usize>()?,
            mib.parse::<u64>()?,
            runs.parse::<usize>()?,
        ),
        _ => {
            return Err(ScaleFault::Usage.into());
        }
    };
    if n == 0 {
        return Err(ScaleFault::Shape.into());
    }
    runtime.block_on(client(mode, n, mib * 1024 * 1024, runs))
}

/// The private key of the far side.
fn peer_key() -> [u8; 32] {
    test_key(40)
}

/// Connections the source serves at once: as many as one tunnel holds.
const MAX_SOURCE_CONNECTIONS: usize = proxy_tunnels::MAX_MAX_SOCKETS;
/// Longest a connection may stay without a header. The idle ones never send
/// one and last as long as their run, so this is past the bound on a run.
const HEADER_WAIT: Duration = Duration::from_secs(2 * RUN_BOUND.as_secs());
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

/// Send [`TRICKLE_BYTES`] every [`TRICKLE_EVERY`] until the connection goes
/// away.
async fn trickle(connection: &mut tokio::net::TcpStream) -> Option<()> {
    let mut tick = tokio::time::interval(TRICKLE_EVERY);
    loop {
        tick.tick().await;
        moved(connection.write_all(&[0; TRICKLE_BYTES])).await?;
    }
}

async fn serve_connection(mut connection: tokio::net::TcpStream) {
    let mut header = [0u8; 9];
    let asked = tokio::time::timeout(HEADER_WAIT, connection.read_exact(&mut header)).await;
    if !matches!(asked, Ok(Ok(_))) {
        return;
    }
    let [kind, length @ ..] = header;
    let length = u64::from_be_bytes(length);
    let _ = match kind {
        b'D' => send_bytes(&mut connection, length).await,
        b'U' => take_bytes(&mut connection, length).await,
        _ => trickle(&mut connection).await,
    };
}

/// The far side: one test peer whose TCP service forwards to a loopback
/// source. The source reads a 9-byte header: `D` and a length sends that many
/// bytes and closes, `U` and a length reads that many and answers one byte,
/// `T` writes [`TRICKLE_BYTES`] every [`TRICKLE_EVERY`] until the connection
/// goes away. Prints the source's and the peer's ports, then serves until
/// stdin closes.
async fn peer() -> Result<(), Error> {
    let source = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let source_addr = source.local_addr()?;
    tokio::spawn(serve_source(source));
    // The far side must hold every connection the client opens; the
    // library's default cap (256) would refuse the 257th.
    let peer = WireGuardTestPeer::start_for_downloads_with_sockets(
        WireGuardTestPeerOptions {
            private_key: peer_key(),
            ..WireGuardTestPeerOptions::default()
        },
        Some(source_addr),
        Duration::ZERO,
        true,
        proxy_tunnels::MAX_MAX_SOCKETS,
    )
    .await;
    println!("READY {} {}", source_addr.port(), peer.endpoint().port());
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
    drop(peer);
    Ok(())
}

fn header(kind: u8, length: u64) -> [u8; 9] {
    let mut header = [0u8; 9];
    header[0] = kind;
    header[1..].copy_from_slice(&length.to_be_bytes());
    header
}

async fn client(mode: Mode, n: usize, bytes: u64, runs: usize) -> Result<(), Error> {
    let mut child = Command::new(std::env::current_exe()?)
        .arg("peer")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    std::io::BufReader::new(child.stdout.take().ok_or(ScaleFault::ChildStdout)?)
        .read_line(&mut ready)?;
    let fields: Vec<&str> = ready.split_whitespace().collect();
    let ["READY", _source_port, peer_port] = fields.as_slice() else {
        return Err(ScaleFault::PeerLine(ready).into());
    };
    let spec = WireGuardSpec {
        proxy_config_id: "socket-scale".to_string(),
        proxy_name: "socket scale".to_string(),
        revision: "socket-scale@v1".to_string(),
        endpoint_host: Ipv4Addr::LOCALHOST.to_string(),
        endpoint_port: peer_port.parse()?,
        private_key: test_client_private_key(),
        peer_public_key: parse_key(&public_key_of(&peer_key()))?,
        preshared_key: None,
        addresses: vec![IpCidr::host(IpAddr::V4(TEST_CLIENT_ADDRESS))],
        dns_servers: Vec::new(),
        mtu: proxy_tunnels::DEFAULT_WIREGUARD_MTU,
        persistent_keepalive: Some(proxy_tunnels::DEFAULT_WIREGUARD_KEEPALIVE),
        request_timeout: Duration::from_secs(30),
        // Room for every connection of a run plus the ones of the run before
        // that may still be closing.
        max_sockets: (2 * n + 16).min(proxy_tunnels::MAX_MAX_SOCKETS),
    };
    let provider = Arc::new(
        WireGuardTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
            .with_download_tuning()
            .with_udp_factory(Arc::new(SystemUdpSocketFactory)),
    );
    let destination = SocketAddr::new(IpAddr::V4(TEST_PEER_ADDRESS), TEST_PEER_HTTP_PORT);
    let upload = mode == Mode::Upload;

    println!(
        "mode,N,run,MiB,seconds,MB_per_s,cpu_s_per_GB,user_s_per_GB,sys_s_per_GB,dgrams_sent_per_MiB,dgrams_recv_per_MiB"
    );
    for run in 1..=runs {
        let outcome = tokio::time::timeout(
            RUN_BOUND,
            one_run(&provider, destination, mode, upload, n, bytes, run == 1),
        )
        .await
        .map_err(|_| ScaleFault::RunBound {
            run,
            bound: RUN_BOUND,
        })??;
        let (seconds, before, after) = outcome;
        let mib = bytes as f64 / (1024.0 * 1024.0);
        let gigabytes = bytes as f64 / 1e9;
        println!(
            "{mode},{n},{run},{},{seconds:.2},{:.1},{:.2},{:.2},{:.2},{:.1},{:.1}",
            bytes / (1024 * 1024),
            bytes as f64 / 1e6 / seconds,
            (after.cpu_seconds - before.cpu_seconds) / gigabytes,
            (after.user - before.user) / gigabytes,
            (after.system - before.system) / gigabytes,
            (after.sent - before.sent) as f64 / mib,
            (after.received - before.received) as f64 / mib,
        );
    }
    provider.shutdown().await;
    drop(child.stdin.take());
    child.wait()?;
    Ok(())
}

/// One run: open the background connections and wait until each is in the
/// state the mode asks for, then time the bulk transfer.
async fn one_run(
    provider: &WireGuardTunnelProvider,
    destination: SocketAddr,
    mode: Mode,
    upload: bool,
    n: usize,
    bytes: u64,
    first: bool,
) -> Result<(f64, Usage, Usage), Error> {
    let host = destination.ip().to_string();
    let mut background: Vec<Box<dyn TunnelStream>> = Vec::with_capacity(n - 1);
    for _ in 1..n {
        let mut stream = provider.dial(&host, destination.port()).await?;
        if mode == Mode::Trickle {
            stream.write_all(&header(b'T', 0)).await?;
        }
        background.push(stream);
    }
    // Trickling connections are counted in once each has delivered its first
    // piece, so every one is moving before the clock starts.
    let (stop, _) = tokio::sync::watch::channel(false);
    let mut readers = tokio::task::JoinSet::new();
    if mode == Mode::Trickle {
        let (started, mut started_rx) = tokio::sync::mpsc::channel::<()>(n);
        for mut stream in background.drain(..) {
            let started = started.clone();
            let mut stop = stop.subscribe();
            readers.spawn(async move {
                let mut buffer = vec![0u8; 4 * TRICKLE_BYTES];
                let mut signalled = false;
                loop {
                    tokio::select! {
                        _ = stop.changed() => return,
                        read = stream.read(&mut buffer) => match read {
                            Ok(0) | Err(_) => return,
                            Ok(_) if !signalled => {
                                signalled = true;
                                let _ = started.send(()).await;
                            }
                            Ok(_) => {}
                        },
                    }
                }
            });
        }
        drop(started);
        for _ in 1..n {
            started_rx.recv().await.ok_or(ScaleFault::TrickleEnded)?;
        }
    }

    // `BULK` (default 1) bulk connections share the bytes evenly and run at
    // once, as a set of busy connections beside the background ones.
    let bulk: u64 = std::env::var("BULK")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1);
    let bytes = bytes / bulk;
    let mut streams = Vec::new();
    for _ in 0..bulk {
        streams.push(provider.dial(&host, destination.port()).await?);
    }
    let profiler = match std::env::var("PROFILE") {
        Ok(path) if first => {
            let seconds = std::env::var("PROFILE_SECONDS").unwrap_or_else(|_| "5".to_string());
            Some(
                Command::new("/usr/bin/sample")
                    .arg(std::process::id().to_string())
                    .arg(seconds)
                    .arg("-mayDie")
                    .arg("-file")
                    .arg(path)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()?,
            )
        }
        _ => None,
    };
    let before = Usage::now();
    let started = Instant::now();
    let mut transfers = tokio::task::JoinSet::new();
    for mut stream in streams {
        transfers.spawn(async move {
            if upload {
                stream.write_all(&header(b'U', bytes)).await?;
                let buffer = vec![0u8; CHUNK];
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
                stream.write_all(&header(b'D', bytes)).await?;
                let mut buffer = vec![0u8; CHUNK];
                let mut got = 0u64;
                while got < bytes {
                    let read = stream.read(&mut buffer).await?;
                    if read == 0 {
                        return Err(ScaleFault::StreamEnded { got, bytes });
                    }
                    got += read as u64;
                }
            }
            Ok::<_, ScaleFault>(stream)
        });
    }
    let mut finished = Vec::new();
    while let Some(done) = transfers.join_next().await {
        finished.push(done??);
    }
    let seconds = started.elapsed().as_secs_f64();
    let after = Usage::now();
    if let Some(mut profiler) = profiler {
        tokio::task::spawn_blocking(move || profiler.wait()).await??;
    }
    let _ = stop.send(true);
    while readers.join_next().await.is_some() {}
    drop(finished);
    drop(background);
    Ok((seconds, before, after))
}

/// The process's CPU time and socket message counters.
struct Usage {
    cpu_seconds: f64,
    user: f64,
    system: f64,
    sent: i64,
    received: i64,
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
        }
    }
}
