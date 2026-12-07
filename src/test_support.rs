//! An in-process SSH server, for tests only.
//!
//! russh ships a server API, so the tunnel engine can be tested against a real
//! SSH peer rather than a mock of one: a real key exchange, a real
//! authentication exchange and real `direct-tcpip` forwarding, all inside the
//! test process with no network and no fixtures on disk.
//!
//! It is exposed (behind the `test-support` feature) so the *consumer* crates
//! can use it too. That is what lets `scryer-plugins` and
//! `scryer-infrastructure-acquisition` prove their egress really travelled
//! through a tunnel — the double records every destination it was asked to
//! forward, so "the origin was reached" and "the origin was reached through the
//! tunnel" are different assertions.
//!
//! The Ed25519 keys below are fixed test material generated with `ssh-keygen
//! -t ed25519`. The `ssh-mldsa44-ed25519` keys are derived in-process from
//! fixed synthetic seeds. All of them are public test fixtures, protect
//! nothing, and are never used outside `cfg(test)` / the `test-support`
//! feature.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{KeypairData, MlDsa44Ed25519Keypair};
use russh::keys::{HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Sig};

/// Host key the double presents. Its fingerprint is
/// [`HOST_KEY_FINGERPRINT`].
pub const HOST_ED25519_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACC38FwBXgj0y7rMebgdLLDy+IwkZVhKmDCFN8oWk21ZCQAAAKB1XfQmdV30
JgAAAAtzc2gtZWQyNTUxOQAAACC38FwBXgj0y7rMebgdLLDy+IwkZVhKmDCFN8oWk21ZCQ
AAAEAvppofWdTPzGM3/gZz5kyfRrLMjkGvnyTLkGzIuuwlprfwXAFeCPTLusx5uB0ssPL4
jCRlWEqYMIU3yhaTbVkJAAAAF3Njcnllci10dW5uZWwtdGVzdC1ob3N0AQIDBAUG
-----END OPENSSH PRIVATE KEY-----
";

/// `ssh-keygen -lf` of [`HOST_ED25519_PEM`]'s public half.
pub const HOST_KEY_FINGERPRINT: &str = "SHA256:9D6rJ2/enT47oLlyKB/4uD+huVitjTfdUbZVUoKZtCE";

/// A second host key, for proving a changed host key is refused.
pub const OTHER_HOST_ED25519_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCPoM0fbYEPxX9ZFw7u064oRYMqOrGC2ZR9Blmut5BbzAAAAKBbh53tW4ed
7QAAAAtzc2gtZWQyNTUxOQAAACCPoM0fbYEPxX9ZFw7u064oRYMqOrGC2ZR9Blmut5BbzA
AAAEAd3uXY1ZzD8CPyV+LGSw7WU9QWQwmpkBsX0udHoxAaxY+gzR9tgQ/Ff1kXDu7TrihF
gyo6sYLZlH0GWa63kFvMAAAAHXNjcnllci10dW5uZWwtdGVzdC1vdGhlci1ob3N0
-----END OPENSSH PRIVATE KEY-----
";

/// `ssh-keygen -lf` of [`OTHER_HOST_ED25519_PEM`]'s public half.
pub const OTHER_HOST_KEY_FINGERPRINT: &str = "SHA256:yDQP6cD1NCLlJwsrofbOAoO899rHGCRICWLGeqJjvV4";

/// Client identity, unencrypted.
pub const CLIENT_ED25519_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCPI7e9nBVpGV9WOOQn4t8L+GsmFEn+AeRM1AUt283uWgAAAKC+Y9ahvmPW
oQAAAAtzc2gtZWQyNTUxOQAAACCPI7e9nBVpGV9WOOQn4t8L+GsmFEn+AeRM1AUt283uWg
AAAEAmB8G+LY2L/4/VYrxVr7NEUffCM0heOSHZSo3xE02t+o8jt72cFWkZX1Y45Cfi3wv4
ayYUSf4B5EzUBS3bze5aAAAAGXNjcnllci10dW5uZWwtdGVzdC1jbGllbnQBAgME
-----END OPENSSH PRIVATE KEY-----
";

/// The same client identity, protected with [`CLIENT_ED25519_PEM_PASSPHRASE`].
pub const CLIENT_ED25519_PEM_WITH_PASSPHRASE: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAACmFlczI1Ni1jdHIAAAAGYmNyeXB0AAAAGAAAABDm+hAbYi
Cb6D7wYC+p3cufAAAAGAAAAAEAAAAzAAAAC3NzaC1lZDI1NTE5AAAAII8jt72cFWkZX1Y4
5Cfi3wv4ayYUSf4B5EzUBS3bze5aAAAAoNFwhbRiUaKIIOL3/P2xOY+4YVqvXRiTY0X6zo
Yb+vXXFxSmVfLw06PmUL0g6qk7YFyAFzlWLadgnXRgTZFaytIIAjkoG9VvpwLSMuJWlNPa
kqm9DAzExWq7PAogmhqVhowRH1iAP/oMAzlVEdVQ+2BBveNWA4B0XACmEGtXKjPk70980k
NoMLd2yYtrdE5Ffmj9p01DnjggXX/x5yoy/Oc=
-----END OPENSSH PRIVATE KEY-----
";

/// Passphrase for [`CLIENT_ED25519_PEM_WITH_PASSPHRASE`].
pub const CLIENT_ED25519_PEM_PASSPHRASE: &str = "correct horse";

/// An ECDSA key, purely to prove non-Ed25519 keys are refused with an
/// explanation.
pub const ECDSA_P256_PEM: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQQWriC8c6nHcAetEvSHW/K+MaX9SfQA
tTt2Izkk6eF9+TTKHrMKzQO+wKeF7t9xi+uOqTbsC1oGm4JgljkcFItgAAAAuIiWx0uIls
dLAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBauILxzqcdwB60S
9Idb8r4xpf1J9AC1O3YjOSTp4X35NMoeswrNA77Ap4Xu33GL646pNuwLWgabgmCWORwUi2
AAAAAhAJ81ynJPKI/A7FwEy/XeqW5hkGD3uHwrn8Y1Rcvogx1wAAAAGHNjcnllci10dW5u
ZWwtdGVzdC1lY2RzYQECAwQFBgc=
-----END OPENSSH PRIVATE KEY-----
";

/// An `ssh-mldsa44-ed25519` key derived from a fixed synthetic seed, as an
/// unencrypted OpenSSH private key.
pub fn mldsa_test_key_pem(seed: u8, comment: &str) -> String {
    let keypair = MlDsa44Ed25519Keypair::from_seeds(&[seed; 64]).expect("ML-DSA test key");
    PrivateKey::new(KeypairData::from(keypair), comment)
        .expect("ML-DSA test key")
        .to_openssh(LineEnding::LF)
        .expect("ML-DSA test key encodes")
        .to_string()
}

/// `ssh-keygen -lf`-style `SHA256:<base64>` fingerprint of a test private
/// key's public half.
pub fn fingerprint_of_pem(pem: &str) -> String {
    russh::keys::decode_secret_key(pem, None)
        .expect("test key parses")
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string()
}

/// An `ssh-mldsa44-ed25519` host key for the double.
pub static HOST_MLDSA_PEM: LazyLock<String> =
    LazyLock::new(|| mldsa_test_key_pem(0x51, "scryer-tunnel-test-host-mldsa"));

/// A second `ssh-mldsa44-ed25519` host key, for proving a changed one is
/// refused.
pub static OTHER_HOST_MLDSA_PEM: LazyLock<String> =
    LazyLock::new(|| mldsa_test_key_pem(0x52, "scryer-tunnel-test-other-host-mldsa"));

/// An `ssh-mldsa44-ed25519` client identity, unencrypted.
pub static CLIENT_MLDSA_PEM: LazyLock<String> =
    LazyLock::new(|| mldsa_test_key_pem(0x53, "scryer-tunnel-test-client-mldsa"));

/// Passphrase for [`CLIENT_MLDSA_PEM_WITH_PASSPHRASE`].
pub const CLIENT_MLDSA_PEM_PASSPHRASE: &str = "battery staple";

/// The same client identity as [`CLIENT_MLDSA_PEM`], protected with
/// [`CLIENT_MLDSA_PEM_PASSPHRASE`].
pub static CLIENT_MLDSA_PEM_WITH_PASSPHRASE: LazyLock<String> = LazyLock::new(|| {
    russh::keys::decode_secret_key(&CLIENT_MLDSA_PEM, None)
        .expect("ML-DSA test key parses")
        .encrypt(
            &mut russh::keys::key::safe_rng(),
            CLIENT_MLDSA_PEM_PASSPHRASE,
        )
        .expect("ML-DSA test key encrypts")
        .to_openssh(LineEnding::LF)
        .expect("ML-DSA test key encodes")
        .to_string()
});

/// How the double should behave.
#[derive(Clone)]
pub struct SshServerOptions {
    /// Host key to present. Defaults to [`HOST_ED25519_PEM`].
    pub host_key_pem: &'static str,
    /// Further host keys, of other types, the double also holds. The client's
    /// host-key algorithm preference decides which one it presents.
    pub additional_host_key_pems: Vec<&'static str>,
    /// The only username accepted.
    pub username: String,
    /// Accepted password, if password auth is allowed.
    pub password: Option<String>,
    /// Accepted public key (given as its private PEM), if key auth is allowed.
    pub authorized_key_pem: Option<&'static str>,
    /// When true, every `direct-tcpip` request is refused.
    pub refuse_forwarding: bool,
    /// Key exchange algorithms the double offers, most preferred first. `None`
    /// offers russh's default list. The server-side extension markers
    /// (`ext-info-s`, strict kex) are always added, so a list only needs to
    /// name real key exchanges, e.g. `["curve25519-sha256"]` for a server
    /// without the post-quantum hybrid.
    pub kex_algorithms: Option<Vec<&'static str>>,
    /// When true, `exec` requests run their command line with `/bin/sh -c`
    /// on this machine (Unix only), the way sshd hands it to a login shell.
    /// When false, session channels open but every `exec` is refused.
    pub allow_exec: bool,
    /// When true, `tcpip-forward` requests listen on `127.0.0.1` here and
    /// forward each connection back as a `forwarded-tcpip` channel. When
    /// false they are refused, as `AllowTcpForwarding local` does.
    pub allow_remote_forwarding: bool,
    /// When true (the default), a command whose channel closes, or whose
    /// connection goes, while it runs is killed. When false the double does
    /// what sshd does without a pty: it closes the command's stdin, stdout
    /// and stderr and sends it no signal, so the process runs on until it
    /// ends by itself. Its outcome is recorded when it does.
    pub close_kills_command: bool,
    /// A `direct-tcpip` destination whose channel open the double records
    /// and never answers, as sshd does while its own connect to a silent
    /// destination is still pending. The rest of the session carries on.
    pub withhold_channel_open: Option<(String, u16)>,
    /// The version string the double announces. `None` announces russh's.
    pub server_ident: Option<String>,
    /// When set, `exec` runs nothing: a command line listed here is answered
    /// with its text on standard output, any other with no output, and both
    /// exit with status 0. For a server whose shell this machine does not
    /// have. Takes precedence over `allow_exec`.
    pub scripted_exec: Option<Vec<(String, String)>>,
}

impl Default for SshServerOptions {
    fn default() -> Self {
        Self {
            host_key_pem: HOST_ED25519_PEM,
            additional_host_key_pems: Vec::new(),
            username: "operator".to_string(),
            password: Some("s3cret".to_string()),
            authorized_key_pem: Some(CLIENT_ED25519_PEM),
            refuse_forwarding: false,
            kex_algorithms: None,
            allow_exec: false,
            allow_remote_forwarding: false,
            close_kills_command: true,
            withhold_channel_open: None,
            server_ident: None,
            scripted_exec: None,
        }
    }
}

/// How a command the double ran came to an end.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommandOutcome {
    /// The process exited with this status.
    Exited(i32),
    /// The process was ended by this signal number.
    Signalled(i32),
    /// The client closed the channel, or the connection went, while the
    /// process ran, and the double killed it.
    KilledOnClose,
    /// `/bin/sh` could not be started.
    SpawnFailed,
}

/// A command the double ran, once it ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinishedCommand {
    /// The command line exactly as the client sent it.
    pub command: String,
    pub outcome: CommandOutcome,
}

/// What the double did for `exec` and `tcpip-forward` requests.
#[derive(Clone, Debug, Default)]
pub struct RemoteRecords {
    /// Every `exec` command line received, refused or not, in order.
    pub exec_commands: Vec<String>,
    /// Every command run, in the order they ended.
    pub finished: Vec<FinishedCommand>,
    /// The port of every remote forward opened.
    pub forward_ports: Vec<u16>,
    /// The port of every remote forward cancelled, recorded once its
    /// listener is closed.
    pub cancelled_forwards: Vec<u16>,
}

#[derive(Default)]
struct RemoteLog {
    records: Mutex<RemoteRecords>,
    changed: tokio::sync::Notify,
}

impl RemoteLog {
    fn record(&self, change: impl FnOnce(&mut RemoteRecords)) {
        change(&mut self.records.lock().expect("remote records"));
        self.changed.notify_waiters();
    }
}

/// A running in-process SSH server.
pub struct SshServerDouble {
    addr: SocketAddr,
    acceptor: Arc<Acceptor>,
}

/// Runs an SSH session on each connection the double accepts, and holds
/// what those sessions record.
struct Acceptor {
    config: Arc<server::Config>,
    options: Arc<SshServerOptions>,
    destinations: Arc<Option<std::collections::HashMap<(String, u16), SocketAddr>>>,
    authorized_fingerprint: Option<String>,
    forwarded: Arc<Mutex<Vec<(String, u16)>>>,
    accepted_auth: Arc<Mutex<Vec<String>>>,
    connections: AtomicUsize,
    remote: Arc<RemoteLog>,
    /// One per accepted connection: aborting it cuts the connection.
    links: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl Acceptor {
    fn serve<S>(&self, mut stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        self.connections.fetch_add(1, Ordering::SeqCst);
        let handler = DoubleHandler {
            destinations: Arc::clone(&self.destinations),
            options: Arc::clone(&self.options),
            authorized_fingerprint: self.authorized_fingerprint.clone(),
            forwarded: Arc::clone(&self.forwarded),
            accepted_auth: Arc::clone(&self.accepted_auth),
            remote: Arc::clone(&self.remote),
            sessions: std::collections::HashMap::new(),
            pids: Arc::new(Mutex::new(std::collections::HashMap::new())),
            remote_forwards: std::collections::HashMap::new(),
            withheld: Vec::new(),
        };
        let config = Arc::clone(&self.config);
        // The session runs on one end of an in-memory pipe and this task
        // carries the connection to the other, so aborting it drops the
        // connection the way a network failure would.
        let (session_end, mut link_end) = tokio::io::duplex(64 * 1024);
        let link = tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut stream, &mut link_end).await;
        });
        self.links.lock().expect("links").push(link.abort_handle());
        tokio::spawn(async move {
            if let Ok(session) = server::run_stream(config, session_end, handler).await {
                let _ = session.await;
            }
        });
    }
}

/// Reaches the double through an in-memory pipe instead of TCP.
#[cfg(test)]
struct InMemoryTransport(Arc<Acceptor>);

#[cfg(test)]
#[async_trait::async_trait]
impl crate::endpoint::EndpointTransport for InMemoryTransport {
    async fn connect(
        &self,
        _host: &str,
        _port: u16,
    ) -> Result<crate::endpoint::EndpointStream, crate::TunnelError> {
        let (client, server) = tokio::io::duplex(64 * 1024);
        self.0.serve(server);
        Ok(crate::endpoint::EndpointStream {
            stream: Box::new(client),
            source: None,
        })
    }
}

impl SshServerDouble {
    /// Start on an ephemeral loopback port.
    pub async fn start(options: SshServerOptions) -> Self {
        Self::start_inner(options, None).await
    }

    /// Forward only explicitly mapped names to isolated loopback fixtures.
    pub async fn start_with_destinations(
        options: SshServerOptions,
        destinations: std::collections::HashMap<(String, u16), SocketAddr>,
    ) -> Self {
        assert!(
            destinations
                .values()
                .all(|address| address.ip().is_loopback())
        );
        Self::start_inner(options, Some(destinations)).await
    }

    async fn start_inner(
        options: SshServerOptions,
        destinations: Option<std::collections::HashMap<(String, u16), SocketAddr>>,
    ) -> Self {
        let host_keys = std::iter::once(options.host_key_pem)
            .chain(options.additional_host_key_pems.iter().copied())
            .map(|pem| russh::keys::decode_secret_key(pem, None).expect("test host key parses"))
            .collect::<Vec<_>>();
        let authorized_fingerprint = options.authorized_key_pem.map(|pem| {
            russh::keys::decode_secret_key(pem, None)
                .expect("test client key parses")
                .public_key()
                .fingerprint(HashAlg::Sha256)
                .to_string()
        });

        let preferred = match options.kex_algorithms.as_deref() {
            None => russh::Preferred::DEFAULT,
            Some(names) => {
                let mut kex = names
                    .iter()
                    .map(|name| {
                        russh::kex::Name::try_from(*name)
                            .unwrap_or_else(|()| panic!("unknown key exchange {name}"))
                    })
                    .collect::<Vec<_>>();
                kex.push(russh::kex::EXTENSION_SUPPORT_AS_SERVER);
                kex.push(russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER);
                russh::Preferred {
                    kex: std::borrow::Cow::Owned(kex),
                    ..russh::Preferred::DEFAULT
                }
            }
        };
        let mut config = server::Config {
            keys: host_keys,
            preferred,
            // Tests must not pay russh's constant-time rejection delay.
            auth_rejection_time: std::time::Duration::from_millis(1),
            auth_rejection_time_initial: Some(std::time::Duration::from_millis(1)),
            inactivity_timeout: Some(std::time::Duration::from_secs(60)),
            ..server::Config::default()
        };
        if let Some(ident) = &options.server_ident {
            config.server_id = russh::SshId::Standard(ident.clone().into());
        }
        let config = Arc::new(config);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind ssh double");
        let addr = listener.local_addr().expect("ssh double addr");
        let acceptor = Arc::new(Acceptor {
            config,
            options: Arc::new(options),
            destinations: Arc::new(destinations),
            authorized_fingerprint,
            forwarded: Arc::new(Mutex::new(Vec::new())),
            accepted_auth: Arc::new(Mutex::new(Vec::new())),
            connections: AtomicUsize::new(0),
            remote: Arc::new(RemoteLog::default()),
            links: Mutex::new(Vec::new()),
        });
        let acceptor_for_task = Arc::clone(&acceptor);
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                acceptor_for_task.serve(stream);
            }
        });

        Self { addr, acceptor }
    }

    /// What the double did for `exec` and `tcpip-forward` requests so far.
    pub fn remote_records(&self) -> RemoteRecords {
        self.acceptor
            .remote
            .records
            .lock()
            .expect("remote records")
            .clone()
    }

    /// Wait until `check` finds what it needs in the remote records. This
    /// never times out by itself; bound it in the test.
    pub async fn wait_for_remote<T>(&self, check: impl Fn(&RemoteRecords) -> Option<T>) -> T {
        let remote = &self.acceptor.remote;
        loop {
            let changed = remote.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(found) = check(&remote.records.lock().expect("remote records")) {
                return found;
            }
            changed.await;
        }
    }

    /// Cut every TCP connection the double has accepted, without an SSH
    /// disconnect, as a network failure would.
    pub fn drop_connections(&self) {
        for link in self.acceptor.links.lock().expect("links").drain(..) {
            link.abort();
        }
    }

    /// Where to point a tunnel.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn host(&self) -> String {
        self.addr.ip().to_string()
    }

    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Every `(host, port)` the double was asked to forward to, in order. This
    /// is the proof that traffic went *through* the tunnel.
    pub fn forwarded_targets(&self) -> Vec<(String, u16)> {
        self.acceptor.forwarded.lock().expect("forwarded").clone()
    }

    /// How many connections the double has accepted.
    pub fn connections(&self) -> usize {
        self.acceptor.connections.load(Ordering::SeqCst)
    }

    /// Which authentication methods were accepted, in order.
    pub fn accepted_auth(&self) -> Vec<String> {
        self.acceptor
            .accepted_auth
            .lock()
            .expect("accepted auth")
            .clone()
    }

    /// A transport that reaches this double through an in-memory pipe
    /// instead of TCP, so a test on a paused clock has no real I/O in
    /// flight while it waits.
    #[cfg(test)]
    pub(crate) fn in_memory_transport(&self) -> Arc<dyn crate::endpoint::EndpointTransport> {
        Arc::new(InMemoryTransport(Arc::clone(&self.acceptor)))
    }
}

struct DoubleHandler {
    destinations: Arc<Option<std::collections::HashMap<(String, u16), SocketAddr>>>,
    options: Arc<SshServerOptions>,
    authorized_fingerprint: Option<String>,
    forwarded: Arc<Mutex<Vec<(String, u16)>>>,
    accepted_auth: Arc<Mutex<Vec<String>>>,
    remote: Arc<RemoteLog>,
    /// Session channels opened on this connection and not yet given a
    /// command.
    sessions: std::collections::HashMap<ChannelId, Channel<Msg>>,
    /// The process running on each session channel, for signal requests.
    pids: Arc<Mutex<std::collections::HashMap<ChannelId, u32>>>,
    /// This connection's remote forwards, by port: dropping the sender stops
    /// the forward's listener.
    remote_forwards: std::collections::HashMap<u32, tokio::sync::oneshot::Sender<()>>,
    /// Channel opens left unanswered: dropping a reply would refuse it.
    withheld: Vec<(Channel<Msg>, server::ChannelOpenHandle)>,
}

/// The SSH name of a Unix signal number, for an `exit-signal` report.
#[cfg(unix)]
fn sig_for(number: i32) -> Sig {
    match number {
        1 => Sig::HUP,
        2 => Sig::INT,
        3 => Sig::QUIT,
        6 => Sig::ABRT,
        9 => Sig::KILL,
        13 => Sig::PIPE,
        14 => Sig::ALRM,
        15 => Sig::TERM,
        other => Sig::Custom(other.to_string()),
    }
}

fn sig_name(signal: &Sig) -> String {
    match signal {
        Sig::ABRT => "ABRT".to_string(),
        Sig::ALRM => "ALRM".to_string(),
        Sig::FPE => "FPE".to_string(),
        Sig::HUP => "HUP".to_string(),
        Sig::ILL => "ILL".to_string(),
        Sig::INT => "INT".to_string(),
        Sig::KILL => "KILL".to_string(),
        Sig::PIPE => "PIPE".to_string(),
        Sig::QUIT => "QUIT".to_string(),
        Sig::SEGV => "SEGV".to_string(),
        Sig::TERM => "TERM".to_string(),
        Sig::USR1 => "USR1".to_string(),
        Sig::Custom(name) => name.clone(),
    }
}

/// Run one `exec` command line with `/bin/sh -c`, as sshd does, wired to the
/// channel: channel data to stdin, stdout to channel data, stderr to
/// extended data 1, then the exit report, EOF and close. A channel that
/// closes first kills the process, unless `close_kills` is false: then the
/// process loses its stdin, stdout and stderr and runs on, as under sshd.
#[cfg(unix)]
async fn run_command(
    channel: Channel<Msg>,
    command: String,
    handle: server::Handle,
    pids: Arc<Mutex<std::collections::HashMap<ChannelId, u32>>>,
    log: Arc<RemoteLog>,
    close_kills: bool,
) {
    use std::os::unix::process::ExitStatusExt;
    use std::process::Stdio;
    use tokio::io::AsyncWriteExt;

    let id = channel.id();
    let (mut read, write) = channel.split();
    let finish = |outcome: CommandOutcome| {
        let command = command.clone();
        log.record(move |records| records.finished.push(FinishedCommand { command, outcome }));
    };
    let spawned = tokio::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(&command)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(_) => {
            let _ = write.exit_status(127).await;
            let _ = write.eof().await;
            let _ = write.close().await;
            finish(CommandOutcome::SpawnFailed);
            return;
        }
    };
    if let Some(pid) = child.id() {
        pids.lock().expect("pids").insert(id, pid);
    }
    let mut stdin = child.stdin.take();
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let mut stdout_writer = write.make_writer();
    let mut stderr_writer = write.make_writer_ext(Some(1));
    let copy_stdout = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stdout, &mut stdout_writer).await;
    });
    let copy_stderr = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stderr, &mut stderr_writer).await;
    });
    // Ends only when the channel closes or the connection goes.
    let feed = async move {
        loop {
            match read.wait().await {
                Some(russh::ChannelMsg::Data { data }) => {
                    if let Some(input) = stdin.as_mut()
                        && input.write_all(&data).await.is_err()
                    {
                        stdin = None;
                    }
                }
                Some(russh::ChannelMsg::Eof) => stdin = None,
                Some(russh::ChannelMsg::Close) | None => return,
                Some(_) => {}
            }
        }
    };
    tokio::pin!(feed);
    let status = tokio::select! {
        status = child.wait() => status,
        () = &mut feed => {
            copy_stdout.abort();
            copy_stderr.abort();
            if close_kills {
                let _ = child.kill().await;
                pids.lock().expect("pids").remove(&id);
                finish(CommandOutcome::KilledOnClose);
                return;
            }
            // sshd closes its ends of the pipes and sends no signal: the
            // process sees end-of-file on stdin and a broken stdout, and
            // runs on until it ends by itself.
            let status = child.wait().await;
            pids.lock().expect("pids").remove(&id);
            let outcome = match status {
                Ok(status) => match (status.code(), status.signal()) {
                    (Some(code), _) => CommandOutcome::Exited(code),
                    (None, Some(signal)) => CommandOutcome::Signalled(signal),
                    (None, None) => CommandOutcome::SpawnFailed,
                },
                Err(_) => CommandOutcome::SpawnFailed,
            };
            finish(outcome);
            return;
        }
    };
    pids.lock().expect("pids").remove(&id);
    let _ = copy_stdout.await;
    let _ = copy_stderr.await;
    let outcome = match status {
        Ok(status) => match (status.code(), status.signal()) {
            (Some(code), _) => {
                let _ = write.exit_status(code as u32).await;
                CommandOutcome::Exited(code)
            }
            (None, Some(signal)) => {
                let _ = handle
                    .exit_signal_request(id, sig_for(signal), false, String::new(), "en".into())
                    .await;
                CommandOutcome::Signalled(signal)
            }
            (None, None) => CommandOutcome::SpawnFailed,
        },
        Err(_) => CommandOutcome::SpawnFailed,
    };
    let _ = write.eof().await;
    let _ = write.close().await;
    finish(outcome);
}

impl server::Handler for DoubleHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let accepted =
            user == self.options.username && self.options.password.as_deref() == Some(password);
        if accepted {
            self.accepted_auth
                .lock()
                .expect("accepted auth")
                .push("password".to_string());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: russh::server::VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let offered = key.public_key.fingerprint(HashAlg::Sha256).to_string();
        let accepted = user == self.options.username
            && self.authorized_fingerprint.as_deref() == Some(offered.as_str());
        if accepted {
            self.accepted_auth
                .lock()
                .expect("accepted auth")
                .push("publickey".to_string());
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let port = port_to_connect as u16;
        self.forwarded
            .lock()
            .expect("forwarded")
            .push((host_to_connect.to_string(), port));

        if self
            .options
            .withhold_channel_open
            .as_ref()
            .is_some_and(|(host, withheld)| host == host_to_connect && *withheld == port)
        {
            self.withheld.push((channel, reply));
            return Ok(());
        }

        if self.options.refuse_forwarding {
            reply
                .reject(ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        let connected = if let Some(destinations) = self.destinations.as_ref() {
            match destinations.get(&(host_to_connect.to_owned(), port)) {
                Some(address) => tokio::net::TcpStream::connect(address).await,
                None => Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "unmapped fixture destination",
                )),
            }
        } else {
            tokio::net::TcpStream::connect((host_to_connect, port)).await
        };
        match connected {
            Ok(mut upstream) => {
                reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(_) => {
                reply.reject(ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.sessions.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.remote
            .record(|records| records.exec_commands.push(command.clone()));
        let opened = self.sessions.remove(&channel);
        if let Some(script) = &self.options.scripted_exec {
            let Some(opened) = opened else {
                session.channel_failure(channel)?;
                return Ok(());
            };
            let answer = script
                .iter()
                .find(|(line, _)| *line == command)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_default();
            session.channel_success(channel)?;
            tokio::spawn(async move {
                let (_read, write) = opened.split();
                let _ = write.data(std::io::Cursor::new(answer.into_bytes())).await;
                let _ = write.exit_status(0).await;
                let _ = write.eof().await;
                let _ = write.close().await;
            });
            return Ok(());
        }
        #[cfg(unix)]
        if self.options.allow_exec
            && let Some(opened) = opened
        {
            session.channel_success(channel)?;
            tokio::spawn(run_command(
                opened,
                command,
                session.handle(),
                Arc::clone(&self.pids),
                Arc::clone(&self.remote),
                self.options.close_kills_command,
            ));
            return Ok(());
        }
        #[cfg(not(unix))]
        drop(opened);
        session.channel_failure(channel)?;
        Ok(())
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let pid = self.pids.lock().expect("pids").get(&channel).copied();
        if let Some(pid) = pid {
            let name = sig_name(&signal);
            tokio::spawn(async move {
                let _ = tokio::process::Command::new("/bin/kill")
                    .arg(format!("-{name}"))
                    .arg(pid.to_string())
                    .status()
                    .await;
            });
        }
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        if !self.options.allow_remote_forwarding || address != "127.0.0.1" || *port != 0 {
            return Ok(false);
        }
        let Ok(listener) = tokio::net::TcpListener::bind("127.0.0.1:0").await else {
            return Ok(false);
        };
        let Ok(bound) = listener.local_addr() else {
            return Ok(false);
        };
        let bound = bound.port();
        *port = u32::from(bound);
        let (stop_tx, mut stop) = tokio::sync::oneshot::channel::<()>();
        self.remote_forwards.insert(u32::from(bound), stop_tx);
        self.remote
            .record(|records| records.forward_ports.push(bound));
        let handle = session.handle();
        let log = Arc::clone(&self.remote);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    _ = &mut stop => break,
                };
                let Ok((mut inbound, peer)) = accepted else {
                    break;
                };
                let handle = handle.clone();
                tokio::spawn(async move {
                    let opened = handle
                        .channel_open_forwarded_tcpip(
                            "127.0.0.1",
                            u32::from(bound),
                            peer.ip().to_string(),
                            u32::from(peer.port()),
                        )
                        .await;
                    if let Ok(channel) = opened {
                        let mut stream = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut stream, &mut inbound).await;
                    }
                });
            }
            drop(listener);
            log.record(|records| records.cancelled_forwards.push(bound));
        });
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        // Dropping the sender stops the listener.
        Ok(self.remote_forwards.remove(&port).is_some())
    }
}

/// A [`TunnelSpec`](crate::TunnelSpec) with the double's usual credentials.
pub fn spec_for(proxy_config_id: &str, host: &str, port: u16) -> crate::TunnelSpec {
    crate::TunnelSpec {
        proxy_config_id: proxy_config_id.to_string(),
        proxy_name: "Seedbox".to_string(),
        revision: format!("{proxy_config_id}@v1"),
        host: host.to_string(),
        port,
        username: "operator".to_string(),
        private_key_pem: CLIENT_ED25519_PEM.to_string(),
        private_key_passphrase: None,
        pinned_host_key: None,
        request_timeout: std::time::Duration::from_secs(10),
    }
}

/// A tiny HTTP origin that answers every request with the same body and counts
/// what it received. Used as the far end of a tunnel.
pub struct TunnelledOrigin {
    addr: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

impl TunnelledOrigin {
    pub async fn start(body: &'static str) -> Self {
        Self::start_with_content_type("text/plain", body).await
    }

    pub async fn start_with_content_type(content_type: &'static str, body: &'static str) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind origin");
        let addr = listener.local_addr().expect("origin addr");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorder = Arc::clone(&requests);
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    break;
                };
                let recorder = Arc::clone(&recorder);
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buffer = vec![0u8; 8192];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    recorder
                        .lock()
                        .expect("requests")
                        .push(request.lines().next().unwrap_or_default().to_string());
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                });
            }
        });
        Self { addr, requests }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Request lines the origin actually received.
    pub fn request_lines(&self) -> Vec<String> {
        self.requests.lock().expect("requests").clone()
    }
}

#[allow(dead_code)]
fn assert_private_key_type(pem: &str) -> PrivateKey {
    russh::keys::decode_secret_key(pem, None).expect("key parses")
}

/// The WireGuard family's double, re-exported here so consumer crates find
/// both engines' test peers in one place.
///
/// Unlike the SSH double this one is a *real* second WireGuard device on a
/// real loopback UDP socket, with its own userspace IP stack: there is no
/// simpler way to exercise a handshake, and a mock could not prove that a name
/// was resolved through the tunnel rather than by this machine.
pub use crate::wireguard::{
    ForwardedUdp, TEST_CLIENT_ADDRESS, TEST_PEER_ADDRESS, TEST_PEER_HTTP_PORT, WireGuardTestPeer,
    WireGuardTestPeerOptions, is_wireguard_message, test_client_private_key, test_key,
    test_peer_private_key, test_preshared_key,
};
