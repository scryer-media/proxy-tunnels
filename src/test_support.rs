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
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, Sig};

/// Entries each recorded history keeps, oldest dropped first: far more than a
/// test run makes, so a test that compares a whole history sees all of it.
pub(crate) const HISTORY_ENTRIES: usize = 4096;

/// Text bytes each recorded history keeps: an average of 256 per entry.
pub(crate) const HISTORY_BYTES: usize = 1024 * 1024;

/// Longest recorded command, host or request text: longer than any a test
/// sends, and short enough that one peer's text cannot fill a history.
pub(crate) const HISTORY_TEXT_MAX: usize = 4096;

/// `text`, cut at a character boundary to at most [`HISTORY_TEXT_MAX`] bytes.
pub(crate) fn preview(text: &str) -> String {
    text[..text.floor_char_boundary(HISTORY_TEXT_MAX)].to_string()
}

/// Add `entry` to a history, then drop the oldest entries until it is within
/// [`HISTORY_ENTRIES`] and [`HISTORY_BYTES`], `text_bytes` being the text an
/// entry holds.
pub(crate) fn remember<T>(history: &mut Vec<T>, entry: T, text_bytes: impl Fn(&T) -> usize) {
    history.push(entry);
    let mut bytes: usize = history.iter().map(&text_bytes).sum();
    let mut dropped = 0;
    while history.len() - dropped > HISTORY_ENTRIES || bytes > HISTORY_BYTES {
        bytes -= text_bytes(&history[dropped]);
        dropped += 1;
    }
    history.drain(..dropped);
}

/// SSH connections the double serves at once; a further one is dropped.
/// Consumers' suites open a few dozen.
const MAX_CONNECTIONS: usize = 256;

/// Session channels one connection may hold before it gives each a command,
/// and `direct-tcpip` opens it may leave unanswered. A client opens one at a
/// time.
const MAX_PENDING_CHANNELS: usize = 64;

/// Remote forwards one connection may hold open. Tests open up to a few.
const MAX_FORWARDS_PER_CONNECTION: usize = 16;

/// Remote forwards the double holds open over all its connections: four
/// connections at their own limit.
const MAX_FORWARDS: usize = 64;

/// Forwarded connections one SSH connection carries at once, counting those
/// whose channel the client has not confirmed: four times the backlog a
/// client's forward keeps.
const MAX_FORWARDED_CONNECTIONS: usize = 64;

/// How long a client may take to answer a forwarded channel open: the
/// request timeout of [`spec_for`].
const CONFIRM_DEADLINE: std::time::Duration = std::time::Duration::from_secs(10);

/// How long a connection stays after its SSH session ended, for the client
/// to read the last of it and close: the same as an open channel's answer.
const LINK_DRAIN: std::time::Duration = std::time::Duration::from_secs(10);

/// HTTP exchanges [`TunnelledOrigin`] serves at once; further connections
/// wait in the listen backlog. Tests make a few at a time.
const MAX_ORIGIN_EXCHANGES: usize = 256;

/// How long one exchange with [`TunnelledOrigin`] may take. A loopback
/// exchange ends in milliseconds; a client that never asks is let go.
const ORIGIN_EXCHANGE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(30);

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
    /// Accepted password, if password auth is allowed. Never accepted by a
    /// double that runs commands; see `allow_exec`.
    pub password: Option<String>,
    /// Accepted public key (given as its private PEM), if key auth is allowed.
    /// Not used by a double that runs commands; see `allow_exec`.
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
    ///
    /// Such a double runs what its client sends, so it never accepts a
    /// credential that is published in this file. It makes a client key of
    /// its own and accepts only that one: take it from
    /// [`SshServerDouble::spec`] or [`SshServerDouble::client_private_key_pem`].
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

impl SshServerOptions {
    /// Whether an `exec` reaches this machine's shell.
    fn runs_commands(&self) -> bool {
        self.allow_exec && self.scripted_exec.is_none()
    }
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
    /// The command line as the client sent it, cut at 4096 bytes.
    pub command: String,
    pub outcome: CommandOutcome,
}

/// What the double did for `exec` and `tcpip-forward` requests. Each list
/// keeps its latest entries within a fixed bound, and a command line longer
/// than 4096 bytes is cut to that.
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
    /// The key made for this double when it runs commands.
    client_key_pem: Option<String>,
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
    /// One permit per connection, held until its link and its session ended.
    admission: Arc<tokio::sync::Semaphore>,
    /// One permit per open remote forward.
    forward_slots: Arc<tokio::sync::Semaphore>,
    /// One per live connection: aborting it cuts the connection.
    links: Mutex<Vec<tokio::task::AbortHandle>>,
}

impl Acceptor {
    fn serve<S>(&self, stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let Ok(permit) = Arc::clone(&self.admission).try_acquire_owned() else {
            return;
        };
        let permit = Arc::new(permit);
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
            forward_slots: Arc::clone(&self.forward_slots),
            forwarded_slots: Arc::new(tokio::sync::Semaphore::new(MAX_FORWARDED_CONNECTIONS)),
            withheld: Vec::new(),
        };
        let config = Arc::clone(&self.config);
        // The session runs on one end of an in-memory pipe and this task
        // carries the connection to the other, so aborting it drops the
        // connection the way a network failure would.
        let (session_end, link_end) = tokio::io::duplex(64 * 1024);
        let link_permit = Arc::clone(&permit);
        let link = tokio::spawn(async move {
            carry(stream, link_end).await;
            drop(link_permit);
        });
        {
            let mut links = self.links.lock().expect("links");
            links.retain(|link| !link.is_finished());
            links.push(link.abort_handle());
        }
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(session) = server::run_stream(config, session_end, handler).await {
                let _ = session.await;
            }
        });
    }
}

/// Carry bytes between an accepted connection and its session's pipe until
/// both directions end. Once the session has ended, a client that stays
/// connected without reading is let go after [`LINK_DRAIN`].
async fn carry<S>(stream: S, session: tokio::io::DuplexStream)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let (mut from_client, mut to_client) = tokio::io::split(stream);
    let (mut from_session, mut to_session) = tokio::io::split(session);
    let inbound = async {
        let _ = tokio::io::copy(&mut from_client, &mut to_session).await;
        let _ = to_session.shutdown().await;
    };
    let outbound = async {
        let _ = tokio::io::copy(&mut from_session, &mut to_client).await;
        let _ = to_client.shutdown().await;
    };
    tokio::pin!(inbound, outbound);
    tokio::select! {
        () = &mut inbound => outbound.await,
        () = &mut outbound => {
            let _ = tokio::time::timeout(LINK_DRAIN, inbound).await;
        }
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
        // A double that runs commands hands them to a shell on this machine,
        // so only the test that started it may authenticate.
        let client_key_pem = options.runs_commands().then(|| {
            PrivateKey::random(&mut russh::keys::key::safe_rng(), Algorithm::Ed25519)
                .expect("fresh client key")
                .to_openssh(LineEnding::LF)
                .expect("fresh client key encodes")
                .to_string()
        });
        let authorized_fingerprint = client_key_pem
            .as_deref()
            .or(options.authorized_key_pem)
            .map(fingerprint_of_pem);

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
            admission: Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS)),
            forward_slots: Arc::new(tokio::sync::Semaphore::new(MAX_FORWARDS)),
            links: Mutex::new(Vec::new()),
        });
        let acceptor_for_task = Arc::clone(&acceptor);
        tokio::spawn(async move {
            while let Ok((stream, _peer)) = listener.accept().await {
                acceptor_for_task.serve(stream);
            }
        });

        Self {
            addr,
            client_key_pem,
            acceptor,
        }
    }

    /// The private key this double made for its client, when it runs
    /// commands (`allow_exec`): the only credential it accepts. `None` for
    /// every other double, which accepts what its options name.
    pub fn client_private_key_pem(&self) -> Option<&str> {
        self.client_key_pem.as_deref()
    }

    /// A [`TunnelSpec`](crate::TunnelSpec) that reaches this double: as
    /// [`spec_for`], with the key this double made when it has one.
    pub fn spec(&self, proxy_config_id: &str) -> crate::TunnelSpec {
        let mut spec = spec_for(proxy_config_id, &self.host(), self.port());
        if let Some(pem) = &self.client_key_pem {
            spec.private_key_pem.clone_from(pem);
        }
        spec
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

    /// Every `(host, port)` the double was asked to forward to, in order, the
    /// latest 4096 of them. This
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
    /// The whole double's permits for open remote forwards.
    forward_slots: Arc<tokio::sync::Semaphore>,
    /// This connection's permits for forwarded connections.
    forwarded_slots: Arc<tokio::sync::Semaphore>,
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
        let command = preview(&command);
        log.record(move |records| {
            remember(
                &mut records.finished,
                FinishedCommand { command, outcome },
                |finished| finished.command.len(),
            );
        });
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

impl DoubleHandler {
    fn record_auth(&self, method: &str) {
        remember(
            &mut self.accepted_auth.lock().expect("accepted auth"),
            method.to_string(),
            String::len,
        );
    }
}

impl server::Handler for DoubleHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let accepted = !self.options.runs_commands()
            && user == self.options.username
            && self.options.password.as_deref() == Some(password);
        if accepted {
            self.record_auth("password");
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
            self.record_auth("publickey");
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
        remember(
            &mut self.forwarded.lock().expect("forwarded"),
            (preview(host_to_connect), port),
            |(host, _)| host.len(),
        );

        if self
            .options
            .withhold_channel_open
            .as_ref()
            .is_some_and(|(host, withheld)| host == host_to_connect && *withheld == port)
        {
            if self.withheld.len() >= MAX_PENDING_CHANNELS {
                reply.reject(ChannelOpenFailure::ResourceShortage).await;
                return Ok(());
            }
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
        if self.sessions.len() >= MAX_PENDING_CHANNELS {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.sessions.insert(channel.id(), channel);
        reply.accept().await;
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.sessions.remove(&channel);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.remote.record(|records| {
            remember(&mut records.exec_commands, preview(&command), String::len);
        });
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
        if self.remote_forwards.len() >= MAX_FORWARDS_PER_CONNECTION {
            return Ok(false);
        }
        let Ok(forward_permit) = Arc::clone(&self.forward_slots).try_acquire_owned() else {
            return Ok(false);
        };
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
            .record(|records| remember(&mut records.forward_ports, bound, |_| 0));
        let handle = session.handle();
        let log = Arc::clone(&self.remote);
        let slots = Arc::clone(&self.forwarded_slots);
        tokio::spawn(async move {
            loop {
                // Taken before the connection, so what waits for a permit
                // waits in the listen backlog.
                let permit = tokio::select! {
                    permit = Arc::clone(&slots).acquire_owned() => permit,
                    _ = &mut stop => break,
                };
                let Ok(permit) = permit else {
                    break;
                };
                let accepted = tokio::select! {
                    accepted = listener.accept() => accepted,
                    _ = &mut stop => break,
                };
                let Ok((mut inbound, peer)) = accepted else {
                    break;
                };
                let handle = handle.clone();
                tokio::spawn(async move {
                    let opened = tokio::time::timeout(
                        CONFIRM_DEADLINE,
                        handle.channel_open_forwarded_tcpip(
                            "127.0.0.1",
                            u32::from(bound),
                            peer.ip().to_string(),
                            u32::from(peer.port()),
                        ),
                    )
                    .await;
                    match opened {
                        Ok(Ok(channel)) => {
                            let mut stream = channel.into_stream();
                            let _ = tokio::io::copy_bidirectional(&mut stream, &mut inbound).await;
                        }
                        Ok(Err(_)) => {}
                        // russh keeps the unconfirmed channel for the life of
                        // the connection, so its permit is not given back.
                        Err(_) => permit.forget(),
                    }
                });
            }
            drop(listener);
            drop(forward_permit);
            log.record(|records| remember(&mut records.cancelled_forwards, bound, |_| 0));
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
    /// Owns the listener and every exchange.
    server: tokio::task::AbortHandle,
}

impl Drop for TunnelledOrigin {
    fn drop(&mut self) {
        self.server.abort();
    }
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
        let server = tokio::spawn(async move {
            let mut exchanges = tokio::task::JoinSet::new();
            loop {
                while exchanges.try_join_next().is_some() {}
                if exchanges.len() >= MAX_ORIGIN_EXCHANGES {
                    exchanges.join_next().await;
                }
                let Ok((mut stream, _peer)) = listener.accept().await else {
                    break;
                };
                let recorder = Arc::clone(&recorder);
                exchanges.spawn(tokio::time::timeout(ORIGIN_EXCHANGE_DEADLINE, async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut buffer = vec![0u8; 8192];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    if read == 0 {
                        return;
                    }
                    let request = String::from_utf8_lossy(&buffer[..read]).to_string();
                    remember(
                        &mut recorder.lock().expect("requests"),
                        preview(request.lines().next().unwrap_or_default()),
                        String::len,
                    );
                    let response = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.flush().await;
                }));
            }
            while exchanges.join_next().await.is_some() {}
        })
        .abort_handle();
        Self {
            addr,
            requests,
            server,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Request lines the origin actually received, the latest 4096 of them.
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

#[cfg(test)]
mod tests {
    use super::*;
    use russh::client;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A client that trusts any host key and holds the reply to each channel
    /// the server opens, announcing it on `asked`.
    struct SilentClient {
        asked: Arc<tokio::sync::Notify>,
        held: Vec<(Channel<client::Msg>, client::ChannelOpenHandle)>,
    }

    impl client::Handler for SilentClient {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _server_public_key: &russh::keys::PublicKeyOrCertificate,
        ) -> Result<bool, Self::Error> {
            Ok(true)
        }

        async fn server_channel_open_forwarded_tcpip(
            &mut self,
            channel: Channel<client::Msg>,
            _connected_address: &str,
            _connected_port: u32,
            _originator_address: &str,
            _originator_port: u32,
            reply: client::ChannelOpenHandle,
            _session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            self.held.push((channel, reply));
            self.asked.notify_one();
            Ok(())
        }
    }

    async fn connect(
        server: &SshServerDouble,
        asked: &Arc<tokio::sync::Notify>,
    ) -> client::Handle<SilentClient> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        server.acceptor.serve(far);
        client::connect_stream(
            Arc::new(client::Config::default()),
            near,
            SilentClient {
                asked: Arc::clone(asked),
                held: Vec::new(),
            },
        )
        .await
        .expect("key exchange")
    }

    async fn offer_key(handle: &mut client::Handle<SilentClient>, pem: &str) -> bool {
        let key = russh::keys::decode_secret_key(pem, None).expect("client key parses");
        handle
            .authenticate_publickey(
                "operator",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(key), None),
            )
            .await
            .expect("an answer to the key")
            .success()
    }

    async fn signed_in(server: &SshServerDouble) -> client::Handle<SilentClient> {
        let mut handle = connect(server, &Arc::default()).await;
        assert!(offer_key(&mut handle, CLIENT_ED25519_PEM).await);
        handle
    }

    #[tokio::test]
    async fn a_double_that_runs_commands_accepts_only_the_key_it_made() {
        let options = SshServerOptions {
            allow_exec: true,
            ..SshServerOptions::default()
        };
        let server = SshServerDouble::start(options.clone()).await;
        let own = server.client_private_key_pem().expect("a key of its own");

        let mut handle = connect(&server, &Arc::default()).await;
        assert!(!offer_key(&mut handle, CLIENT_ED25519_PEM).await);
        assert!(
            !handle
                .authenticate_password("operator", "s3cret")
                .await
                .expect("an answer to the password")
                .success()
        );
        assert!(offer_key(&mut handle, own).await);

        let other = SshServerDouble::start(options).await;
        assert!(
            other.client_private_key_pem().expect("a key of its own") != own,
            "each double makes a fresh key"
        );
    }

    #[tokio::test]
    async fn a_double_that_runs_nothing_keeps_the_usual_credentials() {
        let server = SshServerDouble::start(SshServerOptions {
            allow_exec: true,
            scripted_exec: Some(Vec::new()),
            ..SshServerOptions::default()
        })
        .await;
        assert!(server.client_private_key_pem().is_none());
        signed_in(&server).await;
    }

    #[test]
    fn a_history_keeps_its_latest_entries_within_both_bounds() {
        let mut numbers = Vec::new();
        for number in 0..HISTORY_ENTRIES + 3 {
            remember(&mut numbers, number, |_| 0);
        }
        assert_eq!(numbers.len(), HISTORY_ENTRIES);
        assert_eq!(numbers.first(), Some(&3));
        assert_eq!(numbers.last(), Some(&(HISTORY_ENTRIES + 2)));

        let entry = "x".repeat(HISTORY_TEXT_MAX);
        let fit = HISTORY_BYTES / HISTORY_TEXT_MAX;
        let mut texts = Vec::new();
        for _ in 0..fit + 5 {
            remember(&mut texts, entry.clone(), String::len);
        }
        assert_eq!(texts.len(), fit);
    }

    #[test]
    fn recorded_text_is_cut_at_a_character_boundary() {
        assert_eq!(preview("short"), "short");
        let long = format!("{}\u{e9}", "x".repeat(HISTORY_TEXT_MAX - 1));
        assert_eq!(preview(&long), "x".repeat(HISTORY_TEXT_MAX - 1));
    }

    #[tokio::test]
    async fn connections_past_the_bound_are_dropped_and_ended_ones_make_room() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let mut clients = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let (near, far) = tokio::io::duplex(1024);
            server.acceptor.serve(far);
            clients.push(near);
        }
        let (mut refused, far) = tokio::io::duplex(1024);
        server.acceptor.serve(far);
        assert_eq!(server.connections(), MAX_CONNECTIONS);
        assert_eq!(refused.read(&mut [0; 1]).await.expect("end of stream"), 0);

        drop(clients);
        // Every permit comes back once every link and session has ended.
        drop(
            server
                .acceptor
                .admission
                .acquire_many(MAX_CONNECTIONS as u32)
                .await
                .expect("permits"),
        );
        let _client = signed_in(&server).await;
        assert_eq!(server.acceptor.links.lock().expect("links").len(), 1);
    }

    #[tokio::test]
    async fn session_channels_are_bounded_and_a_closed_one_makes_room() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let handle = signed_in(&server).await;
        for _ in 0..=MAX_PENDING_CHANNELS {
            let channel = handle.channel_open_session().await.expect("a channel");
            channel.close().await.expect("close");
        }
        let mut open = Vec::new();
        for _ in 0..MAX_PENDING_CHANNELS {
            open.push(handle.channel_open_session().await.expect("a channel"));
        }
        assert!(matches!(
            handle.channel_open_session().await,
            Err(russh::Error::ChannelOpenFailure(
                ChannelOpenFailure::ResourceShortage
            ))
        ));
    }

    #[tokio::test]
    async fn remote_forwards_are_bounded_per_connection_and_in_all() {
        let server = SshServerDouble::start(SshServerOptions {
            allow_remote_forwarding: true,
            ..SshServerOptions::default()
        })
        .await;
        let mut clients = Vec::new();
        let mut last_port = 0;
        for _ in 0..MAX_FORWARDS / MAX_FORWARDS_PER_CONNECTION {
            let client = signed_in(&server).await;
            for _ in 0..MAX_FORWARDS_PER_CONNECTION {
                last_port = client
                    .tcpip_forward("127.0.0.1", 0)
                    .await
                    .expect("a forward");
            }
            assert!(client.tcpip_forward("127.0.0.1", 0).await.is_err());
            clients.push(client);
        }
        let another = signed_in(&server).await;
        assert!(another.tcpip_forward("127.0.0.1", 0).await.is_err());

        clients
            .last()
            .expect("a client")
            .cancel_tcpip_forward("127.0.0.1", last_port)
            .await
            .expect("cancelled");
        server
            .wait_for_remote(|records| (!records.cancelled_forwards.is_empty()).then_some(()))
            .await;
        another
            .tcpip_forward("127.0.0.1", 0)
            .await
            .expect("the cancelled forward made room");
    }

    /// A client that never answers a forwarded channel open holds the
    /// connection behind it only to the deadline, and keeps its session.
    #[tokio::test]
    async fn an_unanswered_forwarded_channel_is_given_up_at_the_deadline() {
        let server = SshServerDouble::start(SshServerOptions {
            allow_remote_forwarding: true,
            ..SshServerOptions::default()
        })
        .await;
        let asked = Arc::new(tokio::sync::Notify::new());
        let mut client = connect(&server, &asked).await;
        assert!(offer_key(&mut client, CLIENT_ED25519_PEM).await);
        let port = client
            .tcpip_forward("127.0.0.1", 0)
            .await
            .expect("a forward");
        let mut inbound = tokio::net::TcpStream::connect(("127.0.0.1", port as u16))
            .await
            .expect("connect to the forwarded port");
        asked.notified().await;

        // Nothing but the deadline is waited for from here.
        tokio::time::pause();
        tokio::time::advance(CONFIRM_DEADLINE).await;
        tokio::time::resume();
        assert_eq!(inbound.read(&mut [0; 1]).await.expect("end of stream"), 0);
        assert!(!client.is_closed());
    }

    #[tokio::test]
    async fn dropping_an_origin_ends_its_idle_connections() {
        let origin = TunnelledOrigin::start("hello").await;
        let mut idle = tokio::net::TcpStream::connect(origin.addr())
            .await
            .expect("connect");
        // Served after the idle one was accepted, so that one has its task.
        let mut served = tokio::net::TcpStream::connect(origin.addr())
            .await
            .expect("connect");
        served
            .write_all(b"GET /served HTTP/1.1\r\n\r\n")
            .await
            .expect("request");
        let mut answer = Vec::new();
        served.read_to_end(&mut answer).await.expect("response");
        assert!(answer.ends_with(b"hello"));
        assert_eq!(origin.request_lines(), ["GET /served HTTP/1.1"]);

        drop(origin);
        assert_eq!(idle.read(&mut [0; 1]).await.expect("end of stream"), 0);
    }
}
