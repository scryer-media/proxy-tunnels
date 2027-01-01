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

use std::collections::BTreeMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex};
use std::task::{Context, Poll};

use russh::keys::ssh_key::LineEnding;
use russh::keys::ssh_key::private::{KeypairData, MlDsa44Ed25519Keypair};
use russh::keys::{Algorithm, HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId, ChannelOpenFailure, MethodKind, Sig};

/// Holds the paused clock still while it lives (a running blocking task
/// stops tokio from advancing it), so a check that crosses real sockets is
/// not overtaken by timers on the tokio clock. Dropping it, as a failing test
/// does, releases the clock and ends the blocking task.
#[cfg(test)]
pub(crate) struct ClockHold {
    _release: std::sync::mpsc::Sender<()>,
}

#[cfg(test)]
impl ClockHold {
    pub(crate) fn new() -> Self {
        let (release, released) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || {
            let _ = released.recv();
        });
        Self { _release: release }
    }
}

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

/// The request timeout of every spec a fixture hands out: past the hour a
/// test runner gives one test, so a correct run on a stalled machine never
/// ends at the product's own timeout. A test about the timeout sets its own.
pub(crate) const FIXTURE_REQUEST_TIMEOUT: std::time::Duration =
    std::time::Duration::from_secs(24 * 60 * 60);

/// Who a double serves, up to a cap, with no deadline on any of it.
///
/// Each arrival takes a [`Place`]. When every place is taken, the oldest one
/// that has not finished its first step is ended to make room; one that has
/// finished it is not, until its work is over, and with none left to end the
/// arrival is refused. Every task that serves an arrival belongs to its place, and
/// closing the admission ends them all.
pub(crate) struct Admission {
    cap: usize,
    places: Mutex<Places>,
    changed: tokio::sync::Notify,
}

#[derive(Default)]
struct Places {
    closed: bool,
    next: u64,
    /// Places whose tasks have not all ended, the ones being ended included.
    held: usize,
    /// How many places have ended so far.
    ended: u64,
    /// The places that count against the cap, oldest first.
    entries: BTreeMap<u64, Entry>,
}

struct Entry {
    settled: bool,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl Entry {
    fn end(self) {
        for task in self.tasks {
            task.abort();
        }
    }
}

impl Admission {
    pub(crate) fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            cap,
            places: Mutex::default(),
            changed: tokio::sync::Notify::new(),
        })
    }

    /// A place for an arrival whose first step is still to come.
    pub(crate) fn admit(self: &Arc<Self>) -> Option<Arc<Place>> {
        self.admit_as(false)
    }

    /// A place for an arrival that has no first step to wait for, so it is
    /// never ended to make room.
    pub(crate) fn admit_settled(self: &Arc<Self>) -> Option<Arc<Place>> {
        self.admit_as(true)
    }

    fn admit_as(self: &Arc<Self>, settled: bool) -> Option<Arc<Place>> {
        let mut places = self.places.lock().expect("places");
        if places.closed {
            return None;
        }
        let mut evicted = None;
        if places.entries.len() >= self.cap {
            let oldest = places
                .entries
                .iter()
                .find_map(|(id, entry)| (!entry.settled).then_some(*id))?;
            evicted = places.entries.remove(&oldest);
        }
        let id = places.next;
        places.next += 1;
        places.held += 1;
        places.entries.insert(
            id,
            Entry {
                settled,
                tasks: Vec::new(),
            },
        );
        drop(places);
        if let Some(evicted) = evicted {
            evicted.end();
        }
        Some(Arc::new(Place {
            admission: Arc::clone(self),
            id,
        }))
    }

    /// End every place and admit no other.
    pub(crate) fn close(&self) {
        let entries = {
            let mut places = self.places.lock().expect("places");
            places.closed = true;
            std::mem::take(&mut places.entries)
        };
        for entry in entries.into_values() {
            entry.end();
        }
    }

    fn ended(&self) -> u64 {
        self.places.lock().expect("places").ended
    }

    /// Wait until `found` has an answer.
    async fn wait_for<T>(&self, found: impl Fn(&Places) -> Option<T>) -> T {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if let Some(found) = found(&self.places.lock().expect("places")) {
                return found;
            }
            changed.await;
        }
    }

    /// Wait until a place has ended since `ended` was read; `false` when
    /// there is none left to end.
    async fn another_ended(&self, ended: u64) -> bool {
        self.wait_for(|places| {
            if places.ended != ended {
                Some(true)
            } else {
                (places.held == 0).then_some(false)
            }
        })
        .await
    }

    /// Wait until exactly `held` places are left.
    #[cfg(test)]
    pub(crate) async fn until_held(&self, held: usize) {
        self.wait_for(|places| (places.held == held).then_some(()))
            .await;
    }
}

/// One arrival's place in an [`Admission`], given back once every task it
/// runs has ended.
pub(crate) struct Place {
    admission: Arc<Admission>,
    id: u64,
}

impl Place {
    /// The arrival finished its first step: it is not ended to make room.
    pub(crate) fn settle(&self) {
        let mut places = self.admission.places.lock().expect("places");
        if let Some(entry) = places.entries.get_mut(&self.id) {
            entry.settled = true;
        }
    }

    /// The arrival's work is over and only its client's side is still open:
    /// it may be ended to make room again.
    fn unsettle(&self) {
        {
            let mut places = self.admission.places.lock().expect("places");
            if let Some(entry) = places.entries.get_mut(&self.id) {
                entry.settled = false;
            }
        }
        self.admission.changed.notify_waiters();
    }

    /// Whether the place still counts: not ended to make room, nor closed.
    #[cfg(test)]
    pub(crate) fn is_live(&self) -> bool {
        let places = self.admission.places.lock().expect("places");
        places.entries.contains_key(&self.id)
    }

    /// Run `work` as this place's own task.
    pub(crate) fn run(
        self: &Arc<Self>,
        work: impl Future<Output = ()> + Send + 'static,
    ) -> tokio::task::AbortHandle {
        let task = tokio::spawn(Placed {
            work: Box::pin(work),
            _place: Arc::clone(self),
        })
        .abort_handle();
        let mut places = self.admission.places.lock().expect("places");
        match places.entries.get_mut(&self.id) {
            Some(entry) => entry.tasks.push(task.clone()),
            // Ended before this task started.
            None => task.abort(),
        }
        task
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        {
            let mut places = self.admission.places.lock().expect("places");
            places.entries.remove(&self.id);
            places.held -= 1;
            places.ended += 1;
        }
        self.admission.changed.notify_waiters();
    }
}

/// A place's task. The fields drop in this order, so what the work held is
/// released before the place says it ended.
struct Placed<W> {
    work: Pin<Box<W>>,
    _place: Arc<Place>,
}

impl<W: Future<Output = ()>> Future for Placed<W> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        self.work.as_mut().poll(context)
    }
}

/// What a listener does about a failed accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AfterAcceptError {
    /// The error was one connection's: accept the next.
    Next,
    /// The listener is short of something one of its own children holds, a
    /// descriptor most likely.
    OnceAChildEnds,
}

fn after_accept_error(kind: std::io::ErrorKind) -> AfterAcceptError {
    use std::io::ErrorKind;
    match kind {
        ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset | ErrorKind::Interrupted => {
            AfterAcceptError::Next
        }
        _ => AfterAcceptError::OnceAChildEnds,
    }
}

/// The next connection `poll_accept` yields, past the errors a listener
/// outlives. `None` when it failed with no child left whose end could help.
async fn accept_next<T>(
    mut poll_accept: impl FnMut(&mut Context<'_>) -> Poll<std::io::Result<T>>,
    children: &Admission,
) -> Option<T> {
    loop {
        let ended = children.ended();
        match std::future::poll_fn(&mut poll_accept).await {
            Ok(accepted) => return Some(accepted),
            Err(error) => match after_accept_error(error.kind()) {
                AfterAcceptError::Next => {}
                AfterAcceptError::OnceAChildEnds => {
                    if !children.another_ended(ended).await {
                        return None;
                    }
                }
            },
        }
    }
}

/// SSH connections the double serves at once. Past it the oldest that has not
/// signed in is ended. The tests here hold four at once, and consumers'
/// suites open a few dozen.
const MAX_CONNECTIONS: usize = 256;

/// Commands the double runs or answers at once, over all its connections; a
/// further `exec` is refused. The tests run two at once.
const MAX_COMMANDS: usize = 32;

/// Session channels one connection may hold before it gives each a command,
/// and `direct-tcpip` opens it may leave unanswered. A client opens one at a
/// time.
const MAX_PENDING_CHANNELS: usize = 64;

/// Remote forwards one connection may hold open. Tests open up to a few.
const MAX_FORWARDS_PER_CONNECTION: usize = 16;

/// Remote forwards the double holds open over all its connections: four
/// connections at their own limit.
const MAX_FORWARDS: usize = 64;

/// Forwarded connections one SSH connection carries at once. Past it the
/// oldest whose channel the client has not confirmed is ended: four times the
/// backlog a client's forward keeps, and the tests open up to a few.
const MAX_FORWARDED_CONNECTIONS: usize = 64;

/// HTTP exchanges [`TunnelledOrigin`] serves at once. Past it the oldest that
/// has not sent its first line is ended. Tests make a few at a time.
const MAX_ORIGIN_EXCHANGES: usize = 256;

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
    /// (`ext-info-s`, strict kex) are always added, so a list names only real
    /// key exchanges, e.g. `[KeyExchange::Curve25519]` for a server without
    /// the post-quantum hybrid.
    pub kex_algorithms: Option<Vec<KeyExchange>>,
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

/// A key exchange the SSH double can be told to offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyExchange {
    /// `mlkem768x25519-sha256`, the post-quantum hybrid.
    MlKem768X25519,
    /// `curve25519-sha256`.
    Curve25519,
}

impl From<KeyExchange> for russh::kex::Name {
    fn from(exchange: KeyExchange) -> Self {
        match exchange {
            KeyExchange::MlKem768X25519 => russh::kex::MLKEM768X25519_SHA256,
            KeyExchange::Curve25519 => russh::kex::CURVE25519,
        }
    }
}

/// An authentication method the double accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AuthMethod {
    Password,
    PublicKey,
}

impl From<AuthMethod> for MethodKind {
    fn from(method: AuthMethod) -> Self {
        match method {
            AuthMethod::Password => Self::Password,
            AuthMethod::PublicKey => Self::PublicKey,
        }
    }
}

/// Why the double could not reach a `direct-tcpip` destination.
#[derive(Debug, thiserror::Error)]
enum FixtureFault {
    #[error("unmapped fixture destination")]
    Unmapped,
    #[error(transparent)]
    Connect(#[from] std::io::Error),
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

/// A running in-process SSH server. Dropping it ends its listener, every
/// connection and every command it runs.
pub struct SshServerDouble {
    addr: SocketAddr,
    /// The key made for this double when it runs commands.
    client_key_pem: Option<String>,
    acceptor: Arc<Acceptor>,
    listener: tokio::task::AbortHandle,
}

impl Drop for SshServerDouble {
    fn drop(&mut self) {
        self.listener.abort();
        self.acceptor.admission.close();
        self.acceptor.commands.close();
    }
}

/// Runs an SSH session on each connection the double accepts, and holds
/// what those sessions record.
struct Acceptor {
    config: Arc<server::Config>,
    options: Arc<SshServerOptions>,
    destinations: Arc<Option<std::collections::HashMap<(String, u16), SocketAddr>>>,
    authorized_fingerprint: Option<String>,
    forwarded: Arc<Mutex<Vec<(String, u16)>>>,
    accepted_auth: Arc<Mutex<Vec<AuthMethod>>>,
    connections: AtomicUsize,
    remote: Arc<RemoteLog>,
    /// The connections, each held until its link and its session ended; the
    /// first step is signing in. One whose session is over makes room again.
    admission: Arc<Admission>,
    /// The commands. They belong to the double, not to a connection: one may
    /// outlive its channel, and its end is recorded after the connection's.
    commands: Arc<Admission>,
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
        let Some(place) = self.admission.admit() else {
            return;
        };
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
            forwarded_connections: ClosedOnDrop(Admission::new(MAX_FORWARDED_CONNECTIONS)),
            withheld: Vec::new(),
            place: Arc::clone(&place),
            commands: Arc::clone(&self.commands),
            children: tokio::task::JoinSet::new(),
        };
        let config = Arc::clone(&self.config);
        // The session runs on one end of an in-memory pipe and this task
        // carries the connection to the other, so aborting it drops the
        // connection the way a network failure would.
        let (session_end, link_end) = tokio::io::duplex(64 * 1024);
        let link = place.run(carry(stream, link_end, Arc::clone(&place)));
        {
            let mut links = self.links.lock().expect("links");
            links.retain(|link| !link.is_finished());
            links.push(link);
        }
        place.run(async move {
            if let Ok((_handle, session)) = server::start_stream(config, session_end, handler).await
            {
                let _ = session.await;
            }
        });
    }
}

/// An [`Admission`] that ends with its owner.
struct ClosedOnDrop(Arc<Admission>);

impl Drop for ClosedOnDrop {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// Carry bytes between an accepted connection and its session's pipe until
/// both sides are done. A client that stops sending first still gets the rest
/// of what the session says. When the session ends first, its client is told
/// so by the end of the stream, and what it still sends is read and discarded
/// until it closes its side: closing over unread bytes would answer them with
/// a reset. Nothing bounds that wait but the cap, for which `place` gives way
/// once the session has ended.
async fn carry<S>(stream: S, session: tokio::io::DuplexStream, place: Arc<Place>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let (mut from_client, mut to_client) = tokio::io::split(stream);
    let (mut from_session, mut to_session) = tokio::io::split(session);
    let inbound = async {
        let _ = tokio::io::copy(&mut from_client, &mut to_session).await;
        let _ = to_session.shutdown().await;
        let _ = tokio::io::copy(&mut from_client, &mut tokio::io::sink()).await;
    };
    let outbound = async {
        let _ = tokio::io::copy(&mut from_session, &mut to_client).await;
        let _ = to_client.shutdown().await;
        place.unsettle();
    };
    tokio::join!(inbound, outbound);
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
            Some(offered) => {
                let mut kex = offered
                    .iter()
                    .map(|exchange| russh::kex::Name::from(*exchange))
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
            auth_rejection_time: std::time::Duration::ZERO,
            auth_rejection_time_initial: Some(std::time::Duration::ZERO),
            // An idle session is bounded by `MAX_CONNECTIONS`, never by time.
            inactivity_timeout: None,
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
            admission: Admission::new(MAX_CONNECTIONS),
            commands: Admission::new(MAX_COMMANDS),
            forward_slots: Arc::new(tokio::sync::Semaphore::new(MAX_FORWARDS)),
            links: Mutex::new(Vec::new()),
        });
        let acceptor_for_task = Arc::clone(&acceptor);
        let listener = tokio::spawn(async move {
            while let Some((stream, _peer)) = accept_next(
                |context| listener.poll_accept(context),
                &acceptor_for_task.admission,
            )
            .await
            {
                acceptor_for_task.serve(stream);
            }
        })
        .abort_handle();

        Self {
            addr,
            client_key_pem,
            acceptor,
            listener,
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

    /// Wait until `check` finds what it needs in the remote records, however
    /// long that takes.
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
    pub fn accepted_auth(&self) -> Vec<AuthMethod> {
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
    accepted_auth: Arc<Mutex<Vec<AuthMethod>>>,
    remote: Arc<RemoteLog>,
    /// Session channels opened on this connection and not yet given a
    /// command.
    sessions: std::collections::HashMap<ChannelId, Channel<Msg>>,
    /// The process running on each session channel, for signal requests.
    pids: Arc<Mutex<std::collections::HashMap<ChannelId, u32>>>,
    /// This connection's remote forwards, by port: aborting one closes its
    /// listener, and the connections it accepted carry on.
    remote_forwards: std::collections::HashMap<u32, tokio::task::AbortHandle>,
    /// The whole double's permits for open remote forwards.
    forward_slots: Arc<tokio::sync::Semaphore>,
    /// This connection's forwarded connections; the first step is the client
    /// confirming the channel.
    forwarded_connections: ClosedOnDrop,
    /// Channel opens left unanswered: dropping a reply would refuse it.
    withheld: Vec<(Channel<Msg>, server::ChannelOpenHandle)>,
    /// This connection's own place, settled once the client signs in.
    place: Arc<Place>,
    /// The whole double's commands.
    commands: Arc<Admission>,
    /// The tasks that end with this connection: its forwards' listeners and
    /// its `direct-tcpip` streams.
    children: tokio::task::JoinSet<()>,
}

/// A remote forward's listener. The fields drop in this order: the forward is
/// recorded as cancelled once its port is closed and its slot is free.
struct OpenForward {
    listener: tokio::net::TcpListener,
    _slot: tokio::sync::OwnedSemaphorePermit,
    cancelled: CancelledForward,
}

/// Records the forward's end when it is dropped.
struct CancelledForward {
    port: u16,
    log: Arc<RemoteLog>,
}

impl Drop for CancelledForward {
    fn drop(&mut self) {
        let port = self.port;
        self.log
            .record(|records| remember(&mut records.cancelled_forwards, port, |_| 0));
    }
}

impl OpenForward {
    /// Carry each connection to the port back to the client.
    async fn serve(self, handle: server::Handle, connections: Arc<Admission>) {
        let port = u32::from(self.cancelled.port);
        while let Some((mut inbound, peer)) =
            accept_next(|context| self.listener.poll_accept(context), &connections).await
        {
            let Some(place) = connections.admit() else {
                continue;
            };
            let handle = handle.clone();
            let confirmed = Arc::clone(&place);
            place.run(async move {
                let opened = handle
                    .channel_open_forwarded_tcpip(
                        "127.0.0.1",
                        port,
                        peer.ip().to_string(),
                        u32::from(peer.port()),
                    )
                    .await;
                if let Ok(channel) = opened {
                    confirmed.settle();
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut inbound).await;
                }
            });
        }
    }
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
    let mut copies = tokio::task::JoinSet::new();
    copies.spawn(async move {
        let _ = tokio::io::copy(&mut stdout, &mut stdout_writer).await;
    });
    copies.spawn(async move {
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
            copies.shutdown().await;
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
    while copies.join_next().await.is_some() {}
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
    /// The client signed in with `method`.
    fn accept_auth(&self, method: AuthMethod) -> Auth {
        remember(
            &mut self.accepted_auth.lock().expect("accepted auth"),
            method,
            |_| 0,
        );
        self.place.settle();
        Auth::Accept
    }

    /// Run `work` until it ends or the connection does.
    fn own(&mut self, work: impl Future<Output = ()> + Send + 'static) -> tokio::task::AbortHandle {
        while self.children.try_join_next().is_some() {}
        self.children.spawn(work)
    }

    /// Reach a `direct-tcpip` destination.
    async fn reach(&self, host: &str, port: u16) -> Result<tokio::net::TcpStream, FixtureFault> {
        let Some(destinations) = self.destinations.as_ref() else {
            return Ok(tokio::net::TcpStream::connect((host, port)).await?);
        };
        let address = destinations
            .get(&(host.to_owned(), port))
            .ok_or(FixtureFault::Unmapped)?;
        Ok(tokio::net::TcpStream::connect(address).await?)
    }
}

impl server::Handler for DoubleHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let accepted = !self.options.runs_commands()
            && user == self.options.username
            && self.options.password.as_deref() == Some(password);
        if accepted {
            Ok(self.accept_auth(AuthMethod::Password))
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
            Ok(self.accept_auth(AuthMethod::PublicKey))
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

        match self.reach(host_to_connect, port).await {
            Ok(mut upstream) => {
                reply.accept().await;
                self.own(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(fault) => {
                tracing::debug!(%fault, "the SSH double could not reach a destination");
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
        if let Some(script) = &self.options.scripted_exec
            && let Some(opened) = opened
        {
            let Some(place) = self.commands.admit_settled() else {
                session.channel_failure(channel)?;
                return Ok(());
            };
            let answer = script
                .iter()
                .find(|(line, _)| *line == command)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_default();
            session.channel_success(channel)?;
            place.run(async move {
                let (_read, write) = opened.split();
                let _ = write.data(std::io::Cursor::new(answer.into_bytes())).await;
                let _ = write.exit_status(0).await;
                let _ = write.eof().await;
                let _ = write.close().await;
            });
            return Ok(());
        }
        #[cfg(unix)]
        if self.options.runs_commands()
            && let Some(opened) = opened
            && let Some(place) = self.commands.admit_settled()
        {
            session.channel_success(channel)?;
            place.run(run_command(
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
            // Waited for here, so a connection has one at a time.
            let _ = tokio::process::Command::new("/bin/kill")
                .arg(format!("-{}", sig_name(&signal)))
                .arg(pid.to_string())
                .status()
                .await;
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
        let Ok(slot) = Arc::clone(&self.forward_slots).try_acquire_owned() else {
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
        self.remote
            .record(|records| remember(&mut records.forward_ports, bound, |_| 0));
        let forward = OpenForward {
            listener,
            _slot: slot,
            cancelled: CancelledForward {
                port: bound,
                log: Arc::clone(&self.remote),
            },
        };
        let connections = Arc::clone(&self.forwarded_connections.0);
        let listening = self.own(forward.serve(session.handle(), connections));
        self.remote_forwards.insert(u32::from(bound), listening);
        Ok(true)
    }

    async fn cancel_tcpip_forward(
        &mut self,
        _address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let listening = self.remote_forwards.remove(&port);
        if let Some(listening) = &listening {
            listening.abort();
        }
        Ok(listening.is_some())
    }
}

/// A [`TunnelSpec`](crate::TunnelSpec) with the double's usual credentials.
/// Its `request_timeout` is a day, so it never fires in a test; one about the
/// timeout sets its own.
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
        request_timeout: FIXTURE_REQUEST_TIMEOUT,
    }
}

/// A tiny HTTP origin that answers every request with the same body and counts
/// what it received. Used as the far end of a tunnel.
///
/// Dropping it ends its listener and every exchange.
pub struct TunnelledOrigin {
    addr: SocketAddr,
    exchanges: Arc<OriginExchanges>,
    listener: tokio::task::AbortHandle,
}

impl Drop for TunnelledOrigin {
    fn drop(&mut self) {
        self.listener.abort();
        self.exchanges.admission.close();
    }
}

/// Answers each connection to the origin, and holds what they asked.
struct OriginExchanges {
    content_type: &'static str,
    body: &'static str,
    requests: Mutex<Vec<String>>,
    /// The first step is the request's first line.
    admission: Arc<Admission>,
}

impl OriginExchanges {
    fn serve<S>(self: &Arc<Self>, mut stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let Some(place) = self.admission.admit() else {
            return;
        };
        let asked = Arc::clone(&place);
        let exchanges = Arc::clone(self);
        place.run(async move {
            let mut buffer = vec![0u8; 8192];
            let read = stream.read(&mut buffer).await.unwrap_or(0);
            if read == 0 {
                return;
            }
            asked.settle();
            let request = String::from_utf8_lossy(&buffer[..read]).to_string();
            remember(
                &mut exchanges.requests.lock().expect("requests"),
                preview(request.lines().next().unwrap_or_default()),
                String::len,
            );
            let (content_type, body) = (exchanges.content_type, exchanges.body);
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: {content_type}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes()).await;
            let _ = stream.flush().await;
        });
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
        let exchanges = Arc::new(OriginExchanges {
            content_type,
            body,
            requests: Mutex::default(),
            admission: Admission::new(MAX_ORIGIN_EXCHANGES),
        });
        let serving = Arc::clone(&exchanges);
        let listener = tokio::spawn(async move {
            while let Some((stream, _peer)) =
                accept_next(|context| listener.poll_accept(context), &serving.admission).await
            {
                serving.serve(stream);
            }
        })
        .abort_handle();
        Self {
            addr,
            exchanges,
            listener,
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
        self.exchanges.requests.lock().expect("requests").clone()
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
    /// the server opens, after confirming the first `confirms` of them. Each
    /// open, and each piece of data on a channel, adds a permit to `asked`.
    struct SilentClient {
        asked: Arc<tokio::sync::Semaphore>,
        confirms: usize,
        confirmed: Vec<Channel<client::Msg>>,
        held: Vec<(Channel<client::Msg>, client::ChannelOpenHandle)>,
    }

    fn unasked() -> Arc<tokio::sync::Semaphore> {
        Arc::new(tokio::sync::Semaphore::new(0))
    }

    /// Wait for `count` more permits on `asked`.
    async fn heard(asked: &tokio::sync::Semaphore, count: usize) {
        asked
            .acquire_many(count as u32)
            .await
            .expect("the client is there")
            .forget();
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
            if self.confirmed.len() < self.confirms {
                reply.accept().await;
                self.confirmed.push(channel);
            } else {
                self.held.push((channel, reply));
            }
            self.asked.add_permits(1);
            Ok(())
        }

        async fn data(
            &mut self,
            _channel: ChannelId,
            _data: &[u8],
            _session: &mut client::Session,
        ) -> Result<(), Self::Error> {
            self.asked.add_permits(1);
            Ok(())
        }
    }

    async fn connect(
        server: &SshServerDouble,
        asked: &Arc<tokio::sync::Semaphore>,
        confirms: usize,
    ) -> client::Handle<SilentClient> {
        let (near, far) = tokio::io::duplex(64 * 1024);
        server.acceptor.serve(far);
        connect_over(near, asked, confirms).await
    }

    async fn connect_over(
        stream: tokio::io::DuplexStream,
        asked: &Arc<tokio::sync::Semaphore>,
        confirms: usize,
    ) -> client::Handle<SilentClient> {
        client::connect_stream(
            Arc::new(client::Config::default()),
            stream,
            SilentClient {
                asked: Arc::clone(asked),
                confirms,
                confirmed: Vec::new(),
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
        let mut handle = connect(server, &unasked(), 0).await;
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

        let mut handle = connect(&server, &unasked(), 0).await;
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
    async fn an_admission_ends_its_oldest_unsettled_place_and_refuses_past_settled_ones() {
        let admission = Admission::new(2);
        let first = admission.admit().expect("a place");
        let second = admission.admit().expect("a place");
        first.settle();
        let third = admission.admit().expect("the second makes room");
        assert!(first.is_live() && !second.is_live() && third.is_live());

        third.settle();
        assert!(admission.admit().is_none(), "no settled place is ended");

        drop(first);
        let fourth = admission.admit().expect("an ended place makes room");
        admission.close();
        assert!(!third.is_live() && !fourth.is_live());
        assert!(admission.admit().is_none(), "a closed admission is over");
    }

    /// A task a place runs after it was ended to make room is ended too.
    #[tokio::test]
    async fn a_place_ends_what_it_runs() {
        let admission = Admission::new(1);
        let evicted = admission.admit().expect("a place");
        evicted.run(std::future::pending());
        let kept = admission.admit().expect("the first makes room");
        kept.run(std::future::pending());
        evicted.run(std::future::pending());
        drop((evicted, kept));
        admission.until_held(1).await;
        admission.close();
        admission.until_held(0).await;
    }

    #[tokio::test]
    async fn a_listener_outlives_what_it_can_recover_from() {
        use std::io::ErrorKind;
        use std::sync::atomic::AtomicUsize;

        let admission = Admission::new(1);
        let place = admission.admit().expect("a place");
        let child = place.run(std::future::pending());
        drop(place);
        let answers = [
            Err(ErrorKind::ConnectionAborted),
            Err(ErrorKind::ConnectionReset),
            Err(ErrorKind::Interrupted),
            Err(ErrorKind::OutOfMemory),
            Ok(7),
            Err(ErrorKind::OutOfMemory),
            Ok(8),
        ];
        let asked = AtomicUsize::new(0);
        let mut accept = |_: &mut Context<'_>| {
            let answer = answers[asked.fetch_add(1, Ordering::SeqCst)];
            Poll::Ready(answer.map_err(std::io::Error::from))
        };
        {
            let next = accept_next(&mut accept, &admission);
            tokio::pin!(next);
            let polled = std::future::poll_fn(|context| Poll::Ready(next.as_mut().poll(context)));
            assert!(polled.await.is_pending(), "it waits for its child");
            assert_eq!(asked.load(Ordering::SeqCst), 4);
            child.abort();
            assert_eq!(next.await, Some(7), "the child's end frees what it held");
        }
        assert_eq!(
            accept_next(&mut accept, &admission).await,
            None,
            "no child is left to wait for"
        );
    }

    #[tokio::test]
    async fn the_oldest_connection_not_signed_in_makes_room() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let oldest = signed_in(&server).await;
        let mut silent = Vec::new();
        for _ in 1..MAX_CONNECTIONS {
            let (near, far) = tokio::io::duplex(1024);
            server.acceptor.serve(far);
            silent.push(near);
        }
        let newest = signed_in(&server).await;
        assert_eq!(server.connections(), MAX_CONNECTIONS + 1);
        // The evicted one says at most its version string, then ends.
        silent[0]
            .read_to_end(&mut Vec::new())
            .await
            .expect("end of stream");
        for client in [&oldest, &newest] {
            client.channel_open_session().await.expect("still served");
        }

        drop(silent);
        server.acceptor.admission.until_held(2).await;
        let _client = signed_in(&server).await;
        assert_eq!(server.acceptor.links.lock().expect("links").len(), 3);
    }

    /// The client's late bytes are read and discarded: were the connection
    /// closed when its session ended, they would be answered with a reset,
    /// and a write past what the sockets hold would fail.
    #[tokio::test]
    async fn bytes_sent_after_the_session_ended_are_not_answered_with_a_reset() {
        const LATE: usize = 16 * 1024 * 1024;

        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let mut client = tokio::net::TcpStream::connect(server.addr())
            .await
            .expect("connect");
        client
            .write_all(b"this is not SSH\r\n")
            .await
            .expect("a line that ends the session");
        client
            .read_to_end(&mut Vec::new())
            .await
            .expect("a clean end");

        client.write_all(&vec![0; LATE]).await.expect("late bytes");
        client.shutdown().await.expect("the client's own end");
        server.acceptor.admission.until_held(0).await;
        assert_eq!(client.read(&mut [0; 1]).await.expect("still clean"), 0);
        assert!(client.take_error().expect("socket error").is_none());
    }

    /// A client that signed in, whose session ended and who never closes its
    /// side, holds its place only until another needs it.
    #[tokio::test]
    async fn a_connection_whose_session_ended_makes_room_at_the_cap() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let (near, client_side) = tokio::io::duplex(64 * 1024);
        let (server_side, far) = tokio::io::duplex(64 * 1024);
        server.acceptor.serve(far);
        let (mut from_client, mut to_client) = tokio::io::split(client_side);
        let (mut from_server, mut to_server) = tokio::io::split(server_side);
        // Carries the client's bytes but never its end.
        let _open = tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_client, &mut to_server).await;
            to_server
        });
        tokio::spawn(async move {
            let _ = tokio::io::copy(&mut from_server, &mut to_client).await;
        });
        let mut client = connect_over(near, &unasked(), 0).await;
        assert!(offer_key(&mut client, CLIENT_ED25519_PEM).await);
        let admission = &server.acceptor.admission;
        let settled = |places: &Places| places.entries.get(&0).map(|entry| entry.settled);
        assert_eq!(
            settled(&admission.places.lock().expect("places")),
            Some(true)
        );
        client
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await
            .expect("disconnect");
        admission
            .wait_for(|places| (settled(places) == Some(false)).then_some(()))
            .await;

        let mut silent = Vec::new();
        for _ in 0..MAX_CONNECTIONS {
            let (near, far) = tokio::io::duplex(1024);
            server.acceptor.serve(far);
            silent.push(near);
        }
        let places = admission.places.lock().expect("places");
        assert_eq!(places.entries.len(), MAX_CONNECTIONS);
        assert_eq!(places.entries.keys().next(), Some(&1), "it alone gave way");
    }

    #[tokio::test]
    async fn dropping_the_double_ends_everything_it_started() {
        let server = SshServerDouble::start(SshServerOptions {
            allow_remote_forwarding: true,
            scripted_exec: Some(Vec::new()),
            ..SshServerOptions::default()
        })
        .await;
        let asked = unasked();
        let mut client = connect(&server, &asked, 0).await;
        assert!(offer_key(&mut client, CLIENT_ED25519_PEM).await);
        let port = client
            .tcpip_forward("127.0.0.1", 0)
            .await
            .expect("a forward");
        let mut inbound = tokio::net::TcpStream::connect(("127.0.0.1", port as u16))
            .await
            .expect("connect to the forwarded port");
        heard(&asked, 1).await;
        let mut channel = client.channel_open_session().await.expect("a channel");

        let acceptor = Arc::clone(&server.acceptor);
        drop(server);
        acceptor.admission.until_held(0).await;
        acceptor.commands.until_held(0).await;
        assert_eq!(inbound.read(&mut [0; 1]).await.expect("end of stream"), 0);
        while channel.wait().await.is_some() {}
        let (mut late, far) = tokio::io::duplex(1024);
        acceptor.serve(far);
        assert_eq!(late.read(&mut [0; 1]).await.expect("end of stream"), 0);
    }

    /// What the server answers to `command` on a new channel.
    async fn exec_answer(
        client: &client::Handle<SilentClient>,
        command: &str,
    ) -> (Channel<client::Msg>, bool) {
        let mut channel = client.channel_open_session().await.expect("a channel");
        channel.exec(true, command).await.expect("exec");
        loop {
            match channel.wait().await.expect("an answer to the exec") {
                russh::ChannelMsg::Success => return (channel, true),
                russh::ChannelMsg::Failure => return (channel, false),
                _ => {}
            }
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn commands_past_the_bound_are_refused_and_an_ended_one_makes_room() {
        let server = SshServerDouble::start(SshServerOptions {
            allow_exec: true,
            ..SshServerOptions::default()
        })
        .await;
        let mut client = connect(&server, &unasked(), 0).await;
        let own = server.client_private_key_pem().expect("a key of its own");
        assert!(offer_key(&mut client, own).await);
        let mut running = Vec::new();
        for _ in 0..MAX_COMMANDS {
            let (channel, accepted) = exec_answer(&client, "read line").await;
            assert!(accepted);
            running.push(channel);
        }
        assert!(!exec_answer(&client, "true").await.1);

        running[0].eof().await.expect("end of input");
        server.acceptor.commands.until_held(MAX_COMMANDS - 1).await;
        assert!(exec_answer(&client, "true").await.1);
    }

    /// A command line longer than a history entry, distinct by `number`.
    fn long_text(number: usize) -> String {
        format!("{number:08}{}", "x".repeat(HISTORY_TEXT_MAX))
    }

    /// Entries of the longest text a history has room for.
    const LONGEST_KEPT: usize = HISTORY_BYTES / HISTORY_TEXT_MAX;

    /// `history` is what is left of `LONGEST_KEPT + 2` long texts.
    fn assert_latest_kept(history: &[String], before: &str) {
        assert_eq!(history.len(), LONGEST_KEPT);
        assert!(history.iter().all(|text| text.len() == HISTORY_TEXT_MAX));
        assert!(history[0].starts_with(&format!("{before}{:08}", 2)));
    }

    #[tokio::test]
    async fn the_exec_history_is_bounded() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let client = signed_in(&server).await;
        for number in 0..LONGEST_KEPT + 2 {
            assert!(!exec_answer(&client, &long_text(number)).await.1);
        }
        assert_latest_kept(&server.remote_records().exec_commands, "");
    }

    #[tokio::test]
    async fn the_forward_histories_are_bounded() {
        let server = SshServerDouble::start(SshServerOptions {
            refuse_forwarding: true,
            allow_remote_forwarding: true,
            ..SshServerOptions::default()
        })
        .await;
        let client = signed_in(&server).await;
        for number in 0..LONGEST_KEPT + 2 {
            client
                .channel_open_direct_tcpip(long_text(number), 80, "127.0.0.1", 1)
                .await
                .expect_err("forwarding is refused");
        }
        let hosts: Vec<_> = server
            .forwarded_targets()
            .into_iter()
            .map(|(host, _)| host)
            .collect();
        assert_latest_kept(&hosts, "");

        let mut ports = Vec::new();
        for _ in 0..HISTORY_ENTRIES + 2 {
            let port = client
                .tcpip_forward("127.0.0.1", 0)
                .await
                .expect("a forward");
            client
                .cancel_tcpip_forward("127.0.0.1", port)
                .await
                .expect("cancelled");
            ports.push(port as u16);
        }
        assert_eq!(server.remote_records().forward_ports, ports[2..]);
    }

    #[tokio::test]
    async fn the_origin_history_is_bounded() {
        let origin = TunnelledOrigin::start("hello").await;
        for number in 0..LONGEST_KEPT + 2 {
            let (mut near, far) = tokio::io::duplex(64 * 1024);
            origin.exchanges.serve(far);
            near.write_all(format!("GET /{}\r\n\r\n", long_text(number)).as_bytes())
                .await
                .expect("request");
            near.read_to_end(&mut Vec::new()).await.expect("response");
        }
        assert_latest_kept(&origin.request_lines(), "GET /");
    }

    #[tokio::test]
    async fn the_oldest_exchange_that_asked_nothing_makes_room() {
        let origin = TunnelledOrigin::start("hello").await;
        let mut silent = Vec::new();
        for _ in 0..MAX_ORIGIN_EXCHANGES {
            let (near, far) = tokio::io::duplex(1024);
            origin.exchanges.serve(far);
            silent.push(near);
        }
        let (mut asking, far) = tokio::io::duplex(1024);
        origin.exchanges.serve(far);
        assert_eq!(silent[0].read(&mut [0; 1]).await.expect("end of stream"), 0);
        // The next oldest was left alone.
        for client in [&mut asking, &mut silent[1]] {
            client
                .write_all(b"GET / HTTP/1.1\r\n\r\n")
                .await
                .expect("request");
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.expect("response");
            assert!(answer.ends_with(b"hello"));
        }
    }

    #[test]
    fn an_accepted_method_has_one_library_name() {
        assert_eq!(MethodKind::from(AuthMethod::Password), MethodKind::Password);
        assert_eq!(
            MethodKind::from(AuthMethod::PublicKey),
            MethodKind::PublicKey
        );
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

    /// At the bound, the oldest forwarded connection whose channel the client
    /// never answered is ended; an older one it confirmed is not.
    #[tokio::test]
    async fn the_oldest_unconfirmed_forwarded_connection_makes_room() {
        let server = SshServerDouble::start(SshServerOptions {
            allow_remote_forwarding: true,
            ..SshServerOptions::default()
        })
        .await;
        let asked = unasked();
        let mut client = connect(&server, &asked, 1).await;
        assert!(offer_key(&mut client, CLIENT_ED25519_PEM).await);
        let port = client
            .tcpip_forward("127.0.0.1", 0)
            .await
            .expect("a forward") as u16;
        let mut inbound = Vec::new();
        for _ in 0..MAX_FORWARDED_CONNECTIONS {
            let connection = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("connect to the forwarded port");
            inbound.push(connection);
            heard(&asked, 1).await;
        }
        // Carried, so the double has seen the confirmation.
        inbound[0].write_all(b"a").await.expect("write");
        heard(&asked, 1).await;

        let _newest = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to the forwarded port");
        heard(&asked, 1).await;
        assert_eq!(
            inbound[1].read(&mut [0; 1]).await.expect("end of stream"),
            0
        );
        inbound[0].write_all(b"b").await.expect("write");
        heard(&asked, 1).await;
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
