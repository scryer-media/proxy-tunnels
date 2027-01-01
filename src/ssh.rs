//! The SSH implementation of [`TunnelProvider`], on russh.
//!
//! One session per proxy configuration revision; every dial is a
//! `direct-tcpip` channel on that session, which is exactly what
//! `ssh -L`/`ssh -D` does. The destination name travels to the server
//! unresolved, so a seedbox's `localhost` means the seedbox.
//!
//! ## Host keys: trust on first use
//!
//! The first successful handshake *and authentication* learns the server's
//! `SHA256:<base64>` fingerprint and reports it to the observer, which persists
//! it as the pin. Every later handshake compares against the pin and refuses
//! hard on a mismatch, naming both fingerprints. An operator who genuinely
//! rebuilt their server clears the pin from the UI.
//!
//! The pin is only taken after auth succeeds: a server that will not accept the
//! configured credentials has not proven itself worth trusting, and the
//! operator is about to edit the row anyway.
//!
//! ## Key types
//!
//! russh is compiled without its `rsa` feature, so **Ed25519 and
//! `ssh-mldsa44-ed25519` (ML-DSA-44 + Ed25519) are the only private key
//! types accepted** and RSA host keys are never negotiated. See
//! [`ED25519_ONLY_PRIVATE_KEY_MESSAGE`].
//!
//! ## Host-key algorithm order and the pin
//!
//! The client offers `ssh-mldsa44-ed25519` first and `ssh-ed25519` second,
//! so a first connection to a server that has both takes the ML-DSA key.
//!
//! The pin is only a fingerprint and does not say which type of key it came
//! from, so a server pinned by its Ed25519 key that later adds an ML-DSA key
//! presents the ML-DSA one first. When the presented key does not match the
//! pin, the connect repeats the key exchange once, offering only the
//! host-key types not yet tried, and succeeds only if the server then
//! presents the pinned key. If no type yields the pinned key, the connect
//! fails with the first mismatch. The type that matched is remembered for
//! the life of the provider, so its reconnects offer it first, need one key
//! exchange, and treat a mismatch under that type as final.

use std::borrow::Cow;
use std::sync::{Arc, Mutex};

use russh::ChannelMsg;
use russh::client;
use russh::keys::{Algorithm, HashAlg, PrivateKey, PublicKeyOrCertificate};
use tokio::sync::watch;

use crate::error::{ChannelRefusal, DialCause, SessionFault, TunnelError};
use crate::provider::{TunnelObserver, TunnelProvider, TunnelSpec, TunnelStream};

mod remote;

pub use remote::{
    ForwardedConnection, RemoteCommand, RemoteExit, RemoteForward, RemoteOutput, RemoteShell,
    RemoteSignal, RemoteStdin, tunnel_error_of,
};

/// One authenticated SSH connection and what its handler shares with the
/// provider.
struct SshSession {
    handle: client::Handle<SshClientHandler>,
    /// Where the handler sends each inbound `forwarded-tcpip` channel.
    forwards: Arc<remote::ForwardTable>,
    /// Reports a change (an error) once the connection's handler is gone,
    /// which is when russh's session task has ended.
    alive: watch::Receiver<()>,
}

impl SshSession {
    /// False once russh's session task has ended: the task closes the
    /// handle's request queue as soon as its loop ends, before it drops the
    /// handler that wakes [`SshSession::alive`].
    fn is_alive(&self) -> bool {
        !self.handle.is_closed()
    }
}

/// How often to prod an idle session, and how many unanswered prods before it
/// is considered dead. Thirty seconds is below every NAT idle timeout worth
/// worrying about, and three misses is a minute and a half of silence.
const KEEPALIVE_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
const KEEPALIVE_MAX: usize = 3;

/// What one handshake established. Returned by the health probe so it can tell
/// the operator whether it just pinned a key or matched the existing pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelHandshake {
    /// `SHA256:<base64>`, OpenSSH's own format, so it can be compared against
    /// `ssh-keygen -lf` output by eye.
    pub fingerprint: String,
    /// True when this handshake is the one that learned the fingerprint.
    pub newly_pinned: bool,
    /// `user@host:port`.
    pub endpoint: String,
}

/// The host key this provider trusts, across its handshakes.
#[derive(Default)]
struct HostKeyState {
    /// The fingerprint of the last server that authenticated us and that the
    /// observer authorized. A handshake that fails before both never lands
    /// here, so a server that refused us cannot become the pin.
    fingerprint: Option<String>,
    /// The handshake had no pin to check against, so this fingerprint is the
    /// one to persist. Stays true for the life of the provider so the health
    /// probe can report it; `reported` is what stops the observer being told
    /// twice (every reconnect on the provider commits the key again).
    newly_pinned: bool,
    reported: bool,
    /// The host-key algorithm `fingerprint` was presented under, offered
    /// first on reconnects.
    algorithm: Option<Algorithm>,
}

/// Asks the observer whether the verified host key may still be used. Every
/// channel passes through [`HostKeyAuthority::check`] first, whichever side
/// opens it.
#[derive(Clone)]
struct HostKeyAuthority {
    observer: Arc<dyn TunnelObserver>,
    proxy_config_id: String,
    state: Arc<Mutex<HostKeyState>>,
}

impl HostKeyAuthority {
    fn check(&self) -> Result<(), TunnelError> {
        let fingerprint = self
            .state
            .lock()
            .expect("host key state")
            .fingerprint
            .clone()
            .ok_or_else(|| TunnelError::Engine(crate::EngineFault::NoVerifiedHostKey))?;
        self.authorize(&fingerprint)
    }

    fn authorize(&self, fingerprint: &str) -> Result<(), TunnelError> {
        self.observer
            .authorize_host_key(&self.proxy_config_id, fingerprint)
    }
}

/// An SSH tunnel to one configured server.
pub struct SshTunnelProvider {
    spec: TunnelSpec,
    authority: HostKeyAuthority,
    transport: Arc<dyn crate::endpoint::EndpointTransport>,
    source: Mutex<Option<std::net::SocketAddr>>,
    host_key: Arc<Mutex<HostKeyState>>,
    /// The key exchange algorithm the latest handshake or rekey settled on.
    negotiated_kex: Arc<Mutex<Option<russh::kex::Name>>>,
    /// The host-key algorithm the latest handshake or rekey settled on.
    negotiated_host_key: Arc<Mutex<Option<Algorithm>>>,
    /// The version string the server sent on the latest handshake.
    server_ident: Arc<Mutex<Option<String>>>,
    /// The shell the server runs commands with, once a command needed it.
    remote_shell: tokio::sync::Mutex<Option<RemoteShell>>,
    session: tokio::sync::Mutex<Option<Arc<SshSession>>>,
    closed: std::sync::atomic::AtomicBool,
}

impl SshTunnelProvider {
    /// Build a provider. No I/O happens here: the session is established on the
    /// first dial, so starting a tunnel front never blocks the caller that
    /// merely wants an egress URL.
    pub fn new(spec: TunnelSpec, observer: Arc<dyn TunnelObserver>) -> Self {
        let host_key = Arc::new(Mutex::new(HostKeyState::default()));
        Self {
            authority: HostKeyAuthority {
                observer,
                proxy_config_id: spec.proxy_config_id.clone(),
                state: Arc::clone(&host_key),
            },
            spec,
            transport: Arc::new(crate::endpoint::SystemEndpointTransport),
            source: Mutex::new(None),
            host_key,
            negotiated_kex: Arc::new(Mutex::new(None)),
            negotiated_host_key: Arc::new(Mutex::new(None)),
            server_ident: Arc::new(Mutex::new(None)),
            remote_shell: tokio::sync::Mutex::new(None),
            session: tokio::sync::Mutex::new(None),
            closed: std::sync::atomic::AtomicBool::new(false),
        }
    }

    pub fn with_transport(
        mut self,
        transport: Arc<dyn crate::endpoint::EndpointTransport>,
    ) -> Self {
        self.transport = transport;
        self
    }

    /// Connect, authenticate, report the host key, disconnect.
    ///
    /// This is the health probe's entry point. It deliberately does not touch
    /// the registry: probing must not leave a session behind, and it must fail
    /// with the real reason rather than "the proxy is unreachable".
    pub async fn handshake(
        spec: TunnelSpec,
        observer: Arc<dyn TunnelObserver>,
    ) -> Result<TunnelHandshake, TunnelError> {
        let endpoint = spec.endpoint_description();
        let provider = SshTunnelProvider::new(spec, observer);
        let session = provider.connect().await?;
        let state = provider.host_key.lock().expect("host key state");
        let handshake = TunnelHandshake {
            fingerprint: state.fingerprint.clone().unwrap_or_default(),
            newly_pinned: state.newly_pinned,
            endpoint,
        };
        drop(state);
        drop(session);
        Ok(handshake)
    }

    async fn connect(&self) -> Result<SshSession, TunnelError> {
        if self.spec.private_key_pem.trim().is_empty() {
            return Err(TunnelError::Configuration(
                crate::ConfigFault::SshKeyMissing,
            ));
        }
        let private_key = decode_private_key(
            &self.spec.private_key_pem,
            self.spec.private_key_passphrase.as_deref(),
        )?;

        // The key this handshake's server presented. It is only a candidate
        // until the server has authenticated us and the observer agreed.
        let presented = Arc::new(Mutex::new(None));

        // One deadline covers the dial, the key exchange and authentication,
        // so a server that stalls at any of them releases the session lock
        // when the request timeout runs out.
        let session = tokio::time::timeout(self.spec.request_timeout, async {
            let mut session = self.establish(&presented).await?;

            // `hash_alg` is only meaningful for RSA keys, which this build
            // does not accept.
            let credential = russh::keys::PrivateKeyWithHashAlg::new(Arc::new(private_key), None);
            let cause = match session
                .handle
                .authenticate_publickey(self.spec.username.clone(), credential)
                .await
            {
                Ok(result) if result.success() => return Ok(session),
                Ok(_) => crate::AuthCause::KeyRejected,
                Err(error) => crate::AuthCause::Session(SessionFault::from(&error)),
            };
            Err(TunnelError::Auth {
                username: self.spec.username.clone(),
                host: self.spec.host.clone(),
                port: self.spec.port,
                cause,
            })
        })
        .await
        .map_err(|_| TunnelError::Connect {
            host: self.spec.host.clone(),
            port: self.spec.port,
            cause: crate::ConnectCause::HandshakeTimedOut,
        })??;

        let (fingerprint, algorithm) = presented
            .lock()
            .expect("presented host key")
            .take()
            .ok_or_else(|| TunnelError::Engine(crate::EngineFault::NoVerifiedHostKey))?;
        self.authority.authorize(&fingerprint)?;

        // Trust on first use, after authentication succeeds. This persists
        // continuity of identity; it does not independently verify first use.
        let pin = {
            let mut state = self.host_key.lock().expect("host key state");
            // Connects on one provider are serialised by its session lock and
            // the handler compared against this state, so a different key here
            // means something else committed one meanwhile: still a mismatch.
            let expected = self
                .spec
                .pinned_host_key
                .clone()
                .or_else(|| state.fingerprint.clone());
            match expected {
                Some(expected) if expected != fingerprint => {
                    return Err(TunnelError::HostKeyMismatch {
                        host: self.spec.host.clone(),
                        port: self.spec.port,
                        expected,
                        actual: fingerprint,
                    });
                }
                Some(_) => {
                    if self.spec.pinned_host_key.is_some() {
                        state.newly_pinned = false;
                    }
                }
                None => state.newly_pinned = true,
            }
            state.fingerprint = Some(fingerprint);
            state.algorithm = Some(algorithm);
            let pin = (state.newly_pinned && !state.reported)
                .then(|| state.fingerprint.clone())
                .flatten();
            state.reported = true;
            pin
        };
        if let Some(fingerprint) = pin {
            tracing::info!(
                proxy_config_id = self.spec.proxy_config_id.as_str(),
                endpoint = self.spec.endpoint_description().as_str(),
                fingerprint = fingerprint.as_str(),
                "pinned an SSH host key on first use"
            );
            self.authority
                .observer
                .host_key_pinned(&self.spec.proxy_config_id, &fingerprint);
        }

        Ok(session)
    }

    /// Dial and complete the key exchange, offering the host-key types in
    /// [`host_key_order`]. When the pin's type is not known, a presented key
    /// that does not match it repeats the exchange with the types not yet
    /// tried; see the module documentation.
    async fn establish(
        &self,
        presented: &Arc<Mutex<Option<(String, Algorithm)>>>,
    ) -> Result<SshSession, TunnelError> {
        let learned = self
            .host_key
            .lock()
            .expect("host key state")
            .algorithm
            .clone();
        let mut offered = host_key_order(learned.as_ref());
        let mut first_mismatch = None;
        loop {
            let presented_algorithm = Arc::new(Mutex::new(None));
            let attempt = self
                .establish_offering(offered.clone(), presented, &presented_algorithm)
                .await;
            let error = match attempt {
                Ok(session) => return Ok(session),
                Err(error @ TunnelError::HostKeyMismatch { .. }) => error,
                // Only a mismatch is worth another key exchange; anything
                // after one leaves the mismatch as the reason.
                Err(error) => return Err(first_mismatch.unwrap_or(error)),
            };
            let mismatched = presented_algorithm
                .lock()
                .expect("presented algorithm")
                .take();
            offered.retain(|algorithm| Some(algorithm) != mismatched.as_ref());
            let first = first_mismatch.get_or_insert(error);
            // A pin this provider learned comes with its type, which was
            // offered first, so its mismatch is final.
            if learned.is_some() || offered.is_empty() || mismatched.is_none() {
                return Err(first.clone());
            }
            tracing::debug!(
                host = self.spec.host.as_str(),
                port = self.spec.port,
                presented = mismatched.as_ref().map(Algorithm::as_str),
                "SSH host key does not match the pin; retrying with the other host-key types"
            );
        }
    }

    async fn establish_offering(
        &self,
        offered: Vec<Algorithm>,
        presented: &Arc<Mutex<Option<(String, Algorithm)>>>,
        presented_algorithm: &Arc<Mutex<Option<Algorithm>>>,
    ) -> Result<SshSession, TunnelError> {
        let forwards = Arc::new(remote::ForwardTable::default());
        let (alive_tx, alive) = watch::channel(());
        let config = Arc::new(client::Config {
            preferred: client_preferred_with(offered),
            keepalive_interval: Some(KEEPALIVE_INTERVAL),
            keepalive_max: KEEPALIVE_MAX,
            nodelay: true,
            ..client::Config::default()
        });
        let handler = SshClientHandler {
            host: self.spec.host.clone(),
            port: self.spec.port,
            pinned: self.spec.pinned_host_key.clone(),
            state: Arc::clone(&self.host_key),
            presented: Arc::clone(presented),
            presented_algorithm: Arc::clone(presented_algorithm),
            negotiated_kex: Arc::clone(&self.negotiated_kex),
            negotiated_host_key: Arc::clone(&self.negotiated_host_key),
            server_ident: Arc::clone(&self.server_ident),
            forwards: Arc::clone(&forwards),
            authority: self.authority.clone(),
            _alive: alive_tx,
        };
        let connected = async {
            let endpoint = self
                .transport
                .connect(&self.spec.host, self.spec.port)
                .await?;
            let handle = client::connect_stream(config, endpoint.stream, handler).await?;
            *self.source.lock().expect("SSH source") = endpoint.source;
            Ok::<_, TunnelError>(handle)
        }
        .await;
        match connected {
            Ok(handle) => Ok(SshSession {
                handle,
                forwards,
                alive,
            }),
            // A host-key mismatch is raised by our own handler and must
            // keep its identity all the way to the operator.
            Err(error @ TunnelError::HostKeyMismatch { .. }) => Err(error),
            Err(error) => Err(TunnelError::Connect {
                host: self.spec.host.clone(),
                port: self.spec.port,
                cause: match error {
                    TunnelError::Engine(crate::EngineFault::Ssh(fault)) => {
                        crate::ConnectCause::Session(fault)
                    }
                    beneath => crate::ConnectCause::Beneath(Box::new(beneath)),
                },
            }),
        }
    }

    fn authorize_host_key(&self) -> Result<(), TunnelError> {
        self.authority.check()
    }

    /// The live session, establishing one if there is none.
    ///
    /// Reconnection is lazy on purpose: a dead session is replaced by the next
    /// dial that needs it, and nothing retries in a loop, so an unreachable
    /// seedbox costs one connect attempt per request rather than a spin.
    async fn session(&self) -> Result<Arc<SshSession>, TunnelError> {
        let mut guard = self.session.lock().await;
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(TunnelError::Engine(crate::EngineFault::ProviderStopped));
        }
        // A session whose connection already ended is replaced here rather
        // than handed to a request that would only find that out.
        if let Some(existing) = guard.as_ref() {
            if existing.is_alive() {
                return Ok(Arc::clone(existing));
            }
            *guard = None;
        }
        let handle = Arc::new(self.connect().await?);
        *guard = Some(Arc::clone(&handle));
        Ok(handle)
    }

    /// Drop `stale` if it is still the current session, and connect a new one.
    async fn replace_session(
        &self,
        stale: &Arc<SshSession>,
    ) -> Result<Arc<SshSession>, TunnelError> {
        let mut guard = self.session.lock().await;
        if self.closed.load(std::sync::atomic::Ordering::Acquire) {
            return Err(TunnelError::Engine(crate::EngineFault::ProviderStopped));
        }
        if let Some(current) = guard.as_ref()
            && !Arc::ptr_eq(current, stale)
        {
            // Another dial already reconnected; use theirs.
            return Ok(Arc::clone(current));
        }
        *guard = None;
        let handle = Arc::new(self.connect().await?);
        *guard = Some(Arc::clone(&handle));
        Ok(handle)
    }

    async fn open_channel(
        &self,
        session: &SshSession,
        host: &str,
        port: u16,
    ) -> Result<Box<dyn TunnelStream>, ChannelFailure> {
        self.authorize_host_key()
            .map_err(ChannelFailure::Destination)?;
        let opened = tokio::time::timeout(
            self.spec.request_timeout,
            // The originator fields are advisory; the server logs them. There
            // is no meaningful local address for a stream that starts inside
            // our own process.
            session
                .handle
                .channel_open_direct_tcpip(host.to_string(), port as u32, "127.0.0.1", 0),
        )
        .await;
        match opened {
            Ok(Ok(channel)) => Ok(Box::new(channel.into_stream())),
            // The server answered and refused: the destination is the problem,
            // not the session, so this must not trigger a reconnect.
            Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
                Err(ChannelFailure::Destination(TunnelError::Dial {
                    host: host.to_string(),
                    port,
                    cause: DialCause::ChannelRefused(channel_refusal(&reason)),
                }))
            }
            Ok(Err(error)) => Err(ChannelFailure::Session(TunnelError::Dial {
                host: host.to_string(),
                port,
                cause: DialCause::Session(session_fault(&error)),
            })),
            // An sshd answers only once its own connect to the destination
            // finishes, so a wait that runs out on a live session is the
            // destination's silence, not the session's.
            Err(_) if session.is_alive() => Err(ChannelFailure::Destination(TunnelError::Dial {
                host: host.to_string(),
                port,
                cause: DialCause::DestinationSilent,
            })),
            Err(_) => Err(ChannelFailure::Session(TunnelError::Dial {
                host: host.to_string(),
                port,
                cause: DialCause::ChannelSilent,
            })),
        }
    }

    /// Run `attempt` on the live session. A failure that means the session
    /// is gone replaces it and tries once more; a failure the server gave
    /// on purpose is final. This is the one reconnect policy every channel
    /// kind follows.
    async fn on_session<T, F, Fut>(&self, attempt: F) -> Result<T, TunnelError>
    where
        F: Fn(Arc<SshSession>) -> Fut,
        Fut: std::future::Future<Output = Result<T, ChannelFailure>>,
    {
        let session = self.session().await?;
        match attempt(Arc::clone(&session)).await {
            Ok(value) => Ok(value),
            Err(ChannelFailure::Destination(error)) => Err(error),
            Err(ChannelFailure::Session(first)) => {
                tracing::debug!(
                    proxy_config_id = self.spec.proxy_config_id.as_str(),
                    error = %first,
                    "SSH session looked dead; reconnecting once"
                );
                let session = self.replace_session(&session).await?;
                match attempt(session).await {
                    Ok(value) => Ok(value),
                    Err(ChannelFailure::Destination(error) | ChannelFailure::Session(error)) => {
                        Err(error)
                    }
                }
            }
        }
    }

    fn remote_endpoint(&self) -> remote::Endpoint {
        remote::Endpoint {
            host: self.spec.host.clone(),
            port: self.spec.port,
        }
    }

    /// Run a program on the SSH server, on this provider's session.
    ///
    /// `argv` is the program and its arguments. SSH carries only a command
    /// line, which the server hands to the account's shell, so the vector
    /// is quoted for that shell (see [`SshTunnelProvider::remote_shell`]).
    /// No argument is ever interpreted by the shell.
    ///
    /// For a POSIX shell each argument is single-quoted (`'` becomes
    /// `'\''`) and the line starts with `exec`, so the program replaces the
    /// shell and receives signals itself; `fish` and `csh` quote
    /// differently. For `cmd.exe` on a Windows server each argument is
    /// quoted for the program and escaped for `cmd.exe`; a line break in an
    /// argument is refused there, and the server takes no signal requests.
    /// PowerShell as a Windows server's default shell is refused with
    /// [`TunnelError::Configuration`].
    ///
    /// Output arrives through short queues. A reader that falls behind
    /// holds back its own command only: what the server sends for it waits,
    /// within the channel window, and the other channels on this provider
    /// carry on. Read standard output and standard error from separate
    /// tasks, since one left unread holds back the other.
    ///
    /// Fails with [`TunnelError::ExecRefused`] when the server declines the
    /// channel or the command, [`TunnelError::ChannelClosed`] when it closes
    /// the channel instead of answering, and [`TunnelError::ConnectionLost`]
    /// when the connection is gone even after one reconnect.
    pub async fn exec<S: AsRef<str>>(&self, argv: &[S]) -> Result<RemoteCommand, TunnelError> {
        let command = match self.remote_shell().await? {
            RemoteShell::Posix => remote::posix_command_line(argv)?,
            RemoteShell::WindowsCmd => remote::windows_cmd_command_line(argv)?,
            RemoteShell::PowerShell => {
                return Err(TunnelError::Configuration(crate::ConfigFault::PowerShell {
                    host: self.spec.host.clone(),
                    port: self.spec.port,
                }));
            }
        };
        self.on_session(|session| {
            let command = command.as_str();
            async move { self.open_command(&session, command).await }
        })
        .await
    }

    /// The shell this server runs a command line with.
    ///
    /// A server whose version string does not name Windows is taken to run
    /// a POSIX shell and is asked nothing. A Windows server is asked once,
    /// with a command that `cmd.exe`, PowerShell and a POSIX shell each
    /// answer differently; the answer is kept for this provider's life.
    pub async fn remote_shell(&self) -> Result<RemoteShell, TunnelError> {
        let mut known = self.remote_shell.lock().await;
        if let Some(shell) = *known {
            return Ok(shell);
        }
        self.session().await?;
        let windows = self
            .server_ident
            .lock()
            .expect("server ident")
            .as_deref()
            .is_some_and(remote::ident_is_windows);
        let shell = if windows {
            self.probe_shell().await?
        } else {
            RemoteShell::Posix
        };
        *known = Some(shell);
        Ok(shell)
    }

    async fn probe_shell(&self) -> Result<RemoteShell, TunnelError> {
        use tokio::io::AsyncReadExt;

        let mut command = self
            .on_session(
                |session| async move { self.open_command(&session, remote::SHELL_PROBE).await },
            )
            .await?;
        drop(command.stdin.take());
        drop(command.stderr.take());
        let stdout = command.stdout.take().expect("a new command has its stdout");
        let mut answer = Vec::new();
        let read = tokio::time::timeout(
            self.spec.request_timeout,
            stdout
                .take(remote::SHELL_PROBE_ANSWER_MAX)
                .read_to_end(&mut answer),
        )
        .await;
        match read {
            Ok(Ok(_)) => Ok(remote::shell_from_probe(&String::from_utf8_lossy(&answer))),
            Ok(Err(error)) => Err(tunnel_error_of(&error).cloned().unwrap_or_else(|| {
                self.remote_endpoint()
                    .connection_lost(crate::LostCause::Io(error.kind()))
            })),
            Err(_) => Err(self
                .remote_endpoint()
                .connection_lost(crate::LostCause::ShellProbeSilent)),
        }
    }

    async fn open_command(
        &self,
        session: &SshSession,
        command: &str,
    ) -> Result<RemoteCommand, ChannelFailure> {
        self.authorize_host_key()
            .map_err(ChannelFailure::Destination)?;
        let endpoint = self.remote_endpoint();
        let opened = tokio::time::timeout(
            self.spec.request_timeout,
            session.handle.channel_open_session(),
        )
        .await;
        let channel = match opened {
            Ok(Ok(channel)) => channel,
            Ok(Err(russh::Error::ChannelOpenFailure(reason))) => {
                return Err(ChannelFailure::Destination(TunnelError::ExecRefused {
                    host: endpoint.host,
                    port: endpoint.port,
                    refusal: crate::ExecRefusal::Channel(channel_refusal(&reason)),
                }));
            }
            Ok(Err(error)) => {
                return Err(ChannelFailure::Session(endpoint.connection_lost(
                    crate::LostCause::Session(SessionFault::from(&error)),
                )));
            }
            // A live session that stays silent is not cured by a new one.
            Err(_) if session.is_alive() => {
                return Err(ChannelFailure::Destination(
                    endpoint.connection_lost(crate::LostCause::ChannelSilent),
                ));
            }
            Err(_) => {
                return Err(ChannelFailure::Session(
                    endpoint.connection_lost(crate::LostCause::ChannelSilent),
                ));
            }
        };
        let (mut read, write) = channel.split();
        let requested = tokio::time::timeout(self.spec.request_timeout, async {
            write
                .exec(true, command.as_bytes())
                .await
                .map_err(|error| {
                    ChannelFailure::Session(
                        endpoint
                            .connection_lost(crate::LostCause::Session(SessionFault::from(&error))),
                    )
                })?;
            // Anything the server sends before its answer belongs to the
            // command and is handed on in order.
            let mut early = remote::EarlyMessages::default();
            loop {
                match read.wait().await {
                    Some(ChannelMsg::Success) => return Ok(early),
                    Some(ChannelMsg::Failure) => {
                        return Err(ChannelFailure::Destination(TunnelError::ExecRefused {
                            host: endpoint.host.clone(),
                            port: endpoint.port,
                            refusal: crate::ExecRefusal::Request,
                        }));
                    }
                    Some(ChannelMsg::Close) => {
                        return Err(ChannelFailure::Destination(TunnelError::ChannelClosed {
                            host: endpoint.host.clone(),
                            port: endpoint.port,
                        }));
                    }
                    // The request was sent, so the command may have started:
                    // final, never retried on a new session, or it could run
                    // twice.
                    None => {
                        return Err(ChannelFailure::Destination(
                            endpoint.connection_lost(crate::LostCause::ExecUnanswered),
                        ));
                    }
                    // Final as well: the command may be running.
                    Some(message) => early.push(message).map_err(|remote::EarlyOverflow| {
                        ChannelFailure::Destination(
                            endpoint.connection_lost(crate::LostCause::ExecFlooded),
                        )
                    })?,
                }
            }
        })
        .await
        .unwrap_or_else(|_| {
            // Final for the same reason: the command may be running.
            Err(ChannelFailure::Destination(
                endpoint.connection_lost(crate::LostCause::ExecSilent),
            ))
        });
        match requested {
            Ok(early) => Ok(RemoteCommand::start(read, write, early, endpoint)),
            Err(failure) => {
                // Nobody reads this channel any more. Dropping the read half
                // first frees a session task waiting for room in it, which
                // would otherwise never get to the close.
                drop(read);
                let _ = write.close().await;
                Err(failure)
            }
        }
    }

    /// Ask the SSH server to listen on a port of its choosing on its own
    /// `127.0.0.1`, and forward each connection there back over this
    /// provider's session (`ssh -R 0:...`).
    ///
    /// Fails with [`TunnelError::ForwardRefused`] when the server declines,
    /// and [`TunnelError::ConnectionLost`] when the connection is gone even
    /// after one reconnect. A connection that reaches the port before this
    /// returns is refused, since nobody can know the port yet.
    pub async fn forward_remote(&self) -> Result<RemoteForward, TunnelError> {
        self.on_session(|session| async move { self.open_forward(session).await })
            .await
    }

    async fn open_forward(
        &self,
        session: Arc<SshSession>,
    ) -> Result<RemoteForward, ChannelFailure> {
        self.authorize_host_key()
            .map_err(ChannelFailure::Destination)?;
        let endpoint = self.remote_endpoint();
        let refused = |refusal| {
            ChannelFailure::Destination(TunnelError::ForwardRefused {
                host: endpoint.host.clone(),
                port: endpoint.port,
                refusal,
            })
        };
        let requested = tokio::time::timeout(
            self.spec.request_timeout,
            session
                .handle
                .tcpip_forward(remote::FORWARD_LISTEN_ADDRESS, 0),
        )
        .await;
        let port = match requested {
            Ok(Ok(port)) => port,
            Ok(Err(russh::Error::RequestDenied)) => {
                return Err(refused(crate::ForwardRefusal::Denied));
            }
            Ok(Err(error)) => {
                return Err(ChannelFailure::Session(endpoint.connection_lost(
                    crate::LostCause::Session(SessionFault::from(&error)),
                )));
            }
            // A live session that stays silent is not cured by a new one.
            Err(_) if session.is_alive() => {
                return Err(ChannelFailure::Destination(
                    endpoint.connection_lost(crate::LostCause::ForwardSilent),
                ));
            }
            Err(_) => {
                return Err(ChannelFailure::Session(
                    endpoint.connection_lost(crate::LostCause::ForwardSilent),
                ));
            }
        };
        let Some(listening) = u16::try_from(port).ok().filter(|port| *port != 0) else {
            return Err(refused(crate::ForwardRefusal::NoPort));
        };
        let (sender, incoming) = remote::forward_backlog();
        session
            .forwards
            .lock()
            .expect("forward table")
            .insert((remote::FORWARD_LISTEN_ADDRESS.to_string(), port), sender);
        Ok(RemoteForward::new(listening, incoming, session, endpoint))
    }
}

/// Whether a failed channel open means "that destination is bad" or "this
/// session is gone".
enum ChannelFailure {
    Destination(TunnelError),
    Session(TunnelError),
}

#[async_trait::async_trait]
impl TunnelProvider for SshTunnelProvider {
    async fn prepare(&self) -> Result<(), TunnelError> {
        self.session().await.map(|_| ())
    }

    fn source_address(&self) -> Option<std::net::SocketAddr> {
        *self.source.lock().expect("SSH source")
    }

    async fn shutdown(&self) {
        self.closed
            .store(true, std::sync::atomic::Ordering::Release);
        self.retire().await;
    }
    async fn retire(&self) {
        if let Some(session) = self.session.lock().await.take() {
            let _ = session
                .handle
                .disconnect(russh::Disconnect::ByApplication, "profile revoked", "en")
                .await;
            if let Ok(session) = Arc::try_unwrap(session) {
                let _ = session.handle.await;
            }
        }
    }

    async fn dial(&self, host: &str, port: u16) -> Result<Box<dyn TunnelStream>, TunnelError> {
        self.on_session(|session| async move { self.open_channel(&session, host, port).await })
            .await
    }

    fn describe(&self) -> String {
        format!("SSH tunnel to {}", self.spec.endpoint_description())
    }
}

/// The russh client handler: host-key policy, and routing the server's
/// `forwarded-tcpip` channels to the remote forward that asked for them.
struct SshClientHandler {
    host: String,
    port: u16,
    pinned: Option<String>,
    /// Read only: the handler compares against what earlier handshakes
    /// committed, and never commits itself.
    state: Arc<Mutex<HostKeyState>>,
    /// Where this handshake leaves the key it accepted, and the host-key
    /// algorithm it came under, for `connect` to commit once authentication
    /// succeeded.
    presented: Arc<Mutex<Option<(String, Algorithm)>>>,
    /// The algorithm of the key the server presented, accepted or not, so a
    /// mismatch can be retried with the other host-key types.
    presented_algorithm: Arc<Mutex<Option<Algorithm>>>,
    /// Where each completed key exchange records the algorithm it used.
    negotiated_kex: Arc<Mutex<Option<russh::kex::Name>>>,
    /// Where each completed key exchange records the host-key algorithm.
    negotiated_host_key: Arc<Mutex<Option<Algorithm>>>,
    /// Where each completed key exchange records the server's version string.
    server_ident: Arc<Mutex<Option<String>>>,
    /// This connection's remote forwards, by listening address and port.
    forwards: Arc<remote::ForwardTable>,
    /// Asked again before each inbound channel is accepted.
    authority: HostKeyAuthority,
    /// Never sent on: russh drops the handler when the connection's session
    /// task ends, and the drop is what wakes [`SshSession::alive`].
    _alive: watch::Sender<()>,
}

impl client::Handler for SshClientHandler {
    type Error = TunnelError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let actual = host_key_fingerprint(server_public_key);
        let algorithm = server_public_key.public_key().algorithm();
        *self
            .presented_algorithm
            .lock()
            .expect("presented algorithm") = Some(algorithm.clone());
        // The configured pin wins. Failing that, the fingerprint this provider
        // already learned on an earlier authenticated handshake *is* the pin:
        // a reconnect on the same provider must not accept a different key
        // merely because the repository has not persisted the first one yet.
        // That closes the window between first use and the flush that writes
        // the pin.
        let expected = self.pinned.clone().or_else(|| {
            self.state
                .lock()
                .expect("host key state")
                .fingerprint
                .clone()
        });
        if let Some(expected) = expected
            && expected != actual
        {
            return Err(TunnelError::HostKeyMismatch {
                host: self.host.clone(),
                port: self.port,
                expected,
                actual,
            });
        }
        *self.presented.lock().expect("presented host key") = Some((actual, algorithm));
        Ok(true)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &russh::Names,
        session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        *self.server_ident.lock().expect("server ident") =
            Some(String::from_utf8_lossy(session.remote_sshid()).into_owned());
        tracing::debug!(
            host = self.host.as_str(),
            port = self.port,
            kex = names.kex.as_ref(),
            host_key = names.key.as_str(),
            cipher = names.cipher.as_ref(),
            "SSH key exchange completed"
        );
        *self.negotiated_kex.lock().expect("negotiated kex") = Some(names.kex);
        *self
            .negotiated_host_key
            .lock()
            .expect("negotiated host key") = Some(names.key.clone());
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if let Err(error) = self.authority.check() {
            tracing::warn!(
                host = self.host.as_str(),
                port = self.port,
                %error,
                "refused a forwarded connection: the host key is no longer authorized"
            );
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        remote::route_forwarded(
            &self.forwards,
            channel,
            connected_address,
            connected_port,
            originator_address,
            originator_port,
            reply,
        )
        .await;
        Ok(())
    }
}

/// The algorithms the client offers.
///
/// Key exchange is russh's default list, which with the `ml-kem` feature is
/// `mlkem768x25519-sha256` first and `curve25519-sha256` after it, followed by
/// the `ext-info-c` and strict-kex markers. A server with the post-quantum
/// hybrid therefore uses it, and one without it falls back to curve25519.
///
/// Host keys are narrowed to `ssh-mldsa44-ed25519` first and `ssh-ed25519`
/// second: russh's default list advertises RSA host-key algorithms, which
/// this build cannot verify (no `rsa` feature), and ECDSA is compiled out the
/// same way. Advertising only what we can check turns "signature verification
/// failed" into an honest "no matching host key algorithm".
#[cfg(test)]
fn client_preferred() -> russh::Preferred {
    client_preferred_with(host_key_order(None))
}

fn client_preferred_with(host_keys: Vec<Algorithm>) -> russh::Preferred {
    russh::Preferred {
        key: Cow::Owned(host_keys),
        ..russh::Preferred::DEFAULT
    }
}

/// The host-key types to offer, most preferred first: the type a key was
/// already accepted under on this provider, then ML-DSA-44 + Ed25519, then
/// Ed25519.
fn host_key_order(learned: Option<&Algorithm>) -> Vec<Algorithm> {
    let mut order = vec![Algorithm::MlDsa44Ed25519, Algorithm::Ed25519];
    if let Some(learned) = learned
        && let Some(position) = order.iter().position(|algorithm| algorithm == learned)
    {
        let learned = order.remove(position);
        order.insert(0, learned);
    }
    order
}

/// Whether a private key of this type is accepted, as a client key.
fn is_supported_private_key(algorithm: &Algorithm) -> bool {
    matches!(algorithm, Algorithm::Ed25519 | Algorithm::MlDsa44Ed25519)
}

/// Validate an operator-pasted private key without connecting anywhere.
///
/// Same parser the connect path and the health probe use, so a key refused at
/// save time is refused for exactly the reason it would have failed later:
/// neither Ed25519 nor `ssh-mldsa44-ed25519`, unreadable, or
/// passphrase-protected without its passphrase.
pub fn validate_private_key(pem: &str, passphrase: Option<&str>) -> Result<(), TunnelError> {
    decode_private_key(pem, passphrase).map(|_| ())
}

/// `SHA256:<unpadded base64>` — byte-identical to `ssh-keygen -lf`, so an
/// operator can compare the pin against their server without conversion.
pub(crate) fn host_key_fingerprint(key: &PublicKeyOrCertificate) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

/// Parse an operator-pasted private key, accepting Ed25519 and
/// `ssh-mldsa44-ed25519` and nothing else.
///
/// The rejection is explicit rather than a decode error so the operator is told
/// what to do about it, in the same words on the connect path and in the health
/// probe.
pub(crate) fn decode_private_key(
    pem: &str,
    passphrase: Option<&str>,
) -> Result<PrivateKey, TunnelError> {
    let key = russh::keys::decode_secret_key(pem.trim(), passphrase).map_err(|error| {
        TunnelError::Configuration(match error {
            russh::keys::Error::KeyIsEncrypted => crate::ConfigFault::SshKeyPassphrase,
            russh::keys::Error::UnsupportedKeyType { .. } => {
                crate::ConfigFault::SshKeyUnsupported { algorithm: None }
            }
            other => crate::ConfigFault::SshKeyUnreadable {
                fault: key_fault(&other),
            },
        })
    })?;
    if !is_supported_private_key(&key.algorithm()) {
        return Err(TunnelError::Configuration(
            crate::ConfigFault::SshKeyUnsupported {
                algorithm: Some(key_algorithm(&key.algorithm())),
            },
        ));
    }
    Ok(key)
}

/// The key library's name for a key type, as this crate's.
fn key_algorithm(algorithm: &Algorithm) -> crate::SshKeyAlgorithm {
    use crate::SshKeyAlgorithm;
    use russh::keys::EcdsaCurve;
    match algorithm {
        Algorithm::Dsa => SshKeyAlgorithm::Dsa,
        Algorithm::Ecdsa { curve } => match curve {
            EcdsaCurve::NistP256 => SshKeyAlgorithm::EcdsaNistP256,
            EcdsaCurve::NistP384 => SshKeyAlgorithm::EcdsaNistP384,
            EcdsaCurve::NistP521 => SshKeyAlgorithm::EcdsaNistP521,
        },
        Algorithm::Ed25519 => SshKeyAlgorithm::Ed25519,
        Algorithm::Rsa { .. } => SshKeyAlgorithm::Rsa,
        Algorithm::SkEcdsaSha2NistP256 => SshKeyAlgorithm::SkEcdsaNistP256,
        Algorithm::SkEd25519 => SshKeyAlgorithm::SkEd25519,
        Algorithm::MlDsa44Ed25519 => SshKeyAlgorithm::MlDsa44Ed25519,
        Algorithm::Other(_) => SshKeyAlgorithm::Other,
        // The library's enum is open to new ones.
        _ => SshKeyAlgorithm::Other,
    }
}

/// Why the key library could not read a key, as this crate's fault.
///
/// What is left to [`crate::SshKeyFault::Other`] is what reading a key never
/// comes to (agents, known hosts, signatures) and what only exists with
/// library features this crate does not turn on.
fn key_fault(error: &russh::keys::Error) -> crate::SshKeyFault {
    use crate::SshKeyFault;
    use russh::keys::{Error, ssh_key};
    match error {
        Error::CouldNotReadKey => SshKeyFault::Format,
        Error::KeyIsEncrypted => SshKeyFault::Encrypted,
        Error::KeyIsCorrupt => SshKeyFault::Corrupt,
        Error::UnknownAlgorithm(_) | Error::UnsupportedKeyType { .. } => {
            SshKeyFault::AlgorithmUnknown
        }
        Error::IndexOutOfBounds => SshKeyFault::OutOfBounds,
        Error::InvalidParameters => SshKeyFault::Parameters,
        Error::IO(error) => SshKeyFault::Io { kind: error.kind() },
        Error::Decode(_) => SshKeyFault::Base64,
        Error::Utf8(_) => SshKeyFault::Utf8,
        Error::SshEncoding(_) => SshKeyFault::Encoding,
        Error::SshKey(error) => match error {
            ssh_key::Error::AlgorithmUnknown => SshKeyFault::AlgorithmUnknown,
            ssh_key::Error::AlgorithmUnsupported { algorithm } => {
                SshKeyFault::AlgorithmUnsupported {
                    algorithm: key_algorithm(algorithm),
                }
            }
            ssh_key::Error::Crypto => SshKeyFault::Crypto,
            ssh_key::Error::Encoding(_) => SshKeyFault::Encoding,
            ssh_key::Error::Encrypted => SshKeyFault::Encrypted,
            ssh_key::Error::FormatEncoding => SshKeyFault::FormatEncoding,
            ssh_key::Error::Io(kind) => SshKeyFault::Io { kind: *kind },
            ssh_key::Error::PublicKey => SshKeyFault::PublicKey,
            ssh_key::Error::Ppk(_) => SshKeyFault::Ppk,
            ssh_key::Error::TrailingData { remaining } => SshKeyFault::TrailingData {
                remaining: *remaining,
            },
            ssh_key::Error::Version { number } => SshKeyFault::Version { number: *number },
            _ => SshKeyFault::Other,
        },
        _ => SshKeyFault::Other,
    }
}

// The server's reason for refusing a channel, by its RFC 4254 code.
fn channel_refusal(reason: &russh::ChannelOpenFailure) -> ChannelRefusal {
    match reason {
        russh::ChannelOpenFailure::AdministrativelyProhibited => {
            ChannelRefusal::AdministrativelyProhibited
        }
        russh::ChannelOpenFailure::ConnectFailed => ChannelRefusal::ConnectFailed,
        russh::ChannelOpenFailure::UnknownChannelType => ChannelRefusal::UnknownChannelType,
        russh::ChannelOpenFailure::ResourceShortage => ChannelRefusal::ResourceShortage,
        russh::ChannelOpenFailure::Other { code, .. } => ChannelRefusal::from_code(*code),
    }
}

// What a session's own failure under a channel open came to. The one place
// the SSH engine's error becomes this crate's.
fn session_fault(error: &russh::Error) -> SessionFault {
    SessionFault::from(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::NoopTunnelObserver;
    use crate::test_support::{
        AuthMethod, CLIENT_ED25519_PEM, CLIENT_ED25519_PEM_PASSPHRASE,
        CLIENT_ED25519_PEM_WITH_PASSPHRASE, CLIENT_MLDSA_PEM, CLIENT_MLDSA_PEM_PASSPHRASE,
        CLIENT_MLDSA_PEM_WITH_PASSPHRASE, ECDSA_P256_PEM, HOST_ED25519_PEM, HOST_KEY_FINGERPRINT,
        HOST_MLDSA_PEM, KeyExchange, OTHER_HOST_MLDSA_PEM, SshServerDouble, SshServerOptions,
        TunnelledOrigin, fingerprint_of_pem,
    };

    #[test]
    fn an_ed25519_key_parses() {
        let key = decode_private_key(CLIENT_ED25519_PEM, None).expect("ed25519 key");
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
    }

    #[test]
    fn a_passphrase_protected_ed25519_key_parses_with_its_passphrase() {
        let key = decode_private_key(
            CLIENT_ED25519_PEM_WITH_PASSPHRASE,
            Some(CLIENT_ED25519_PEM_PASSPHRASE),
        )
        .expect("ed25519 key");
        assert_eq!(key.algorithm(), Algorithm::Ed25519);
    }

    #[test]
    fn a_passphrase_protected_key_without_its_passphrase_says_so() {
        let error = decode_private_key(CLIENT_ED25519_PEM_WITH_PASSPHRASE, None)
            .expect_err("passphrase required");
        assert_eq!(
            error,
            TunnelError::Configuration(crate::ConfigFault::SshKeyPassphrase)
        );
    }

    #[test]
    fn an_mldsa_key_parses() {
        let key = decode_private_key(&CLIENT_MLDSA_PEM, None).expect("ML-DSA key");
        assert_eq!(key.algorithm(), Algorithm::MlDsa44Ed25519);
        validate_private_key(&CLIENT_MLDSA_PEM, None).expect("ML-DSA key validates");
    }

    #[test]
    fn a_passphrase_protected_mldsa_key_parses_with_its_passphrase() {
        let key = decode_private_key(
            &CLIENT_MLDSA_PEM_WITH_PASSPHRASE,
            Some(CLIENT_MLDSA_PEM_PASSPHRASE),
        )
        .expect("ML-DSA key");
        assert_eq!(key.algorithm(), Algorithm::MlDsa44Ed25519);
        let error = decode_private_key(&CLIENT_MLDSA_PEM_WITH_PASSPHRASE, None)
            .expect_err("passphrase required");
        assert_eq!(
            error,
            TunnelError::Configuration(crate::ConfigFault::SshKeyPassphrase)
        );
    }

    #[test]
    fn a_non_ed25519_key_is_rejected_with_the_operator_facing_message() {
        let error = decode_private_key(ECDSA_P256_PEM, None).expect_err("not ed25519");
        assert_eq!(
            error,
            TunnelError::Configuration(crate::ConfigFault::SshKeyUnsupported {
                algorithm: Some(crate::SshKeyAlgorithm::EcdsaNistP256),
            })
        );
        assert!(
            error
                .to_string()
                .ends_with(" (this key is ecdsa-sha2-nistp256)")
        );
    }

    #[test]
    fn a_key_type_the_library_only_names_is_other() {
        let named = Algorithm::new("frobnicate@example.test").expect("a well-formed name");
        assert!(matches!(named, Algorithm::Other(_)));
        assert_eq!(key_algorithm(&named), crate::SshKeyAlgorithm::Other);
    }

    #[test]
    fn a_key_that_does_not_parse_has_a_typed_fault() {
        let error = decode_private_key("not a key", None).expect_err("no key");
        assert!(
            matches!(
                error,
                TunnelError::Configuration(crate::ConfigFault::SshKeyUnreadable {
                    fault: crate::SshKeyFault::Format
                })
            ),
            "{error:?}"
        );
        for (given, fault) in [
            (
                russh::keys::Error::KeyIsCorrupt,
                crate::SshKeyFault::Corrupt,
            ),
            (
                russh::keys::ssh_key::Error::Crypto.into(),
                crate::SshKeyFault::Crypto,
            ),
            (
                russh::keys::ssh_key::Error::Namespace.into(),
                crate::SshKeyFault::Other,
            ),
            (russh::keys::Error::AgentFailure, crate::SshKeyFault::Other),
        ] {
            assert_eq!(key_fault(&given), fault, "{given}");
        }
    }

    /// Records what the engine reported, so the TOFU pin can be asserted.
    #[derive(Default)]
    struct RecordingObserver {
        pins: Mutex<Vec<(String, String)>>,
        failures: Mutex<Vec<(String, TunnelError)>>,
    }

    impl TunnelObserver for RecordingObserver {
        fn tunnel_dial_failed(&self, proxy_config_id: &str, error: &TunnelError) {
            self.failures
                .lock()
                .expect("failures")
                .push((proxy_config_id.to_string(), error.clone()));
        }
        fn tunnel_dial_succeeded(&self, _proxy_config_id: &str) {}
        fn host_key_pinned(&self, proxy_config_id: &str, fingerprint: &str) {
            self.pins
                .lock()
                .expect("pins")
                .push((proxy_config_id.to_string(), fingerprint.to_string()));
        }
    }

    async fn http_get_through(stream: &mut Box<dyn TunnelStream>, host: &str) -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
            )
            .await
            .expect("request");
        let mut answer = Vec::new();
        stream.read_to_end(&mut answer).await.expect("response");
        String::from_utf8_lossy(&answer).to_string()
    }

    #[tokio::test]
    async fn caller_inner_stream_carries_ssh_traffic() {
        struct Inner {
            host: String,
            port: u16,
        }
        #[async_trait::async_trait]
        impl crate::endpoint::EndpointTransport for Inner {
            async fn connect(
                &self,
                host: &str,
                _port: u16,
            ) -> Result<crate::endpoint::EndpointStream, TunnelError> {
                assert_eq!(host, "inner.invalid");
                let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port))
                    .await
                    .unwrap();
                let source = tcp.local_addr().ok();
                let (client, mut relay) = tokio::io::duplex(4096);
                tokio::spawn(async move {
                    let mut tcp = tcp;
                    let _ = tokio::io::copy_bidirectional(&mut relay, &mut tcp).await;
                });
                Ok(crate::endpoint::EndpointStream {
                    stream: Box::new(client),
                    source,
                })
            }
        }
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let origin = TunnelledOrigin::start("inner-stream").await;
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for("bound-ssh", "inner.invalid", 22),
            Arc::new(RecordingObserver::default()),
        )
        .with_transport(Arc::new(Inner {
            host: server.host(),
            port: server.port(),
        }));
        let mut stream = provider
            .dial(&origin.addr().ip().to_string(), origin.addr().port())
            .await
            .unwrap();
        assert!(
            http_get_through(&mut stream, &origin.addr().to_string())
                .await
                .ends_with("inner-stream")
        );
        assert!(provider.source_address().unwrap().ip().is_loopback());
        provider.shutdown().await;
    }

    #[test]
    fn the_client_offers_the_post_quantum_hybrid_first_and_curve25519_after_it() {
        let preferred = client_preferred();
        let offered = preferred
            .kex
            .iter()
            .map(|name| name.as_ref())
            .collect::<Vec<_>>();
        assert_eq!(
            offered,
            [
                "mlkem768x25519-sha256",
                "curve25519-sha256",
                "curve25519-sha256@libssh.org",
                "ext-info-c",
                "ext-info-s",
                "kex-strict-c-v00@openssh.com",
                "kex-strict-s-v00@openssh.com",
            ]
        );
    }

    #[test]
    fn the_client_offers_mldsa_host_keys_first_and_ed25519_after_them() {
        assert_eq!(
            client_preferred().key.as_ref(),
            [Algorithm::MlDsa44Ed25519, Algorithm::Ed25519]
        );
        assert_eq!(
            host_key_order(Some(&Algorithm::Ed25519)),
            [Algorithm::Ed25519, Algorithm::MlDsa44Ed25519]
        );
        assert_eq!(
            host_key_order(Some(&Algorithm::MlDsa44Ed25519)),
            [Algorithm::MlDsa44Ed25519, Algorithm::Ed25519]
        );
    }

    /// A server with an Ed25519 and an ML-DSA host key.
    async fn dual_key_server(primary: &'static str, mldsa: &'static str) -> SshServerDouble {
        SshServerDouble::start(SshServerOptions {
            host_key_pem: primary,
            additional_host_key_pems: vec![mldsa],
            ..SshServerOptions::default()
        })
        .await
    }

    fn negotiated_host_key(provider: &SshTunnelProvider) -> Algorithm {
        provider
            .negotiated_host_key
            .lock()
            .expect("negotiated host key")
            .clone()
            .expect("a key exchange completed")
    }

    #[tokio::test]
    async fn a_first_connection_takes_the_mldsa_host_key_and_pins_it() {
        let server = dual_key_server(HOST_ED25519_PEM, HOST_MLDSA_PEM.as_str()).await;
        let observer = Arc::new(RecordingObserver::default());
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for("proxy-mldsa-host", &server.host(), server.port()),
            Arc::clone(&observer) as Arc<dyn TunnelObserver>,
        );
        provider.prepare().await.expect("session");

        let mldsa_fingerprint = fingerprint_of_pem(&HOST_MLDSA_PEM);
        assert_eq!(negotiated_host_key(&provider), Algorithm::MlDsa44Ed25519);
        assert_eq!(
            observer.pins.lock().expect("pins").as_slice(),
            [("proxy-mldsa-host".to_string(), mldsa_fingerprint.clone())]
        );
        assert_eq!(server.connections(), 1);
        provider.shutdown().await;

        // The ML-DSA pin is honoured by a fresh provider in one key exchange.
        let mut spec =
            crate::test_support::spec_for("proxy-mldsa-host", &server.host(), server.port());
        spec.pinned_host_key = Some(mldsa_fingerprint.clone());
        let handshake = SshTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
            .await
            .expect("pinned ML-DSA host key connects");
        assert_eq!(handshake.fingerprint, mldsa_fingerprint);
        assert!(!handshake.newly_pinned);
        assert_eq!(server.connections(), 2);
    }

    #[tokio::test]
    async fn an_ed25519_only_server_still_connects() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for("proxy-ed25519-host", &server.host(), server.port()),
            Arc::new(NoopTunnelObserver),
        );
        provider.prepare().await.expect("session");
        assert_eq!(negotiated_host_key(&provider), Algorithm::Ed25519);
        assert_eq!(server.connections(), 1);
        provider.shutdown().await;
    }

    /// A server pinned by its Ed25519 key that has since added an ML-DSA host
    /// key still connects, without a mismatch and without a new pin. The
    /// first connect costs one extra key exchange; reconnects on the same
    /// provider offer Ed25519 first and need one.
    #[tokio::test]
    async fn an_ed25519_pinned_server_that_adds_an_mldsa_host_key_still_connects() {
        let server = dual_key_server(HOST_ED25519_PEM, HOST_MLDSA_PEM.as_str()).await;
        let observer = Arc::new(RecordingObserver::default());
        let mut spec =
            crate::test_support::spec_for("proxy-ed25519-pin", &server.host(), server.port());
        spec.pinned_host_key = Some(HOST_KEY_FINGERPRINT.to_string());
        let provider =
            SshTunnelProvider::new(spec, Arc::clone(&observer) as Arc<dyn TunnelObserver>);

        provider
            .prepare()
            .await
            .expect("the pinned Ed25519 key connects");
        assert_eq!(negotiated_host_key(&provider), Algorithm::Ed25519);
        assert_eq!(server.connections(), 2);
        assert!(observer.pins.lock().expect("pins").is_empty());
        assert!(observer.failures.lock().expect("failures").is_empty());

        provider.retire().await;
        provider.prepare().await.expect("reconnect");
        assert_eq!(negotiated_host_key(&provider), Algorithm::Ed25519);
        assert_eq!(server.connections(), 3);
        assert!(observer.pins.lock().expect("pins").is_empty());
        provider.shutdown().await;

        // The health probe reports the pinned Ed25519 key, not a new one.
        let mut spec =
            crate::test_support::spec_for("proxy-ed25519-pin", &server.host(), server.port());
        spec.pinned_host_key = Some(HOST_KEY_FINGERPRINT.to_string());
        let handshake = SshTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
            .await
            .expect("handshake");
        assert_eq!(handshake.fingerprint, HOST_KEY_FINGERPRINT);
        assert!(!handshake.newly_pinned);
    }

    /// A changed ML-DSA host key is refused, even though the server also has
    /// an Ed25519 key to offer instead, and the error names the ML-DSA key.
    #[tokio::test]
    async fn a_changed_mldsa_host_key_is_a_hard_failure() {
        let server = dual_key_server(HOST_ED25519_PEM, OTHER_HOST_MLDSA_PEM.as_str()).await;
        let pinned = fingerprint_of_pem(&HOST_MLDSA_PEM);
        let mut spec =
            crate::test_support::spec_for("proxy-mldsa-mitm", &server.host(), server.port());
        spec.pinned_host_key = Some(pinned.clone());
        let observer = Arc::new(RecordingObserver::default());

        let error =
            SshTunnelProvider::handshake(spec, Arc::clone(&observer) as Arc<dyn TunnelObserver>)
                .await
                .expect_err("a changed ML-DSA host key must not connect");
        let TunnelError::HostKeyMismatch {
            expected, actual, ..
        } = &error
        else {
            panic!("expected a host key mismatch, got {error}");
        };
        assert_eq!(expected, &pinned);
        assert_eq!(actual, &fingerprint_of_pem(&OTHER_HOST_MLDSA_PEM));
        assert!(server.accepted_auth().is_empty());
        assert!(observer.pins.lock().expect("pins").is_empty());
    }

    #[tokio::test]
    async fn an_mldsa_client_key_authenticates() {
        for (pem, passphrase) in [
            (CLIENT_MLDSA_PEM.as_str(), None),
            (
                CLIENT_MLDSA_PEM_WITH_PASSPHRASE.as_str(),
                Some(CLIENT_MLDSA_PEM_PASSPHRASE),
            ),
        ] {
            let server = SshServerDouble::start(SshServerOptions {
                password: None,
                authorized_key_pem: Some(CLIENT_MLDSA_PEM.as_str()),
                ..SshServerOptions::default()
            })
            .await;
            let mut spec =
                crate::test_support::spec_for("proxy-mldsa-key", &server.host(), server.port());
            spec.private_key_pem = pem.to_string();
            spec.private_key_passphrase = passphrase.map(str::to_string);

            SshTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
                .await
                .expect("ML-DSA key auth");
            assert_eq!(server.accepted_auth(), vec![AuthMethod::PublicKey]);
        }
    }

    /// Establish the provider's session and report the key exchange it used.
    async fn negotiated_kex_against(
        server: &SshServerDouble,
        proxy_config_id: &str,
    ) -> russh::kex::Name {
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for(proxy_config_id, &server.host(), server.port()),
            Arc::new(RecordingObserver::default()),
        );
        provider.session().await.expect("session");
        // Authentication only succeeds after the key exchange has finished,
        // so the record is already in place here.
        let kex = provider
            .negotiated_kex
            .lock()
            .expect("negotiated kex")
            .expect("a key exchange completed");
        provider.shutdown().await;
        kex
    }

    #[tokio::test]
    async fn a_server_offering_the_post_quantum_hybrid_negotiates_it() {
        let server = SshServerDouble::start(SshServerOptions {
            kex_algorithms: Some(vec![KeyExchange::MlKem768X25519, KeyExchange::Curve25519]),
            ..SshServerOptions::default()
        })
        .await;
        assert_eq!(
            negotiated_kex_against(&server, "proxy-pq").await,
            russh::kex::MLKEM768X25519_SHA256
        );
    }

    #[tokio::test]
    async fn a_curve25519_only_server_still_connects() {
        let server = SshServerDouble::start(SshServerOptions {
            kex_algorithms: Some(vec![KeyExchange::Curve25519]),
            ..SshServerOptions::default()
        })
        .await;
        assert_eq!(
            negotiated_kex_against(&server, "proxy-classic").await,
            russh::kex::CURVE25519
        );
        assert_eq!(server.accepted_auth(), vec![AuthMethod::PublicKey]);
    }

    #[tokio::test]
    async fn a_dial_round_trips_bytes_through_a_real_ssh_server() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let origin = TunnelledOrigin::start("tunnelled").await;
        let observer = Arc::new(RecordingObserver::default());
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for("proxy-dial", &server.host(), server.port()),
            Arc::clone(&observer) as Arc<dyn TunnelObserver>,
        );

        let mut stream = provider
            .dial(&origin.addr().ip().to_string(), origin.addr().port())
            .await
            .expect("dial");
        let response = http_get_through(&mut stream, &origin.addr().to_string()).await;
        assert!(response.contains("200 OK"), "{response}");
        assert!(response.ends_with("tunnelled"), "{response}");

        assert_eq!(
            server.forwarded_targets(),
            vec![("127.0.0.1".to_string(), origin.addr().port())],
            "the destination must have been forwarded by the SSH server"
        );
        assert_eq!(origin.request_lines().len(), 1);
        assert_eq!(server.accepted_auth(), vec![AuthMethod::PublicKey]);
    }

    #[tokio::test]
    async fn the_first_successful_handshake_pins_the_host_key() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let observer = Arc::new(RecordingObserver::default());
        let handshake = SshTunnelProvider::handshake(
            crate::test_support::spec_for("proxy-tofu", &server.host(), server.port()),
            Arc::clone(&observer) as Arc<dyn TunnelObserver>,
        )
        .await
        .expect("handshake");

        assert_eq!(
            handshake.fingerprint,
            crate::test_support::HOST_KEY_FINGERPRINT
        );
        assert!(handshake.newly_pinned);
        assert_eq!(
            observer.pins.lock().expect("pins").as_slice(),
            [(
                "proxy-tofu".to_string(),
                crate::test_support::HOST_KEY_FINGERPRINT.to_string()
            )]
        );

        // Connecting again with the pin in place matches instead of re-pinning.
        let mut spec = crate::test_support::spec_for("proxy-tofu", &server.host(), server.port());
        spec.pinned_host_key = Some(crate::test_support::HOST_KEY_FINGERPRINT.to_string());
        let observer = Arc::new(RecordingObserver::default());
        let handshake =
            SshTunnelProvider::handshake(spec, Arc::clone(&observer) as Arc<dyn TunnelObserver>)
                .await
                .expect("handshake");
        assert!(!handshake.newly_pinned);
        assert!(observer.pins.lock().expect("pins").is_empty());
    }

    #[tokio::test]
    async fn a_changed_host_key_is_a_hard_failure_naming_both_fingerprints() {
        let server = SshServerDouble::start(SshServerOptions {
            host_key_pem: crate::test_support::OTHER_HOST_ED25519_PEM,
            ..SshServerOptions::default()
        })
        .await;
        let mut spec = crate::test_support::spec_for("proxy-mitm", &server.host(), server.port());
        spec.pinned_host_key = Some(crate::test_support::HOST_KEY_FINGERPRINT.to_string());

        let error = SshTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
            .await
            .expect_err("a changed host key must not connect");
        let TunnelError::HostKeyMismatch {
            expected, actual, ..
        } = &error
        else {
            panic!("expected a host key mismatch, got {error}");
        };
        assert_eq!(expected, crate::test_support::HOST_KEY_FINGERPRINT);
        assert_eq!(actual, crate::test_support::OTHER_HOST_KEY_FINGERPRINT);
        let message = error.to_string();
        assert!(
            message.contains(crate::test_support::HOST_KEY_FINGERPRINT),
            "{message}"
        );
        assert!(
            message.contains(crate::test_support::OTHER_HOST_KEY_FINGERPRINT),
            "{message}"
        );
    }

    #[tokio::test]
    async fn a_password_only_server_is_rejected_without_fallback() {
        let server = SshServerDouble::start(SshServerOptions {
            authorized_key_pem: None,
            ..SshServerOptions::default()
        })
        .await;
        let spec = crate::test_support::spec_for("proxy-key-only", &server.host(), server.port());

        let observer = Arc::new(RecordingObserver::default());
        let error = SshTunnelProvider::handshake(spec, observer.clone())
            .await
            .expect_err("a server accepting only passwords must fail");
        assert!(server.accepted_auth().is_empty());
        assert!(observer.pins.lock().expect("pins").is_empty());
        assert!(
            matches!(
                &error,
                TunnelError::Auth {
                    username,
                    cause: crate::AuthCause::KeyRejected,
                    ..
                } if username == "operator"
            ),
            "expected an auth failure, got {error}"
        );
    }

    #[tokio::test]
    async fn a_passphrase_protected_ed25519_key_authenticates() {
        let server = SshServerDouble::start(SshServerOptions {
            password: None,
            authorized_key_pem: Some(CLIENT_ED25519_PEM),
            ..SshServerOptions::default()
        })
        .await;
        let mut spec = crate::test_support::spec_for("proxy-key", &server.host(), server.port());
        spec.private_key_pem = CLIENT_ED25519_PEM_WITH_PASSPHRASE.to_string();
        spec.private_key_passphrase = Some(CLIENT_ED25519_PEM_PASSPHRASE.to_string());

        SshTunnelProvider::handshake(spec, Arc::new(NoopTunnelObserver))
            .await
            .expect("key auth");
        assert_eq!(server.accepted_auth(), vec![AuthMethod::PublicKey]);
    }

    #[tokio::test]
    async fn a_refused_destination_does_not_take_the_session_down() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let origin = TunnelledOrigin::start("still here").await;
        let closed_port = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind");
            let port = listener.local_addr().expect("addr").port();
            drop(listener);
            port
        };
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for("proxy-refused", &server.host(), server.port()),
            Arc::new(NoopTunnelObserver),
        );

        let error = provider
            .dial("127.0.0.1", closed_port)
            .await
            .err()
            .expect("a closed port must not dial");
        assert!(
            matches!(error, TunnelError::Dial { .. }),
            "expected a dial failure, got {error}"
        );

        // The same session still works, so a bad destination did not cost a
        // reconnect.
        let mut stream = provider
            .dial("127.0.0.1", origin.addr().port())
            .await
            .expect("second dial");
        let response = http_get_through(&mut stream, &origin.addr().to_string()).await;
        assert!(response.ends_with("still here"), "{response}");
        assert_eq!(server.forwarded_targets().len(), 2);
    }

    /// A destination that never answers costs its dial, not the session:
    /// the server's channel open is still pending when the request timeout
    /// runs out, the session is alive, so the dial fails without a second
    /// connection and the next dial uses the same session.
    ///
    /// The double is reached in memory and the clock is paused, so the
    /// request timeout is the only timer that can end the wait.
    #[tokio::test(start_paused = true)]
    async fn a_silent_destination_does_not_take_the_session_down() {
        let silent = ("192.0.2.1".to_string(), 9);
        let server = SshServerDouble::start(SshServerOptions {
            withhold_channel_open: Some(silent.clone()),
            ..SshServerOptions::default()
        })
        .await;
        let origin = TunnelledOrigin::start("still here").await;
        let mut spec = crate::test_support::spec_for("proxy-silent", "seedbox.test", 22);
        spec.request_timeout = std::time::Duration::from_secs(10);
        let provider = SshTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
            .with_transport(server.in_memory_transport());

        let error = provider
            .dial(&silent.0, silent.1)
            .await
            .err()
            .expect("a silent destination must not dial");
        assert!(
            matches!(
                error,
                TunnelError::Dial {
                    cause: crate::DialCause::DestinationSilent,
                    ..
                }
            ),
            "expected a dial failure, got {error}"
        );
        assert_eq!(server.accepted_auth(), vec![AuthMethod::PublicKey]);
        assert_eq!(server.forwarded_targets(), vec![silent.clone()]);

        // The double reaches the origin over real TCP, so the rest runs on
        // the real clock.
        tokio::time::resume();
        let mut stream = provider
            .dial("127.0.0.1", origin.addr().port())
            .await
            .expect("second dial");
        let response = http_get_through(&mut stream, &origin.addr().to_string()).await;
        assert!(response.ends_with("still here"), "{response}");
        assert_eq!(server.accepted_auth(), vec![AuthMethod::PublicKey]);
        assert_eq!(server.connections(), 1);
    }

    /// A cached session whose connection has ended is replaced before it is
    /// handed out, so no request is spent finding out that it is gone.
    #[tokio::test]
    async fn a_session_whose_connection_ended_is_replaced_before_it_is_used() {
        let server = SshServerDouble::start(SshServerOptions::default()).await;
        let origin = TunnelledOrigin::start("again").await;
        let provider = SshTunnelProvider::new(
            crate::test_support::spec_for("proxy-hung-up", &server.host(), server.port()),
            Arc::new(NoopTunnelObserver),
        );
        let mut stream = provider
            .dial("127.0.0.1", origin.addr().port())
            .await
            .expect("first dial");
        let response = http_get_through(&mut stream, &origin.addr().to_string()).await;
        assert!(response.ends_with("again"), "{response}");
        drop(stream);

        let first = provider
            .session
            .lock()
            .await
            .clone()
            .expect("a cached session");
        let mut alive = first.alive.clone();
        server.drop_connections();
        // Resolves only once russh has dropped the handler, which is after
        // its session task ended.
        assert!(alive.changed().await.is_err());
        assert!(!first.is_alive());

        // Taking the session connects a new one; nothing is tried on the
        // dead one first.
        provider.prepare().await.expect("a new session");
        assert_eq!(server.accepted_auth().len(), 2);
        let second = provider
            .session
            .lock()
            .await
            .clone()
            .expect("a cached session");
        assert!(!Arc::ptr_eq(&first, &second));
        assert!(second.is_alive());

        let mut stream = provider
            .dial("127.0.0.1", origin.addr().port())
            .await
            .expect("dial after the hang-up");
        let response = http_get_through(&mut stream, &origin.addr().to_string()).await;
        assert!(response.ends_with("again"), "{response}");
        assert_eq!(server.accepted_auth().len(), 2);
        assert_eq!(server.forwarded_targets().len(), 2);
    }

    #[tokio::test]
    async fn a_tunnel_with_no_credentials_refuses_to_connect() {
        let mut spec = crate::test_support::spec_for("proxy-nocreds", "127.0.0.1", 22);
        spec.private_key_pem.clear();
        let provider = SshTunnelProvider::new(spec, Arc::new(NoopTunnelObserver));
        let Err(error) = provider.dial("example.test", 80).await else {
            panic!("a tunnel with no credentials must not dial");
        };
        assert_eq!(
            error,
            TunnelError::Configuration(crate::ConfigFault::SshKeyMissing)
        );
    }

    fn public_key_of(pem: &str) -> PublicKeyOrCertificate {
        let key = russh::keys::decode_secret_key(pem, None).expect("test key parses");
        PublicKeyOrCertificate::PublicKey {
            key: key.public_key().clone(),
            hash_alg: None,
        }
    }

    /// The window between first use and the repository flush: a provider that
    /// learned a host key must refuse a different one on reconnect even though
    /// the stored configuration carries no pin yet.
    #[tokio::test]
    async fn a_learned_host_key_is_enforced_on_reconnect_before_the_pin_is_persisted() {
        use russh::client::Handler as _;

        let state = Arc::new(Mutex::new(HostKeyState::default()));
        let presented = Arc::new(Mutex::new(None));
        let mut handler = SshClientHandler {
            host: "seedbox.test".to_string(),
            port: 22,
            pinned: None,
            state: Arc::clone(&state),
            presented: Arc::clone(&presented),
            presented_algorithm: Arc::new(Mutex::new(None)),
            negotiated_kex: Arc::new(Mutex::new(None)),
            negotiated_host_key: Arc::new(Mutex::new(None)),
            server_ident: Arc::new(Mutex::new(None)),
            forwards: Arc::default(),
            authority: HostKeyAuthority {
                observer: Arc::new(NoopTunnelObserver),
                proxy_config_id: "proxy-learned-key".to_string(),
                state: Arc::clone(&state),
            },
            _alive: watch::channel(()).0,
        };
        let first = public_key_of(crate::test_support::HOST_ED25519_PEM);
        assert!(
            handler
                .check_server_key(&first)
                .await
                .expect("first use is trusted")
        );
        assert_eq!(
            presented
                .lock()
                .expect("presented")
                .as_ref()
                .map(|(fingerprint, _)| fingerprint.as_str()),
            Some(crate::test_support::HOST_KEY_FINGERPRINT)
        );
        // The handshake alone commits nothing: that waits for authentication.
        assert_eq!(state.lock().expect("state").fingerprint, None);

        // What `connect` commits once the server authenticated us.
        {
            let mut state = state.lock().expect("state");
            let (fingerprint, algorithm) = presented.lock().expect("presented").take().unzip();
            state.fingerprint = fingerprint;
            state.algorithm = algorithm;
            state.newly_pinned = true;
        }

        // A reconnect on the same provider: the learned key is the pin now.
        let other = public_key_of(crate::test_support::OTHER_HOST_ED25519_PEM);
        let error = handler
            .check_server_key(&other)
            .await
            .expect_err("a changed key must be refused before the pin is persisted");
        assert!(
            matches!(error, TunnelError::HostKeyMismatch { .. }),
            "{error}"
        );
        assert!(
            handler
                .check_server_key(&first)
                .await
                .expect("the learned key still connects")
        );
        // Still the first-use learning, so the observer will be told once.
        assert!(state.lock().expect("state").newly_pinned);
    }

    /// Sends each connect to the next address in its list, so one provider
    /// can meet a different server on each handshake.
    struct Servers(Mutex<std::collections::VecDeque<std::net::SocketAddr>>);

    #[async_trait::async_trait]
    impl crate::endpoint::EndpointTransport for Servers {
        async fn connect(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<crate::endpoint::EndpointStream, TunnelError> {
            let addr = self
                .0
                .lock()
                .expect("servers")
                .pop_front()
                .expect("a server for this connect");
            let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            let source = tcp.local_addr().ok();
            Ok(crate::endpoint::EndpointStream {
                stream: Box::new(tcp),
                source,
            })
        }
    }

    fn provider_over(
        servers: &[&SshServerDouble],
        observer: Arc<RecordingObserver>,
    ) -> SshTunnelProvider {
        SshTunnelProvider::new(
            crate::test_support::spec_for("proxy-tofu-order", "seedbox.test", 22),
            observer,
        )
        .with_transport(Arc::new(Servers(Mutex::new(
            servers.iter().map(|server| server.addr()).collect(),
        ))))
    }

    /// A server that refused our credentials never proved itself, so its key
    /// must not become the pin: the next server that does authenticate us,
    /// with a different key, is the one learned.
    #[tokio::test]
    async fn a_server_that_refused_authentication_is_not_learned() {
        let refusing = SshServerDouble::start(SshServerOptions {
            authorized_key_pem: None,
            ..SshServerOptions::default()
        })
        .await;
        let accepting = SshServerDouble::start(SshServerOptions {
            host_key_pem: crate::test_support::OTHER_HOST_ED25519_PEM,
            ..SshServerOptions::default()
        })
        .await;
        let observer = Arc::new(RecordingObserver::default());
        let provider = provider_over(&[&refusing, &accepting], Arc::clone(&observer));

        let error = provider
            .prepare()
            .await
            .expect_err("the first server refuses the key");
        assert!(matches!(error, TunnelError::Auth { .. }), "{error}");
        assert!(observer.pins.lock().expect("pins").is_empty());

        provider
            .prepare()
            .await
            .expect("the second server authenticates us and is learned");
        assert_eq!(
            observer.pins.lock().expect("pins").as_slice(),
            [(
                "proxy-tofu-order".to_string(),
                crate::test_support::OTHER_HOST_KEY_FINGERPRINT.to_string()
            )]
        );
        provider.shutdown().await;
    }

    /// In-memory SSH servers, one per connect, in order: each completes key
    /// exchange, then either accepts the key or never answers the
    /// authentication request. A withheld request is announced on `asked`.
    struct ScriptedServers {
        answers: Mutex<std::collections::VecDeque<bool>>,
        asked: Arc<tokio::sync::Notify>,
    }

    struct ScriptedHandler {
        answer: bool,
        asked: Arc<tokio::sync::Notify>,
    }

    impl russh::server::Handler for ScriptedHandler {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<russh::server::Auth, Self::Error> {
            if self.answer {
                return Ok(russh::server::Auth::Accept);
            }
            self.asked.notify_one();
            std::future::pending().await
        }
    }

    #[async_trait::async_trait]
    impl crate::endpoint::EndpointTransport for ScriptedServers {
        async fn connect(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<crate::endpoint::EndpointStream, TunnelError> {
            let answer = self
                .answers
                .lock()
                .expect("answers")
                .pop_front()
                .expect("a server for this connect");
            let host_key =
                russh::keys::decode_secret_key(crate::test_support::HOST_ED25519_PEM, None)
                    .expect("test host key parses");
            let config = Arc::new(russh::server::Config {
                keys: vec![host_key],
                inactivity_timeout: None,
                ..russh::server::Config::default()
            });
            let (client, server) = tokio::io::duplex(64 * 1024);
            let handler = ScriptedHandler {
                answer,
                asked: Arc::clone(&self.asked),
            };
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, server, handler).await {
                    let _ = session.await;
                }
            });
            Ok(crate::endpoint::EndpointStream {
                stream: Box::new(client),
                source: None,
            })
        }
    }

    /// A server that completes key exchange and then withholds its answer to
    /// authentication cannot hold the connect past the request timeout: the
    /// connect ends with a connect error, the session lock is free, and the
    /// next connect, to a server that answers, works.
    ///
    /// The servers are in memory and the clock is paused, so the timeout is
    /// the only timer that can end the wait.
    #[tokio::test(start_paused = true)]
    async fn a_withheld_authentication_reply_ends_at_the_request_timeout() {
        let asked = Arc::new(tokio::sync::Notify::new());
        let observer = Arc::new(RecordingObserver::default());
        let mut spec = crate::test_support::spec_for("proxy-withheld-auth", "seedbox.test", 22);
        spec.request_timeout = std::time::Duration::from_secs(10);
        let provider =
            SshTunnelProvider::new(spec, Arc::clone(&observer) as Arc<dyn TunnelObserver>)
                .with_transport(Arc::new(ScriptedServers {
                    answers: Mutex::new([false, true].into_iter().collect()),
                    asked: Arc::clone(&asked),
                }));

        let (first, ()) = tokio::join!(provider.prepare(), asked.notified());
        let error = first.expect_err("a withheld authentication reply must not connect");
        assert!(
            matches!(
                &error,
                TunnelError::Connect {
                    cause: crate::ConnectCause::HandshakeTimedOut,
                    ..
                }
            ),
            "{error}"
        );
        assert!(observer.pins.lock().expect("pins").is_empty());

        provider
            .prepare()
            .await
            .expect("the next connect reaches the server that answers");
        assert_eq!(
            observer.pins.lock().expect("pins").as_slice(),
            [(
                "proxy-withheld-auth".to_string(),
                crate::test_support::HOST_KEY_FINGERPRINT.to_string()
            )]
        );
        provider.shutdown().await;
    }

    /// Once a server authenticated us, its key is the pin for the provider:
    /// a later handshake with a different key is refused.
    #[tokio::test]
    async fn a_key_change_after_an_authenticated_first_use_is_refused() {
        let first = SshServerDouble::start(SshServerOptions::default()).await;
        let changed = SshServerDouble::start(SshServerOptions {
            host_key_pem: crate::test_support::OTHER_HOST_ED25519_PEM,
            ..SshServerOptions::default()
        })
        .await;
        let observer = Arc::new(RecordingObserver::default());
        let provider = provider_over(&[&first, &changed], Arc::clone(&observer));

        provider
            .prepare()
            .await
            .expect("the first server is learned");
        provider.retire().await;
        let error = provider
            .prepare()
            .await
            .expect_err("a changed key must not connect");
        let TunnelError::HostKeyMismatch {
            expected, actual, ..
        } = &error
        else {
            panic!("expected a host key mismatch, got {error}");
        };
        assert_eq!(expected, crate::test_support::HOST_KEY_FINGERPRINT);
        assert_eq!(actual, crate::test_support::OTHER_HOST_KEY_FINGERPRINT);
        assert_eq!(
            observer.pins.lock().expect("pins").as_slice(),
            [(
                "proxy-tofu-order".to_string(),
                crate::test_support::HOST_KEY_FINGERPRINT.to_string()
            )]
        );
        provider.shutdown().await;
    }

    /// An in-memory SSH server that accepts any key and sends `output` on a
    /// command's channel, one message each, before it answers the exec
    /// request; then it answers, or never does.
    #[derive(Clone)]
    struct EarlyOutput {
        output: Vec<bytes::Bytes>,
        answer: bool,
        execs: Arc<std::sync::atomic::AtomicUsize>,
        closed: Arc<tokio::sync::Notify>,
    }

    impl EarlyOutput {
        fn new(output: Vec<bytes::Bytes>, answer: bool) -> Self {
            Self {
                output,
                answer,
                execs: Arc::default(),
                closed: Arc::default(),
            }
        }

        fn provider(&self) -> SshTunnelProvider {
            let mut spec = crate::test_support::spec_for("proxy-early-output", "seedbox.test", 22);
            spec.request_timeout = std::time::Duration::from_secs(10);
            SshTunnelProvider::new(spec, Arc::new(NoopTunnelObserver))
                .with_transport(Arc::new(self.clone()))
        }
    }

    impl russh::server::Handler for EarlyOutput {
        type Error = russh::Error;

        async fn auth_publickey(
            &mut self,
            _user: &str,
            _key: russh::server::VerifiedPublicKey<'_>,
        ) -> Result<russh::server::Auth, Self::Error> {
            Ok(russh::server::Auth::Accept)
        }

        async fn channel_open_session(
            &mut self,
            _channel: russh::Channel<russh::server::Msg>,
            reply: russh::server::ChannelOpenHandle,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            reply.accept().await;
            Ok(())
        }

        async fn exec_request(
            &mut self,
            channel: russh::ChannelId,
            _data: &[u8],
            session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.execs.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            for data in &self.output {
                session.data(channel, data.clone())?;
            }
            if self.answer {
                session.channel_success(channel)?;
                session.exit_status_request(channel, 0)?;
                session.eof(channel)?;
                session.close(channel)?;
            }
            Ok(())
        }

        async fn channel_close(
            &mut self,
            _channel: russh::ChannelId,
            _session: &mut russh::server::Session,
        ) -> Result<(), Self::Error> {
            self.closed.notify_one();
            Ok(())
        }
    }

    #[async_trait::async_trait]
    impl crate::endpoint::EndpointTransport for EarlyOutput {
        async fn connect(
            &self,
            _host: &str,
            _port: u16,
        ) -> Result<crate::endpoint::EndpointStream, TunnelError> {
            let host_key =
                russh::keys::decode_secret_key(crate::test_support::HOST_ED25519_PEM, None)
                    .expect("test host key parses");
            let config = Arc::new(russh::server::Config {
                keys: vec![host_key],
                inactivity_timeout: None,
                ..russh::server::Config::default()
            });
            let (client, server) = tokio::io::duplex(64 * 1024);
            let handler = self.clone();
            tokio::spawn(async move {
                if let Ok(session) = russh::server::run_stream(config, server, handler).await {
                    let _ = session.await;
                }
            });
            Ok(crate::endpoint::EndpointStream {
                stream: Box::new(client),
                source: None,
            })
        }
    }

    async fn assert_early_output_ends_the_command(output: Vec<bytes::Bytes>) {
        let server = EarlyOutput::new(output, false);
        let provider = server.provider();

        let error = provider
            .exec(&["true"])
            .await
            .err()
            .expect("the flood ends the command");

        assert!(
            matches!(
                error,
                TunnelError::ConnectionLost {
                    cause: crate::LostCause::ExecFlooded,
                    ..
                }
            ),
            "{error}"
        );
        server.closed.notified().await;
        assert_eq!(
            server.execs.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "a command that may have started is not sent again"
        );
        provider.shutdown().await;
    }

    /// The server and the client share memory and the clock is paused, so a
    /// command that waited for its answer would end at the request timeout
    /// instead, as `ExecSilent`.
    #[tokio::test(start_paused = true)]
    async fn too_many_messages_before_the_exec_answer_end_the_command() {
        assert_early_output_ends_the_command(vec![
            bytes::Bytes::from_static(b"x");
            remote::EARLY_MESSAGES_MAX + 1
        ])
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn too_many_bytes_before_the_exec_answer_end_the_command() {
        const PACKET: usize = 32 * 1024;
        let packets = remote::EARLY_BYTES_MAX / PACKET + 1;
        assert!(packets < remote::EARLY_MESSAGES_MAX);
        assert_early_output_ends_the_command(vec![
            bytes::Bytes::from_static(&[b'x'; PACKET]);
            packets
        ])
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn output_within_the_bound_before_the_exec_answer_is_kept() {
        use tokio::io::AsyncReadExt;

        let server = EarlyOutput::new(
            vec![bytes::Bytes::from_static(b"x"); remote::EARLY_MESSAGES_MAX],
            true,
        );
        let provider = server.provider();

        let mut command = provider.exec(&["true"]).await.expect("exec");
        let mut output = Vec::new();
        command
            .stdout
            .take()
            .expect("stdout")
            .read_to_end(&mut output)
            .await
            .expect("stdout");

        assert_eq!(output, vec![b'x'; remote::EARLY_MESSAGES_MAX]);
        provider.shutdown().await;
    }

    /// Authorizes the host key until told otherwise, and records what it was
    /// asked.
    #[derive(Default)]
    struct RevocableObserver {
        revoked: std::sync::atomic::AtomicBool,
        asked: Mutex<Vec<(String, String)>>,
    }

    impl TunnelObserver for RevocableObserver {
        fn tunnel_dial_failed(&self, _proxy_config_id: &str, _error: &TunnelError) {}
        fn tunnel_dial_succeeded(&self, _proxy_config_id: &str) {}
        fn host_key_pinned(&self, _proxy_config_id: &str, _fingerprint: &str) {}
        fn authorize_host_key(
            &self,
            proxy_config_id: &str,
            fingerprint: &str,
        ) -> Result<(), TunnelError> {
            self.asked
                .lock()
                .expect("asked")
                .push((proxy_config_id.to_string(), fingerprint.to_string()));
            if self.revoked.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(TunnelError::Engine(crate::EngineFault::ProviderStopped));
            }
            Ok(())
        }
    }

    /// A forward opened while the host key was authorized accepts nothing
    /// once it is not, and accepts again when it is.
    #[tokio::test]
    async fn a_forwarded_connection_is_refused_while_the_host_key_is_revoked() {
        use tokio::io::AsyncReadExt;

        let server = SshServerDouble::start(SshServerOptions {
            allow_remote_forwarding: true,
            ..SshServerOptions::default()
        })
        .await;
        let observer = Arc::new(RevocableObserver::default());
        let provider = SshTunnelProvider::new(
            server.spec("proxy-revoked"),
            Arc::clone(&observer) as Arc<dyn TunnelObserver>,
        );
        let mut forward = provider.forward_remote().await.expect("forward");
        let port = forward.port();

        observer.asked.lock().expect("asked").clear();
        observer
            .revoked
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut refused = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to the forwarded port");
        let mut answer = Vec::new();
        tokio::select! {
            biased;
            _ = forward.accept() => panic!("a revoked host key admitted a connection"),
            read = refused.read_to_end(&mut answer) => {
                read.expect("the refused connection closes");
            }
        }
        assert!(answer.is_empty());
        assert_eq!(
            observer.asked.lock().expect("asked").as_slice(),
            [(
                "proxy-revoked".to_string(),
                HOST_KEY_FINGERPRINT.to_string()
            )]
        );

        observer
            .revoked
            .store(false, std::sync::atomic::Ordering::SeqCst);
        let admitted = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("connect to the forwarded port");
        let accepted = forward.accept().await.expect("accepted");
        assert_eq!(
            accepted.originator_port,
            admitted.local_addr().expect("local address").port(),
            "the refused connection was not queued"
        );
        provider.shutdown().await;
    }
}
