use std::sync::Arc;

use tokio::sync::Notify;

/// Why a tunnel that was up could not open a stream to a destination.
///
/// A caller decides on the variant; the text is for the operator only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum DialCause {
    /// The SSH server answered the channel open with a refusal.
    #[error("{0}")]
    ChannelRefused(ChannelRefusal),
    /// The SSH session failed while the channel was being opened.
    #[error("{0}")]
    Session(SessionFault),
    /// The session is alive and the server did not answer the channel open:
    /// an sshd answers only once its own connect to the destination ends.
    #[error("the destination did not answer in time")]
    DestinationSilent,
    /// The session did not answer the channel open and is not alive.
    #[error("the tunnel did not open a channel in time")]
    ChannelSilent,
    /// The tunnel gave no answer to a dial within the caller's wait.
    #[error("the tunnel did not answer in time")]
    TunnelSilent,
    /// The tunnel has no address in the destination's family.
    #[error("the tunnel has no address in that destination's family, so it cannot reach it")]
    Unaddressable,
    /// The tunnel's stack could not open a socket for the destination.
    #[error("the tunnel could not open a socket for that destination")]
    NoSocket,
    /// The destination answered the connect with a reset.
    #[error("the far side refused the connection")]
    Refused,
    /// The destination did not answer the connect.
    #[error("the tunnel did not open a connection in time")]
    ConnectSilent,
    /// The name resolved, and none of its addresses could be dialled.
    #[error("the name resolved to no usable address")]
    NoUsableAddress,
    /// The name could not be resolved through the tunnel.
    #[error("{0}")]
    Name(NameFault),
}

impl DialCause {
    /// No answer at all, as opposed to a refusal: the destination, the
    /// tunnel or its resolver stayed silent.
    pub const fn is_silence(self) -> bool {
        match self {
            Self::DestinationSilent
            | Self::ChannelSilent
            | Self::TunnelSilent
            | Self::ConnectSilent
            | Self::Name(NameFault::Unanswered) => true,
            Self::ChannelRefused(_)
            | Self::Session(_)
            | Self::Unaddressable
            | Self::NoSocket
            | Self::Refused
            | Self::NoUsableAddress
            | Self::Name(
                NameFault::NoAddress
                | NameFault::Unknown
                | NameFault::SlotTimedOut
                | NameFault::ResolverStopped
                | NameFault::TooManyQueries
                | NameFault::Invalid
                | NameFault::TooLong,
            ) => false,
        }
    }
}

/// The reason an SSH server gave for refusing to open a channel
/// (RFC 4254 section 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ChannelRefusal {
    /// The server's policy forbids forwarding to the destination.
    #[error("the server refused to forward: administratively prohibited")]
    AdministrativelyProhibited,
    /// The server's own connect to the destination failed.
    #[error("the server could not connect to the destination")]
    ConnectFailed,
    #[error("the server does not know this channel type")]
    UnknownChannelType,
    #[error("the server is short of resources")]
    ResourceShortage,
    /// A reason code this crate has no name for.
    #[error("the server refused the channel with code {0}")]
    Other(u32),
}

impl ChannelRefusal {
    /// The RFC 4254 reason code.
    pub const fn code(self) -> u32 {
        match self {
            Self::AdministrativelyProhibited => 1,
            Self::ConnectFailed => 2,
            Self::UnknownChannelType => 3,
            Self::ResourceShortage => 4,
            Self::Other(code) => code,
        }
    }

    pub const fn from_code(code: u32) -> Self {
        match code {
            1 => Self::AdministrativelyProhibited,
            2 => Self::ConnectFailed,
            3 => Self::UnknownChannelType,
            4 => Self::ResourceShortage,
            other => Self::Other(other),
        }
    }
}

/// How an SSH session failed under a channel open.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum SessionFault {
    #[error("the SSH session was disconnected")]
    Disconnected,
    #[error("the SSH session timed out")]
    TimedOut,
    #[error("the SSH session's transport failed: {0}")]
    Io(std::io::ErrorKind),
    /// Any other failure of the session's protocol or state.
    #[error("the SSH session failed")]
    Protocol,
}

/// Why a name did not resolve through a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum NameFault {
    #[error("the tunnel's DNS server returned no address for this name")]
    NoAddress,
    #[error("the tunnel's DNS server does not know this name")]
    Unknown,
    #[error("the tunnel's DNS server did not answer in time")]
    Unanswered,
    #[error("timed out waiting for a tunnel DNS slot")]
    SlotTimedOut,
    #[error("the tunnel resolver stopped")]
    ResolverStopped,
    #[error("the tunnel has too many DNS queries in flight")]
    TooManyQueries,
    #[error("the name is not a valid host name")]
    Invalid,
    #[error("the name is too long for DNS")]
    TooLong,
}

/// Every way a tunnel can refuse to carry traffic.
///
/// The variants exist so the caller can write a *distinct* operator-facing
/// message per cause: "the seedbox is down" and "the seedbox's host key
/// changed" are the same "proxy unreachable" to reqwest but very different
/// things to the person who has to fix it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TunnelError {
    /// The stored configuration cannot be turned into a dialable tunnel
    /// (missing host, unusable private key, and so on).
    #[error("{0}")]
    Configuration(String),

    /// The server presented a host key that is not the pinned one. This is the
    /// one failure that must never be retried away.
    #[error(
        "host key changed for {host}:{port}: pinned {expected}, server offered {actual}; \
         verify the server and reset the pinned host key if the change was expected"
    )]
    HostKeyMismatch {
        host: String,
        port: u16,
        expected: String,
        actual: String,
    },

    /// The transport to the SSH server itself failed (TCP, version exchange,
    /// key exchange).
    #[error("could not establish an SSH session to {host}:{port}: {detail}")]
    Connect {
        host: String,
        port: u16,
        detail: String,
    },

    /// The server answered but refused the credentials.
    #[error("SSH authentication failed for {username}@{host}:{port}: {detail}")]
    Auth {
        username: String,
        host: String,
        port: u16,
        detail: String,
    },

    /// The session is up, but the far side would not open a channel to the
    /// destination (closed port, forwarding disabled, DNS failure on the
    /// server).
    #[error("tunnel could not reach {host}:{port}: {cause}")]
    Dial {
        host: String,
        port: u16,
        cause: DialCause,
    },

    /// A WireGuard tunnel could not be brought up: the UDP socket would not
    /// bind, the endpoint name would not resolve, or — the common case — no
    /// handshake completed inside the budget, which is what a wrong private
    /// key, a wrong peer key, a wrong preshared key and an unreachable
    /// endpoint all look like from this side.
    ///
    /// WireGuard is silent by design: a peer that dislikes our key does not
    /// say so, it simply never answers. So this variant deliberately does not
    /// claim to know which of those it was. It names the endpoint and what was
    /// observed and leaves the diagnosis to the operator, in the same spirit
    /// as [`TunnelError::Connect`] for SSH.
    #[error("could not establish a WireGuard tunnel to {host}:{port}: {detail}")]
    WireGuardConnect {
        host: String,
        port: u16,
        detail: String,
    },

    /// The QUIC/HTTP/3 proxy transport could not be established.
    #[cfg(feature = "http3")]
    #[error("could not establish HTTP/3 CONNECT to {host}:{port}: {detail}")]
    Http3Connect {
        host: String,
        port: u16,
        detail: String,
    },

    /// A TLS alert prevented authentication of the HTTP/3 proxy.
    #[cfg(feature = "http3")]
    #[error("HTTP/3 proxy TLS authentication failed for {host}:{port}")]
    Http3Tls { host: String, port: u16 },

    /// CONNECT was refused. Includes 407 authentication failures; never retried
    /// or followed as a redirect by this provider. No response body is exposed.
    #[cfg(feature = "http3")]
    #[error("HTTP/3 proxy refused CONNECT with HTTP {status}")]
    Http3ProxyStatus { status: u16 },

    /// The tunnel is full: a WireGuard tunnel's sockets, or an HTTP/3
    /// tunnel's connections. The tunnel itself is fine; a dial succeeds again
    /// once `freed` rings.
    #[error("the tunnel is full, with {open} open")]
    AtCapacity { open: usize, freed: SlotFreed },

    /// The engine itself could not start (no runtime, no loopback socket).
    #[error("tunnel engine unavailable: {0}")]
    Engine(String),

    /// The SSH server answered and declined to run a command: it refused
    /// the session channel or the `exec` request.
    #[error("the SSH server at {host}:{port} refused to run the command: {detail}")]
    ExecRefused {
        host: String,
        port: u16,
        detail: String,
    },

    /// The SSH server answered and declined a remote port forward, which is
    /// what a server with `AllowTcpForwarding` set to `no` or `local` does.
    #[error("the SSH server at {host}:{port} refused a remote port forward: {detail}")]
    ForwardRefused {
        host: String,
        port: u16,
        detail: String,
    },

    /// A command's channel closed, by the server or by
    /// [`RemoteCommand::terminate`](crate::RemoteCommand::terminate), before
    /// the command reported how it exited or before its output was complete.
    #[error("the command's channel to the SSH server at {host}:{port} closed before it finished")]
    ChannelClosed { host: String, port: u16 },

    /// The SSH connection ended, or stopped answering, while a command or a
    /// remote forward was being set up or was in use.
    #[error("the SSH connection to {host}:{port} was lost: {detail}")]
    ConnectionLost {
        host: String,
        port: u16,
        detail: String,
    },

    /// A remote command exited with a non-zero status.
    #[error("the remote command exited with status {code}")]
    RemoteExitStatus { code: u32 },

    /// A remote command was ended by a signal. `signal` is the SSH signal
    /// name without the `SIG` prefix, such as `TERM` or `KILL`.
    #[error("the remote command was ended by signal {signal}")]
    RemoteExitSignal { signal: String, core_dumped: bool },
}

/// Signalled each time the full tunnel frees a socket slot.
///
/// Waiters register with [`tokio::sync::Notify::notified`] (enabled before
/// they dial again) and are woken by every freed slot, so a dial retried
/// after the wake may still find the tunnel full and wait again.
#[derive(Clone, Default)]
pub struct SlotFreed(Arc<Notify>);

impl SlotFreed {
    pub fn notify(&self) -> Arc<Notify> {
        Arc::clone(&self.0)
    }
    pub(crate) fn signal(&self) {
        self.0.notify_waiters();
    }
}

impl std::fmt::Debug for SlotFreed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SlotFreed")
    }
}

// One tunnel's signal equals only itself.
impl PartialEq for SlotFreed {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for SlotFreed {}

impl From<russh::Error> for TunnelError {
    /// Required by `russh::client::Handler`, whose associated error type must
    /// be constructible from a russh error. Handshake failures that russh
    /// raises on its own reach us here; the ones *we* raise (a host-key
    /// mismatch) are constructed directly and travel out of
    /// `client::connect` unchanged.
    fn from(error: russh::Error) -> Self {
        TunnelError::Engine(error.to_string())
    }
}
