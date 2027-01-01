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
    /// The far side could not be reached, by a tunnel that names no finer
    /// reason.
    #[error("the destination could not be reached")]
    Unreachable,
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
            | Self::Unreachable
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
    #[error("the server speaks no SSH version this client accepts")]
    Version,
    #[error("the server and this client share no algorithm")]
    NoCommonAlgorithm,
    #[error("the key exchange failed")]
    KeyExchange,
    #[error("the server's signature did not verify")]
    ServerSignature,
    #[error("a packet did not decrypt or authenticate")]
    Decryption,
    /// Any other failure of the session's protocol or state.
    #[error("the SSH session failed")]
    Protocol,
}

/// Why the transport to an SSH server was not established.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConnectCause {
    /// The system refused or failed the connection; `code` is its error
    /// number when it gave one.
    #[error("{kind}")]
    Io {
        kind: std::io::ErrorKind,
        code: Option<i32>,
    },
    #[error("the server did not complete the handshake and authentication in time")]
    HandshakeTimedOut,
    #[error("{0}")]
    Session(SessionFault),
    /// What the path to the server answered.
    #[error("{0}")]
    Beneath(Box<TunnelError>),
}

/// Why an SSH server did not accept this client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum AuthCause {
    #[error("the server rejected the private key")]
    KeyRejected,
    #[error("{0}")]
    Session(SessionFault),
}

/// What an SSH server declined when asked to run a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ExecRefusal {
    #[error("the server refused a session channel: {0}")]
    Channel(ChannelRefusal),
    #[error("the server refused the exec request")]
    Request,
}

/// What an SSH server declined when asked for a remote port forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum ForwardRefusal {
    #[error("the server denied the tcpip-forward request")]
    Denied,
    #[error("the server did not report the port it chose")]
    NoPort,
}

/// How an SSH connection was lost under a command or a remote forward.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum LostCause {
    #[error("{0}")]
    Session(SessionFault),
    #[error("{0}")]
    Io(std::io::ErrorKind),
    #[error("the server did not answer the shell probe in time")]
    ShellProbeSilent,
    #[error("the server did not open a channel in time")]
    ChannelSilent,
    #[error("the connection ended before the server answered the exec request")]
    ExecUnanswered,
    #[error("the server did not answer the exec request in time")]
    ExecSilent,
    #[error("the server sent too much output before it answered the exec request")]
    ExecFlooded,
    #[error("the server did not answer the tcpip-forward request in time")]
    ForwardSilent,
    #[error("the command was abandoned")]
    Abandoned,
    #[error("the session is gone")]
    SessionGone,
    #[error("the connection ended while the command was running")]
    DuringCommand,
    #[error("the forward is gone")]
    ForwardGone,
    #[error("the connection ended while the forward was open")]
    DuringForward,
}

/// A failure of the engine itself, not of any one destination.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineFault {
    #[error("the tunnel has stopped")]
    Stopped,
    #[error("tunnel provider stopped")]
    ProviderStopped,
    #[error("the tunnel was retired while it was coming up")]
    Retired,
    #[error("a WireGuard tunnel needs a tokio runtime")]
    NoRuntime,
    #[error("SSH server has no verified host key")]
    NoVerifiedHostKey,
    #[error("{0}")]
    Ssh(SessionFault),
    /// A socket option could not be set.
    #[error("{0}")]
    Socket(std::io::ErrorKind),
    #[error("the tunnel could not bind UDP port {port}")]
    UdpBind { port: u16 },
    #[error("the tunnel could not listen on port {port}")]
    Listen { port: u16 },
    #[error("the tunnel already listens on port {port}")]
    ListenPortTaken { port: u16 },
    #[error("the tunnel has no free port left to listen on")]
    NoListenPort,
    #[error("the tunnel already has a UDP socket on port {port}")]
    UdpPortTaken { port: u16 },
    #[error("the tunnel has no free UDP port left")]
    NoUdpPort,
    #[error("the tunnel {proxy} could not start its thread: {kind}")]
    Thread {
        proxy: String,
        kind: std::io::ErrorKind,
    },
    #[error("could not start the tunnel runtime: {0}")]
    Runtime(std::io::ErrorKind),
    #[error("could not bind a loopback tunnel front: {0}")]
    FrontBind(std::io::ErrorKind),
    #[error("could not prepare the tunnel front: {0}")]
    FrontPrepare(std::io::ErrorKind),
    #[error("could not read the tunnel front address: {0}")]
    FrontAddress(std::io::ErrorKind),
    /// A failure of the embedding application's own transport, carried
    /// whole for it to read back by type.
    #[error("{0}")]
    Host(HostFault),
}

/// An embedding application's own typed failure, carried through a
/// [`TunnelError`] unread. Two are equal only when they are the same value.
#[derive(Clone)]
pub struct HostFault(Arc<dyn std::error::Error + Send + Sync>);

impl HostFault {
    pub fn new(fault: impl std::error::Error + Send + Sync + 'static) -> Self {
        Self(Arc::new(fault))
    }
    /// The fault as the application's own type, when it is one.
    pub fn downcast_ref<T: std::error::Error + 'static>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

impl std::fmt::Debug for HostFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(&self.0, f)
    }
}

impl std::fmt::Display for HostFault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

impl PartialEq for HostFault {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for HostFault {}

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

/// Which of a WireGuard tunnel's keys a fault is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum KeyRole {
    #[error("private key")]
    Private,
    #[error("peer public key")]
    Peer,
    #[error("preshared key")]
    Preshared,
}

/// What is wrong with a pasted WireGuard key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum KeyFault {
    #[error("the key is empty")]
    Empty,
    #[error("the key is not valid base64")]
    NotBase64,
    #[error("the key decodes to {0} bytes, not 32")]
    Length(usize),
}

/// What is wrong with a tunnel address written as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum AddressFault {
    #[error("is not a tunnel address; expected something like `10.6.0.2/32`")]
    NotAnAddress,
    #[error("has an unreadable prefix length; expected something like `10.6.0.2/32`")]
    PrefixUnreadable,
    #[error("has a prefix length above /{max}")]
    PrefixTooLong { max: u8 },
}

/// A setting that makes a tunnel unusable before anything is dialled.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigFault {
    #[error("invalid internal SOCKS credential length")]
    SocksCredentialLength,
    #[error(
        "`localhost` cannot be resolved through a WireGuard tunnel: it would name this \
         machine, not the far side; use the far side's tunnel address instead"
    )]
    LocalhostThroughTunnel,
    #[error(
        "the tunnel has no DNS server configured, so names cannot be resolved on the far \
         side; add the `DNS` line from the WireGuard configuration, or address the \
         destination by IP"
    )]
    NoDns,
    #[error(
        "the tunnel beneath has an MTU of {link_mtu}, which leaves {available} bytes per \
         packet once this tunnel's {overhead} bytes of headers are added; at least \
         {needed} are needed. Raise the MTU of the tunnel beneath."
    )]
    CarrierMtu {
        link_mtu: u16,
        available: u16,
        overhead: u16,
        needed: u16,
    },
    #[error("`{text}` {fault}")]
    Address { text: String, fault: AddressFault },
    #[error("the tunnel has no endpoint host")]
    NoEndpointHost,
    #[error("the tunnel has no endpoint port")]
    NoEndpointPort,
    #[error(
        "the tunnel has no interface address; add the `Address` line from the \
         WireGuard configuration (for example `10.6.0.2/32`)"
    )]
    NoAddress,
    #[error("the tunnel MTU must be between {min} and {max}; {mtu} is outside that range")]
    Mtu { mtu: u16, min: u16, max: u16 },
    #[error("the tunnel has no private key")]
    NoPrivateKey,
    #[error("the tunnel has no peer public key")]
    NoPeerKey,
    #[error(
        "the peer public key is this tunnel's own public key; the `PublicKey` in the \
         `[Peer]` section must be the *server's* key"
    )]
    PeerIsSelf,
    /// A key that does not parse; `role` is known when three were checked.
    #[error("{}{fault}; {}", role_prefix(*role), crate::WIREGUARD_KEY_MESSAGE)]
    Key {
        role: Option<KeyRole>,
        fault: KeyFault,
    },
    #[error(
        "SSH tunnels require an Ed25519 or ssh-mldsa44-ed25519 private key; password authentication is no longer supported"
    )]
    SshKeyMissing,
    #[error("the private key is passphrase-protected; supply the passphrase")]
    SshKeyPassphrase,
    /// A key of a type this build does not accept; `algorithm` when the key
    /// parsed far enough to name it.
    #[error(
        "{}{}",
        crate::ED25519_ONLY_PRIVATE_KEY_MESSAGE,
        algorithm_suffix(algorithm)
    )]
    SshKeyUnsupported { algorithm: Option<SshKeyAlgorithm> },
    /// The key did not parse.
    #[error("the private key could not be read: {fault}")]
    SshKeyUnreadable { fault: SshKeyFault },
    #[error(
        "the SSH server at {host}:{port} runs commands with PowerShell, which remote commands do not support; set its default shell to cmd.exe"
    )]
    PowerShell { host: String, port: u16 },
    #[error("a remote command needs at least a program name")]
    CommandEmpty,
    #[error("a remote command argument cannot contain a NUL byte")]
    CommandNul,
    /// A signal that was reported by a server and has no name to send.
    #[error("a signal SSH has no name for cannot be sent")]
    SignalUnnamed,
    #[error("a remote program name cannot contain a double quote on a Windows server")]
    ProgramQuote,
    #[error(
        "a remote command argument cannot contain a NUL byte or a line break on a Windows server"
    )]
    CommandLineBreak,
    #[error("HTTP/3 proxy trust store is empty")]
    Http3TrustEmpty,
    #[error("HTTP/3 requires TLS 1.3")]
    Http3Tls13,
    #[error("could not configure HTTP/3 TLS")]
    Http3TlsConfig,
    #[error("invalid CONNECT request")]
    Http3Request,
    #[error("invalid HTTP/3 proxy credentials")]
    Http3Credentials,
    #[error("HTTP/3 request timeout must be within (0, 300] seconds")]
    Http3Timeout,
    #[error("invalid HTTP/3 tunnel host or port")]
    Http3Endpoint,
    #[error("invalid CONNECT authority")]
    Http3Authority,
    /// A setting the embedding application refused, carried whole for it
    /// to read back by type.
    #[error("{0}")]
    Host(HostFault),
}

fn role_prefix(role: Option<KeyRole>) -> String {
    role.map(|role| format!("{role}: ")).unwrap_or_default()
}

fn algorithm_suffix(algorithm: &Option<SshKeyAlgorithm>) -> String {
    algorithm
        .as_ref()
        .map(|algorithm| format!(" (this key is {algorithm})"))
        .unwrap_or_default()
}

/// The type of an SSH key, displayed by its SSH name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum SshKeyAlgorithm {
    #[error("ssh-dss")]
    Dsa,
    #[error("ecdsa-sha2-nistp256")]
    EcdsaNistP256,
    #[error("ecdsa-sha2-nistp384")]
    EcdsaNistP384,
    #[error("ecdsa-sha2-nistp521")]
    EcdsaNistP521,
    #[error("ssh-ed25519")]
    Ed25519,
    #[error("ssh-rsa")]
    Rsa,
    #[error("sk-ecdsa-sha2-nistp256@openssh.com")]
    SkEcdsaNistP256,
    #[error("sk-ssh-ed25519@openssh.com")]
    SkEd25519,
    #[error("ssh-mldsa44-ed25519")]
    MlDsa44Ed25519,
    /// One the key library carries only as a name.
    #[error("of an unrecognized type")]
    Other,
}

/// Why an SSH private key could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SshKeyFault {
    /// It is in no format the key library reads.
    #[error("Could not read key")]
    Format,
    #[error("The key is corrupt")]
    Corrupt,
    #[error("Unknown key algorithm")]
    AlgorithmUnknown,
    #[error("unsupported algorithm: {algorithm}")]
    AlgorithmUnsupported { algorithm: SshKeyAlgorithm },
    #[error("Index out of bounds")]
    OutOfBounds,
    #[error("Invalid parameters")]
    Parameters,
    #[error("Base64 decoding error")]
    Base64,
    #[error("the key is not UTF-8 text")]
    Utf8,
    /// Its fields are not encoded as SSH encodes them.
    #[error("invalid SSH encoding")]
    Encoding,
    /// Its decryption failed, as with a wrong passphrase.
    #[error("cryptographic error")]
    Crypto,
    #[error("private key is encrypted")]
    Encrypted,
    #[error("format encoding error")]
    FormatEncoding,
    #[error("public key is incorrect")]
    PublicKey,
    #[error("PPK parsing error")]
    Ppk,
    #[error("unexpected trailing data at end of message ({remaining} bytes)")]
    TrailingData { remaining: usize },
    #[error("version unsupported: {number}")]
    Version { number: u32 },
    #[error("{}", std::io::Error::from(*kind))]
    Io { kind: std::io::ErrorKind },
    /// A cause the key library gives no name of its own for.
    #[error("the key library gave another cause")]
    Other,
}

/// Why a WireGuard tunnel did not come up.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireGuardCause {
    /// No handshake completed inside the budget. WireGuard answers nothing
    /// it cannot authenticate, so a wrong key and an unreachable endpoint
    /// look the same; `public_key` is this tunnel's own, for the operator
    /// to compare with the server's peer list.
    #[error(
        "the peer did not complete a handshake within {seconds}s. WireGuard answers nothing \
         it cannot authenticate, so this is what a wrong private key, a wrong peer \
         public key, a wrong or missing preshared key and an unreachable endpoint all \
         look like. Check that the server's `[Peer]` section lists this tunnel's \
         public key ({public_key})."
    )]
    NoHandshake { seconds: u64, public_key: String },
    /// A tunnel that was up stopped answering; it stays up and keeps trying.
    #[error(
        "the peer did not answer a new handshake within {seconds}s; the tunnel stays up \
         and keeps trying"
    )]
    PeerSilent { seconds: u64 },
    #[error("the tunnel was still coming up when this request ran out of time")]
    StillComingUp,
    #[error("the tunnel's network stack stopped before the handshake completed")]
    StackStopped,
    #[error("the endpoint name resolved to no addresses")]
    EndpointNoAddress,
    #[error("the endpoint is a name and no resolver was given for it")]
    NoResolver,
    #[error("the endpoint name did not resolve in time")]
    EndpointResolveTimedOut,
    /// The resolver given for the endpoint failed, with its own error
    /// carried whole.
    #[error("the endpoint name could not be resolved: {0}")]
    EndpointUnresolved(HostFault),
    /// The tunnel beneath could not resolve the endpoint's name.
    #[error("the endpoint name could not be resolved through the tunnel beneath: {0}")]
    EndpointUnresolvedBeneath(Box<TunnelError>),
    /// The UDP socket to the endpoint could not be bound.
    #[error("could not bind the tunnel's socket: {0}")]
    Bind(std::io::ErrorKind),
    /// The task that binds the socket ended before it answered.
    #[error("the tunnel's runtime stopped while its socket was being bound")]
    BindAbandoned,
    /// The tunnel beneath this one could not give it a socket.
    #[error("the tunnel beneath could not carry this one: {0}")]
    Carrier(Box<TunnelError>),
}

/// Why an HTTP/3 proxy transport was not established.
#[cfg(feature = "http3")]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Http3Cause {
    #[error("HTTP/3 dial deadline exceeded")]
    Deadline,
    #[error("proxy endpoint is a name and no resolver was given for it")]
    NoResolver,
    #[error("proxy endpoint DNS lookup failed")]
    EndpointLookupFailed,
    #[error("proxy endpoint has no addresses")]
    EndpointNoAddress,
    #[error("could not bind QUIC UDP socket")]
    Bind,
    #[error("could not create QUIC endpoint")]
    Endpoint,
    #[error("invalid QUIC endpoint configuration")]
    EndpointConfiguration,
    #[error("QUIC handshake failed")]
    Handshake,
    #[error("QUIC address attempt deadline exceeded")]
    AttemptDeadline,
    #[error("HTTP/3 initialization failed or timed out")]
    Initialization,
    #[error("provider stopped")]
    Stopped,
    #[error("HTTP/3 connection cannot open a new stream")]
    NoStream,
    #[error("invalid or interrupted CONNECT response")]
    Response,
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
    Configuration(ConfigFault),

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
    #[error("could not establish an SSH session to {host}:{port}: {cause}")]
    Connect {
        host: String,
        port: u16,
        cause: ConnectCause,
    },

    /// The server answered but refused the credentials.
    #[error("SSH authentication failed for {username}@{host}:{port}: {cause}")]
    Auth {
        username: String,
        host: String,
        port: u16,
        cause: AuthCause,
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
    #[error("could not establish a WireGuard tunnel to {host}:{port}: {cause}")]
    WireGuardConnect {
        host: String,
        port: u16,
        cause: WireGuardCause,
    },

    /// The QUIC/HTTP/3 proxy transport could not be established.
    #[cfg(feature = "http3")]
    #[error("could not establish HTTP/3 CONNECT to {host}:{port}: {cause}")]
    Http3Connect {
        host: String,
        port: u16,
        cause: Http3Cause,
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
    Engine(EngineFault),

    /// The SSH server answered and declined to run a command: it refused
    /// the session channel or the `exec` request.
    #[error("the SSH server at {host}:{port} refused to run the command: {refusal}")]
    ExecRefused {
        host: String,
        port: u16,
        refusal: ExecRefusal,
    },

    /// The SSH server answered and declined a remote port forward, which is
    /// what a server with `AllowTcpForwarding` set to `no` or `local` does.
    #[error("the SSH server at {host}:{port} refused a remote port forward: {refusal}")]
    ForwardRefused {
        host: String,
        port: u16,
        refusal: ForwardRefusal,
    },

    /// A command's channel closed, by the server or by
    /// [`RemoteCommand::terminate`](crate::RemoteCommand::terminate), before
    /// the command reported how it exited or before its output was complete.
    #[error("the command's channel to the SSH server at {host}:{port} closed before it finished")]
    ChannelClosed { host: String, port: u16 },

    /// The SSH connection ended, or stopped answering, while a command or a
    /// remote forward was being set up or was in use.
    #[error("the SSH connection to {host}:{port} was lost: {cause}")]
    ConnectionLost {
        host: String,
        port: u16,
        cause: LostCause,
    },

    /// A remote command exited with a non-zero status.
    #[error("the remote command exited with status {code}")]
    RemoteExitStatus { code: u32 },

    /// A remote command was ended by a signal.
    #[error("the remote command was ended by signal {signal}")]
    RemoteExitSignal {
        signal: crate::RemoteSignal,
        core_dumped: bool,
    },
}

impl TunnelError {
    /// The I/O error kind for a caller who can only be given an
    /// [`std::io::Error`]; the error itself travels inside it.
    pub(crate) const fn io_kind(&self) -> std::io::ErrorKind {
        match self {
            Self::ChannelClosed { .. } => std::io::ErrorKind::UnexpectedEof,
            Self::Configuration(_)
            | Self::HostKeyMismatch { .. }
            | Self::Connect { .. }
            | Self::Auth { .. }
            | Self::Dial { .. }
            | Self::WireGuardConnect { .. }
            | Self::AtCapacity { .. }
            | Self::Engine(_)
            | Self::ExecRefused { .. }
            | Self::ForwardRefused { .. }
            | Self::ConnectionLost { .. }
            | Self::RemoteExitStatus { .. }
            | Self::RemoteExitSignal { .. } => std::io::ErrorKind::ConnectionAborted,
            #[cfg(feature = "http3")]
            Self::Http3Connect { .. } | Self::Http3Tls { .. } | Self::Http3ProxyStatus { .. } => {
                std::io::ErrorKind::ConnectionAborted
            }
        }
    }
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
        TunnelError::Engine(EngineFault::Ssh(SessionFault::from(&error)))
    }
}

impl From<&russh::Error> for SessionFault {
    /// The one place an SSH library error becomes a session fault.
    fn from(error: &russh::Error) -> Self {
        match error {
            russh::Error::Disconnect
            | russh::Error::HUP
            | russh::Error::SendError
            | russh::Error::RecvError => Self::Disconnected,
            russh::Error::ConnectionTimeout
            | russh::Error::KeepaliveTimeout
            | russh::Error::InactivityTimeout
            | russh::Error::Elapsed(_) => Self::TimedOut,
            russh::Error::IO(error) => Self::Io(error.kind()),
            russh::Error::Version => Self::Version,
            russh::Error::NoCommonAlgo { .. } | russh::Error::UnknownAlgo => {
                Self::NoCommonAlgorithm
            }
            russh::Error::KexInit
            | russh::Error::Kex
            | russh::Error::StrictKeyExchangeViolation { .. } => Self::KeyExchange,
            russh::Error::WrongServerSig | russh::Error::Signature(_) => Self::ServerSignature,
            russh::Error::PacketAuth | russh::Error::DecryptionError => Self::Decryption,
            _ => Self::Protocol,
        }
    }
}
