//! Tunnel engine: the family of proxies Scryer *brings up* rather than dials.
//!
//! A transport proxy already exists when Scryer starts talking to it — the HTTP
//! client is handed `socks5://gateway:1080` and that is the whole story. A
//! tunnel does not exist until Scryer establishes it, so something has to run
//! the session and then publish an endpoint the ordinary transport client
//! factories can dial. That is this crate.
//!
//! ```text
//!   reqwest client  ──socks5h──▶  loopback SOCKS5 front  ──▶  TunnelProvider
//!   (any consumer)                127.0.0.1:<ephemeral>        (SSH or WireGuard)
//! ```
//!
//! Three pieces, deliberately separated:
//!
//! * [`TunnelProvider`] — "open a byte stream to `host:port` on the far side".
//!   [`SshTunnelProvider`] runs an SSH session and forwards `direct-tcpip`
//!   channels; [`WireGuardTunnelProvider`] runs a userspace WireGuard device
//!   with a userspace IP stack on top of it. Both plug into the same seam, and
//!   everything below inherits both without knowing which is which.
//! * [`socks5`] — a hand-rolled, loopback-only, CONNECT-only, authenticated SOCKS5
//!   front. It is what makes a tunnel look like an ordinary proxy to every
//!   existing egress site.
//! * [`TunnelRegistry`] — one front per proxy configuration revision, started
//!   lazily and reachable from blocking *and* async callers.
//!
//! ## Why this is a separate crate
//!
//! `scryer-application` must not depend on russh: it is the crate every
//! interface crate compiles against, and an SSH implementation has no business
//! in it. Keeping the engine here also means the domain types stay out — this
//! crate speaks [`TunnelSpec`], a plain struct, so it has no `scryer-domain`
//! dependency either, exactly like `scryer-outbound-http` takes `&str` proxy
//! URLs instead of configs.
//!
//! ## What this crate never does
//!
//! It never logs key material, never persists anything, and never decides
//! policy. Host-key pins and health outcomes are handed to a
//! [`TunnelObserver`] supplied by the caller, which owns the ledgers and the
//! repository.

pub mod endpoint;
mod error;
#[cfg(feature = "http3")]
pub mod http3;
mod provider;
mod read_mark;
mod registry;
pub mod socks5;
mod ssh;
pub mod wireguard;

#[cfg(any(test, feature = "test-support"))]
pub mod test_support;

#[cfg(feature = "http3")]
pub use error::Http3Cause;
pub use error::{
    AddressFault, AuthCause, ChannelRefusal, ConfigFault, ConnectCause, DialCause, EngineFault,
    ExecRefusal, ForwardRefusal, HostFault, KeyFault, KeyRole, LostCause, NameFault, SessionFault,
    SlotFreed, SshKeyAlgorithm, SshKeyFault, TunnelError, WireGuardCause,
};
#[cfg(feature = "http3")]
pub use http3::{Http3ProxyCredentials, Http3TunnelProvider, Http3TunnelSpec};
pub use provider::{
    ED25519_ONLY_PRIVATE_KEY_MESSAGE, NoopTunnelObserver, TunnelObserver, TunnelProvider,
    TunnelSpec, TunnelStream,
};
pub use read_mark::{ReadMark, marked};
pub use registry::{TunnelFront, TunnelRegistry};
pub use socks5::Socks5Credentials;
pub use ssh::{
    ForwardedConnection, RemoteCommand, RemoteExit, RemoteForward, RemoteOutput, RemoteShell,
    RemoteSignal, RemoteStdin, SshTunnelProvider, TunnelHandshake, tunnel_error_of,
    validate_private_key,
};
pub use wireguard::{
    BringUpScope, BringUpWork, DEFAULT_MAX_SOCKETS, DEFAULT_WIREGUARD_KEEPALIVE,
    DEFAULT_WIREGUARD_MTU, IpCidr, MAX_LISTEN_BACKLOG, MAX_MAX_SOCKETS, MAX_TCP_BUFFER_BYTES,
    MAX_WIREGUARD_MTU, MIN_CARRIED_MTU, MIN_MAX_SOCKETS, MIN_TCP_BUFFER_BYTES, MIN_WIREGUARD_MTU,
    TCP_PAGE_BYTES, TcpBuffers, TcpMemory, WIREGUARD_DATA_OVERHEAD, WIREGUARD_KEY_MESSAGE, WgStack,
    WgTcpAborter, WgTcpListener, WgTcpStream, WgUdpSocket, WireGuardHandshake, WireGuardSpec,
    WireGuardTunnelProvider, carried_mtu, parse_key, public_key_of, validate_wireguard_keys,
};
