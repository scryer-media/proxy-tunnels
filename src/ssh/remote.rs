//! Remote commands and remote port forwards on an [`SshTunnelProvider`]'s
//! session.
//!
//! Both ride the provider's one SSH connection, so they share its
//! credentials, host-key pin, observer and lazy reconnect with every
//! `direct-tcpip` dial. Nothing here connects or authenticates on its own.
//!
//! ## Commands
//!
//! [`SshTunnelProvider::exec`] takes an argument vector, never a shell
//! string. SSH can only carry a command line, which the server hands to the
//! account's shell, so the vector is quoted here for that shell.
//!
//! For a POSIX shell every argument is wrapped in single quotes, an embedded
//! `'` becomes `'\''`, and the line starts with `exec` so the shell is
//! replaced by the program and a signal reaches the program itself. The
//! shell must be POSIX-compatible (`sh`, `bash`, `dash`, `zsh`, `ksh`);
//! `fish` and `csh` quote differently.
//!
//! A server whose version string names Windows is asked once which shell it
//! runs ([`SHELL_PROBE`]). For `cmd.exe`, the default there, the line is
//! built by [`windows_cmd_command_line`]. PowerShell as the default shell is
//! refused. A server that does not name Windows is never asked and gets the
//! POSIX line.
//!
//! ## Flow control
//!
//! Standard output and standard error each arrive through a short queue of
//! the buffers russh received. A reader that falls behind fills its queue,
//! then what the server may send for that channel waits within the channel
//! window. Memory stays bounded and the other channels on the session carry
//! on. Read standard output and standard error from separate tasks: one
//! left unread holds back the other.
//!
//! [`SshTunnelProvider::exec`]: super::SshTunnelProvider::exec
//! [`SshTunnelProvider`]: super::SshTunnelProvider

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use russh::client;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, watch};

use crate::error::TunnelError;
use crate::provider::TunnelStream;

/// How many received buffers each output stream may hold before its reader
/// must catch up. russh's buffers are at most one SSH packet (32 KiB), so
/// this is at most 256 KiB per stream on top of russh's own channel buffer.
const OUTPUT_QUEUE_BUFFERS: usize = 8;

/// Messages held while the server has not answered the exec request yet: a
/// full queue for each of the two output streams, and as many again for the
/// control messages between them.
pub(super) const EARLY_MESSAGES_MAX: usize = 4 * OUTPUT_QUEUE_BUFFERS;

/// Output bytes held while the server has not answered the exec request yet:
/// what the two output queues hold once it has, at 32 KiB per buffer.
pub(super) const EARLY_BYTES_MAX: usize = 2 * OUTPUT_QUEUE_BUFFERS * 32 * 1024;

/// Inbound connections a forward may hold that its owner has not accepted
/// yet. A connection beyond that is refused, as a full listen backlog would.
const FORWARD_BACKLOG: usize = 16;

/// The address every remote forward listens on, on the server.
pub(super) const FORWARD_LISTEN_ADDRESS: &str = "127.0.0.1";

/// Quote `argv` as one POSIX shell command line that runs it unchanged.
///
/// An empty vector and an argument holding a NUL byte cannot be expressed
/// to a program and are refused.
pub(crate) fn posix_command_line<S: AsRef<str>>(argv: &[S]) -> Result<String, TunnelError> {
    if argv.is_empty() {
        return Err(TunnelError::Configuration(crate::ConfigFault::CommandEmpty));
    }
    let mut line = String::from("exec");
    for argument in argv {
        let argument = argument.as_ref();
        if argument.contains('\0') {
            return Err(TunnelError::Configuration(crate::ConfigFault::CommandNul));
        }
        line.push_str(" '");
        line.push_str(&argument.replace('\'', r"'\''"));
        line.push('\'');
    }
    Ok(line)
}

/// The shell an SSH server hands a command line to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RemoteShell {
    /// A POSIX shell (`sh`, `bash`, `dash`, `zsh`, `ksh`).
    Posix,
    /// `cmd.exe`, the default shell of OpenSSH for Windows.
    WindowsCmd,
    /// PowerShell set as the default shell of a Windows server.
    PowerShell,
}

/// Whether an SSH server's version string names a Windows server.
pub(super) fn ident_is_windows(ident: &str) -> bool {
    let ident = ident.to_ascii_lowercase();
    ident.contains("windows") || ident.contains("winsshd")
}

/// A line each shell answers differently, with nothing to quote.
///
/// A POSIX shell expands `$SHELL` and `$PSEdition` and leaves `%COMSPEC%`.
/// `cmd.exe` expands `%COMSPEC%` and leaves both `$` names. PowerShell
/// expands both `$` names, `$SHELL` to nothing and `$PSEdition` to its
/// edition, and leaves `%COMSPEC%`.
pub(super) const SHELL_PROBE: &str = r#"echo "$SHELL|%COMSPEC%|$PSEdition""#;

/// How much of the probe's answer is read.
pub(super) const SHELL_PROBE_ANSWER_MAX: u64 = 4096;

/// The shell that gave `answer` to [`SHELL_PROBE`].
pub(super) fn shell_from_probe(answer: &str) -> RemoteShell {
    let answer = answer.trim().trim_matches('"');
    if answer.contains("$SHELL") {
        return RemoteShell::WindowsCmd;
    }
    match answer.rsplit_once("%COMSPEC%|") {
        Some((_, edition)) if !edition.trim().is_empty() => RemoteShell::PowerShell,
        _ => RemoteShell::Posix,
    }
}

/// Quote `argv` as one `cmd.exe` command line that runs it unchanged.
///
/// Two parsers read the line. `cmd.exe` reads it first, so every character
/// it gives a meaning to is escaped with `^`, the quotes included: `cmd.exe`
/// then never sees a quoted run, inside which `^` would not escape. The
/// program reads what is left by the Microsoft C runtime's rules, so each
/// argument is wrapped in double quotes, an embedded `"` becomes `\"`, and
/// a run of backslashes before a quote is doubled.
///
/// An empty vector, a program name holding a `"`, and an argument holding a
/// NUL byte, a carriage return or a line feed cannot be carried on a
/// `cmd.exe` line and are refused.
pub(crate) fn windows_cmd_command_line<S: AsRef<str>>(argv: &[S]) -> Result<String, TunnelError> {
    if argv.is_empty() {
        return Err(TunnelError::Configuration(crate::ConfigFault::CommandEmpty));
    }
    if argv[0].as_ref().contains('"') {
        return Err(TunnelError::Configuration(crate::ConfigFault::ProgramQuote));
    }
    let mut line = String::new();
    for argument in argv {
        let argument = argument.as_ref();
        if argument.contains(['\0', '\r', '\n']) {
            return Err(TunnelError::Configuration(
                crate::ConfigFault::CommandLineBreak,
            ));
        }
        let mut quoted = String::from("\"");
        let mut backslashes = 0;
        for character in argument.chars() {
            match character {
                '\\' => backslashes += 1,
                '"' => {
                    quoted.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                    quoted.push('"');
                    backslashes = 0;
                }
                other => {
                    quoted.extend(std::iter::repeat_n('\\', backslashes));
                    quoted.push(other);
                    backslashes = 0;
                }
            }
        }
        quoted.extend(std::iter::repeat_n('\\', backslashes * 2));
        quoted.push('"');
        if !line.is_empty() {
            line.push(' ');
        }
        for character in quoted.chars() {
            if matches!(
                character,
                '(' | ')' | '%' | '!' | '^' | '"' | '<' | '>' | '&' | '|'
            ) {
                line.push('^');
            }
            line.push(character);
        }
    }
    Ok(line)
}

/// A signal to send to a remote command, or the one that ended it. Servers
/// that do not implement signal requests (OpenSSH before 7.9 among them)
/// ignore one sent to them.
///
/// Displayed as SSH names it, without the `SIG` prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum RemoteSignal {
    #[error("ABRT")]
    Abrt,
    #[error("ALRM")]
    Alrm,
    #[error("FPE")]
    Fpe,
    #[error("HUP")]
    Hup,
    #[error("ILL")]
    Ill,
    #[error("INT")]
    Int,
    #[error("KILL")]
    Kill,
    #[error("PIPE")]
    Pipe,
    #[error("QUIT")]
    Quit,
    #[error("SEGV")]
    Segv,
    #[error("TERM")]
    Term,
    #[error("USR1")]
    Usr1,
    #[error("USR2")]
    Usr2,
    /// A signal RFC 4254 does not name, as a server's own. It can be
    /// reported, not sent.
    #[error("of the server's own")]
    Other,
}

/// USR2's name on the wire: RFC 4254 has it, and russh has no variant for it.
const USR2: &str = "USR2";

impl RemoteSignal {
    /// The signal as russh sends it, or `None` for one without a name.
    fn to_sig(self) -> Option<Sig> {
        Some(match self {
            RemoteSignal::Abrt => Sig::ABRT,
            RemoteSignal::Alrm => Sig::ALRM,
            RemoteSignal::Fpe => Sig::FPE,
            RemoteSignal::Hup => Sig::HUP,
            RemoteSignal::Ill => Sig::ILL,
            RemoteSignal::Int => Sig::INT,
            RemoteSignal::Kill => Sig::KILL,
            RemoteSignal::Pipe => Sig::PIPE,
            RemoteSignal::Quit => Sig::QUIT,
            RemoteSignal::Segv => Sig::SEGV,
            RemoteSignal::Term => Sig::TERM,
            RemoteSignal::Usr1 => Sig::USR1,
            RemoteSignal::Usr2 => Sig::Custom(USR2.to_string()),
            RemoteSignal::Other => return None,
        })
    }
}

impl From<&Sig> for RemoteSignal {
    fn from(signal: &Sig) -> Self {
        match signal {
            Sig::ABRT => Self::Abrt,
            Sig::ALRM => Self::Alrm,
            Sig::FPE => Self::Fpe,
            Sig::HUP => Self::Hup,
            Sig::ILL => Self::Ill,
            Sig::INT => Self::Int,
            Sig::KILL => Self::Kill,
            Sig::PIPE => Self::Pipe,
            Sig::QUIT => Self::Quit,
            Sig::SEGV => Self::Segv,
            Sig::TERM => Self::Term,
            Sig::USR1 => Self::Usr1,
            Sig::Custom(name) if name == USR2 => Self::Usr2,
            Sig::Custom(_) => Self::Other,
        }
    }
}

/// How a remote command ended, as the server reported it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteExit {
    /// The command exited with this status.
    Status(u32),
    /// The command was ended by a signal; `message` is the server's own text.
    Signal {
        signal: RemoteSignal,
        core_dumped: bool,
        message: String,
    },
}

impl RemoteExit {
    /// `Ok` for exit status 0; otherwise the typed error for how it ended:
    /// [`TunnelError::RemoteExitStatus`] or [`TunnelError::RemoteExitSignal`].
    pub fn check(&self) -> Result<(), TunnelError> {
        match self {
            RemoteExit::Status(0) => Ok(()),
            RemoteExit::Status(code) => Err(TunnelError::RemoteExitStatus { code: *code }),
            RemoteExit::Signal {
                signal,
                core_dumped,
                ..
            } => Err(TunnelError::RemoteExitSignal {
                signal: *signal,
                core_dumped: *core_dumped,
            }),
        }
    }
}

/// Where errors name the SSH server.
#[derive(Clone, Debug)]
pub(super) struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    fn channel_closed(&self) -> TunnelError {
        TunnelError::ChannelClosed {
            host: self.host.clone(),
            port: self.port,
        }
    }

    pub(super) fn connection_lost(&self, cause: crate::LostCause) -> TunnelError {
        TunnelError::ConnectionLost {
            host: self.host.clone(),
            port: self.port,
            cause,
        }
    }
}

/// Sends a channel's close when its owner goes away without finishing.
///
/// It also tells the pump when this side closed the channel. russh stops
/// delivering a channel's messages once the client has sent its close, and
/// never reports the server's answering close, so the pump cannot learn it
/// from the channel. Dropping `closing` tells it too.
struct CloseOnDrop {
    write: Arc<ChannelWriteHalf<client::Msg>>,
    runtime: tokio::runtime::Handle,
    closing: watch::Sender<bool>,
}

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        let write = Arc::clone(&self.write);
        // A channel the server already closed ignores this.
        self.runtime.spawn(async move {
            let _ = write.close().await;
        });
    }
}

/// A command running on the SSH server.
///
/// Take `stdin`, `stdout` and `stderr` as needed. Reading a stream to its end
/// returns `Ok(0)` only when the server ended it; a stream cut short by a
/// closed channel or a lost connection fails with an [`io::Error`] whose
/// inner error is the [`TunnelError`] (see [`tunnel_error_of`]).
///
/// Dropping the command closes its channel. That does not by itself end
/// the remote process: no terminal is requested, so the server sends it no
/// signal, and a process that neither reads its input nor writes its output
/// runs on. A caller that needs the process gone ends it itself (see
/// [`RemoteCommand::terminate`], or have the command exit when its standard
/// input ends). Keep the command until it is done, even after taking its
/// streams.
pub struct RemoteCommand {
    /// Write to the command's standard input. Shut it down (or drop it) to
    /// send end-of-file.
    pub stdin: Option<RemoteStdin>,
    /// The command's standard output.
    pub stdout: Option<RemoteOutput>,
    /// The command's standard error.
    pub stderr: Option<RemoteOutput>,
    write: Arc<ChannelWriteHalf<client::Msg>>,
    exit: Option<oneshot::Receiver<Result<RemoteExit, TunnelError>>>,
    outcome: Option<Result<RemoteExit, TunnelError>>,
    endpoint: Endpoint,
    close: CloseOnDrop,
}

impl RemoteCommand {
    pub(super) fn start(
        read: ChannelReadHalf,
        write: ChannelWriteHalf<client::Msg>,
        early: EarlyMessages,
        endpoint: Endpoint,
    ) -> Self {
        let runtime = tokio::runtime::Handle::current();
        let write = Arc::new(write);
        let (stdout_tx, stdout_rx) = mpsc::channel(OUTPUT_QUEUE_BUFFERS);
        let (stderr_tx, stderr_rx) = mpsc::channel(OUTPUT_QUEUE_BUFFERS);
        let (exit_tx, exit_rx) = oneshot::channel();
        let (closing, closed_here) = watch::channel(false);
        runtime.spawn(pump(
            read,
            early.messages,
            Outputs {
                stdout: Some(stdout_tx),
                stderr: Some(stderr_tx),
            },
            exit_tx,
            closed_here,
            endpoint.clone(),
        ));
        let stdin = RemoteStdin {
            writer: Box::pin(write.make_writer()),
            write: Arc::clone(&write),
            runtime: runtime.clone(),
            shut_down: false,
        };
        Self {
            stdin: Some(stdin),
            stdout: Some(RemoteOutput::new(stdout_rx)),
            stderr: Some(RemoteOutput::new(stderr_rx)),
            close: CloseOnDrop {
                write: Arc::clone(&write),
                runtime,
                closing,
            },
            write,
            exit: Some(exit_rx),
            outcome: None,
            endpoint,
        }
    }

    /// Wait for the command to end and report how it ended.
    ///
    /// A command whose channel closed, or whose connection was lost, without
    /// an exit report is [`TunnelError::ChannelClosed`] or
    /// [`TunnelError::ConnectionLost`]. Use [`RemoteExit::check`] to turn a
    /// non-zero status or a signal into an error. Waiting does not read the
    /// output streams; a command whose output nobody reads may never end.
    pub async fn wait(&mut self) -> Result<RemoteExit, TunnelError> {
        if let Some(outcome) = &self.outcome {
            return outcome.clone();
        }
        let outcome = match self.exit.take() {
            Some(exit) => exit.await.unwrap_or_else(|_| {
                Err(self.endpoint.connection_lost(crate::LostCause::Abandoned))
            }),
            None => Err(self.endpoint.connection_lost(crate::LostCause::Abandoned)),
        };
        self.outcome = Some(outcome.clone());
        outcome
    }

    /// Send a signal to the command. [`RemoteSignal::Other`] has no name to
    /// send and is refused.
    pub async fn signal(&self, signal: RemoteSignal) -> Result<(), TunnelError> {
        let signal = signal.to_sig().ok_or(TunnelError::Configuration(
            crate::ConfigFault::SignalUnnamed,
        ))?;
        self.write
            .signal(signal)
            .await
            .map_err(|_| self.endpoint.connection_lost(crate::LostCause::SessionGone))
    }

    /// Ask the server to end the command: send `TERM`, then close the
    /// channel. A server that ignores the signal request leaves the command
    /// running after the close unless the command itself exits when its
    /// input or output ends. OpenSSH for Windows is such a server: a command
    /// there ends only by itself, so run one that stops when its input ends
    /// or its output can no longer be written.
    ///
    /// Once the channel is closed nothing more arrives on it: [`wait`]
    /// reports the exit only if it came before the close, and
    /// [`TunnelError::ChannelClosed`] otherwise. Output streams not yet at
    /// their end fail the same way.
    ///
    /// [`wait`]: RemoteCommand::wait
    pub async fn terminate(&self) -> Result<(), TunnelError> {
        let _ = self.write.signal(Sig::TERM).await;
        let closed = self
            .write
            .close()
            .await
            .map_err(|_| self.endpoint.connection_lost(crate::LostCause::SessionGone));
        self.close.closing.send_replace(true);
        closed
    }
}

/// Where a command's output goes; `None` once that stream has ended or its
/// reader has gone.
struct Outputs {
    stdout: Option<mpsc::Sender<Result<Bytes, TunnelError>>>,
    stderr: Option<mpsc::Sender<Result<Bytes, TunnelError>>>,
}

/// Resolves when this side has closed the channel or dropped the command.
async fn closed_here(closing: &mut watch::Receiver<bool>) {
    let _ = closing.wait_for(|closed| *closed).await;
}

/// The task that owns a command's channel and sorts what arrives on it.
async fn pump(
    mut read: ChannelReadHalf,
    early: Vec<ChannelMsg>,
    mut outputs: Outputs,
    exit_tx: oneshot::Sender<Result<RemoteExit, TunnelError>>,
    mut closing: watch::Receiver<bool>,
    endpoint: Endpoint,
) {
    /// Hand `data` to its reader. False when this side closed the channel
    /// while waiting for the reader.
    async fn deliver(
        slot: &mut Option<mpsc::Sender<Result<Bytes, TunnelError>>>,
        data: Bytes,
        closing: &mut watch::Receiver<bool>,
    ) -> bool {
        let Some(sender) = slot else {
            return true;
        };
        tokio::select! {
            sent = sender.send(Ok(data)) => {
                if sent.is_err() {
                    // Nobody reads this stream any more; drop what arrives
                    // for it so the other stream and the session keep moving.
                    *slot = None;
                }
                true
            }
            () = closed_here(closing) => false,
        }
    }

    let mut exit = None;
    let mut early = early.into_iter();
    let closed = loop {
        let message = match early.next() {
            Some(message) => Some(message),
            None => tokio::select! {
                // What already arrived is handed on before a local close
                // ends the pump.
                biased;
                message = read.wait() => message,
                () = closed_here(&mut closing) => break true,
            },
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                if !deliver(&mut outputs.stdout, data, &mut closing).await {
                    break true;
                }
            }
            Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                if !deliver(&mut outputs.stderr, data, &mut closing).await {
                    break true;
                }
            }
            Some(ChannelMsg::Eof) => {
                // Dropping the senders is a clean end of both streams.
                outputs.stdout = None;
                outputs.stderr = None;
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                exit = Some(RemoteExit::Status(exit_status));
            }
            Some(ChannelMsg::ExitSignal {
                signal_name: signal,
                core_dumped,
                error_message,
                ..
            }) => {
                exit = Some(RemoteExit::Signal {
                    signal: RemoteSignal::from(&signal),
                    core_dumped,
                    message: error_message,
                });
            }
            Some(ChannelMsg::Close) => break true,
            None => break false,
            Some(_) => {}
        }
    };
    let cut_short = if closed {
        endpoint.channel_closed()
    } else {
        endpoint.connection_lost(crate::LostCause::DuringCommand)
    };
    // The exit report goes first, so `wait` never depends on a stream
    // somebody has stopped reading.
    let _ = exit_tx.send(exit.ok_or_else(|| cut_short.clone()));
    for sender in [outputs.stdout, outputs.stderr].into_iter().flatten() {
        let _ = sender.send(Err(cut_short.clone())).await;
    }
}

/// The [`TunnelError`] behind an I/O error from a [`RemoteOutput`] or a
/// [`ForwardedConnection`], when there is one.
pub fn tunnel_error_of(error: &io::Error) -> Option<&TunnelError> {
    error.get_ref()?.downcast_ref::<TunnelError>()
}

/// A remote command's standard output or standard error.
pub struct RemoteOutput {
    queue: mpsc::Receiver<Result<Bytes, TunnelError>>,
    current: Bytes,
    failed: Option<TunnelError>,
}

impl RemoteOutput {
    fn new(queue: mpsc::Receiver<Result<Bytes, TunnelError>>) -> Self {
        Self {
            queue,
            current: Bytes::new(),
            failed: None,
        }
    }
}

fn io_error_for(error: TunnelError) -> io::Error {
    io::Error::new(error.io_kind(), error)
}

impl AsyncRead for RemoteOutput {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some(error) = &self.failed {
                return Poll::Ready(Err(io_error_for(error.clone())));
            }
            if !self.current.is_empty() {
                let take = buf.remaining().min(self.current.len());
                let chunk = self.current.split_to(take);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            match ready!(self.queue.poll_recv(cx)) {
                Some(Ok(data)) => self.current = data,
                Some(Err(error)) => self.failed = Some(error),
                None => return Poll::Ready(Ok(())),
            }
        }
    }
}

/// A remote command's standard input. Writes wait for the SSH window, so a
/// command that does not read holds the writer back.
pub struct RemoteStdin {
    writer: Pin<Box<dyn AsyncWrite + Send + Sync>>,
    write: Arc<ChannelWriteHalf<client::Msg>>,
    runtime: tokio::runtime::Handle,
    shut_down: bool,
}

impl AsyncWrite for RemoteStdin {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        self.writer.as_mut().poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.writer.as_mut().poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shut_down {
            return Poll::Ready(Ok(()));
        }
        ready!(self.writer.as_mut().poll_shutdown(cx))?;
        self.shut_down = true;
        Poll::Ready(Ok(()))
    }
}

impl Drop for RemoteStdin {
    fn drop(&mut self) {
        if self.shut_down {
            return;
        }
        let write = Arc::clone(&self.write);
        self.runtime.spawn(async move {
            let _ = write.eof().await;
        });
    }
}

/// What a session's forwards share with its russh handler: where each
/// listening forward's inbound connections go, by `(address, port)`.
pub(super) type ForwardTable = Mutex<HashMap<(String, u32), mpsc::Sender<ForwardedConnection>>>;

pub(super) fn forward_backlog() -> (
    mpsc::Sender<ForwardedConnection>,
    mpsc::Receiver<ForwardedConnection>,
) {
    mpsc::channel(FORWARD_BACKLOG)
}

/// One connection the server accepted on a remote forward's port.
pub struct ForwardedConnection {
    /// Bytes to and from the connecting peer on the server. Dropping it
    /// closes the connection.
    pub stream: Box<dyn TunnelStream>,
    /// The connecting peer's address, as the server reported it.
    pub originator_address: String,
    /// The connecting peer's port, as the server reported it.
    pub originator_port: u16,
}

/// What the server sent on a command's channel before it answered the exec
/// request, in order, within [`EARLY_MESSAGES_MAX`] and [`EARLY_BYTES_MAX`].
#[derive(Default)]
pub(super) struct EarlyMessages {
    messages: Vec<ChannelMsg>,
    bytes: usize,
}

/// The server sent more before its answer than [`EarlyMessages`] holds.
#[derive(Debug)]
pub(super) struct EarlyOverflow;

impl EarlyMessages {
    /// Hold `message`, or refuse it when it would pass either bound.
    pub(super) fn push(&mut self, message: ChannelMsg) -> Result<(), EarlyOverflow> {
        let length = match &message {
            ChannelMsg::Data { data } | ChannelMsg::ExtendedData { data, .. } => data.len(),
            _ => 0,
        };
        let bytes = self.bytes.saturating_add(length);
        if self.messages.len() >= EARLY_MESSAGES_MAX || bytes > EARLY_BYTES_MAX {
            return Err(EarlyOverflow);
        }
        self.bytes = bytes;
        self.messages.push(message);
        Ok(())
    }
}

/// The handler half: route an inbound `forwarded-tcpip` channel to its
/// forward, or refuse it.
pub(super) async fn route_forwarded(
    forwards: &ForwardTable,
    channel: russh::Channel<client::Msg>,
    connected_address: &str,
    connected_port: u32,
    originator_address: &str,
    originator_port: u32,
    reply: client::ChannelOpenHandle,
) {
    let sender = forwards
        .lock()
        .expect("forward table")
        .get(&(connected_address.to_string(), connected_port))
        .cloned();
    let Some(sender) = sender else {
        reply
            .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        return;
    };
    // Reserve before accepting, so a full backlog is refused instead of an
    // accepted channel being dropped open.
    match sender.try_reserve() {
        Ok(permit) => {
            reply.accept().await;
            permit.send(ForwardedConnection {
                stream: Box::new(channel.into_stream()),
                originator_address: originator_address.to_string(),
                originator_port: u16::try_from(originator_port).unwrap_or(0),
            });
        }
        Err(mpsc::error::TrySendError::Full(())) => {
            reply
                .reject(russh::ChannelOpenFailure::ResourceShortage)
                .await;
        }
        Err(mpsc::error::TrySendError::Closed(())) => {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
        }
    }
}

/// A port the SSH server listens on, on `127.0.0.1`, forwarding each
/// connection back here. Dropping it cancels the forward on the server.
pub struct RemoteForward {
    port: u16,
    incoming: mpsc::Receiver<ForwardedConnection>,
    session: Arc<super::SshSession>,
    alive: watch::Receiver<()>,
    runtime: tokio::runtime::Handle,
    endpoint: Endpoint,
}

impl RemoteForward {
    pub(super) fn new(
        port: u16,
        incoming: mpsc::Receiver<ForwardedConnection>,
        session: Arc<super::SshSession>,
        endpoint: Endpoint,
    ) -> Self {
        let alive = session.alive.clone();
        Self {
            port,
            incoming,
            session,
            alive,
            runtime: tokio::runtime::Handle::current(),
            endpoint,
        }
    }

    /// The port the server chose, on `127.0.0.1` on the server.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// The next connection to the forwarded port. Connections that arrived
    /// before the session ended are still handed out; after that this is
    /// [`TunnelError::ConnectionLost`].
    pub async fn accept(&mut self) -> Result<ForwardedConnection, TunnelError> {
        tokio::select! {
            biased;
            connection = self.incoming.recv() => connection
                .ok_or_else(|| self.endpoint.connection_lost(crate::LostCause::ForwardGone)),
            _ = self.alive.changed() => Err(self
                .endpoint
                .connection_lost(crate::LostCause::DuringForward)),
        }
    }
}

impl Drop for RemoteForward {
    fn drop(&mut self) {
        let port = u32::from(self.port);
        self.session
            .forwards
            .lock()
            .expect("forward table")
            .remove(&(FORWARD_LISTEN_ADDRESS.to_string(), port));
        let session = Arc::clone(&self.session);
        self.runtime.spawn(async move {
            let _ = session
                .handle
                .cancel_tcpip_forward(FORWARD_LISTEN_ADDRESS, port)
                .await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signal_ssh_does_not_name_is_other_and_is_not_sent() {
        assert_eq!(
            RemoteSignal::from(&Sig::Custom("WINCH".to_string())),
            RemoteSignal::Other
        );
        assert!(RemoteSignal::Other.to_sig().is_none());
        for signal in [
            RemoteSignal::Abrt,
            RemoteSignal::Alrm,
            RemoteSignal::Fpe,
            RemoteSignal::Hup,
            RemoteSignal::Ill,
            RemoteSignal::Int,
            RemoteSignal::Kill,
            RemoteSignal::Pipe,
            RemoteSignal::Quit,
            RemoteSignal::Segv,
            RemoteSignal::Term,
            RemoteSignal::Usr1,
            RemoteSignal::Usr2,
        ] {
            let sent = signal.to_sig().expect("a named signal");
            assert_eq!(RemoteSignal::from(&sent), signal);
        }
    }

    fn cmd_line(argv: &[&str]) -> String {
        windows_cmd_command_line(argv).unwrap()
    }

    #[test]
    fn a_cmd_line_quotes_each_argument_and_escapes_the_quotes() {
        assert_eq!(
            cmd_line(&["ffmpeg", "-i", r"C:\a b\in.mkv"]),
            r#"^"ffmpeg^" ^"-i^" ^"C:\a b\in.mkv^""#
        );
        assert_eq!(cmd_line(&["p", ""]), r#"^"p^" ^"^""#);
    }

    #[test]
    fn a_cmd_line_escapes_what_cmd_gives_a_meaning_to() {
        assert_eq!(
            cmd_line(&["p", "a&b|c<d>e(f)g^h%i%j!k"]),
            r#"^"p^" ^"a^&b^|c^<d^>e^(f^)g^^h^%i^%j^!k^""#
        );
    }

    #[test]
    fn a_cmd_line_doubles_backslashes_only_before_a_quote() {
        assert_eq!(cmd_line(&["p", r"a\b"]), r#"^"p^" ^"a\b^""#);
        assert_eq!(cmd_line(&["p", r"dir\"]), r#"^"p^" ^"dir\\^""#);
        assert_eq!(cmd_line(&["p", r#"a"b"#]), r#"^"p^" ^"a\^"b^""#);
        assert_eq!(cmd_line(&["p", r#"a\"b"#]), r#"^"p^" ^"a\\\^"b^""#);
    }

    #[test]
    fn a_cmd_line_refuses_what_it_cannot_carry() {
        let refused = |argv: &[&str]| {
            matches!(
                windows_cmd_command_line(argv),
                Err(TunnelError::Configuration(_))
            )
        };
        assert!(refused(&[]));
        assert!(refused(&[r#"pro"gram"#]));
        assert!(refused(&["p", "a\nb"]));
        assert!(refused(&["p", "a\rb"]));
        assert!(refused(&["p", "a\0b"]));
    }

    #[test]
    fn the_probe_answer_names_the_shell() {
        assert_eq!(
            shell_from_probe("\"$SHELL|C:\\WINDOWS\\system32\\cmd.exe|$PSEdition\"\r\n"),
            RemoteShell::WindowsCmd
        );
        assert_eq!(
            shell_from_probe("|%COMSPEC%|Desktop\r\n"),
            RemoteShell::PowerShell
        );
        assert_eq!(
            shell_from_probe("|%COMSPEC%|Core\n"),
            RemoteShell::PowerShell
        );
        assert_eq!(
            shell_from_probe("/bin/bash|%COMSPEC%|\n"),
            RemoteShell::Posix
        );
        assert_eq!(shell_from_probe(""), RemoteShell::Posix);
    }

    #[test]
    fn only_a_windows_version_string_is_a_windows_server() {
        assert!(ident_is_windows("SSH-2.0-OpenSSH_for_Windows_9.5"));
        assert!(!ident_is_windows("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"));
        assert!(!ident_is_windows("SSH-2.0-russh_0.66.0"));
    }

    #[test]
    fn every_argument_is_single_quoted_behind_exec() {
        assert_eq!(
            posix_command_line(&["ffmpeg", "-i", "http://127.0.0.1:1/a b"]).unwrap(),
            "exec 'ffmpeg' '-i' 'http://127.0.0.1:1/a b'"
        );
        assert_eq!(
            posix_command_line(&["printf", "it's", ""]).unwrap(),
            r"exec 'printf' 'it'\''s' ''"
        );
    }

    #[test]
    fn an_empty_argv_and_a_nul_byte_are_refused() {
        let empty: [&str; 0] = [];
        assert!(matches!(
            posix_command_line(&empty),
            Err(TunnelError::Configuration(_))
        ));
        assert!(matches!(
            posix_command_line(&["cat", "a\0b"]),
            Err(TunnelError::Configuration(_))
        ));
    }

    #[test]
    fn a_non_zero_status_and_a_signal_check_as_typed_errors() {
        assert_eq!(RemoteExit::Status(0).check(), Ok(()));
        assert_eq!(
            RemoteExit::Status(3).check(),
            Err(TunnelError::RemoteExitStatus { code: 3 })
        );
        assert_eq!(
            RemoteExit::Signal {
                signal: RemoteSignal::Kill,
                core_dumped: false,
                message: String::new(),
            }
            .check(),
            Err(TunnelError::RemoteExitSignal {
                signal: RemoteSignal::Kill,
                core_dumped: false,
            })
        );
    }

    /// The quoting survives a real POSIX shell: `sh -c` of the quoted line
    /// hands `printf` exactly the arguments it was given.
    #[cfg(unix)]
    #[tokio::test]
    async fn hostile_arguments_reach_the_program_unchanged_through_sh() {
        let hostile = hostile_arguments();
        let mut argv = vec!["printf".to_string(), "[%s]\\n".to_string()];
        argv.extend(hostile.iter().map(|argument| argument.to_string()));
        let line = posix_command_line(&argv).unwrap();
        let output = tokio::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(&line)
            .env_clear()
            .output()
            .await
            .expect("sh runs");
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            String::from_utf8(output.stdout).unwrap(),
            expected_printf_output(&hostile)
        );
    }

    #[cfg(unix)]
    pub(crate) fn hostile_arguments() -> Vec<&'static str> {
        vec![
            "plain",
            "has space",
            "  leading and trailing  ",
            "it's",
            "''",
            "\"double\"",
            "$HOME",
            "${PATH}",
            "$(echo injected)",
            "`echo injected`",
            "line one\nline two",
            "tab\there",
            "-n",
            "--",
            "-",
            "",
            "*",
            "?",
            "~",
            "#not a comment",
            "a;b|c&d",
            "back\\slash",
            "end with backslash\\",
            "!history",
            "<in >out",
        ]
    }

    #[cfg(unix)]
    pub(crate) fn expected_printf_output(arguments: &[&str]) -> String {
        arguments
            .iter()
            .map(|argument| format!("[{argument}]\n"))
            .collect()
    }
}

/// The command line a Windows server receives, against the in-process SSH
/// server double with scripted answers, so they run on every platform.
#[cfg(test)]
mod windows_server_tests {
    use super::*;
    use crate::provider::NoopTunnelObserver;
    use crate::ssh::SshTunnelProvider;
    use crate::test_support::{SshServerDouble, SshServerOptions, spec_for};

    const WINDOWS_IDENT: &str = "SSH-2.0-OpenSSH_for_Windows_9.5";
    /// What `cmd.exe` answered the probe with on OpenSSH for Windows 9.5.
    const CMD_ANSWER: &str = "\"$SHELL|C:\\WINDOWS\\system32\\cmd.exe|$PSEdition\"\r\n";

    async fn start(
        ident: Option<&str>,
        probe_answer: &str,
    ) -> (SshServerDouble, SshTunnelProvider) {
        let server = SshServerDouble::start(SshServerOptions {
            server_ident: ident.map(str::to_string),
            scripted_exec: Some(vec![(SHELL_PROBE.to_string(), probe_answer.to_string())]),
            ..SshServerOptions::default()
        })
        .await;
        let provider = SshTunnelProvider::new(
            spec_for("ssh-windows", &server.host(), server.port()),
            Arc::new(NoopTunnelObserver),
        );
        (server, provider)
    }

    async fn run(provider: &SshTunnelProvider, argv: &[&str]) {
        let mut command = provider.exec(argv).await.expect("the command starts");
        assert_eq!(command.wait().await, Ok(RemoteExit::Status(0)));
    }

    #[tokio::test]
    async fn a_windows_server_running_cmd_receives_a_cmd_line() {
        let (server, provider) = start(Some(WINDOWS_IDENT), CMD_ANSWER).await;
        let argv = ["ffmpeg", "-i", r"C:\media\a b.mkv", "-vf", "scale=1280:-2"];
        run(&provider, &argv).await;
        run(&provider, &argv).await;
        assert_eq!(provider.remote_shell().await, Ok(RemoteShell::WindowsCmd));
        let line = windows_cmd_command_line(&argv).unwrap();
        // The server is asked once, before the first command only.
        assert_eq!(
            server.remote_records().exec_commands,
            vec![SHELL_PROBE.to_string(), line.clone(), line]
        );
    }

    #[tokio::test]
    async fn a_server_that_does_not_name_windows_is_not_asked() {
        let (server, provider) = start(None, CMD_ANSWER).await;
        run(&provider, &["ffmpeg", "-version"]).await;
        assert_eq!(provider.remote_shell().await, Ok(RemoteShell::Posix));
        assert_eq!(
            server.remote_records().exec_commands,
            vec!["exec 'ffmpeg' '-version'".to_string()]
        );
    }

    #[tokio::test]
    async fn a_windows_server_running_a_posix_shell_receives_a_posix_line() {
        let (server, provider) = start(Some(WINDOWS_IDENT), "/usr/bin/bash|%COMSPEC%|\n").await;
        run(&provider, &["ffmpeg", "-version"]).await;
        assert_eq!(
            server.remote_records().exec_commands,
            vec![
                SHELL_PROBE.to_string(),
                "exec 'ffmpeg' '-version'".to_string()
            ]
        );
    }

    #[tokio::test]
    async fn a_windows_server_running_powershell_is_refused_before_any_command() {
        let (server, provider) = start(Some(WINDOWS_IDENT), "|%COMSPEC%|Desktop\r\n").await;
        let refused = provider.exec(&["ffmpeg", "-version"]).await;
        assert!(
            matches!(refused, Err(TunnelError::Configuration(_))),
            "PowerShell is refused"
        );
        assert_eq!(
            server.remote_records().exec_commands,
            vec![SHELL_PROBE.to_string()]
        );
    }
}

/// End to end, against the in-process SSH server double. Commands run with
/// `/bin/sh` on this machine, so these are Unix only.
#[cfg(all(test, unix))]
mod session_tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

    use super::tests::{expected_printf_output, hostile_arguments};
    use super::*;
    use crate::provider::NoopTunnelObserver;
    use crate::ssh::SshTunnelProvider;
    use crate::test_support::{CommandOutcome, FinishedCommand, SshServerDouble, SshServerOptions};

    async fn start(options: SshServerOptions) -> (SshServerDouble, SshTunnelProvider) {
        let server = SshServerDouble::start(options).await;
        let provider =
            SshTunnelProvider::new(server.spec("ssh-exec"), Arc::new(NoopTunnelObserver));
        (server, provider)
    }

    fn exec_options() -> SshServerOptions {
        SshServerOptions {
            allow_exec: true,
            ..SshServerOptions::default()
        }
    }

    fn forward_options() -> SshServerOptions {
        SshServerOptions {
            allow_remote_forwarding: true,
            ..SshServerOptions::default()
        }
    }

    async fn read_all(output: &mut RemoteOutput) -> io::Result<Vec<u8>> {
        let mut collected = Vec::new();
        output.read_to_end(&mut collected).await?;
        Ok(collected)
    }

    /// Read the first line a command prints, so a test knows it is running.
    async fn first_line(output: RemoteOutput) -> (String, BufReader<RemoteOutput>) {
        let mut reader = BufReader::new(output);
        let mut line = String::new();
        reader.read_line(&mut line).await.expect("first line");
        (line, reader)
    }

    async fn finished(server: &SshServerDouble, command: &str) -> FinishedCommand {
        server
            .wait_for_remote(|records| {
                records
                    .finished
                    .iter()
                    .find(|finished| finished.command == command)
                    .cloned()
            })
            .await
    }

    #[tokio::test]
    async fn hostile_arguments_reach_the_remote_program_unchanged() {
        let (server, provider) = start(exec_options()).await;
        let hostile = hostile_arguments();
        let mut argv = vec!["printf", "[%s]\\n"];
        argv.extend(hostile.iter().copied());

        let mut command = provider.exec(&argv).await.expect("exec");
        let mut stdout = command.stdout.take().expect("stdout");
        let output = read_all(&mut stdout).await.expect("stdout");
        let exit = command.wait().await.expect("exit");

        assert_eq!(exit, RemoteExit::Status(0));
        assert_eq!(
            String::from_utf8(output).expect("utf-8"),
            expected_printf_output(&hostile)
        );
        assert_eq!(
            server.remote_records().exec_commands,
            vec![posix_command_line(&argv).unwrap()]
        );
    }

    /// 64 MiB through `cat` while the reader takes its time. The writer can
    /// only get a bounded distance ahead of the reader, so neither side
    /// buffers the stream.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_large_round_trip_is_held_back_by_a_slow_reader() {
        const PAYLOAD: u64 = 64 * 1024 * 1024;
        // Everything that may sit between the writer and the reader: the
        // queues and channel buffers on both sides, the SSH windows, the
        // socket buffers and the pipes into and out of `cat`. Well under the
        // payload, so an unbounded buffer anywhere fails this.
        const MAX_AHEAD: u64 = 24 * 1024 * 1024;

        fn byte_at(position: u64) -> u8 {
            (position.wrapping_mul(31) ^ (position >> 11)) as u8
        }

        let (_server, provider) = start(exec_options()).await;
        let mut command = provider.exec(&["cat"]).await.expect("exec");
        let mut stdin = command.stdin.take().expect("stdin");
        let mut stdout = command.stdout.take().expect("stdout");

        let written = Arc::new(AtomicU64::new(0));
        let writer_progress = Arc::clone(&written);
        let writer = tokio::spawn(async move {
            let mut chunk = vec![0u8; 64 * 1024];
            let mut position = 0u64;
            while position < PAYLOAD {
                for (offset, byte) in chunk.iter_mut().enumerate() {
                    *byte = byte_at(position + offset as u64);
                }
                stdin.write_all(&chunk).await.expect("write stdin");
                position += chunk.len() as u64;
                writer_progress.store(position, Ordering::SeqCst);
            }
            stdin.shutdown().await.expect("close stdin");
        });

        let mut read = 0u64;
        let mut buffer = vec![0u8; 4096];
        loop {
            // The slow part: give the writer every chance to run ahead.
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            let ahead = written.load(Ordering::SeqCst).saturating_sub(read);
            assert!(
                ahead <= MAX_AHEAD,
                "the writer got {ahead} bytes ahead of the reader"
            );
            let count = stdout.read(&mut buffer).await.expect("read stdout");
            if count == 0 {
                break;
            }
            for (offset, byte) in buffer[..count].iter().enumerate() {
                assert_eq!(
                    *byte,
                    byte_at(read + offset as u64),
                    "byte {}",
                    read + offset as u64
                );
            }
            read += count as u64;
        }
        writer.await.expect("writer");
        assert_eq!(read, PAYLOAD);
        assert_eq!(command.wait().await, Ok(RemoteExit::Status(0)));
    }

    #[tokio::test]
    async fn stderr_stays_apart_from_stdout() {
        let (_server, provider) = start(exec_options()).await;
        let mut command = provider
            .exec(&["sh", "-c", "printf out; printf err >&2; printf more"])
            .await
            .expect("exec");
        let mut stdout = command.stdout.take().expect("stdout");
        let mut stderr = command.stderr.take().expect("stderr");
        let (out, err) = tokio::join!(read_all(&mut stdout), read_all(&mut stderr));
        assert_eq!(out.expect("stdout"), b"outmore");
        assert_eq!(err.expect("stderr"), b"err");
        assert_eq!(command.wait().await, Ok(RemoteExit::Status(0)));
    }

    #[tokio::test]
    async fn a_non_zero_exit_status_is_reported() {
        let (_server, provider) = start(exec_options()).await;
        let mut command = provider.exec(&["sh", "-c", "exit 7"]).await.expect("exec");
        let exit = command.wait().await.expect("exit");
        assert_eq!(exit, RemoteExit::Status(7));
        assert_eq!(exit.check(), Err(TunnelError::RemoteExitStatus { code: 7 }));
        // Waiting again gives the same answer.
        assert_eq!(command.wait().await, Ok(RemoteExit::Status(7)));
    }

    #[tokio::test]
    async fn an_exit_by_signal_is_reported() {
        let (_server, provider) = start(exec_options()).await;
        let mut command = provider
            .exec(&["sh", "-c", "kill -KILL $$"])
            .await
            .expect("exec");
        let exit = command.wait().await.expect("exit");
        let RemoteExit::Signal { signal, .. } = &exit else {
            panic!("expected an exit by signal, got {exit:?}");
        };
        assert_eq!(*signal, RemoteSignal::Kill);
        assert_eq!(
            exit.check(),
            Err(TunnelError::RemoteExitSignal {
                signal: RemoteSignal::Kill,
                core_dumped: false,
            })
        );
    }

    #[tokio::test]
    async fn a_signal_reaches_the_running_program() {
        let (server, provider) = start(exec_options()).await;
        let argv = ["sh", "-c", "echo ready; exec tail -f /dev/null"];
        let mut command = provider.exec(&argv).await.expect("exec");
        let (line, _stdout) = first_line(command.stdout.take().expect("stdout")).await;
        assert_eq!(line, "ready\n");

        command.signal(RemoteSignal::Term).await.expect("signal");
        let exit = command.wait().await.expect("exit");
        assert!(
            matches!(&exit, RemoteExit::Signal { signal, .. } if *signal == RemoteSignal::Term),
            "{exit:?}"
        );
        let finished = finished(&server, &posix_command_line(&argv).unwrap()).await;
        assert_eq!(finished.outcome, CommandOutcome::Signalled(15));
    }

    #[tokio::test]
    async fn terminate_ends_a_running_command() {
        let (server, provider) = start(exec_options()).await;
        let argv = ["sh", "-c", "echo ready; exec tail -f /dev/null"];
        let mut command = provider.exec(&argv).await.expect("exec");
        let (line, _stdout) = first_line(command.stdout.take().expect("stdout")).await;
        assert_eq!(line, "ready\n");

        command.terminate().await.expect("terminate");
        // The signal and the close race on the server: either ends the
        // program, and which one reports first is the server's business.
        match command.wait().await {
            Ok(RemoteExit::Signal { signal, .. }) => assert_eq!(signal, RemoteSignal::Term),
            Err(TunnelError::ChannelClosed { .. }) => {}
            other => panic!("unexpected end: {other:?}"),
        }
        let finished = finished(&server, &posix_command_line(&argv).unwrap()).await;
        assert!(
            matches!(
                finished.outcome,
                CommandOutcome::Signalled(15) | CommandOutcome::KilledOnClose
            ),
            "{finished:?}"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn two_commands_run_at_once_on_one_connection() {
        let (server, provider) = start(exec_options()).await;
        let mut first = provider.exec(&["cat"]).await.expect("exec");
        let mut second = provider.exec(&["cat"]).await.expect("exec");

        // Both are open before either is given any input.
        let mut first_in = first.stdin.take().expect("stdin");
        let mut second_in = second.stdin.take().expect("stdin");
        second_in.write_all(b"second").await.expect("write");
        first_in.write_all(b"first").await.expect("write");
        second_in.shutdown().await.expect("close");
        first_in.shutdown().await.expect("close");

        let mut first_out = first.stdout.take().expect("stdout");
        let mut second_out = second.stdout.take().expect("stdout");
        let (first_bytes, second_bytes) =
            tokio::join!(read_all(&mut first_out), read_all(&mut second_out));
        assert_eq!(first_bytes.expect("first"), b"first");
        assert_eq!(second_bytes.expect("second"), b"second");
        assert_eq!(first.wait().await, Ok(RemoteExit::Status(0)));
        assert_eq!(second.wait().await, Ok(RemoteExit::Status(0)));
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn a_lost_connection_mid_command_is_a_typed_error() {
        let (server, provider) = start(exec_options()).await;
        let argv = ["sh", "-c", "echo ready; exec tail -f /dev/null"];
        let mut command = provider.exec(&argv).await.expect("exec");
        let (line, mut stdout) = first_line(command.stdout.take().expect("stdout")).await;
        assert_eq!(line, "ready\n");

        server.drop_connections();

        let exit = command.wait().await;
        assert!(
            matches!(exit, Err(TunnelError::ConnectionLost { .. })),
            "{exit:?}"
        );
        let mut rest = Vec::new();
        let error = stdout
            .read_to_end(&mut rest)
            .await
            .expect_err("a cut-short stream must not look complete");
        assert!(
            matches!(
                tunnel_error_of(&error),
                Some(TunnelError::ConnectionLost { .. })
            ),
            "{error:?}"
        );
        // The double saw the connection go and killed the program.
        let finished = finished(&server, &posix_command_line(&argv).unwrap()).await;
        assert_eq!(finished.outcome, CommandOutcome::KilledOnClose);

        // The next command reconnects, as a dial does.
        let mut again = provider
            .exec(&["sh", "-c", "exit 0"])
            .await
            .expect("exec after reconnect");
        assert_eq!(again.wait().await, Ok(RemoteExit::Status(0)));
        assert_eq!(server.connections(), 2);
    }

    /// sshd without a pty sends no signal when a channel goes: the program
    /// sees end-of-file on stdin and runs on. Here it waits for that
    /// end-of-file and then exits with its own status.
    #[tokio::test]
    async fn without_close_kills_a_lost_connection_only_closes_stdin() {
        let (server, provider) = start(SshServerOptions {
            close_kills_command: false,
            ..exec_options()
        })
        .await;
        let argv = ["sh", "-c", "echo ready; cat >/dev/null; exit 7"];
        let mut command = provider.exec(&argv).await.expect("exec");
        let (line, _stdout) = first_line(command.stdout.take().expect("stdout")).await;
        assert_eq!(line, "ready\n");

        server.drop_connections();

        let finished = finished(&server, &posix_command_line(&argv).unwrap()).await;
        assert_eq!(finished.outcome, CommandOutcome::Exited(7));
    }

    #[tokio::test]
    async fn a_server_that_refuses_exec_gives_exec_refused() {
        let (server, provider) = start(SshServerOptions::default()).await;
        let refused = provider.exec(&["true"]).await;
        assert!(
            matches!(refused, Err(TunnelError::ExecRefused { .. })),
            "{:?}",
            refused.err()
        );
        assert_eq!(server.remote_records().exec_commands, vec!["exec 'true'"]);
        // A refusal is the server's answer, not a dead session.
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn a_remote_forward_reports_the_chosen_port_and_carries_two_connections() {
        let (server, provider) = start(forward_options()).await;
        let mut forward = provider.forward_remote().await.expect("forward");
        assert_ne!(forward.port(), 0);
        assert_eq!(server.remote_records().forward_ports, vec![forward.port()]);

        for greeting in [&b"first"[..], &b"second"[..]] {
            // The test plays a program on the server connecting to the port.
            let mut peer = tokio::net::TcpStream::connect(("127.0.0.1", forward.port()))
                .await
                .expect("connect to the forwarded port");
            let mut inbound = forward.accept().await.expect("accept");
            assert_eq!(inbound.originator_address, "127.0.0.1");
            assert_eq!(
                inbound.originator_port,
                peer.local_addr().expect("peer address").port()
            );

            peer.write_all(greeting).await.expect("peer writes");
            let mut received = vec![0u8; greeting.len()];
            inbound
                .stream
                .read_exact(&mut received)
                .await
                .expect("inbound reads");
            assert_eq!(received, greeting);

            inbound
                .stream
                .write_all(b"reply")
                .await
                .expect("inbound writes");
            inbound.stream.shutdown().await.expect("inbound closes");
            let mut reply = Vec::new();
            peer.read_to_end(&mut reply).await.expect("peer reads");
            assert_eq!(reply, b"reply");
        }
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn a_server_that_refuses_forwarding_gives_forward_refused() {
        let (server, provider) = start(SshServerOptions::default()).await;
        let refused = provider.forward_remote().await;
        assert!(
            matches!(refused, Err(TunnelError::ForwardRefused { .. })),
            "{:?}",
            refused.err().map(|error| error.to_string())
        );
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn dropping_a_remote_forward_cancels_it_on_the_server() {
        let (server, provider) = start(forward_options()).await;
        let forward = provider.forward_remote().await.expect("forward");
        let port = forward.port();
        drop(forward);

        // The double records the cancel only after it has dropped the listener.
        server
            .wait_for_remote(|records| records.cancelled_forwards.contains(&port).then_some(()))
            .await;
        // The session is untouched; another forward opens on it.
        let again = provider.forward_remote().await.expect("second forward");
        assert_ne!(again.port(), 0);
        assert_eq!(server.connections(), 1);
    }

    #[tokio::test]
    async fn a_forward_whose_connection_is_lost_says_so() {
        let (server, provider) = start(forward_options()).await;
        let mut forward = provider.forward_remote().await.expect("forward");
        server.drop_connections();
        let accepted = forward.accept().await;
        assert!(
            matches!(accepted, Err(TunnelError::ConnectionLost { .. })),
            "{:?}",
            accepted.err()
        );
    }
}
