//! Why this endpoint ended a stream or a connection

use std::{
    error::Error,
    fmt::{self, Display},
    sync::Arc,
};

use crate::{
    proto::{frame::SettingsError, headers::HeaderError, push::InvalidPushId},
    quic::{InvalidStreamId, TransportFault},
};

/// Why this endpoint ended a stream or a connection
#[derive(Debug, Clone)]
pub enum ErrorCause {
    /// This endpoint's settings do not fit a SETTINGS frame
    SettingsFrame,
    /// The peer opened a second control stream
    SecondControlStream,
    /// The peer opened a second QPACK encoder stream
    SecondEncoderStream,
    /// The peer opened a second QPACK decoder stream
    SecondDecoderStream,
    /// A stream ended inside a frame
    IncompleteFrame,
    /// The peer ended its control stream
    ControlStreamClosed,
    /// The peer sent a second SETTINGS frame
    SecondSettings,
    /// QPACK could not decode received trailers
    DecodeTrailers,
    /// QPACK could not encode trailers
    EncodeTrailers,
    /// The request has no valid header form
    RequestHeaders,
    /// QPACK could not encode headers
    EncodeHeaders,
    /// QPACK could not decode received headers
    DecodeHeaders,
    /// The client is done with the connection
    ClosedByClient,
    /// The server is done with the connection
    ClosedByServer,
    /// The server opened a bidirectional stream
    ServerBidirectionalStream,
    /// The stream ended before any response headers
    NoResponseHeaders,
    /// The response began with another frame than HEADERS
    ResponseNotHeaders,
    /// The request began with another frame than HEADERS
    RequestNotHeaders,
    /// The stream ended before any request headers
    NoRequestHeaders,
    /// The response headers are malformed
    MalformedResponse,
    /// The trailers are malformed
    MalformedTrailers,
    /// A stream's type could not be decoded
    StreamType,
    /// The peer asked this endpoint to stop its control stream
    ControlStreamStopped {
        /// The peer's code
        code: u64,
    },
    /// The peer reset its control stream
    ControlStreamReset {
        /// The peer's code
        code: u64,
    },
    /// The quic implementation failed a control stream for a cause h3 has no name for
    ControlStream(Arc<dyn Error + Send + Sync>),
    /// The quic implementation failed
    Transport(TransportFault),
    /// A frame came before the peer's SETTINGS
    BeforeSettings(FrameKind),
    /// A frame that no control stream carries
    NotOnControlStream(FrameKind),
    /// A frame that a server's peer may not send on its control stream
    NotForServer(FrameKind),
    /// A frame that a client's peer may not send on its control stream
    NotForClient(FrameKind),
    /// A frame that is out of place on a request stream
    UnexpectedFrame(FrameKind),
    /// A GOAWAY named a stream that is not a request
    GoawayNotRequest {
        /// The stream named
        id: u64,
    },
    /// A GOAWAY named a later stream than the one before it
    GoawayIncreased {
        /// The identifier received
        id: u64,
        /// The identifier received before it
        previous: u64,
    },
    /// The request headers are malformed
    MalformedRequest(Arc<HeaderError>),
    /// A frame carried an invalid stream id
    InvalidStreamId(InvalidStreamId),
    /// A frame carried an invalid push id
    InvalidPushId(InvalidPushId),
    /// A SETTINGS frame is invalid
    Settings(SettingsError),
    /// A frame type that HTTP/3 reserves from HTTP/2
    ForbiddenFrame {
        /// The frame's type
        ty: u64,
    },
    /// A frame's payload does not match its fields
    FramePayload,
    /// A frame that is held whole declared more payload than is accepted
    PayloadTooLarge {
        /// The frame's type
        ty: u64,
        /// The declared length
        len: u64,
    },
    /// The next frame was asked for before the last one's payload was read
    UnreadPayload,
}

impl Display for ErrorCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SettingsFrame => f.write_str("error when creating settings frame"),
            Self::SecondControlStream => f.write_str("got two control streams"),
            Self::SecondEncoderStream => f.write_str("got two encoder streams"),
            Self::SecondDecoderStream => f.write_str("got two decoder streams"),
            Self::IncompleteFrame => f.write_str("received incomplete frame"),
            Self::ControlStreamClosed => f.write_str("control stream was closed"),
            Self::SecondSettings => f.write_str("second settings frame received"),
            Self::DecodeTrailers => f.write_str("Failed to decode trailers"),
            Self::EncodeTrailers => f.write_str("Failed to encode trailers"),
            Self::RequestHeaders => f.write_str("Failed to build request headers"),
            Self::EncodeHeaders => f.write_str("Failed to encode headers"),
            Self::DecodeHeaders => f.write_str("Failed to decode headers"),
            Self::ClosedByClient => f.write_str("Connection closed by client"),
            Self::ClosedByServer => f.write_str("Connection was closed by the server"),
            Self::ServerBidirectionalStream => f.write_str("client received a server-initiated bidirectional stream"),
            Self::NoResponseHeaders => f.write_str("Stream finished without receiving response headers"),
            Self::ResponseNotHeaders => f.write_str("First response frame is not headers"),
            Self::RequestNotHeaders => f.write_str("first request frame is not headers"),
            Self::NoRequestHeaders => f.write_str("stream terminated without headers"),
            Self::MalformedResponse => f.write_str("Received malformed header"),
            Self::MalformedTrailers => f.write_str("malformed request"),
            Self::StreamType => f.write_str("Unexpected end parsing varint"),
            Self::ControlStreamStopped { code } => write!(
                f,
                "control stream was requested to stop sending with error code {}",
                code
            ),
            Self::ControlStreamReset { code } => {
                write!(f, "control stream was reset with error code {}", code)
            }
            Self::ControlStream(error) => {
                write!(f, "an error occurred on the control stream {}", error)
            }
            Self::Transport(fault) => fault.fmt(f),
            Self::BeforeSettings(frame) => write!(f, "received frame {} before settings", frame),
            Self::NotOnControlStream(frame) => {
                write!(f, "received unexpected frame {} on control stream", frame)
            }
            Self::NotForServer(frame) => write!(f, "on server control stream: {}", frame),
            Self::NotForClient(frame) => write!(f, "on client control stream: {}", frame),
            Self::UnexpectedFrame(frame) => write!(f, "unexpected frame: {}", frame),
            Self::GoawayNotRequest { id } => {
                write!(f, "non-request StreamId in a GoAway frame: {}", id)
            }
            Self::GoawayIncreased { id, previous } => write!(
                f,
                "received a GoAway ({}) greater than the former one ({})",
                id, previous
            ),
            Self::MalformedRequest(error) => write!(f, "Malformed request with error: {}", error),
            Self::InvalidStreamId(id) => write!(f, "invalid stream id: {}", id),
            Self::InvalidPushId(id) => write!(f, "invalid push id: {}", id),
            Self::Settings(error) => error.fmt(f),
            Self::ForbiddenFrame { ty } => {
                write!(f, "received a forbidden frame with number {}", ty)
            }
            Self::FramePayload => f.write_str(
                "frame payload that contains additional bytes after the identified fields or a frame payload that terminates before the end of the identified fields",
            ),
            Self::PayloadTooLarge { ty, len } => write!(
                f,
                "payload of {} bytes is too large for frame 0x{:x}",
                len, ty
            ),
            Self::UnreadPayload => {
                f.write_str("next frame requested before the payload was read")
            }
        }
    }
}

/// A received frame, as an [`ErrorCause`] names it
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FrameKind {
    /// DATA
    Data {
        /// Payload bytes
        len: usize,
    },
    /// HEADERS
    Headers {
        /// Encoded bytes
        len: usize,
    },
    /// CANCEL_PUSH
    CancelPush {
        /// The push named
        id: u64,
    },
    /// SETTINGS
    Settings,
    /// PUSH_PROMISE
    PushPromise {
        /// The push named
        id: u64,
    },
    /// GOAWAY
    Goaway {
        /// The stream or push named
        id: u64,
    },
    /// MAX_PUSH_ID
    MaxPushId {
        /// The push named
        id: u64,
    },
    /// The header of a WebTransport stream
    WebTransportStream {
        /// The session it belongs to
        session: u64,
    },
    /// A reserved frame type
    Grease,
}

impl Display for FrameKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Data { len } => write!(f, "Data: {} bytes", len),
            Self::Headers { len } => write!(f, "Headers({} entries)", len),
            Self::CancelPush { id } => write!(f, "CancelPush(push {})", id),
            Self::Settings => f.write_str("Settings"),
            Self::PushPromise { id } => write!(f, "PushPromise({})", id),
            Self::Goaway { id } => write!(f, "GoAway({})", id),
            Self::MaxPushId { id } => write!(f, "MaxPushId(push {})", id),
            Self::WebTransportStream { session } => {
                write!(f, "WebTransportStream(SessionId({}))", session)
            }
            Self::Grease => f.write_str("Grease()"),
        }
    }
}
