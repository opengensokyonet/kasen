use crate::record::AlertLevel;
use kasen_handshake::{
    alert::AlertDescription as Alert,
    message::{
        key_update::PostHandshakeError, new_session_ticket::codec::ReadNewSessionTicketError,
    },
    schedule::record::UnsupportedHashError,
};
use nitori_call::Receiver;
use nitori_crypto::{
    AeadAlgorithm, AeadInputTooLongError, AeadKeyLengthMismatchError, AeadOpenError,
};
use nitori_io::{Flush, Read, Write};
use snafu::Snafu;

/// The stream preserves all three transport error types.
pub type StreamError<I> = TlsError<
    <<I as Receiver>::Family as Read>::Error,
    <<I as Receiver>::Family as Write<()>>::Error,
    <<I as Receiver>::Family as Flush>::Error,
>;

/// Failures of a TLS stream. All except WriteClosed terminate both directions.
#[derive(Debug, Snafu)]
pub enum TlsError<R, W, F> {
    /// Transport read failed.
    #[snafu(display("transport read failed"))]
    Read {
        /// Underlying failure.
        source: R,
    },
    /// Transport write failed.
    #[snafu(display("transport write failed"))]
    Write {
        /// Underlying failure.
        source: W,
    },
    /// Transport flush failed.
    #[snafu(display("transport flush failed"))]
    Flush {
        /// Underlying failure.
        source: F,
    },
    /// Transport stopped accepting bytes.
    #[snafu(display("transport stopped accepting bytes"))]
    WriteZero,
    /// Transport EOF before close_notify.
    #[snafu(display("transport EOF before close_notify"))]
    Truncated,
    /// The peer sent a fatal alert or closed during the handshake.
    #[snafu(display("peer sent {level:?} alert {description:?}"))]
    PeerAlert {
        /// The level as transmitted, even for errors marked as warnings.
        level: AlertLevel,
        /// Received alert description.
        description: Alert,
    },
    /// Record processing failed.
    #[snafu(transparent)]
    Record {
        /// Underlying failure.
        source: RecordError,
    },
    /// Connection already terminated.
    #[snafu(display("connection already terminated"))]
    Closed,
    /// Write half already closed.
    #[snafu(display("write half already closed"))]
    WriteClosed,
}

impl<R, W, F> TlsError<R, W, F> {
    /// Alert to send for a local failure. Never echoes a peer alert.
    pub fn alert(&self) -> Option<Alert> {
        match self {
            Self::Record { source } => Some(source.alert()),
            _ => None,
        }
    }
}

/// Protocol and key failures with their RFC 8446 alert mappings.
#[derive(Debug, Snafu)]
pub enum RecordError {
    /// A plaintext, inner plaintext or ciphertext exceeded its limit.
    #[snafu(display("record length {len} exceeds {limit}"))]
    Overflow {
        /// Fragment length.
        len: usize,
        /// Maximum permitted size.
        limit: usize,
    },
    /// The content type is unknown or invalid in this epoch.
    #[snafu(display("unexpected content type {kind}"))]
    ContentType {
        /// Content type code.
        kind: u8,
    },
    /// A handshake or alert fragment was empty.
    #[snafu(display("empty fragment of type {kind}"))]
    Empty {
        /// Content type code.
        kind: u8,
    },
    /// Missing inner content type.
    #[snafu(display("missing inner content type"))]
    Padding,
    /// A ChangeCipherSpec arrived before ClientHello or after Finished.
    #[snafu(display("ChangeCipherSpec outside the compatibility window"))]
    ChangeCipherSpec,
    /// A ChangeCipherSpec must be exactly one byte.
    #[snafu(display("ChangeCipherSpec length {len}"))]
    ChangeCipherSpecLength {
        /// Declared length.
        len: usize,
    },
    /// The compatibility byte was not 1.
    #[snafu(display("invalid ChangeCipherSpec byte {value}"))]
    ChangeCipherSpecValue {
        /// Received compatibility byte.
        value: u8,
    },
    /// TLS 1.3 only permits plaintext ChangeCipherSpec records.
    #[snafu(display("encrypted ChangeCipherSpec"))]
    ProtectedChangeCipherSpec,
    /// More than one dummy record during the handshake.
    #[snafu(display("repeated ChangeCipherSpec"))]
    RepeatedChangeCipherSpec,
    /// The handshake warning budget has been exhausted.
    #[snafu(display("too many user_canceled alerts during handshake"))]
    HandshakeWarningLimit,
    /// The peer sent too many records without application data.
    #[snafu(display("too many records without application data"))]
    ControlRecordLimit,
    /// Too many key updates without delivering application data.
    #[snafu(display("too many consecutive key updates"))]
    KeyUpdateLimit,
    /// Handshake record boundary required.
    #[snafu(display("handshake record boundary required"))]
    Boundary,
    /// An alert level other than warning or fatal.
    #[snafu(display("invalid alert level {value}"))]
    InvalidAlertLevel {
        /// Received level byte.
        value: u8,
    },
    /// The fragment did not contain exactly one two-byte alert.
    #[snafu(display("malformed alert of length {len}"))]
    AlertLength {
        /// Fragment length.
        len: usize,
    },
    /// Missing authentication tag.
    #[snafu(display("missing authentication tag"))]
    MissingTag,
    /// Record authentication failed.
    #[snafu(context(false), display("record authentication failed"))]
    Open {
        /// Underlying failure.
        source: AeadOpenError,
    },
    /// Record encryption failed.
    #[snafu(context(false), display("record encryption failed"))]
    Seal {
        /// Underlying failure.
        source: AeadInputTooLongError,
    },
    /// Traffic secret hash unavailable.
    #[snafu(context(false), display("traffic secret hash unavailable"))]
    Hash {
        /// Underlying failure.
        source: UnsupportedHashError,
    },
    /// The backend does not support the negotiated AEAD.
    #[snafu(display("unsupported record algorithm {algorithm:?}"))]
    Algorithm {
        /// Negotiated algorithm.
        algorithm: AeadAlgorithm,
    },
    /// Invalid record key.
    #[snafu(context(false), display("invalid record key"))]
    Key {
        /// Underlying failure.
        source: AeadKeyLengthMismatchError,
    },
    /// Record key usage exhausted.
    #[snafu(display("record key usage exhausted"))]
    Exhausted,
    /// Invalid post-handshake message.
    #[snafu(context(false), display("invalid post-handshake message"))]
    PostHandshake {
        /// Underlying failure.
        source: PostHandshakeError,
    },
    /// Invalid NewSessionTicket.
    #[snafu(context(false), display("invalid NewSessionTicket"))]
    Ticket {
        /// Underlying failure.
        source: ReadNewSessionTicketError,
    },
}

impl RecordError {
    /// Alert corresponding to this error.
    pub fn alert(&self) -> Alert {
        match self {
            Self::Overflow { .. } => Alert::RECORD_OVERFLOW,
            Self::MissingTag | Self::Open { .. } => Alert::BAD_RECORD_MAC,
            Self::Boundary
            | Self::ContentType { .. }
            | Self::Empty { .. }
            | Self::ChangeCipherSpec
            | Self::ChangeCipherSpecLength { .. }
            | Self::ChangeCipherSpecValue { .. }
            | Self::ProtectedChangeCipherSpec
            | Self::RepeatedChangeCipherSpec
            | Self::HandshakeWarningLimit
            | Self::ControlRecordLimit
            | Self::KeyUpdateLimit
            | Self::Padding => Alert::UNEXPECTED_MESSAGE,
            Self::InvalidAlertLevel { .. } => Alert::ILLEGAL_PARAMETER,
            Self::AlertLength { .. } => Alert::DECODE_ERROR,
            Self::PostHandshake { source } => source.alert(),
            Self::Ticket { source } => source.alert(),
            Self::Exhausted
            | Self::Seal { .. }
            | Self::Key { .. }
            | Self::Hash { .. }
            | Self::Algorithm { .. } => Alert::INTERNAL_ERROR,
        }
    }
}

/// Additional failures of handshakes with a client identity or early output.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum HandshakeIoError<E> {
    /// An underlying TLS stream failure.
    #[snafu(transparent)]
    Stream {
        /// Stream error.
        source: E,
    },
    /// The complete early application request must fit in the ticket.
    #[snafu(display("early request of {len} bytes exceeds ticket limit {}", limit.get()))]
    EarlyDataLimit {
        /// Requested application bytes.
        len: usize,
        /// Ticket allowance.
        limit: kasen_handshake::extension::early_data::MaxEarlyDataSize,
    },
    /// Handshake-time authentication of the client failed.
    #[snafu(display("client authentication failed"))]
    ClientAuth {
        /// Certificate or proof failure.
        source: kasen_handshake::client_auth::ClientAuthError,
    },
}
impl<R, W, F> HandshakeIoError<TlsError<R, W, F>> {
    /// Alert to send for this local failure.
    pub fn alert(&self) -> Option<Alert> {
        match self {
            Self::Stream { source } => source.alert(),
            Self::EarlyDataLimit { .. } => None,
            Self::ClientAuth { source } => Some(source.alert()),
        }
    }
}
