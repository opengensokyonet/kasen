//! What the handshake functions of both sides share, and how a handshake
//! fails.
//!
//! [`server::handshake`](fn@crate::server::handshake) and
//! [`client::handshake`](fn@crate::client::handshake) run the handshake of
//! a side from its first message to its last. They take the connection as an
//! access by value, lent on every poll, and the side's configuration.
//!
//! Before it reads or writes any handshake data, a function checks what the
//! host set up. A mistake there ends it with
//! [`RunHandshakeError::Configuration`], which gives the connection and the
//! configuration back: the connection is still open, and the host may correct
//! the mistake and run the handshake again. Every later failure is
//! [`RunHandshakeError::Handshake`]. It is reported to the connection, which
//! closes, unless the connection had closed before.
//!
//! The functions are conveniences. They are written with the public parts of
//! this crate alone: the messages, the checks of
//! [`server`](crate::server) and [`client::checks`](crate::client::checks)
//! and the key schedule those lead to. An application that needs another
//! order writes its own function with the same parts.
//!
//! While a function waits for a service outside the connection, such as a
//! signature or the verification of a certificate, it also waits for the
//! connection to close, with `poll_closing` of
//! [`ServerConnection`](crate::server::handshake::ServerConnection) or
//! [`ClientConnection`](crate::client::handshake::ClientConnection). A
//! function of the application's own does the same, or it stays until the
//! service answers although the connection has closed. In every poll it asks
//! the service first, and `poll_closing` while the service is pending. Before
//! it reports a failure with `fail` it asks `closed`: when the connection has
//! closed already, that error is the failure, and nothing is reported. A close
//! after `complete` is not a failure.
//!
//! Dropping the future of a service cancels the request: nobody takes its
//! answer any more. What it had done by then, such as recording a ticket as
//! used, may stay.
//!
//! A handshake fails with a [`HandshakeError`]: with an alert, with a
//! [`ProtocolViolationError`] for the connection to close with
//! PROTOCOL_VIOLATION, or with the connection's own error.

use crate::{
    alert::{AlertDescription, CallsForAlert},
    crypto_stream::CryptoLevel,
    extension::{alpn::ProtocolName, early_data::MaxEarlyDataSize},
    message::LegacySessionId,
};
use bytes::Bytes;
use core::{fmt, pin::Pin};
use nitori_call::{ReceiverFamily, capability};
use snafu::Snafu;

/// How a handshake fails: with an alert, with a violation of QUIC's rules
/// for TLS, or with a failure of the connection's receivers.
///
/// `F` is the role's failure, which names its alert; in QUIC the alert
/// closes the connection with the error code `0x0100` plus the alert
/// description (RFC 9001 §4.8). `E` is the error of the connection, which
/// the receivers report, such as CRYPTO_BUFFER_EXCEEDED or
/// TRANSPORT_PARAMETER_ERROR.
#[derive(Debug, Snafu)]
pub enum HandshakeError<F, E> {
    /// The handshake ends with the alert `source` calls for.
    #[snafu(display("handshake failed"))]
    Alert {
        /// The failure.
        source: F,
    },
    /// The peer broke a rule RFC 9001 sets for TLS in QUIC: the connection
    /// closes with PROTOCOL_VIOLATION.
    #[snafu(display("peer violated the QUIC rules for TLS"))]
    ProtocolViolation {
        /// The rule.
        source: ProtocolViolationError,
    },
    /// A receiver of the connection failed.
    #[snafu(display("connection failed during the handshake"))]
    Transport {
        /// The connection's error.
        source: E,
    },
}

impl<F: CallsForAlert, E> HandshakeError<F, E> {
    /// The alert to close with, or `None` when the connection closes with a
    /// transport error instead.
    pub fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::Alert { source } => Some(source.alert()),
            Self::ProtocolViolation { .. } | Self::Transport { .. } => None,
        }
    }
}

impl<F, E> HandshakeError<F, E> {
    /// The role's failure, if the handshake ends with an alert.
    pub fn failure(&self) -> Option<&F> {
        match self {
            Self::Alert { source } => Some(source),
            Self::ProtocolViolation { .. } | Self::Transport { .. } => None,
        }
    }

    /// The rule the peer broke, if the connection closes with
    /// PROTOCOL_VIOLATION.
    pub fn protocol_violation(&self) -> Option<&ProtocolViolationError> {
        match self {
            Self::ProtocolViolation { source } => Some(source),
            Self::Alert { .. } | Self::Transport { .. } => None,
        }
    }

    /// The connection's error, if a receiver failed.
    pub fn transport(&self) -> Option<&E> {
        match self {
            Self::Transport { source } => Some(source),
            Self::Alert { .. } | Self::ProtocolViolation { .. } => None,
        }
    }

    /// Converts the role's failure with `failure` and the connection's error
    /// with `transport`; a broken rule stays as it is.
    ///
    /// A failure of an operation that runs before the handshake, such as
    /// reading the first ClientHello, converts this way into the failure of
    /// the handshake.
    pub fn map<G, D>(
        self,
        failure: impl FnOnce(F) -> G,
        transport: impl FnOnce(E) -> D,
    ) -> HandshakeError<G, D> {
        match self {
            Self::Alert { source } => HandshakeError::Alert {
                source: failure(source),
            },
            Self::ProtocolViolation { source } => HandshakeError::ProtocolViolation { source },
            Self::Transport { source } => HandshakeError::Transport {
                source: transport(source),
            },
        }
    }
}

/// A rule of RFC 9001 for TLS in QUIC that the peer broke, which the
/// connection closes with PROTOCOL_VIOLATION.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum ProtocolViolationError {
    /// A NewSessionTicket allows 0-RTT with another max_early_data_size than
    /// 0xffffffff (RFC 9001 §4.6.1, MUST).
    #[snafu(transparent)]
    MaxEarlyDataSize {
        /// The size.
        source: MaxEarlyDataSizeError,
    },
    /// A ClientHello has a non-empty legacy_session_id, which asks for the
    /// middlebox compatibility mode (RFC 9001 §8.4, SHOULD).
    #[snafu(transparent)]
    LegacySessionId {
        /// The session ID.
        source: LegacySessionIdError,
    },
    /// The server sent a CertificateRequest after the handshake, which asks
    /// for post-handshake client authentication (RFC 9001 §4.4, MUST).
    #[snafu(display("CertificateRequest after the handshake"))]
    PostHandshakeCertificateRequest,
}

/// The max_early_data_size of a NewSessionTicket is not 0xffffffff.
///
/// It is constructed only when the check fails, so the size is never
/// [`MaxEarlyDataSize::QUIC`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("max_early_data_size {} in QUIC", size.get()))]
pub struct MaxEarlyDataSizeError {
    size: MaxEarlyDataSize,
}

impl MaxEarlyDataSizeError {
    /// Checks that `size` is [`MaxEarlyDataSize::QUIC`].
    pub(crate) fn check(size: MaxEarlyDataSize) -> Result<(), Self> {
        if size == MaxEarlyDataSize::QUIC {
            return Ok(());
        }
        Err(Self { size })
    }

    /// The size the ticket stated.
    pub const fn size(self) -> MaxEarlyDataSize {
        self.size
    }
}

/// The legacy_session_id of a ClientHello is not empty.
///
/// It is constructed only when the check fails, so the session ID is never
/// empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("ClientHello legacy_session_id of {} bytes in QUIC", session_id.as_bytes().len()))]
pub struct LegacySessionIdError {
    session_id: LegacySessionId,
}

impl LegacySessionIdError {
    /// Checks that `session_id` is empty (RFC 9001 §8.4).
    ///
    /// [`CheckedClientHello::check`](crate::server::hello::CheckedClientHello::check)
    /// makes this check on the ClientHello the layers hand over. A server
    /// whose layers can fail or replace the session ID also makes it on a
    /// second ClientHello as received, before it opens the layers.
    ///
    /// # Errors
    ///
    /// The session ID, if it is not empty.
    pub fn check(session_id: LegacySessionId) -> Result<(), Self> {
        if session_id == LegacySessionId::EMPTY {
            return Ok(());
        }
        Err(Self { session_id })
    }

    /// The session ID the ClientHello carried.
    pub const fn session_id(&self) -> &LegacySessionId {
        &self.session_id
    }
}

/// The room a connection has for the CRYPTO bytes it receives, as the host
/// set it up.
///
/// CRYPTO has no flow control: a connection that receives more than it can
/// buffer closes with CRYPTO_BUFFER_EXCEEDED (RFC 9000 §7.5), so a window
/// smaller than the longest message of its level fails midway.
#[capability]
pub trait CryptoReceiveWindow: ReceiverFamily {
    /// A window that is not large enough, or is not provided for.
    type WindowError;

    /// Checks that the window of `level`, if it is open, or what the
    /// connection was given to open it with holds `required` bytes.
    ///
    /// It opens no window and changes nothing. A handshake asks with
    /// [`MessageLimits::server_receive_window`](crate::message::MessageLimits::server_receive_window)
    /// or
    /// [`MessageLimits::client_receive_window`](crate::message::MessageLimits::client_receive_window).
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn check_receive_window<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        level: CryptoLevel,
        required: usize,
    ) -> Result<(), Self::WindowError>
    where
        Self: 'v;
}

/// Changes the configuration of a connection of the family `W` for the
/// application protocol the handshake negotiated, such as the scheduling and
/// the buffers of its streams.
///
/// A handshake function calls it once, as soon as the protocol is known:
/// before the connection has keys that let the application send or receive,
/// but for 0-RTT a client sent, whose streams exist by then. `()` changes
/// nothing. `E` is the error of the connection.
pub trait ProtocolConfiguration<W: ReceiverFamily, E> {
    /// Configures the connection for `protocol`, `None` when the client
    /// offered no application protocols.
    ///
    /// # Errors
    ///
    /// The error the connection closes with.
    fn configure<'v>(
        self,
        view: Pin<&mut W::ReceiverView<'v>>,
        protocol: Option<&ProtocolName<Bytes>>,
    ) -> Result<(), E>
    where
        W: 'v;
}

impl<W: ReceiverFamily, E> ProtocolConfiguration<W, E> for () {
    fn configure<'v>(
        self,
        _view: Pin<&mut W::ReceiverView<'v>>,
        _protocol: Option<&ProtocolName<Bytes>>,
    ) -> Result<(), E>
    where
        W: 'v,
    {
        Ok(())
    }
}

/// How a handshake function ends without a completed handshake.
///
/// `R` gives back what the function took, a [`ReturnedHandshakeError`]; `F`
/// is the side's failure, and `E` the error of the connection, as in
/// [`HandshakeError`].
#[derive(Debug, Snafu)]
pub enum RunHandshakeError<R, F, E> {
    /// The host's configuration has a mistake. No handshake data was read or
    /// written, and the connection is open.
    #[snafu(display("handshake not started"))]
    Configuration {
        /// The mistake, with the connection and the configuration.
        source: R,
    },
    /// The handshake failed, or the connection closed before it completed.
    /// The connection has a reason to close, or closes as for a handshake
    /// given up.
    #[snafu(display("handshake not completed"))]
    Handshake {
        /// The failure.
        source: HandshakeError<F, E>,
    },
}

/// A mistake in what the host set up for a handshake, with what the handshake
/// function took.
///
/// Dropping `io` gives the handshake up, as dropping the future of the
/// function does; keeping the error does not, though the connection goes on
/// and may close meanwhile.
#[derive(Snafu)]
#[snafu(display("handshake configuration cannot be used"))]
pub struct ReturnedHandshakeError<I, C, H> {
    /// The connection.
    pub io: I,
    /// The configuration, unchanged.
    pub config: C,
    /// What is wrong.
    pub source: H,
}

/// Shows the mistake alone, so `I` and `C` need not be [`Debug`](fmt::Debug).
impl<I, C, H: fmt::Debug> fmt::Debug for ReturnedHandshakeError<I, C, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReturnedHandshakeError")
            .field("source", &self.source)
            .finish_non_exhaustive()
    }
}
