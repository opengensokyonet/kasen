//! Reading the first ClientHello of a connection.
//!
//! [`read_first_client_hello`] is a `nitori_call` operation: `#[call]`
//! generates [`ReadFirstClientHello`] and its extension trait.

// The generated items have no documentation comments; the module
// documentation above describes them.
#![allow(missing_docs)]

use super::offers_tls13;
use crate::{
    alert::{AlertDescription, CallsForAlert},
    crypto_stream::CryptoInput,
    handshake::{HandshakeError, LegacySessionIdError},
    message::{
        HandshakeMessage, MessageLimits, ReceivedMessageType,
        client_hello::{
            ClientHello,
            codec::{ReadClientHelloError, read_client_hello},
        },
        codec::{ReadHandshakeMessageError, read_expected_handshake_message},
    },
};
use bytes::Bytes;
use nitori_call::{LentAccess, call};
use nitori_io::Read;
use snafu::Snafu;

/// The first ClientHello of a connection, read at Initial by
/// [`read_first_client_hello`]: the message as it arrived and the
/// ClientHello decoded from it.
///
/// If it offers TLS 1.3, its legacy_session_id is empty, as QUIC requires
/// (RFC 9001 §8.4). If not, the handshake refuses it by its version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FirstClientHello {
    encoded: HandshakeMessage,
    client_hello: ClientHello<Bytes>,
}

/// The owned parts of a [`FirstClientHello`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FirstClientHelloParts {
    /// The message as received, including the handshake header.
    pub encoded: HandshakeMessage,
    /// The ClientHello decoded from that message.
    pub client_hello: ClientHello<Bytes>,
}

impl FirstClientHello {
    /// The message as it arrived, which goes into the transcript.
    pub const fn encoded(&self) -> &HandshakeMessage {
        &self.encoded
    }

    /// The ClientHello decoded from [`FirstClientHello::encoded`].
    pub const fn client_hello(&self) -> &ClientHello<Bytes> {
        &self.client_hello
    }

    /// The message and the ClientHello decoded from it.
    pub fn into_parts(self) -> FirstClientHelloParts {
        FirstClientHelloParts {
            encoded: self.encoded,
            client_hello: self.client_hello,
        }
    }
}

/// How reading the first ClientHello fails with an alert.
#[derive(Debug, Snafu)]
pub enum ReadFirstClientHelloError {
    /// The handshake message could not be collected.
    #[snafu(display("handshake message read failed"))]
    Message {
        /// The failure.
        source: ReadHandshakeMessageError<!>,
    },
    /// The message is not a ClientHello that could be read.
    #[snafu(display("ClientHello read failed"))]
    ClientHello {
        /// The failure.
        source: ReadClientHelloError,
    },
}

impl CallsForAlert for ReadFirstClientHelloError {
    /// The alert of the source.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::Message { source } => source.alert(),
            Self::ClientHello { source } => source.alert(),
        }
    }
}

/// Reads the first ClientHello of a connection from the CRYPTO bytes at
/// Initial, within `limits`.
///
/// It needs no state of a handshake, so a server can read the ClientHello
/// before the connection exists, and hand it to the handshake through
/// [`FirstMessageSource`](crate::server::handshake::FirstMessageSource). A
/// ClientHello sent again after a HelloRetryRequest is read by the
/// handshake.
///
/// # Errors
///
/// [`HandshakeError::Alert`] when the message cannot be collected or is not
/// a ClientHello, [`HandshakeError::ProtocolViolation`] when it offers TLS 1.3
/// and its legacy_session_id is not empty, and [`HandshakeError::Transport`]
/// with the failure of the input.
#[call]
pub async fn read_first_client_hello<W: CryptoInput>(
    host: &mut impl LentAccess<Family = W>,
    limits: MessageLimits,
) -> Result<FirstClientHello, HandshakeError<ReadFirstClientHelloError, <W as Read>::Error>> {
    let encoded =
        read_expected_handshake_message(host, limits, None, &[ReceivedMessageType::ClientHello])
            .await
            .map_err(|error| match error.split_host_error() {
                Ok(source) => alert(ReadFirstClientHelloError::Message { source }),
                Err(source) => HandshakeError::Transport { source },
            })?;
    let client_hello = read_client_hello(&mut encoded.encoded().clone())
        .map_err(|source| alert(ReadFirstClientHelloError::ClientHello { source }))?;
    check_received_session_id(&client_hello).map_err(|source| {
        HandshakeError::ProtocolViolation {
            source: source.into(),
        }
    })?;
    Ok(FirstClientHello {
        encoded,
        client_hello,
    })
}

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

/// Checks that a ClientHello as received does not ask for the middlebox
/// compatibility mode (RFC 9001 §8.4).
///
/// One that does not offer TLS 1.3 passes: in earlier versions the field
/// resumes a session, and the handshake refuses it by its version.
fn check_received_session_id(hello: &ClientHello<Bytes>) -> Result<(), LegacySessionIdError> {
    if !offers_tls13(hello) {
        return Ok(());
    }
    LegacySessionIdError::check(*hello.legacy_session_id())
}
