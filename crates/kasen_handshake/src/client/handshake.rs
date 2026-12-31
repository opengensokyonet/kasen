//! The client's handshake as one function.
//!
//! [`handshake`](fn@handshake) runs from the ClientHello until the
//! connection closes, since the server may send session tickets at any time
//! after the handshake completes. It takes the connection, an access whose
//! family is a [`ClientConnection`], and a [`ClientHandshakeConfiguration`]:
//! the backend, the capabilities of [`client`](crate::client), a certificate
//! verifier and the server to connect to. See
//! [`handshake`](crate::handshake) for how it fails.
//!
//! [`record_handshake`] stops after the client's Finished, returning a
//! [`TicketReception`] to the record layer for post-handshake messages.
//! [`check_configuration`] prepares the offer before either handshake.

// The items `#[capability]` generates have no documentation comments; the
// traits describe their methods.
#![allow(missing_docs)]

use crate::{
    client::{
        ServerTarget,
        checks::{
            client_hello::EarlyDataOffered, encrypted_extensions::EarlyDataOutcome,
            server_hello::ServerHelloRead,
        },
        offering::{InvalidOfferError, Offering, PreparedOffer},
    },
    crypto::TlsCrypto,
    crypto_stream::{CryptoInput, CryptoLevel, CryptoOutput},
    extension::{
        OpaqueData,
        alpn::{ProtocolName, ProtocolNameList},
    },
    handshake::{CryptoReceiveWindow, HandshakeError, ReturnedHandshakeError, RunHandshakeError},
    message::MessageLimits,
    resumption::ResumptionScope,
    schedule::{Exporter, OneRttTrafficSecrets},
    verify::{CertificateVerifier, SubjectPublicKey},
};
use alloc::sync::Arc;
use bytes::Bytes;
use core::{
    pin::Pin,
    task::{Context, Poll},
};
use nitori_call::{LentAccess, ReceiverAccess, ReceiverFamily, capability};
use nitori_crypto::AeadAlgorithm;
use nitori_io::{Read, Write};
use snafu::{ResultExt, Snafu};

mod alerts;
mod function;

pub use alerts::ClientAlertError;
pub use function::{
    RecordHandshakeCompleted, TicketReception, handshake, record_handshake,
    record_handshake_with_auth,
};

/// The connection's side of the transport parameters, as a client's
/// handshake asks for it.
#[capability]
pub trait ClientTransport: ReceiverFamily {
    /// A failure, such as TRANSPORT_PARAMETER_ERROR.
    type Error;

    /// The client's own transport parameters, for the ClientHello.
    fn local<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> OpaqueData<Bytes>
    where
        Self: 'v;

    /// Returns the [`ResumptionScope`] used to look up stored tickets for
    /// this connection when building the ClientHello.
    fn resumption_scope<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> ResumptionScope
    where
        Self: 'v;

    /// Checks `peer`, the server's `quic_transport_parameters`, against
    /// what the connection sent and received, such as the connection IDs
    /// (RFC 9000 §7.3), records them, and returns the [`ResumptionScope`]
    /// under which newly received tickets should be stored.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn peer<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
    ) -> Result<ResumptionScope, Self::Error>
    where
        Self: 'v;
}

/// The fixed choices of a client's handshake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientHandshakeSettings {
    /// The limits on the messages the client receives.
    pub limits: MessageLimits,
    /// Whether to offer 0-RTT when the ticket allows it. Defaults to false
    /// for both QUIC and TLS records. Enable only for replay-safe data
    /// (RFC 8446 §8). Record transports must also enable early output.
    pub early_data: bool,
}

#[test]
fn client_handshake_settings_disable_early_data_by_default() {
    assert!(!ClientHandshakeSettings::default().early_data);
}

/// Who the server is, as the client knows it once the handshake completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServerIdentity {
    /// The server authenticated in this handshake with the certificate of
    /// this key, verified for the target.
    Verified(SubjectPublicKey),
    /// The server authenticated with the PSK of a ticket; the identity is
    /// the one the connection of the ticket verified.
    Resumed(SubjectPublicKey),
}

/// Everything a client's handshake asks of the connection, on one family:
/// the CRYPTO bytes it reads and writes, the moves of their levels, and the
/// transport parameters.
///
/// It is implemented for every family with [`CryptoInput`],
/// [`CryptoOutput`] and [`ClientTransport`] whose failures to read, to move
/// the input's level and to write convert into the error of
/// [`ClientTransport`]; the three conversions are its methods.
pub trait ClientHandshakeCapability: CryptoInput + CryptoOutput + ClientTransport {
    /// Converts a failure to read CRYPTO bytes.
    fn convert_read_error(error: <Self as Read>::Error) -> <Self as ClientTransport>::Error;

    /// Converts a failure to move the input to a level.
    fn convert_level_error(
        error: <Self as CryptoInput>::LevelError,
    ) -> <Self as ClientTransport>::Error;

    /// Converts a failure to write CRYPTO bytes.
    fn convert_write_error(error: <Self as Write<()>>::Error) -> <Self as ClientTransport>::Error;
}

impl<W> ClientHandshakeCapability for W
where
    W: CryptoInput + CryptoOutput + ClientTransport,
    <W as Read>::Error: Into<<W as ClientTransport>::Error>,
    <W as CryptoInput>::LevelError: Into<<W as ClientTransport>::Error>,
    <W as Write<()>>::Error: Into<<W as ClientTransport>::Error>,
{
    fn convert_read_error(error: <W as Read>::Error) -> <W as ClientTransport>::Error {
        error.into()
    }

    fn convert_level_error(error: <W as CryptoInput>::LevelError) -> <W as ClientTransport>::Error {
        error.into()
    }

    fn convert_write_error(error: <W as Write<()>>::Error) -> <W as ClientTransport>::Error {
        error.into()
    }
}

/// Everything the client's handshake function asks of the connection: beyond
/// the CRYPTO bytes and the transport parameters, what the connection takes
/// from the handshake.
///
/// `C` is the backend, and `F` the failure the connection may be closed with,
/// the same as in the [`HandshakeError`] of the handshake.
#[capability]
pub trait ClientConnection<C: TlsCrypto, F>:
    ClientHandshakeCapability + CryptoReceiveWindow
{
    /// Whether the record adapter can send early data and EndOfEarlyData.
    fn record_early_data_enabled<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> bool
    where
        Self: 'v,
    {
        let _ = view;
        false
    }

    /// Switch the record writer to handshake keys after sealing EndOfEarlyData.
    fn end_early_output<'v>(view: Pin<&mut Self::ReceiverView<'v>>)
    where
        Self: 'v,
    {
        let _ = view;
    }

    /// Installs the 0-RTT key and what the ticket remembers of the server,
    /// or learns that the ClientHello does not offer 0-RTT, once the
    /// ClientHello is written.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn early_data<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Stops sending 0-RTT, which the server rejected, with a
    /// HelloRetryRequest or in EncryptedExtensions (RFC 9001 §4.6.2). It is
    /// called at most once, and only after 0-RTT was offered.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn reject_early_data<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Installs the Handshake keys, once the ServerHello is read. The
    /// connection opens its window at Handshake, of at least
    /// `receive_window` bytes.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the window is too small,
    /// which [`check_configuration`] tells beforehand.
    fn handshake_keys<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        hello: ServerHelloRead,
        receive_window: usize,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Completes the handshake, once the client's Finished is written:
    /// installs the 1-RTT keys, and opens the window at 1-RTT, of at least
    /// `receive_window` bytes. `aead` is that of the cipher suite.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the connection has closed
    /// and, as for [`handshake_keys`](Self::handshake_keys), when the window
    /// is too small.
    fn complete<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        aead: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<C>,
        receive_window: usize,
    ) -> Result<(), <Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// The error a use of the connection fails with once it has a reason to
    /// close, whoever gave it, or `None` while it is open. It is `Some`
    /// whenever [`poll_closing`](ClientConnection::poll_closing) is ready.
    fn closed<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Option<<Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Ready with the connection's error once it has a reason to close: also
    /// when it had one before the first call, and on every later call. From
    /// then on [`closed`](Self::closed) gives the same error.
    ///
    /// Until then the task of the latest call is woken when the connection
    /// gets a reason to close. That is apart from the task of a waiting read,
    /// as a function may wait for both. The connection may let go of the task
    /// when the access is dropped.
    ///
    /// The handshake function waits for it beside each service outside the
    /// connection, so that a close ends the function although the service
    /// has not answered. It does not wait for it beside a read of CRYPTO
    /// bytes: the connection itself wakes a waiting read when it closes, and
    /// the read fails.
    fn poll_closing<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        cx: &mut Context<'_>,
    ) -> Poll<<Self as ClientTransport>::Error>
    where
        Self: 'v;

    /// Closes the connection, which is open, for `error`: with its alert,
    /// with PROTOCOL_VIOLATION, or as the connection's own error says.
    fn fail<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        error: &HandshakeError<F, <Self as ClientTransport>::Error>,
    ) where
        Self: 'v;
}

/// What a client's handshake has once it has read EncryptedExtensions, which
/// [`ClientConnection::complete`] takes: the negotiated application protocol
/// and the 0-RTT outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedExtensionsRead {
    /// The application protocol the server selected, if any.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// Whether offered 0-RTT was accepted or rejected (RFC 9001 §4.6.2, §5.6).
    pub early_data: EarlyDataOutcome,
}

/// What a client's handshake has once it has verified the server's Finished,
/// which [`ClientConnection::complete`] takes: the 1-RTT traffic secrets,
/// exporter and authenticated server identity.
pub struct ServerFinishedRead<C: TlsCrypto> {
    /// The 1-RTT traffic secrets.
    pub secrets: OneRttTrafficSecrets,
    /// The connection's exporter.
    pub exporter: Exporter<C>,
    /// How the server authenticated and its public key.
    pub identity: ServerIdentity,
}

/// What a client's handshake is run with.
#[derive(Clone, Debug)]
pub struct ClientHandshakeConfiguration<B, F, K, V, Z, G, U> {
    /// The cryptographic backend, a [`TlsCrypto`].
    pub backend: B,
    /// What the ClientHello offers, an [`Offering`].
    pub offering: F,
    /// The tickets kept for each server, a
    /// [`ClientTicketStore`](crate::client::ticket::ClientTicketStore).
    pub tickets: K,
    /// Verifies the server's certificate, a [`CertificateVerifier`].
    pub verifier: V,
    /// The time, a [`Clock`](crate::clock::Clock).
    pub clock: Z,
    /// Receives the secrets, a [`KeyLog`](crate::key_log::KeyLog); `()` for
    /// none.
    pub key_log: G,
    /// Configures the connection for the application protocol the server
    /// selected, a
    /// [`ProtocolConfiguration`](crate::handshake::ProtocolConfiguration);
    /// `()` for no change.
    pub protocol_configuration: U,
    /// The server to connect to.
    pub target: ServerTarget,
    /// The application protocols to offer, in order of preference.
    pub application_protocols: Option<ProtocolNameList<Bytes>>,
    /// The fixed choices.
    pub settings: ClientHandshakeSettings,
}

/// A mistake in what the host set up for a client's handshake.
///
/// `W` is the connection's failure to provide a receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(client_handshake_configuration_error))]
pub enum ClientHandshakeConfigurationError<W> {
    /// The window at Initial does not hold the longest message allowed.
    #[snafu(display("receive window at Initial too small"))]
    InitialWindow {
        /// The connection's answer.
        source: W,
    },
    /// The window at Handshake does not hold the longest message allowed.
    #[snafu(display("receive window at Handshake too small"))]
    HandshakeWindow {
        /// The connection's answer.
        source: W,
    },
    /// The window at 1-RTT does not hold the longest NewSessionTicket
    /// allowed.
    #[snafu(display("receive window at 1-RTT too small"))]
    OneRttWindow {
        /// The connection's answer.
        source: W,
    },
    /// The offering leaves nothing to offer, or contradicts itself.
    #[snafu(display("offer cannot be made"))]
    Offer {
        /// What is wrong with it.
        source: InvalidOfferError,
    },
}

/// Checks what the host set up for a client's handshake on `io` with
/// `config`: the receive windows of every level, and what the ClientHello
/// offers.
///
/// The handshake uses the returned [`PreparedOffer`] without asking the
/// [`Offering`] again. The check reads nothing, takes no ticket and changes
/// nothing, so it can be repeated. It does not say whether the connection
/// is open.
///
/// # Errors
///
/// [`ClientHandshakeConfigurationError`].
#[allow(clippy::type_complexity)]
pub fn check_configuration<W, B, F, K, V, Z, G, U>(
    io: &mut impl LentAccess<Family = W>,
    config: &ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
) -> Result<PreparedOffer<B, F::Attempt>, ClientHandshakeConfigurationError<W::WindowError>>
where
    W: CryptoReceiveWindow,
    F: Offering<B>,
    V: CertificateVerifier,
{
    use client_handshake_configuration_error::*;
    let mut check = |level| {
        let required = config.settings.limits.client_receive_window(level);
        io.with(|view| W::check_receive_window(view.into_pin(), level, required))
    };
    check(CryptoLevel::Initial).context(InitialWindowSnafu)?;
    check(CryptoLevel::Handshake).context(HandshakeWindowSnafu)?;
    check(CryptoLevel::OneRtt).context(OneRttWindowSnafu)?;
    config
        .offering
        .offer(&config.backend, &config.target, &config.verifier.support())
        .context(OfferSnafu)
}

/// The failure of a client's handshake with the verifier `V`, which the
/// connection and the caller share.
pub type SharedClientAlertError<V> = Arc<ClientAlertError<<V as CertificateVerifier>::Error>>;

/// How [`handshake`](fn@handshake) fails on the access `A` with the
/// configuration `G`, the shared failure `F` and the connection's error `E`.
pub type RunClientHandshakeError<A, G, F, E> = RunHandshakeError<
    ReturnedHandshakeError<
        A,
        G,
        ClientHandshakeConfigurationError<
            <<A as ReceiverAccess>::Family as CryptoReceiveWindow>::WindowError,
        >,
    >,
    F,
    E,
>;
