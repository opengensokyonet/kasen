//! The client's handshake engine.
//!
//! [`ClientHandshake`] is the start state of a TLS 1.3 handshake for a QUIC
//! client connecting to a [`ServerTarget`], and implements
//! [`ClientHandshakeSteps`]. Like the server's engine, it owns the backend
//! and the client's capabilities, and each step receives the connection as
//! one access, lent on every poll, whose family has the
//! [`ClientHandshakeCapability`] (see [`engine`](crate::engine)): the
//! CRYPTO streams and a [`ClientTransport`], which gives the client's
//! transport parameters and checks the server's.
//!
//! The steps go:
//!
//! 1. [`write_client_hello`](ClientHandshakeSteps::write_client_hello)
//!    takes what to offer from the [`Offering`] and a ticket from the
//!    [`ClientTicketStore`], and writes the ClientHello at Initial, with the
//!    binder of the ticket; the hello names psk_dhe_ke with or without a
//!    ticket, for the server to send tickets. When it offers 0-RTT, it
//!    returns [`EarlyDataOffered`].
//! 2. [`read_server_hello`](ClientHandshakeSteps::read_server_hello) reads
//!    one message at Initial: either a HelloRetryRequest, returning
//!    [`ServerHelloReadOutcome::HelloRetryRequest`] with
//!    [`HelloRetryRequestRead`], or the ServerHello, returning
//!    [`ServerHelloReadOutcome::ServerHello`] with [`ServerHelloRead`].
//! 3. [`write_retry_client_hello`](ClientHandshakeSteps::write_retry_client_hello)
//!    follows a HelloRetryRequest: it generates a new key share if asked,
//!    writes the second ClientHello without `early_data` (RFC 9846 §4.3.10),
//!    and binds any matching ticket over the transcript containing the
//!    HelloRetryRequest.
//! 4. [`read_retried_server_hello`](ClientHandshakeSteps::read_retried_server_hello)
//!    reads the ServerHello after the second ClientHello, rejecting a second
//!    HelloRetryRequest or a changed cipher suite, and returns
//!    [`ServerHelloRead`].
//! 5. [`read_encrypted_extensions`](ClientHandshakeSteps::read_encrypted_extensions)
//!    moves both streams to Handshake, reads EncryptedExtensions, checks the
//!    application protocol and 0-RTT outcome, hands the server's transport
//!    parameters to the connection, and returns [`EncryptedExtensionsRead`].
//! 6. [`read_server_finished`](ClientHandshakeSteps::read_server_finished)
//!    authenticates the server: with its certificate, verified by the
//!    [`CertificateVerifier`], and CertificateVerify, whose scheme must fit
//!    the certificate's key; or with the PSK the server accepted, keeping
//!    the identity the ticket recorded. It verifies the server's Finished
//!    and returns [`ServerFinishedRead`].
//! 7. [`write_client_finished`](ClientHandshakeSteps::write_client_finished)
//!    writes an empty Certificate when the server asked for one (currently only
//!    [`ClientCertificateSelection<Presented = !>`], such as
//!    [`NoClientCertificate`](crate::client::identity::NoClientCertificate), is
//!    supported, so no client CertificateVerify is sent) and writes its own
//!    Finished.
//! 8. [`read_tickets`](ClientHandshakeSteps::read_tickets) moves both
//!    streams to 1-RTT and keeps the tickets of the NewSessionTicket
//!    messages the server sends, for as long as it runs; a ticket that
//!    allows 0-RTT with a max_early_data_size other than 0xffffffff ends it
//!    with [`HandshakeError::ProtocolViolation`] (RFC 9001 §4.6.1), and so
//!    does a CertificateRequest (§4.4).
//!
//! A failure ends the handshake with a [`HandshakeError`].
//!
//! Each step is also a `nitori_call` operation for every
//! [`ClientHandshakeSteps`], through [`write_client_hello_step`],
//! [`read_server_hello_step`], [`write_retry_client_hello_step`],
//! [`read_retried_server_hello_step`], [`read_encrypted_extensions_step`],
//! [`read_server_finished_step`], [`write_client_finished_step`] and
//! [`read_tickets_step`]: `#[call]` generates their operation structs
//! ([`WriteClientHelloStep`] and so on), each with a `new` constructor
//! taking the state, and their extension traits. `#[capability]` generates
//! `ClientTransportExt` and `ClientTransportViewExt`.

// The generated items have no documentation comments; the module
// documentation above describes them.
#![allow(missing_docs)]

use crate::{
    alert::{AlertDescription, CallsForAlert},
    cipher_suite::{CipherSuite, SupportedSuite},
    client::{
        ServerTarget,
        identity::ClientCertificateSelection,
        offering::{InvalidOfferError, Offer, OfferAttempt, Offering},
        ticket::{ClientTicketStore, StoredTicket},
    },
    clock::Clock,
    code_point::{ByteCodePointList, CodePointList},
    crypto::TlsCrypto,
    engine::{
        CryptoInput, CryptoInputExt as _, CryptoLevel, CryptoOutput, CryptoOutputExt as _,
        HandshakeError, MaxEarlyDataSizeError, ProtocolViolationError, ResumptionScope, encode,
        split_read, split_write,
    },
    extension::{
        BlockEntry, ExtensionType, OpaqueData,
        alpn::{ProtocolName, ProtocolNameList},
        cookie::Cookie,
        key_share::{ClientShares, KeyShareEntry},
        pre_shared_key::{
            InvalidOfferedPsksError, OfferedPsks, PskBinderEntry, PskIdentity, PskIndex,
        },
        psk_key_exchange_modes::PskKeyExchangeMode,
        server_name::ServerName,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HandshakeType, HelloRandom, LegacySessionId, MessageLimits,
        ReceivedMessageType,
        certificate::{
            Certificate, CertificateFormat, CertificateList,
            codec::{ReadCertificateError, read_certificate, write_certificate},
        },
        certificate_request::codec::{ReadCertificateRequestError, read_certificate_request},
        certificate_verify::codec::read_certificate_verify,
        client_hello::{
            ClientHello, ClientHelloExtension, InvalidClientHelloError, codec::write_client_hello,
        },
        codec::{ReadHandshakeMessageError, read_expected_handshake_message},
        encrypted_extensions::{
            EncryptedExtensionsExtension,
            codec::{ReadEncryptedExtensionsError, read_encrypted_extensions},
        },
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension,
            codec::{ReadNewSessionTicketError, read_new_session_ticket},
        },
        server_hello::{
            HelloRetryRequestExtension, ServerHelloMessage,
            codec::{ReadServerHelloMessageError, read_server_hello_message},
        },
    },
    role::Client,
    schedule::{
        Authentication, CertificateVerifyError, Exporter, FinishedError, HandshakeSecret,
        HandshakeTrafficSecrets, MainSecret, OneRttTrafficSecrets, PskEarlySecret, ResumptionPsk,
        ResumptionSecret, Transcript, UnofferedPskError, ZeroRttSendTrafficSecret,
    },
    vector::LengthOutOfRangeError,
    verify::{CertificateVerifier, SubjectPublicKey, public_key::SchemeKeyMismatchError},
    version::ProtocolVersion,
};
use alloc::{collections::BTreeSet, vec, vec::Vec};
use bytes::Bytes;
use core::pin::Pin;
use nitori_call::{LentAccess, ReceiverAccess, ReceiverFamily, call, capability};
use nitori_crypto::AeadAlgorithm;
use nitori_crypto::{
    CompleteError, HashAlgorithm, KeyExchange, KeyGenerationFailedError, NamedGroup, Random,
    RandomError, Secret, SignatureScheme, StartedExchange, Supported,
};
use nitori_io::{Read, Write, calls::WriteAllExt as _, error::WriteZeroError};
use snafu::Snafu;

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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClientHandshakeSettings {
    /// The limits on the messages the client receives.
    pub limits: MessageLimits,
    /// Whether to offer 0-RTT when the ticket allows it.
    pub early_data: bool,
}

impl Default for ClientHandshakeSettings {
    fn default() -> Self {
        Self {
            limits: MessageLimits::default(),
            early_data: true,
        }
    }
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

/// What became of the 0-RTT a client offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EarlyDataOutcome {
    /// The client did not offer 0-RTT.
    NotOffered,
    /// The server accepted it.
    Accepted,
    /// The server rejected it: the connection resets what it sent in 0-RTT
    /// (RFC 9001 §4.6.2).
    Rejected,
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

/// The steps of a client's handshake, implemented by the engine's start
/// state.
///
/// As for the server's
/// [`ServerHandshakeSteps`](crate::server::engine::ServerHandshakeSteps):
/// each step takes the state the step before returned by value, with the
/// connection as an access whose family `W` has the
/// [`ClientHandshakeCapability`], and returns what the connection installs
/// with the state of the next step. Every step fails with the same
/// [`HandshakeError`].
///
/// The steps are async functions of the trait, so code generic over the
/// trait cannot name their futures, nor require that they be `Send`.
#[allow(async_fn_in_trait)]
pub trait ClientHandshakeSteps: Sized {
    /// The backend, which the exporter keeps.
    type Crypto: TlsCrypto;

    /// The client's failure, which names its alert.
    type AlertError: CallsForAlert;

    /// The state after the first ClientHello is written.
    type ClientHelloWrittenState;

    /// The state after a HelloRetryRequest is read.
    type HelloRetryRequestReadState;

    /// The state after the second ClientHello is written following a
    /// HelloRetryRequest.
    type RetriedClientHelloWrittenState;

    /// The state after the ServerHello is read.
    type ServerHelloReadState;

    /// The state after EncryptedExtensions is read.
    type EncryptedExtensionsReadState;

    /// The state after the server's Finished is verified.
    type ServerFinishedReadState;

    /// The state after the client's Finished is written.
    type ClientHandshakeCompletedState;

    /// Writes the first ClientHello; returns what 0-RTT needs when it
    /// offers 0-RTT.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_client_hello<W: ClientHandshakeCapability>(
        self,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(Option<EarlyDataOffered>, Self::ClientHelloWrittenState), StepError<Self, W>>;

    /// Reads the ServerHello or HelloRetryRequest at Initial.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn read_server_hello<W: ClientHandshakeCapability>(
        state: Self::ClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloReadOutcome<Self::HelloRetryRequestReadState, Self::ServerHelloReadState>,
        StepError<Self, W>,
    >;

    /// Writes the second ClientHello in response to a HelloRetryRequest.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_retry_client_hello<W: ClientHandshakeCapability>(
        state: Self::HelloRetryRequestReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::RetriedClientHelloWrittenState, StepError<Self, W>>;

    /// Reads the ServerHello sent in response to the second ClientHello.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_retried_server_hello<W: ClientHandshakeCapability>(
        state: Self::RetriedClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerHelloRead, Self::ServerHelloReadState), StepError<Self, W>>;

    /// Moves both streams to Handshake, reads EncryptedExtensions, checks the
    /// application protocol and 0-RTT outcome, and passes the server's
    /// transport parameters to the connection.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_encrypted_extensions<W: ClientHandshakeCapability>(
        state: Self::ServerHelloReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(EncryptedExtensionsRead, Self::EncryptedExtensionsReadState), StepError<Self, W>>;

    /// Authenticates the server and verifies its Finished message, yielding
    /// the 1-RTT traffic secrets, exporter and server identity.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    #[allow(clippy::type_complexity)]
    async fn read_server_finished<W: ClientHandshakeCapability>(
        state: Self::EncryptedExtensionsReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        (
            ServerFinishedRead<Self::Crypto>,
            Self::ServerFinishedReadState,
        ),
        StepError<Self, W>,
    >;

    /// Writes an empty Certificate if requested and the client's Finished.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn write_client_finished<W: ClientHandshakeCapability>(
        state: Self::ServerFinishedReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::ClientHandshakeCompletedState, StepError<Self, W>>;

    /// Moves both streams to 1-RTT and keeps the tickets the server sends;
    /// it ends only when it fails.
    ///
    /// # Errors
    ///
    /// As [`HandshakeError`] describes.
    async fn read_tickets<W: ClientHandshakeCapability>(
        state: Self::ClientHandshakeCompletedState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<!, StepError<Self, W>>;
}

/// How a step of `E` fails on the family `W`.
type StepError<E, W> =
    HandshakeError<<E as ClientHandshakeSteps>::AlertError, <W as ClientTransport>::Error>;

/// What [`ClientHandshakeSteps::write_client_hello`] returns when the
/// ClientHello offers 0-RTT: the secret to send 0-RTT with, and what the
/// ticket remembers of the server.
#[doc(alias = "ZeroRttSendTrafficSecret")]
pub struct EarlyDataOffered {
    /// The AEAD of the ticket's cipher suite.
    pub aead: AeadAlgorithm,
    /// The 0-RTT secret.
    pub secret: ZeroRttSendTrafficSecret,
    /// The server's transport parameters of the ticket's connection, which
    /// 0-RTT keeps to (RFC 9000 §7.4.1).
    pub transport_parameters: Bytes,
    /// The application protocol of the ticket's connection.
    pub application_protocol: Option<ProtocolName<Bytes>>,
}

/// What [`ClientHandshakeSteps::read_server_hello`] returns when the
/// server sends a HelloRetryRequest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HelloRetryRequestRead {
    /// The cipher suite the server selected.
    pub cipher_suite: CipherSuite,
    /// The key exchange group the server asked for, if any.
    pub key_share_group: Option<NamedGroup>,
    /// Whether the HelloRetryRequest carried a cookie.
    pub has_cookie: bool,
}

/// What [`ClientHandshakeSteps::read_server_hello`] read: either a
/// HelloRetryRequest (which rejects any offered 0-RTT, RFC 9001 §4.6.2,
/// §5.6) or the ServerHello itself.
pub enum ServerHelloReadOutcome<R, S> {
    /// The server sent a HelloRetryRequest.
    HelloRetryRequest(HelloRetryRequestRead, R),
    /// The server sent a ServerHello with Handshake traffic secrets.
    ServerHello(ServerHelloRead, S),
}

/// What [`ClientHandshakeSteps::read_server_hello`] or
/// [`ClientHandshakeSteps::read_retried_server_hello`] returns: the Handshake
/// traffic secrets.
#[doc(alias = "HandshakeTrafficSecrets")]
pub struct ServerHelloRead {
    /// The AEAD of the cipher suite, for every later secret.
    pub aead: AeadAlgorithm,
    /// The Handshake traffic secrets.
    pub secrets: HandshakeTrafficSecrets,
}

/// What [`ClientHandshakeSteps::read_encrypted_extensions`] returns:
/// the negotiated application protocol and the 0-RTT outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncryptedExtensionsRead {
    /// The application protocol the server selected, if any.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// Whether offered 0-RTT was accepted or rejected (RFC 9001 §4.6.2, §5.6).
    pub early_data: EarlyDataOutcome,
}

/// What [`ClientHandshakeSteps::read_server_finished`] returns: the
/// 1-RTT traffic secrets, exporter and authenticated server identity.
pub struct ServerFinishedRead<C: TlsCrypto> {
    /// The 1-RTT traffic secrets.
    pub secrets: OneRttTrafficSecrets,
    /// The connection's exporter.
    pub exporter: Exporter<C>,
    /// How the server authenticated and its public key.
    pub identity: ServerIdentity,
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::write_client_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn write_client_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
) -> Result<
    (
        Option<EarlyDataOffered>,
        <E as ClientHandshakeSteps>::ClientHelloWrittenState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    tls.write_client_hello(host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_server_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_server_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ClientHelloWrittenState,
) -> Result<
    ServerHelloReadOutcome<
        <E as ClientHandshakeSteps>::HelloRetryRequestReadState,
        <E as ClientHandshakeSteps>::ServerHelloReadState,
    >,
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_server_hello(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::write_retry_client_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn write_retry_client_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::HelloRetryRequestReadState,
) -> Result<<E as ClientHandshakeSteps>::RetriedClientHelloWrittenState, StepError<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::write_retry_client_hello(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_retried_server_hello`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_retried_server_hello_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::RetriedClientHelloWrittenState,
) -> Result<
    (
        ServerHelloRead,
        <E as ClientHandshakeSteps>::ServerHelloReadState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_retried_server_hello(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_encrypted_extensions`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_encrypted_extensions_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ServerHelloReadState,
) -> Result<
    (
        EncryptedExtensionsRead,
        <E as ClientHandshakeSteps>::EncryptedExtensionsReadState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_encrypted_extensions(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_server_finished`].
///
/// # Errors
///
/// As the step's.
#[call]
#[allow(clippy::type_complexity)]
pub async fn read_server_finished_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::EncryptedExtensionsReadState,
) -> Result<
    (
        ServerFinishedRead<<E as ClientHandshakeSteps>::Crypto>,
        <E as ClientHandshakeSteps>::ServerFinishedReadState,
    ),
    StepError<E, W>,
>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_server_finished(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::write_client_finished`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn write_client_finished_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ServerFinishedReadState,
) -> Result<<E as ClientHandshakeSteps>::ClientHandshakeCompletedState, StepError<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::write_client_finished(state, host).await
}

/// A step of a client's handshake as an operation: see
/// [`ClientHandshakeSteps::read_tickets`].
///
/// # Errors
///
/// As the step's.
#[call]
pub async fn read_tickets_step<W, E>(
    host: &mut impl LentAccess<Family = W>,
    state: <E as ClientHandshakeSteps>::ClientHandshakeCompletedState,
) -> Result<!, StepError<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    E::read_tickets(state, host).await
}

/// How a client's handshake fails with an alert.
///
/// `V` is the failure of the certificate verifier.
#[derive(Debug, Snafu)]
#[snafu(module(client_alert_error), visibility(pub(crate)))]
pub enum ClientAlertError<V> {
    /// The offering leaves nothing to offer.
    #[snafu(display("nothing to offer"))]
    Offer {
        /// The failure.
        source: InvalidOfferError,
    },
    /// A key share could not be generated.
    #[snafu(display("key share generation failed"))]
    KeyGeneration {
        /// The failure.
        source: KeyGenerationFailedError,
    },
    /// The backend gave no random bytes.
    #[snafu(display("random generation failed"))]
    Random {
        /// The failure.
        source: RandomError,
    },
    /// A list of the offer does not fit the ClientHello.
    #[snafu(display("offered list too long"))]
    OfferList {
        /// The failure.
        source: LengthOutOfRangeError,
    },
    /// The ticket cannot be offered as a PSK identity.
    #[snafu(display("ticket cannot be offered"))]
    TicketIdentity {
        /// The failure.
        source: LengthOutOfRangeError,
    },
    /// The PSK of the ticket does not fit `pre_shared_key`.
    #[snafu(display("pre_shared_key too long"))]
    OfferedPsks {
        /// The failure.
        source: InvalidOfferedPsksError,
    },
    /// The ClientHello does not fit its extension block.
    #[snafu(display("ClientHello invalid"))]
    ClientHello {
        /// The failure.
        source: InvalidClientHelloError,
    },
    /// A handshake message could not be collected.
    #[snafu(display("handshake message read failed"))]
    Message {
        /// The failure.
        source: ReadHandshakeMessageError<!>,
    },
    /// The ServerHello or HelloRetryRequest could not be read.
    #[snafu(display("ServerHello read failed"))]
    ServerHello {
        /// The failure.
        source: ReadServerHelloMessageError,
    },
    /// A second HelloRetryRequest arrived (RFC 9846 §4.2.4).
    #[snafu(display("second HelloRetryRequest"))]
    SecondRetry,
    /// The server did not select TLS 1.3 in `supported_versions`: it
    /// selected another version, or, without the extension, a version
    /// before TLS 1.3 (RFC 9846 §4.2.3, §4.3.1).
    #[snafu(display("server selected {version:?}, not TLS 1.3"))]
    Version {
        /// The selected version, `None` without the extension.
        version: Option<ProtocolVersion>,
    },
    /// The server echoed another legacy_session_id (RFC 9846 §4.2.3).
    #[snafu(display("legacy_session_id_echo differs from the ClientHello"))]
    SessionIdEcho,
    /// The server selected a cipher suite the client did not offer.
    #[snafu(display("server selected {suite:?}, which was not offered"))]
    UnofferedSuite {
        /// The suite.
        suite: CipherSuite,
    },
    /// The ServerHello selected another cipher suite than the
    /// HelloRetryRequest (RFC 9846 §4.2.4).
    #[snafu(display("ServerHello suite {suite:?} differs from the HelloRetryRequest's"))]
    RetrySuite {
        /// The suite of the ServerHello.
        suite: CipherSuite,
    },
    /// The HelloRetryRequest asked for a group the client did not list, or
    /// one it already shared (RFC 9846 §4.3.8).
    #[snafu(display("HelloRetryRequest asked for {group:?}"))]
    RetryGroup {
        /// The group.
        group: NamedGroup,
    },
    /// The HelloRetryRequest would not change the ClientHello
    /// (RFC 9846 §4.2.4).
    #[snafu(display("HelloRetryRequest changes nothing"))]
    RetryWithoutChange,
    /// The ServerHello has no key share.
    #[snafu(display("ServerHello has no key share"))]
    MissingServerShare,
    /// The server's key share is of a group the client did not share.
    #[snafu(display("server share of {group:?}, which was not shared"))]
    UnsharedGroup {
        /// The group.
        group: NamedGroup,
    },
    /// The key exchange could not be completed.
    #[snafu(display("key exchange failed"))]
    KeyExchange {
        /// The failure.
        source: CompleteError,
    },
    /// The server selected a PSK the client did not offer.
    #[snafu(display("server selected an unoffered PSK"))]
    Psk {
        /// The failure.
        source: UnofferedPskError,
    },
    /// The server selected the PSK with a cipher suite of another hash
    /// (RFC 9846 §4.3.11).
    #[snafu(display("PSK selected with a suite of another hash"))]
    PskHash,
    /// EncryptedExtensions could not be read.
    #[snafu(display("EncryptedExtensions read failed"))]
    EncryptedExtensions {
        /// The failure.
        source: ReadEncryptedExtensionsError,
    },
    /// EncryptedExtensions has no `quic_transport_parameters`
    /// (RFC 9001 §8.2).
    #[snafu(display("EncryptedExtensions lacks transport parameters"))]
    MissingTransportParameters,
    /// The client offered application protocols and the server selected
    /// none (RFC 9001 §8.1).
    #[snafu(display("no application protocol selected"))]
    NoApplicationProtocol,
    /// The server selected a protocol the client did not offer.
    #[snafu(display("server selected an unoffered application protocol"))]
    UnofferedProtocol,
    /// A server message carries an extension the corresponding
    /// ClientHello did not offer (RFC 9846 §4.3).
    #[snafu(display("unsolicited {extension:?}"))]
    Unsolicited {
        /// The extension type that was not offered in the corresponding ClientHello.
        extension: ExtensionType,
    },
    /// The server accepted 0-RTT without accepting the first PSK
    /// (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted without the PSK"))]
    EarlyDataWithoutPsk,
    /// The server accepted 0-RTT with another cipher suite than the
    /// ticket's (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted with {suite:?}, which differs from the ticket's"))]
    EarlyDataCipherSuite {
        /// The suite selected in ServerHello.
        suite: CipherSuite,
    },
    /// The server accepted 0-RTT with another application protocol than the
    /// ticket's (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted with an application protocol differing from the ticket's"))]
    EarlyDataApplicationProtocol,
    /// The CertificateRequest could not be read.
    #[snafu(display("CertificateRequest read failed"))]
    CertificateRequest {
        /// The failure.
        source: ReadCertificateRequestError,
    },
    /// The CertificateRequest has a certificate_request_context, which only
    /// post-handshake authentication uses (RFC 9846 §4.4.2).
    #[snafu(display("CertificateRequest has a certificate_request_context"))]
    CertificateRequestContext,
    /// The Certificate could not be read.
    #[snafu(display("Certificate read failed"))]
    Certificate {
        /// The failure.
        source: ReadCertificateError,
    },
    /// The server's Certificate has a certificate_request_context, which is
    /// empty in server authentication (RFC 9846 §4.5.1).
    #[snafu(display("server Certificate has a certificate_request_context"))]
    CertificateContext,
    /// The certificate chain does not authenticate the server.
    #[snafu(display("server certificate rejected"))]
    Verify {
        /// The failure.
        source: V,
    },
    /// CertificateVerify uses a scheme the client did not offer.
    #[snafu(display("CertificateVerify uses {scheme:?}, which was not offered"))]
    UnofferedScheme {
        /// The scheme.
        scheme: SignatureScheme,
    },
    /// CertificateVerify uses a scheme that does not fit the certificate's
    /// key.
    #[snafu(display("CertificateVerify scheme does not fit the key"))]
    SchemeKey {
        /// The failure.
        source: SchemeKeyMismatchError,
    },
    /// CertificateVerify does not verify.
    #[snafu(display("CertificateVerify rejected"))]
    CertificateVerify {
        /// The failure.
        source: CertificateVerifyError,
    },
    /// The server's Finished is not valid.
    #[snafu(display("server Finished rejected"))]
    Finished {
        /// The failure.
        source: FinishedError,
    },
    /// A NewSessionTicket could not be read.
    #[snafu(display("NewSessionTicket read failed"))]
    NewSessionTicket {
        /// The failure.
        source: ReadNewSessionTicketError,
    },
    /// The output stopped accepting bytes.
    #[snafu(display("CRYPTO output stopped"))]
    OutputStopped {
        /// The failure.
        source: WriteZeroError,
    },
}

impl<V: CallsForAlert> CallsForAlert for ClientAlertError<V> {
    /// The alert the failure calls for: unexpected_message for a second
    /// HelloRetryRequest; protocol_version when the server selected a
    /// version before TLS 1.3; missing_extension without transport
    /// parameters; no_application_protocol when none was selected;
    /// unsupported_extension for an unsolicited one; illegal_parameter for
    /// the other fields that disagree with the ClientHello and for a
    /// certificate_request_context during the handshake; internal_error for
    /// failures of the client itself; and that of the source otherwise.
    fn alert(&self) -> AlertDescription {
        match self {
            Self::Message { source } => source.alert(),
            Self::ServerHello { source } => source.alert(),
            Self::SecondRetry => AlertDescription::UNEXPECTED_MESSAGE,
            Self::Version { version: None } => AlertDescription::PROTOCOL_VERSION,
            Self::Version { version: Some(_) }
            | Self::SessionIdEcho
            | Self::UnofferedSuite { .. }
            | Self::RetrySuite { .. }
            | Self::RetryGroup { .. }
            | Self::RetryWithoutChange
            | Self::MissingServerShare
            | Self::UnsharedGroup { .. }
            | Self::PskHash
            | Self::UnofferedProtocol
            | Self::EarlyDataWithoutPsk
            | Self::EarlyDataCipherSuite { .. }
            | Self::EarlyDataApplicationProtocol
            | Self::UnofferedScheme { .. }
            | Self::CertificateRequestContext
            | Self::CertificateContext => AlertDescription::ILLEGAL_PARAMETER,
            Self::KeyExchange { source } => match source {
                CompleteError::InvalidPeerShare { .. } => AlertDescription::ILLEGAL_PARAMETER,
                CompleteError::Decapsulation { .. } => AlertDescription::INTERNAL_ERROR,
            },
            Self::Psk { source } => source.alert(),
            Self::EncryptedExtensions { source } => source.alert(),
            Self::MissingTransportParameters => AlertDescription::MISSING_EXTENSION,
            Self::NoApplicationProtocol => AlertDescription::NO_APPLICATION_PROTOCOL,
            Self::Unsolicited { .. } => AlertDescription::UNSUPPORTED_EXTENSION,
            Self::CertificateRequest { source } => source.alert(),
            Self::Certificate { source } => source.alert(),
            Self::Verify { source } => source.alert(),
            Self::SchemeKey { source } => source.alert(),
            Self::CertificateVerify { source } => source.alert(),
            Self::Finished { source } => source.alert(),
            Self::NewSessionTicket { source } => source.alert(),
            Self::Offer { .. }
            | Self::KeyGeneration { .. }
            | Self::Random { .. }
            | Self::OfferList { .. }
            | Self::TicketIdentity { .. }
            | Self::OfferedPsks { .. }
            | Self::ClientHello { .. }
            | Self::OutputStopped { .. } => AlertDescription::INTERNAL_ERROR,
        }
    }
}

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

/// How a step fails with the verifier's failure `V` on the family `W`.
type Failed<V, W> = HandshakeError<ClientAlertError<V>, <W as ClientTransport>::Error>;

/// Collects one handshake message of a type in `expected` from `host`.
async fn read_message<W: ClientHandshakeCapability, V>(
    host: &mut impl ReceiverAccess<Family = W>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    expected: &[ReceivedMessageType],
) -> Result<HandshakeMessage, Failed<V, W>> {
    read_expected_handshake_message(host, limits, hash, expected)
        .await
        .map_err(|error| match split_read(error) {
            Ok(source) => alert(ClientAlertError::Message { source }),
            Err(error) => HandshakeError::Transport {
                source: W::convert_read_error(error),
            },
        })
}

/// Writes the bytes of one message to `host`.
async fn write_message<W: ClientHandshakeCapability, V>(
    host: &mut impl ReceiverAccess<Family = W>,
    message: &[u8],
) -> Result<(), Failed<V, W>> {
    host.write_all(message, ())
        .await
        .map_err(|error| match split_write(error) {
            Ok(source) => alert(ClientAlertError::OutputStopped { source }),
            Err(error) => HandshakeError::Transport {
                source: W::convert_write_error(error),
            },
        })
}

/// Moves both streams of `host` to `level`.
fn move_to<W: ClientHandshakeCapability, V>(
    host: &mut impl LentAccess<Family = W>,
    level: CryptoLevel,
) -> Result<(), Failed<V, W>> {
    host.move_output_to(level);
    host.move_input_to(level)
        .map_err(|error| HandshakeError::Transport {
            source: W::convert_level_error(error),
        })
}

/// Checks that the server selected TLS 1.3.
fn check_version<V, W: ClientHandshakeCapability>(
    version: Option<ProtocolVersion>,
) -> Result<(), Failed<V, W>> {
    if version == Some(ProtocolVersion::TLS_1_3) {
        Ok(())
    } else {
        Err(alert(ClientAlertError::Version { version }))
    }
}

/// The suite of `offer` the server selected.
fn offered_suite<C, V, W: ClientHandshakeCapability>(
    offer: &Offer<C>,
    suite: CipherSuite,
) -> Result<SupportedSuite<C>, Failed<V, W>> {
    offer
        .suites()
        .iter()
        .find(|offered| offered.suite() == suite)
        .copied()
        .ok_or(alert(ClientAlertError::UnofferedSuite { suite }))
}

/// The age of the ticket of `offered`, as the ClientHello states it now.
fn ticket_age<C>(offered: &OfferedTicket<C>, clock: &impl Clock) -> u32 {
    offered.ticket.obfuscated_ticket_age(clock.now())
}

/// The extension types that `hello` offered on the wire.
fn client_hello_extensions(hello: &ClientHello<Bytes>) -> BTreeSet<ExtensionType> {
    hello
        .extensions()
        .iter()
        .map(ClientHelloExtension::extension_type)
        .collect()
}

/// Checks that every extension in `extensions` was offered in the
/// corresponding ClientHello, or equals `allowed_extra`.
fn check_extensions<V, W: ClientHandshakeCapability>(
    extensions: impl IntoIterator<Item = ExtensionType>,
    offered: &BTreeSet<ExtensionType>,
    allowed_extra: Option<ExtensionType>,
) -> Result<(), Failed<V, W>> {
    for extension in extensions {
        if !offered.contains(&extension) && allowed_extra != Some(extension) {
            return Err(alert(ClientAlertError::Unsolicited { extension }));
        }
    }
    Ok(())
}

/// Builds a [`StoredTicket`] from the received ticket and connection state,
/// copying byte slices out of the received message buffers.
#[allow(clippy::too_many_arguments)]
fn stored_ticket<B: TlsCrypto>(
    received: &NewSessionTicket<Bytes>,
    resumption: &ResumptionSecret<Client, B>,
    suite: CipherSuite,
    received_at: time::UtcDateTime,
    authenticated_at: time::UtcDateTime,
    early_data: bool,
    selected_protocol: Option<&ProtocolName<Bytes>>,
    peer_parameters: &Bytes,
    identity: &SubjectPublicKey,
) -> StoredTicket {
    StoredTicket {
        ticket: Bytes::copy_from_slice(received.ticket()),
        psk: resumption.ticket_psk(received.ticket_nonce()),
        suite,
        ticket_age_add: received.ticket_age_add(),
        lifetime: received.ticket_lifetime(),
        received_at,
        early_data,
        application_protocol: selected_protocol.map(|protocol| {
            // invariant: `protocol.name()` was already validated as a `ProtocolName`.
            ProtocolName::new(Bytes::copy_from_slice(protocol.name()))
                .expect("a valid protocol name")
        }),
        transport_parameters: Bytes::copy_from_slice(peer_parameters),
        identity: identity.clone(),
        authenticated_at,
    }
}

/// A copy of a PSK, which the chain consumes.
fn copy_psk(psk: &ResumptionPsk) -> ResumptionPsk {
    // invariant: the bytes come from a `Secret`.
    ResumptionPsk::new(Secret::new(psk.secret().as_bytes()).expect("a PSK fits a secret"))
}

/// The ticket a ClientHello offers, with the hash of its suite.
struct OfferedTicket<C> {
    ticket: StoredTicket,
    hash: Supported<C, HashAlgorithm>,
}

/// What does not change between the two ClientHellos.
struct HelloParts<'a, C> {
    target: &'a ServerTarget,
    offer: &'a Offer<C>,
    transport_parameters: &'a OpaqueData<Bytes>,
    application_protocols: Option<&'a ProtocolNameList<Bytes>>,
    random: HelloRandom,
}

impl<C> HelloParts<'_, C> {
    /// The ClientHello with the key shares of `exchanges`, the `cookie` of a
    /// HelloRetryRequest, 0-RTT when `early_data`, and the identity of
    /// `ticket` with a binder of zeros, as long as its hash, for the caller
    /// to fill in.
    fn hello<S: StartedExchange, V>(
        &self,
        exchanges: &[S],
        cookie: Option<&Cookie<Bytes>>,
        early_data: bool,
        ticket: Option<(&StoredTicket, HashAlgorithm, u32)>,
    ) -> Result<ClientHello<Bytes>, ClientAlertError<V>> {
        use ClientHelloExtension as X;
        let list = |source| ClientAlertError::OfferList { source };
        let suites = CodePointList::new(
            self.offer
                .suites()
                .iter()
                .map(SupportedSuite::suite)
                .collect(),
        )
        .map_err(list)?;
        let groups = CodePointList::new(
            self.offer
                .groups()
                .iter()
                .map(Supported::algorithm)
                .collect(),
        )
        .map_err(list)?;
        let schemes = CodePointList::new(
            self.offer
                .signature_schemes()
                .iter()
                .map(Supported::algorithm)
                .collect(),
        )
        .map_err(list)?;
        let shares = exchanges
            .iter()
            .map(|exchange| {
                // invariant: a backend's share is the size of its group's share.
                KeyShareEntry::new(
                    exchange.group(),
                    Bytes::copy_from_slice(exchange.share().as_bytes()),
                )
                .expect("a key share of the group")
            })
            .collect();
        // invariant: the offer has one share at most of each group.
        let shares = ClientShares::new(shares).expect("one share of each group");
        let mut extensions = vec![
            // invariant: a DNS name is at most 253 bytes.
            X::ServerName(
                ServerName::new(Bytes::copy_from_slice(self.target.host_name().as_bytes()))
                    .expect("a DNS name"),
            ),
            X::SupportedVersions(
                // invariant: one version fits.
                CodePointList::new(vec![ProtocolVersion::TLS_1_3]).expect("one version"),
            ),
            X::SupportedGroups(groups),
            X::SignatureAlgorithms(schemes),
        ];
        if let Some(protocols) = self.application_protocols {
            extensions.push(X::ApplicationLayerProtocolNegotiation(protocols.clone()));
        }
        if self.offer.signed_certificate_timestamps() {
            extensions.push(X::SignedCertificateTimestamp);
        }
        extensions.push(X::KeyShare(shares));
        extensions.push(X::QuicTransportParameters(
            self.transport_parameters.clone(),
        ));
        if let Some(cookie) = cookie {
            extensions.push(X::Cookie(cookie.clone()));
        }
        // Every hello names psk_dhe_ke: the mode restricts the tickets the
        // server sends too, and a server may send none without it (RFC 9846
        // §4.3.9).
        extensions.push(X::PskKeyExchangeModes(
            // invariant: one mode fits.
            ByteCodePointList::new(vec![PskKeyExchangeMode::PSK_DHE_KE]).expect("one mode"),
        ));
        if let Some((ticket, hash, age)) = ticket {
            if early_data {
                extensions.push(X::EarlyData);
            }
            let identity = PskIdentity::new(ticket.ticket.clone(), age)
                .map_err(|source| ClientAlertError::TicketIdentity { source })?;
            let binder = PskBinderEntry::new(Bytes::from(vec![0; hash.output_len()]))
                // invariant: a hash is 32 to 255 bytes.
                .expect("a binder as long as a hash");
            let offered = OfferedPsks::new(vec![identity], vec![binder])
                .map_err(|source| ClientAlertError::OfferedPsks { source })?;
            extensions.push(X::PreSharedKey(offered));
        }
        ClientHello::new(
            ProtocolVersion::TLS_1_2,
            self.random,
            LegacySessionId::EMPTY,
            suites,
            extensions,
        )
        .map_err(|source| ClientAlertError::ClientHello { source })
    }
}

/// Encodes `hello` and adds it to `transcript`. With `ticket`, it first
/// fills in the binder, over the transcript with the hello up to its
/// binders, and continues with the Early Secret of the ticket's PSK.
fn bind<C: TlsCrypto + Clone>(
    hello: &ClientHello<Bytes>,
    transcript: Transcript<Client, C>,
    ticket: Option<&OfferedTicket<C>>,
) -> (Bytes, HelloChain<C>) {
    let encoded = encode(hello.encoded_len(), |sink| write_client_hello(sink, hello));
    let Some(ticket) = ticket else {
        let transcript = transcript.add(&encoded);
        return (encoded, HelloChain::Plain(transcript));
    };
    let mut encoded = encoded.to_vec();
    // invariant: a hello with a ticket has binders.
    let covered = encoded.len() - hello.binders_len().expect("binders");
    let early = transcript
        .add(&encoded[..covered])
        .early_secret_with_psk(copy_psk(&ticket.ticket.psk));
    let binder = early.binder();
    let end = encoded.len();
    encoded[end - binder.as_bytes().len()..].copy_from_slice(binder.as_bytes());
    let early = early.add(&encoded[covered..]);
    (Bytes::from(encoded), HelloChain::Psk(early))
}

/// The chain after a ClientHello: the Early Secret of the offered PSK, or,
/// without one, the transcript.
enum HelloChain<C: TlsCrypto> {
    /// With the PSK.
    Psk(PskEarlySecret<Client, C>),
    /// Without a PSK.
    Plain(Transcript<Client, C>),
}

/// How the client's transcript/early-secret chain feeds into finishing
/// `ServerHello` processing.
enum ServerHelloChain<'a, B: TlsCrypto> {
    /// From the first ClientHello.
    First {
        backend: &'a B,
        hello: Bytes,
        psk: Option<PskEarlySecret<Client, B>>,
    },
    /// From the second ClientHello after a HelloRetryRequest.
    Second(HelloChain<B>),
}

/// Shared `ServerHello` validation and Handshake traffic-secret derivation
/// for both `read_server_hello` and `read_retried_server_hello`.
#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn finish_read_server_hello<B, K, V, P, Z, A, G, W>(
    server_hello: crate::message::server_hello::ServerHello<Bytes>,
    encoded_server_hello: Bytes,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    random: HelloRandom,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    mut exchanges: Vec<<B as KeyExchange>::Started>,
    offered_extensions: BTreeSet<ExtensionType>,
    expected_retry_suite: Option<CipherSuite>,
    early: EarlyOffer,
    chain_source: ServerHelloChain<'_, B>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
) -> Result<(ServerHelloRead, ServerHelloReadState<B, K, V, P, Z, A, G>), Failed<V::Error, W>>
where
    B: TlsCrypto + Clone,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    G: KeyLog,
    W: ClientHandshakeCapability,
{
    check_version::<V::Error, W>(server_hello.supported_versions())?;
    check_extensions::<V::Error, W>(
        server_hello
            .extensions()
            .iter()
            .map(BlockEntry::extension_type),
        &offered_extensions,
        None,
    )?;
    if server_hello.legacy_session_id_echo() != &LegacySessionId::EMPTY {
        return Err(alert(ClientAlertError::SessionIdEcho));
    }
    let suite = offered_suite::<_, V::Error, W>(&offer, server_hello.cipher_suite())?;
    if let Some(retried) = expected_retry_suite
        && retried != suite.suite()
    {
        return Err(alert(ClientAlertError::RetrySuite {
            suite: suite.suite(),
        }));
    }
    let server_share = server_hello
        .key_share()
        .ok_or(alert(ClientAlertError::MissingServerShare))?;
    let position = exchanges
        .iter()
        .position(|exchange| exchange.group() == server_share.group())
        .ok_or(alert(ClientAlertError::UnsharedGroup {
            group: server_share.group(),
        }))?;
    let shared = exchanges
        .swap_remove(position)
        .complete(server_share.key_exchange().as_ref())
        .map_err(|source| alert(ClientAlertError::KeyExchange { source }))?;
    drop(exchanges);
    let selected_psk = server_hello.pre_shared_key();
    let psk_error = |source| alert(ClientAlertError::Psk { source });
    let (handshake, secrets) = match chain_source {
        ServerHelloChain::First {
            backend,
            hello,
            psk,
        } => match psk {
            Some(early)
                if ticket.as_ref().map(|offered| offered.hash.algorithm())
                    == Some(suite.hash().algorithm()) =>
            {
                early.server_hello(shared, &encoded_server_hello, selected_psk)
            }
            Some(_) if selected_psk.is_some() => return Err(alert(ClientAlertError::PskHash)),
            _ => Transcript::<Client, B>::new(backend, suite.hash())
                .add(&hello)
                .early_secret()
                .server_hello(shared, &encoded_server_hello, selected_psk),
        },
        ServerHelloChain::Second(chain) => match chain {
            HelloChain::Psk(early) => {
                early.server_hello(shared, &encoded_server_hello, selected_psk)
            }
            HelloChain::Plain(transcript) => {
                transcript
                    .early_secret()
                    .server_hello(shared, &encoded_server_hello, selected_psk)
            }
        },
    }
    .map_err(psk_error)?;
    key_log.log(
        KeyLogLabel::ClientHandshakeTrafficSecret,
        &random,
        secrets.send.as_bytes(),
    );
    key_log.log(
        KeyLogLabel::ServerHandshakeTrafficSecret,
        &random,
        secrets.receive.as_bytes(),
    );
    let read = ServerHelloRead {
        aead: suite.aead(),
        secrets,
    };
    let state = ServerHelloReadState {
        tickets,
        verifier,
        certificates,
        clock,
        key_log,
        random,
        target,
        application_protocols,
        limits,
        offer,
        ticket,
        suite,
        selected_psk,
        early,
        offered_extensions,
        retried_group,
        handshake,
    };
    Ok((read, state))
}

/// The start state of a client's handshake: the backend, the client's
/// capabilities and the target, which [`ClientHandshakeSteps`] runs.
///
/// Currently [`ClientHandshakeSteps`] requires `P:
/// ClientCertificateSelection<Presented = !>`, so when the server sends a
/// `CertificateRequest`, the client always replies with an empty `Certificate`
/// list and does not send a client `CertificateVerify`.
pub struct ClientHandshake<B, F, K, V, P, Z, G> {
    backend: B,
    offering: F,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    settings: ClientHandshakeSettings,
}

impl<B, F, K, V, P, Z, G> ClientHandshake<B, F, K, V, P, Z, G> {
    /// A client's handshake to `target` with `backend`, `offering`,
    /// `tickets`, `verifier`, `certificates`, `clock`, `key_log` and
    /// `settings`, offering
    /// the `application_protocols`.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        backend: B,
        offering: F,
        tickets: K,
        verifier: V,
        certificates: P,
        clock: Z,
        key_log: G,
        target: ServerTarget,
        application_protocols: Option<ProtocolNameList<Bytes>>,
        settings: ClientHandshakeSettings,
    ) -> Self {
        Self {
            backend,
            offering,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            settings,
        }
    }
}

/// The state of a client's handshake after its first ClientHello is
/// written: what reading the ServerHello or HelloRetryRequest needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct ClientHelloWrittenState<B: TlsCrypto, K, V, P, Z, A, G> {
    backend: B,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    attempt: A,
    ticket: Option<OfferedTicket<B>>,
    exchanges: Vec<<B as KeyExchange>::Started>,
    transport_parameters: OpaqueData<Bytes>,
    random: HelloRandom,
    first_hello: Bytes,
    psk: Option<PskEarlySecret<Client, B>>,
    offered_extensions: BTreeSet<ExtensionType>,
    early_offered: bool,
}

/// The state of a client's handshake after a HelloRetryRequest is read: what
/// writing the second ClientHello needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct HelloRetryRequestReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    backend: B,
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    exchanges: Vec<<B as KeyExchange>::Started>,
    transport_parameters: OpaqueData<Bytes>,
    random: HelloRandom,
    suite: SupportedSuite<B>,
    cookie: Option<Cookie<Bytes>>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    transcript: Transcript<Client, B>,
    early_offered: bool,
}

/// The state of a client's handshake after the second ClientHello is written:
/// what reading the retried ServerHello needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct RetriedClientHelloWrittenState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    random: HelloRandom,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    exchanges: Vec<<B as KeyExchange>::Started>,
    offered_extensions: BTreeSet<ExtensionType>,
    retry_suite: CipherSuite,
    chain: HelloChain<B>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    early_offered: bool,
}

/// The state of a client's handshake after the ServerHello is read: what
/// reading EncryptedExtensions needs.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct ServerHelloReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    random: HelloRandom,
    target: ServerTarget,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    suite: SupportedSuite<B>,
    selected_psk: Option<PskIndex>,
    early: EarlyOffer,
    offered_extensions: BTreeSet<ExtensionType>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    handshake: HandshakeSecret<Client, B>,
}

/// The state of a client's handshake after EncryptedExtensions is read: what
/// authenticating the server and verifying its Finished need.
///
/// `A` is the attempt of the offering and `G` the key log.
pub struct EncryptedExtensionsReadState<B: TlsCrypto, K, V, P, Z, A, G> {
    tickets: K,
    verifier: V,
    certificates: P,
    clock: Z,
    key_log: G,
    random: HelloRandom,
    target: ServerTarget,
    limits: MessageLimits,
    offer: Offer<B>,
    ticket: Option<OfferedTicket<B>>,
    suite: SupportedSuite<B>,
    offered_extensions: BTreeSet<ExtensionType>,
    retried_group: Option<(A, Supported<B, NamedGroup>)>,
    handshake: HandshakeSecret<Client, B>,
    selected_protocol: Option<ProtocolName<Bytes>>,
    peer_parameters: Bytes,
    store_scope: ResumptionScope,
}

/// The state of a client's handshake after the server's Finished is verified:
/// what writing the client's Finished needs.
pub struct ServerFinishedReadState<B: TlsCrypto, K, Z> {
    tickets: K,
    clock: Z,
    target: ServerTarget,
    limits: MessageLimits,
    suite: SupportedSuite<B>,
    selected_protocol: Option<ProtocolName<Bytes>>,
    peer_parameters: Bytes,
    store_scope: ResumptionScope,
    ticket_identity: SubjectPublicKey,
    authenticated_at: time::UtcDateTime,
    requested: Option<Bytes>,
    master: MainSecret<Client, B>,
}

/// Whether the ClientHello the server answered offers 0-RTT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EarlyOffer {
    /// No ClientHello offered it.
    NotOffered,
    /// The ClientHello the server answered carries `early_data`.
    Offered,
    /// The first ClientHello offered it, and the second one, after a
    /// HelloRetryRequest, does not (RFC 9846 §4.3.10): the server rejected
    /// it, and an `early_data` in its EncryptedExtensions is unsolicited.
    Withdrawn,
}

/// The state of a client's handshake once it is complete: what keeping the
/// server's tickets needs.
pub struct ClientHandshakeCompletedState<B: TlsCrypto, K, Z> {
    tickets: K,
    clock: Z,
    target: ServerTarget,
    limits: MessageLimits,
    suite: SupportedSuite<B>,
    selected_protocol: Option<ProtocolName<Bytes>>,
    peer_parameters: Bytes,
    store_scope: ResumptionScope,
    ticket_identity: SubjectPublicKey,
    authenticated_at: time::UtcDateTime,
    resumption: ResumptionSecret<Client, B>,
}

impl<B, F, K, V, P, Z, G> ClientHandshakeSteps for ClientHandshake<B, F, K, V, P, Z, G>
where
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    P: ClientCertificateSelection<Presented = !>,
    Z: Clock,
    G: KeyLog,
{
    type Crypto = B;
    type AlertError = ClientAlertError<V::Error>;
    type ClientHelloWrittenState = ClientHelloWrittenState<B, K, V, P, Z, F::Attempt, G>;
    type HelloRetryRequestReadState = HelloRetryRequestReadState<B, K, V, P, Z, F::Attempt, G>;
    type RetriedClientHelloWrittenState =
        RetriedClientHelloWrittenState<B, K, V, P, Z, F::Attempt, G>;
    type ServerHelloReadState = ServerHelloReadState<B, K, V, P, Z, F::Attempt, G>;
    type EncryptedExtensionsReadState = EncryptedExtensionsReadState<B, K, V, P, Z, F::Attempt, G>;
    type ServerFinishedReadState = ServerFinishedReadState<B, K, Z>;
    type ClientHandshakeCompletedState = ClientHandshakeCompletedState<B, K, Z>;

    async fn write_client_hello<W: ClientHandshakeCapability>(
        self,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(Option<EarlyDataOffered>, Self::ClientHelloWrittenState), StepError<Self, W>> {
        let Self {
            backend,
            offering,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            settings,
        } = self;
        let limits = settings.limits;

        // What to offer, and the ticket.
        let (offer, attempt) = offering
            .offer(&backend, &target, &verifier.support())
            .map_err(|source| alert(ClientAlertError::Offer { source }))?;
        let take_scope = host.resumption_scope();
        let ticket = tickets.take(&target, &take_scope).and_then(|ticket| {
            let hash = offer
                .suites()
                .iter()
                .find(|suite| Some(suite.hash().algorithm()) == ticket.suite.hash())?
                .hash();
            Some(OfferedTicket { ticket, hash })
        });
        let zero_rtt_suite = ticket.as_ref().and_then(|offered| {
            let ticket = &offered.ticket;
            let protocol_offered = match (&ticket.application_protocol, &application_protocols) {
                (None, None) => true,
                (Some(protocol), Some(protocols)) => protocols
                    .names()
                    .iter()
                    .any(|name| name.name().as_ref() == protocol.name().as_ref()),
                _ => false,
            };
            (settings.early_data && ticket.early_data && protocol_offered)
                .then(|| {
                    offer
                        .suites()
                        .iter()
                        .find(|suite| suite.suite() == ticket.suite)
                        .copied()
                })
                .flatten()
        });
        let exchanges = offer
            .key_share_groups()
            .iter()
            .map(|&group| KeyExchange::start(&backend, group))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| alert(ClientAlertError::KeyGeneration { source }))?;
        let random: [u8; 32] = Random::random(&backend)
            .map_err(|source| alert(ClientAlertError::Random { source }))?;
        let transport_parameters = host.local();
        let random = HelloRandom(random);
        let parts = HelloParts {
            target: &target,
            offer: &offer,
            transport_parameters: &transport_parameters,
            application_protocols: application_protocols.as_ref(),
            random,
        };

        // The first ClientHello.
        let hello = parts
            .hello(
                &exchanges,
                None,
                zero_rtt_suite.is_some(),
                ticket.as_ref().map(|offered| {
                    (
                        &offered.ticket,
                        offered.hash.algorithm(),
                        ticket_age(offered, &clock),
                    )
                }),
            )
            .map_err(alert)?;
        let offered_extensions = client_hello_extensions(&hello);
        let (first, psk) = match &ticket {
            Some(offered) => {
                let (encoded, chain) = bind(
                    &hello,
                    Transcript::<Client, B>::new(&backend, offered.hash),
                    Some(offered),
                );
                (
                    encoded,
                    match chain {
                        HelloChain::Psk(early) => Some(early),
                        HelloChain::Plain(_) => None,
                    },
                )
            }
            None => (
                encode(hello.encoded_len(), |sink| write_client_hello(sink, &hello)),
                None,
            ),
        };
        write_message::<W, _>(host, &first).await?;
        let offered = match (zero_rtt_suite, &psk, &ticket) {
            (Some(suite), Some(early), Some(offered)) => Some(EarlyDataOffered {
                aead: suite.aead(),
                secret: early.early_send(),
                transport_parameters: offered.ticket.transport_parameters.clone(),
                application_protocol: offered.ticket.application_protocol.clone(),
            }),
            _ => None,
        };
        if let Some(offered) = &offered {
            key_log.log(
                KeyLogLabel::ClientEarlyTrafficSecret,
                &random,
                offered.secret.0.as_bytes(),
            );
        }
        let state = ClientHelloWrittenState {
            backend,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            limits,
            offer,
            attempt,
            ticket,
            exchanges,
            transport_parameters,
            random,
            first_hello: first,
            psk,
            offered_extensions,
            early_offered: offered.is_some(),
        };
        Ok((offered, state))
    }

    async fn read_server_hello<W: ClientHandshakeCapability>(
        state: Self::ClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<
        ServerHelloReadOutcome<Self::HelloRetryRequestReadState, Self::ServerHelloReadState>,
        StepError<Self, W>,
    > {
        let ClientHelloWrittenState {
            backend,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            limits,
            offer,
            attempt,
            ticket,
            mut exchanges,
            transport_parameters,
            random,
            first_hello,
            psk,
            offered_extensions,
            early_offered,
        } = state;
        let message =
            read_message::<W, _>(host, limits, None, &[ReceivedMessageType::ServerHello]).await?;
        let reply = read_server_hello_message(&mut message.encoded().clone())
            .map_err(|source| alert(ClientAlertError::ServerHello { source }))?;
        match reply {
            ServerHelloMessage::ServerHello(server_hello) => {
                drop(attempt);
                let early = if early_offered {
                    EarlyOffer::Offered
                } else {
                    EarlyOffer::NotOffered
                };
                let (read, state) = finish_read_server_hello::<B, K, V, P, Z, F::Attempt, G, W>(
                    server_hello,
                    message.into_encoded(),
                    tickets,
                    verifier,
                    certificates,
                    clock,
                    key_log,
                    random,
                    target,
                    application_protocols,
                    limits,
                    offer,
                    ticket,
                    exchanges,
                    offered_extensions,
                    None,
                    early,
                    ServerHelloChain::First {
                        backend: &backend,
                        hello: first_hello,
                        psk,
                    },
                    None,
                )?;
                Ok(ServerHelloReadOutcome::ServerHello(read, state))
            }
            ServerHelloMessage::HelloRetryRequest(retry) => {
                drop(psk);
                check_version::<V::Error, W>(retry.extensions().iter().find_map(|extension| {
                    match extension {
                        HelloRetryRequestExtension::SupportedVersions(version) => Some(*version),
                        _ => None,
                    }
                }))?;
                check_extensions::<V::Error, W>(
                    retry.extensions().iter().map(BlockEntry::extension_type),
                    &offered_extensions,
                    Some(ExtensionType::COOKIE),
                )?;
                if retry.legacy_session_id_echo() != &LegacySessionId::EMPTY {
                    return Err(alert(ClientAlertError::SessionIdEcho));
                }
                let suite = offered_suite::<_, V::Error, W>(&offer, retry.cipher_suite())?;
                let cookie = retry.cookie().map(|cookie| {
                    // invariant: `cookie` was validated when `HelloRetryRequest` was decoded.
                    Cookie::new(Bytes::copy_from_slice(cookie.cookie())).expect("a valid cookie")
                });
                let key_share_group = retry.key_share();
                let retried_group = match key_share_group {
                    Some(group) => {
                        let supported = offer
                            .groups()
                            .iter()
                            .find(|offered| offered.algorithm() == group)
                            .copied()
                            .filter(|offered| !offer.key_share_groups().contains(offered))
                            .ok_or(alert(ClientAlertError::RetryGroup { group }))?;
                        exchanges.clear();
                        Some((attempt, supported))
                    }
                    None if cookie.is_none() => {
                        return Err(alert(ClientAlertError::RetryWithoutChange));
                    }
                    None => None,
                };
                let transcript = Transcript::<Client, B>::new(&backend, suite.hash())
                    .add(&first_hello)
                    .retry(message.encoded());
                let read = HelloRetryRequestRead {
                    cipher_suite: suite.suite(),
                    key_share_group,
                    has_cookie: cookie.is_some(),
                };
                let state = HelloRetryRequestReadState {
                    backend,
                    tickets,
                    verifier,
                    certificates,
                    clock,
                    key_log,
                    target,
                    application_protocols,
                    limits,
                    offer,
                    ticket,
                    exchanges,
                    transport_parameters,
                    random,
                    suite,
                    cookie,
                    retried_group,
                    transcript,
                    early_offered,
                };
                Ok(ServerHelloReadOutcome::HelloRetryRequest(read, state))
            }
        }
    }

    async fn write_retry_client_hello<W: ClientHandshakeCapability>(
        state: Self::HelloRetryRequestReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::RetriedClientHelloWrittenState, StepError<Self, W>> {
        let HelloRetryRequestReadState {
            backend,
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            mut exchanges,
            transport_parameters,
            random,
            suite,
            cookie,
            retried_group,
            transcript,
            early_offered,
        } = state;
        if let Some((_, supported)) = &retried_group {
            exchanges = vec![
                KeyExchange::start(&backend, *supported)
                    .map_err(|source| alert(ClientAlertError::KeyGeneration { source }))?,
            ];
        }
        let ticket = ticket.filter(|offered| offered.hash.algorithm() == suite.hash().algorithm());
        let parts = HelloParts {
            target: &target,
            offer: &offer,
            transport_parameters: &transport_parameters,
            application_protocols: application_protocols.as_ref(),
            random,
        };
        let hello = parts
            .hello(
                &exchanges,
                cookie.as_ref(),
                false,
                ticket.as_ref().map(|offered| {
                    (
                        &offered.ticket,
                        offered.hash.algorithm(),
                        ticket_age(offered, &clock),
                    )
                }),
            )
            .map_err(alert)?;
        let offered_extensions = client_hello_extensions(&hello);
        let (second, chain) = bind(&hello, transcript, ticket.as_ref());
        write_message::<W, _>(host, &second).await?;
        Ok(RetriedClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            exchanges,
            offered_extensions,
            retry_suite: suite.suite(),
            chain,
            retried_group,
            early_offered,
        })
    }

    async fn read_retried_server_hello<W: ClientHandshakeCapability>(
        state: Self::RetriedClientHelloWrittenState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerHelloRead, Self::ServerHelloReadState), StepError<Self, W>> {
        let RetriedClientHelloWrittenState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            exchanges,
            offered_extensions,
            retry_suite,
            chain,
            retried_group,
            early_offered,
        } = state;
        let message =
            read_message::<W, _>(host, limits, None, &[ReceivedMessageType::ServerHello]).await?;
        let reply = read_server_hello_message(&mut message.encoded().clone())
            .map_err(|source| alert(ClientAlertError::ServerHello { source }))?;
        let server_hello = match reply {
            ServerHelloMessage::ServerHello(server_hello) => server_hello,
            ServerHelloMessage::HelloRetryRequest(_) => {
                return Err(alert(ClientAlertError::SecondRetry));
            }
        };
        let early = if early_offered {
            EarlyOffer::Withdrawn
        } else {
            EarlyOffer::NotOffered
        };
        finish_read_server_hello::<B, K, V, P, Z, F::Attempt, G, W>(
            server_hello,
            message.into_encoded(),
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            exchanges,
            offered_extensions,
            Some(retry_suite),
            early,
            ServerHelloChain::Second(chain),
            retried_group,
        )
    }

    async fn read_encrypted_extensions<W: ClientHandshakeCapability>(
        state: Self::ServerHelloReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(EncryptedExtensionsRead, Self::EncryptedExtensionsReadState), StepError<Self, W>>
    {
        let ServerHelloReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            application_protocols,
            limits,
            offer,
            ticket,
            suite,
            selected_psk,
            early,
            offered_extensions,
            retried_group,
            handshake,
        } = state;
        move_to::<W, _>(host, CryptoLevel::Handshake)?;
        let hash = Some(suite.hash().algorithm());

        // EncryptedExtensions.
        let message = read_message::<W, _>(
            host,
            limits,
            hash,
            &[ReceivedMessageType::EncryptedExtensions],
        )
        .await?;
        let extensions = read_encrypted_extensions(&mut message.encoded().clone())
            .map_err(|source| alert(ClientAlertError::EncryptedExtensions { source }))?;
        check_extensions::<V::Error, W>(
            extensions
                .extensions()
                .iter()
                .map(BlockEntry::extension_type),
            &offered_extensions,
            None,
        )?;
        let peer_parameters = Bytes::copy_from_slice(
            extensions
                .quic_transport_parameters()
                .ok_or(alert(ClientAlertError::MissingTransportParameters))?,
        );
        let selected_protocol =
            extensions
                .extensions()
                .iter()
                .find_map(|extension| match extension {
                    EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(protocol) => {
                        Some(
                            // invariant: `protocol.name()` was already validated as a `ProtocolName`.
                            ProtocolName::new(Bytes::copy_from_slice(protocol.name()))
                                .expect("a valid protocol name"),
                        )
                    }
                    _ => None,
                });
        match (&application_protocols, &selected_protocol) {
            (None, None) => {}
            // `check_extensions` already rejects ALPN when unoffered; keep this
            // arm explicit alongside the protocol match.
            (None, Some(_)) => {
                return Err(alert(ClientAlertError::Unsolicited {
                    extension: ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
                }));
            }
            (Some(_), None) => return Err(alert(ClientAlertError::NoApplicationProtocol)),
            (Some(protocols), Some(selected)) => {
                if !protocols
                    .names()
                    .iter()
                    .any(|name| name.name().as_ref() == selected.name().as_ref())
                {
                    return Err(alert(ClientAlertError::UnofferedProtocol));
                }
            }
        }
        let early_accepted = extensions
            .extensions()
            .iter()
            .any(|extension| matches!(extension, EncryptedExtensionsExtension::EarlyData));
        let early_data = match (early, early_accepted) {
            (EarlyOffer::NotOffered, false) => EarlyDataOutcome::NotOffered,
            // `check_extensions` already rejects `early_data` when unoffered
            // (including after HRR withdrawal); keep this arm explicit in the
            // early-data state match.
            (EarlyOffer::NotOffered | EarlyOffer::Withdrawn, true) => {
                return Err(alert(ClientAlertError::Unsolicited {
                    extension: ExtensionType::EARLY_DATA,
                }));
            }
            (EarlyOffer::Offered, true) if selected_psk != Some(PskIndex::new(0)) => {
                return Err(alert(ClientAlertError::EarlyDataWithoutPsk));
            }
            (EarlyOffer::Offered, true) => {
                // invariant: `EarlyOffer::Offered` is only produced when a ticket was offered.
                let offered_ticket = ticket.as_ref().expect("the ticket of the offered 0-RTT");
                if suite.suite() != offered_ticket.ticket.suite {
                    return Err(alert(ClientAlertError::EarlyDataCipherSuite {
                        suite: suite.suite(),
                    }));
                }
                if selected_protocol != offered_ticket.ticket.application_protocol {
                    return Err(alert(ClientAlertError::EarlyDataApplicationProtocol));
                }
                EarlyDataOutcome::Accepted
            }
            (EarlyOffer::Offered | EarlyOffer::Withdrawn, false) => EarlyDataOutcome::Rejected,
        };
        let store_scope = host
            .peer(&peer_parameters)
            .map_err(|error| HandshakeError::Transport { source: error })?;
        let handshake = handshake.add(message.encoded());
        let read = EncryptedExtensionsRead {
            application_protocol: selected_protocol.clone(),
            early_data,
        };
        let state = EncryptedExtensionsReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            limits,
            offer,
            ticket,
            suite,
            offered_extensions,
            retried_group,
            handshake,
            selected_protocol,
            peer_parameters,
            store_scope,
        };
        Ok((read, state))
    }

    async fn read_server_finished<W: ClientHandshakeCapability>(
        state: Self::EncryptedExtensionsReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<(ServerFinishedRead<B>, Self::ServerFinishedReadState), StepError<Self, W>> {
        let EncryptedExtensionsReadState {
            tickets,
            verifier,
            certificates,
            clock,
            key_log,
            random,
            target,
            limits,
            offer,
            ticket,
            suite,
            offered_extensions,
            retried_group,
            handshake,
            selected_protocol,
            peer_parameters,
            store_scope,
        } = state;
        let hash = Some(suite.hash().algorithm());

        // The server authenticates, by certificate or by PSK.
        let (authenticated, identity, requested) = match handshake.authentication() {
            Authentication::Certificate(mut authentication) => {
                let mut message = read_message::<W, _>(
                    host,
                    limits,
                    hash,
                    &[
                        ReceivedMessageType::CertificateRequest,
                        ReceivedMessageType::Certificate,
                    ],
                )
                .await?;
                let mut requested = None;
                if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
                    let request = read_certificate_request(&mut message.encoded().clone())
                        .map_err(|source| alert(ClientAlertError::CertificateRequest { source }))?;
                    if !request.certificate_request_context().is_empty() {
                        return Err(alert(ClientAlertError::CertificateRequestContext));
                    }
                    if let Some(never) = certificates.select(&target, &request) {
                        match never {}
                    }
                    requested = Some(Bytes::copy_from_slice(
                        request.certificate_request_context(),
                    ));
                    authentication = authentication.add(message.encoded());
                    message = read_message::<W, _>(
                        host,
                        limits,
                        hash,
                        &[ReceivedMessageType::Certificate],
                    )
                    .await?;
                }
                let certificate =
                    read_certificate(&mut message.encoded().clone(), CertificateFormat::X509)
                        .map_err(|source| alert(ClientAlertError::Certificate { source }))?;
                if !certificate.certificate_request_context().is_empty() {
                    return Err(alert(ClientAlertError::CertificateContext));
                }
                for entry in certificate.certificates().entries() {
                    check_extensions::<V::Error, W>(
                        entry.extensions().iter().map(BlockEntry::extension_type),
                        &offered_extensions,
                        None,
                    )?;
                }
                let leaf = verifier
                    .verify(&target, certificate.certificates().entries())
                    .await
                    .map_err(|source| alert(ClientAlertError::Verify { source }))?;
                let authentication = authentication.add(message.encoded());
                let message = read_message::<W, _>(
                    host,
                    limits,
                    hash,
                    &[ReceivedMessageType::CertificateVerify],
                )
                .await?;
                let verify =
                    read_certificate_verify(&mut message.encoded().clone()).map_err(|source| {
                        alert(ClientAlertError::CertificateVerify {
                            source: CertificateVerifyError::Read { source },
                        })
                    })?;
                let scheme = verify.algorithm();
                if !offer
                    .signature_schemes()
                    .iter()
                    .any(|offered| offered.algorithm() == scheme)
                {
                    return Err(alert(ClientAlertError::UnofferedScheme { scheme }));
                }
                leaf.check_certificate_verify_scheme(scheme)
                    .map_err(|source| alert(ClientAlertError::SchemeKey { source }))?;
                let authenticated = authentication
                    .verify_certificate_verify(&message, leaf.key())
                    .map_err(|source| alert(ClientAlertError::CertificateVerify { source }))?;
                (authenticated, ServerIdentity::Verified(leaf), requested)
            }
            Authentication::Resumed(authenticated) => {
                // invariant: the server authenticates with a PSK only when it
                // selected the offered one, which has a ticket.
                let ticket = ticket.as_ref().expect("the ticket of the selected PSK");
                (
                    authenticated,
                    ServerIdentity::Resumed(ticket.ticket.identity.clone()),
                    None,
                )
            }
        };

        // The server's Finished.
        let message =
            read_message::<W, _>(host, limits, hash, &[ReceivedMessageType::Finished]).await?;
        let (master, one_rtt) = authenticated
            .server_finished(&message)
            .map_err(|source| alert(ClientAlertError::Finished { source }))?;
        if let Some((attempt, supported)) = retried_group {
            attempt.retried(supported);
        }
        key_log.log(
            KeyLogLabel::ClientTrafficSecret0,
            &random,
            one_rtt.send.as_bytes(),
        );
        key_log.log(
            KeyLogLabel::ServerTrafficSecret0,
            &random,
            one_rtt.receive.as_bytes(),
        );
        key_log.log(
            KeyLogLabel::ExporterSecret,
            &random,
            master.exporter_secret(),
        );
        let exporter = master.exporter();
        let (ticket_identity, authenticated_at) = match &identity {
            ServerIdentity::Verified(key) => (key.clone(), clock.now()),
            ServerIdentity::Resumed(key) => {
                // invariant: `ServerIdentity::Resumed` comes from `ticket`.
                let ticket = ticket.as_ref().expect("the ticket of the selected PSK");
                (key.clone(), ticket.ticket.authenticated_at)
            }
        };
        let read = ServerFinishedRead {
            secrets: one_rtt,
            exporter,
            identity,
        };
        let state = ServerFinishedReadState {
            tickets,
            clock,
            target,
            limits,
            suite,
            selected_protocol,
            peer_parameters,
            store_scope,
            ticket_identity,
            authenticated_at,
            requested,
            master,
        };
        Ok((read, state))
    }

    async fn write_client_finished<W: ClientHandshakeCapability>(
        state: Self::ServerFinishedReadState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<Self::ClientHandshakeCompletedState, StepError<Self, W>> {
        let ServerFinishedReadState {
            tickets,
            clock,
            target,
            limits,
            suite,
            selected_protocol,
            peer_parameters,
            store_scope,
            ticket_identity,
            authenticated_at,
            requested,
            mut master,
        } = state;
        if let Some(context) = requested {
            let certificate = Certificate::new(context, CertificateList::X509(Vec::new()))
                // invariant: a context read from a CertificateRequest fits.
                .expect("an empty Certificate");
            let encoded = encode(certificate.encoded_len(), |sink| {
                write_certificate(sink, &certificate)
            });
            write_message::<W, _>(host, &encoded).await?;
            master = master.add(&encoded);
        }
        let (resumption, finished) = master.client_finished();
        write_message::<W, _>(host, finished.encoded()).await?;
        Ok(ClientHandshakeCompletedState {
            tickets,
            clock,
            target,
            limits,
            suite,
            selected_protocol,
            peer_parameters,
            store_scope,
            ticket_identity,
            authenticated_at,
            resumption,
        })
    }

    async fn read_tickets<W: ClientHandshakeCapability>(
        state: Self::ClientHandshakeCompletedState,
        host: &mut impl LentAccess<Family = W>,
    ) -> Result<!, StepError<Self, W>> {
        let ClientHandshakeCompletedState {
            tickets,
            clock,
            target,
            limits,
            suite,
            selected_protocol,
            peer_parameters,
            store_scope,
            ticket_identity,
            authenticated_at,
            resumption,
        } = state;
        move_to::<W, _>(host, CryptoLevel::OneRtt)?;
        let hash = Some(suite.hash().algorithm());

        // The tickets the server sends. A CertificateRequest asks for
        // post-handshake authentication, which QUIC forbids (RFC 9001 §4.4).
        loop {
            let message = read_message::<W, _>(
                host,
                limits,
                hash,
                &[
                    ReceivedMessageType::NewSessionTicket,
                    ReceivedMessageType::CertificateRequest,
                ],
            )
            .await?;
            if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
                return Err(HandshakeError::ProtocolViolation {
                    source: ProtocolViolationError::PostHandshakeCertificateRequest,
                });
            }
            let received = read_new_session_ticket(&mut message.encoded().clone())
                .map_err(|source| alert(ClientAlertError::NewSessionTicket { source }))?;
            let early_data =
                match received
                    .extensions()
                    .iter()
                    .find_map(|extension| match extension {
                        NewSessionTicketExtension::EarlyData(size) => Some(*size),
                        NewSessionTicketExtension::Unknown(_) => None,
                    }) {
                    Some(size) => {
                        MaxEarlyDataSizeError::check(size).map_err(|source| {
                            HandshakeError::ProtocolViolation {
                                source: source.into(),
                            }
                        })?;
                        true
                    }
                    None => false,
                };
            if received.ticket_lifetime().seconds() == 0 {
                continue;
            }
            tickets.store(
                &target,
                &store_scope,
                stored_ticket(
                    &received,
                    &resumption,
                    suite.suite(),
                    clock.now(),
                    authenticated_at,
                    early_data,
                    selected_protocol.as_ref(),
                    &peer_parameters,
                    &ticket_identity,
                ),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::ticket::TakeOnceTicketMap,
        clock::ManualClock,
        extension::{alpn::ProtocolName, early_data::MaxEarlyDataSize},
        message::{
            encrypted_extensions::{
                EncryptedExtensions, EncryptedExtensionsExtension,
                codec::write_encrypted_extensions,
            },
            new_session_ticket::{
                NewSessionTicket, TicketLifetime, TicketNonce, codec::write_new_session_ticket,
            },
            server_hello::{ServerHello, ServerHelloExtension, codec::write_server_hello},
        },
        role::Server,
        schedule::HandshakeSecret,
    };
    use core::time::Duration;
    use nitori_crypto::{Hash as _, KeyExchange};
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_sync::RefCellSynchronization;
    use std::hash::RandomState;
    use time::UtcDateTime;

    fn ranges_disjoint(a: &[u8], b: &[u8]) -> bool {
        let a_start = a.as_ptr().addr();
        let a_end = a_start + a.len();
        let b_start = b.as_ptr().addr();
        let b_end = b_start + b.len();
        a_end <= b_start || b_end <= a_start
    }

    fn resumption_secret(backend: &AwsLcBackend) -> ResumptionSecret<Client, AwsLcBackend> {
        let hash = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
        let psk = ResumptionPsk::new(Secret::new(&[0x55; 32]).unwrap());
        let ch = encode(4, |dst| dst.extend_from_slice(&[1, 0, 0, 0]));
        let group = backend.named_group(NamedGroup::X25519).unwrap();
        let client_kex = KeyExchange::start(backend, group).unwrap();
        let server_kex = KeyExchange::start(backend, group).unwrap();
        let server_share = KeyShareEntry::new(
            NamedGroup::X25519,
            Bytes::copy_from_slice(server_kex.share().as_bytes()),
        )
        .unwrap();
        let sh = ServerHello::new(
            ProtocolVersion::TLS_1_2,
            HelloRandom([0x22; 32]),
            LegacySessionId::EMPTY,
            CipherSuite::TLS_AES_128_GCM_SHA256,
            vec![
                ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
                ServerHelloExtension::KeyShare(server_share),
                ServerHelloExtension::PreSharedKey(PskIndex::new(0)),
            ],
        )
        .unwrap();
        let sh_bytes = encode(sh.encoded_len(), |dst| write_server_hello(dst, &sh));
        let client_share_bytes = client_kex.share().as_bytes().to_vec();
        let client_shared = client_kex.complete(server_kex.share().as_bytes()).unwrap();
        let server_shared = server_kex.complete(&client_share_bytes).unwrap();
        let (client_hs, _): (HandshakeSecret<Client, _>, _) =
            Transcript::<Client, _>::new(backend, hash)
                .add(&ch)
                .early_secret_with_psk(copy_psk(&psk))
                .server_hello(client_shared, &sh_bytes, Some(PskIndex::new(0)))
                .unwrap();
        let (server_hs, _): (HandshakeSecret<Server, _>, _) =
            Transcript::<Server, _>::new(backend, hash)
                .add(&ch)
                .early_secret_with_psk(psk)
                .server_hello(server_shared, &sh_bytes);
        let Authentication::Resumed(client_auth) = client_hs.authentication() else {
            unreachable!("resumed with PSK");
        };
        let (_, server_finished, _) = server_hs.server_finished();
        let (client_main, _) = client_auth.server_finished(&server_finished).unwrap();
        let (resumption, _) = client_main.client_finished();
        resumption
    }

    #[test]
    fn stored_ticket_copies_bytes_out_of_received_message_buffers() {
        let backend = AwsLcBackend;
        let resumption = resumption_secret(&backend);
        let now = UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        let clock = ManualClock::<RefCellSynchronization>::new(now);
        let store = TakeOnceTicketMap::<_, RefCellSynchronization, RandomState>::new(
            &clock,
            Duration::from_secs(3600),
            4,
        );
        let target = ServerTarget::from_host_name("example.com").unwrap();

        let alpn = ProtocolName::new(Bytes::from_static(b"h3")).unwrap();
        let tp = OpaqueData::new(Bytes::from_static(b"server-transport-params")).unwrap();
        let ee = EncryptedExtensions::new(vec![
            EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(alpn.clone()),
            EncryptedExtensionsExtension::QuicTransportParameters(tp.clone()),
        ])
        .unwrap();
        let ee_buf = encode(ee.encoded_len(), |dst| write_encrypted_extensions(dst, &ee));
        let parsed_ee = read_encrypted_extensions(&mut ee_buf.clone()).unwrap();
        let peer_parameters = parsed_ee.quic_transport_parameters().unwrap().clone();
        let selected_protocol = parsed_ee
            .extensions()
            .iter()
            .find_map(|ext| match ext {
                EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(p) => {
                    Some(p.clone())
                }
                _ => None,
            })
            .unwrap();

        let ticket_bytes = Bytes::from_static(b"opaque-ticket-payload-for-isolation-test");
        let nst = NewSessionTicket::new(
            TicketLifetime::new(600).unwrap(),
            0x1234_5678,
            TicketNonce::new(Bytes::from_static(b"nonce-01")).unwrap(),
            ticket_bytes.clone(),
            vec![NewSessionTicketExtension::EarlyData(MaxEarlyDataSize::QUIC)],
        )
        .unwrap();
        let nst_buf = encode(nst.encoded_len(), |dst| write_new_session_ticket(dst, &nst));
        let parsed_nst = read_new_session_ticket(&mut nst_buf.clone()).unwrap();

        // Sanity check: the parsed slices indeed point into the source message buffers.
        assert!(!ranges_disjoint(&peer_parameters, &ee_buf));
        assert!(!ranges_disjoint(selected_protocol.name(), &ee_buf));
        assert!(!ranges_disjoint(parsed_nst.ticket(), &nst_buf));

        // ED25519 SPKI.
        let spki = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 1, 2, 3, 4, 5,
            6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
            29, 30, 31, 32,
        ];
        let identity = SubjectPublicKey::from_spki(&spki).unwrap();
        let scope = ResumptionScope::empty();
        store.store(
            &target,
            &scope,
            stored_ticket(
                &parsed_nst,
                &resumption,
                CipherSuite::TLS_AES_128_GCM_SHA256,
                now,
                now,
                true,
                Some(&selected_protocol),
                &peer_parameters,
                &identity,
            ),
        );

        let stored = store.take(&target, &scope).unwrap();
        assert_eq!(stored.ticket.as_ref(), ticket_bytes.as_ref());
        assert_eq!(stored.transport_parameters.as_ref(), tp.data().as_ref());
        assert_eq!(
            stored
                .application_protocol
                .as_ref()
                .map(|p| p.name().as_ref()),
            Some(alpn.name().as_ref())
        );

        assert!(ranges_disjoint(&stored.ticket, &nst_buf));
        assert!(ranges_disjoint(&stored.ticket, &ee_buf));
        assert!(ranges_disjoint(&stored.transport_parameters, &ee_buf));
        assert!(ranges_disjoint(&stored.transport_parameters, &nst_buf));
        let stored_alpn = stored.application_protocol.as_ref().unwrap().name();
        assert!(ranges_disjoint(stored_alpn, &ee_buf));
        assert!(ranges_disjoint(stored_alpn, &nst_buf));
    }
}
