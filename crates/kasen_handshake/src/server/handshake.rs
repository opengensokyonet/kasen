//! Server handshakes for QUIC and TLS records.
//!
//! [`record_handshake`] runs the TLS record adapter's handshake and returns
//! any alert to that adapter.
//!
//! [`handshake`](fn@handshake) runs from the first ClientHello to the last
//! session ticket. It takes the connection, an access whose family is a
//! [`ServerConnection`], and a [`ServerHandshakeConfiguration`]: the backend,
//! the capabilities of [`server`](crate::server) and the host's observers.
//! See [`handshake`](crate::handshake) for how it fails.
//!
//! [`check_configuration`] is the check it makes before anything else, for a
//! handshake function written outside the crate.

// The items `#[capability]` generates have no documentation comments; the
// traits describe their methods.
#![allow(missing_docs)]

use crate::{
    alert::CallsForAlert,
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::{CryptoInput, CryptoLevel, CryptoOutput},
    extension::OpaqueData,
    handshake::{
        CryptoReceiveWindow, HandshakeError, ProtocolConfiguration, ReturnedHandshakeError,
        RunHandshakeError,
    },
    key_log::KeyLog,
    message::{LegacySessionId, MessageLimits},
    profile::RecordProfile,
    resumption::ResumptionScope,
    schedule::{
        Exporter, HandshakeTrafficSecrets, OneRttReceiveTrafficSecret, OneRttSendTrafficSecret,
        ZeroRttReceiveTrafficSecret,
    },
    server::{
        choice::ParameterChoice,
        hello::FirstClientHello,
        identity::CertificateSelection,
        layers::HelloLayers,
        targets::{SelectedTarget, TargetSelection},
        ticket::{Issuing, TicketPolicy, TicketSlot, TicketState},
    },
};
use alloc::sync::Arc;
use bytes::Bytes;
use core::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use nitori_call::{LentAccess, ReceiverAccess, ReceiverFamily, capability};
use nitori_crypto::{AeadAlgorithm, RandomError, SigningKey};
use nitori_io::{Read, Write};
use snafu::{ResultExt, Snafu, ensure};

mod alerts;
mod function;

pub use alerts::ServerAlertError;
pub use function::handshake;

/// The connection's side of the transport parameters, as a server's
/// handshake asks for it.
///
/// `T` is the type of the server's selected target.
#[capability]
pub trait ServerTransport<T>: ReceiverFamily {
    /// A failure, such as TRANSPORT_PARAMETER_ERROR.
    type Error;

    /// Returns the [`ResumptionScope`] used by the current connection to open
    /// tickets offered by the client.
    fn resumption_scope<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> ResumptionScope
    where
        Self: 'v;

    /// Checks `peer`, the client's `quic_transport_parameters`, records
    /// what the connection learns from them, and gives the server's own,
    /// for `selected`, the target and application protocol. `resumed` is
    /// what the ticket the server resumes with recorded, against which the
    /// connection decides whether 0-RTT is compatible (RFC 9000 §7.4.1,
    /// RFC 9001 §4.6.3).
    ///
    /// With [`record_handshake`], `peer` is empty. The adapter supplies
    /// the resumption scope and may accept early data within its record
    /// limit. Its QUIC transport parameters are ignored.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn negotiate<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        peer: &[u8],
        selected: &SelectedTarget<T>,
        resumed: Option<&TicketState<T>>,
    ) -> Result<Negotiated, Self::Error>
    where
        Self: 'v;
}

/// What the connection answers to [`ServerTransport::negotiate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Negotiated {
    /// The server's own transport parameters, for EncryptedExtensions.
    pub local: OpaqueData<Bytes>,
    /// Whether the connection accepts 0-RTT with the ticket: its transport
    /// parameters and the application's configuration are compatible with
    /// what the ticket recorded, and `local` does not lower the limits
    /// 0-RTT relies on. Without a ticket it is not read.
    pub early_data: bool,
    /// The [`ResumptionScope`] negotiated after the handshake to issue new
    /// tickets under, which will be written into
    /// [`Resumable::scope`](crate::server::ticket::Resumable::scope).
    pub resumption_scope: ResumptionScope,
}

/// The fixed choices of a server's handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServerHandshakeSettings {
    /// The limits on the messages the server receives after the first
    /// ClientHello, which [`read_first_client_hello`](crate::server::hello::read_first_client_hello)
    /// reads with limits of its own.
    pub limits: MessageLimits,
    /// How far the age a client states for its ticket may be from the age
    /// the server measures for 0-RTT to be admitted (RFC 9846 §8.3); 10
    /// seconds by default.
    pub ticket_age_tolerance: Duration,
    /// The maximum time after a full authentication that resumed
    /// connections may continue to resume or issue tickets without
    /// re-authenticating; 7 days by default, or `None` for no limit.
    pub max_resumption_lifetime: Option<Duration>,
}

impl ServerHandshakeSettings {
    /// The default maximum time over which resumed connections can continue
    /// to issue new tickets without re-authenticating: 7 days.
    pub const DEFAULT_MAX_RESUMPTION_LIFETIME: Duration = Duration::from_secs(7 * 86_400);
}

impl Default for ServerHandshakeSettings {
    fn default() -> Self {
        Self {
            limits: MessageLimits::default(),
            ticket_age_tolerance: Duration::from_secs(10),
            max_resumption_lifetime: Some(Self::DEFAULT_MAX_RESUMPTION_LIFETIME),
        }
    }
}

/// Everything a server's handshake asks of the connection, on one family:
/// the CRYPTO bytes it reads and writes, the moves of their levels, and the
/// transport parameters.
///
/// `T` is the type of the server's selected target. It is implemented for
/// every family with [`CryptoInput`], [`CryptoOutput`] and
/// [`ServerTransport`] whose failures to read, to move the input's level and
/// to write convert into the error of [`ServerTransport`]; the three
/// conversions are its methods.
pub trait ServerHandshakeCapability<T>: CryptoInput + CryptoOutput + ServerTransport<T> {
    /// Converts a failure to read CRYPTO bytes.
    fn convert_read_error(error: <Self as Read>::Error) -> <Self as ServerTransport<T>>::Error;

    /// Converts a failure to move the input to a level.
    fn convert_level_error(
        error: <Self as CryptoInput>::LevelError,
    ) -> <Self as ServerTransport<T>>::Error;

    /// Converts a failure to write CRYPTO bytes.
    fn convert_write_error(
        error: <Self as Write<()>>::Error,
    ) -> <Self as ServerTransport<T>>::Error;
}

impl<T, W> ServerHandshakeCapability<T> for W
where
    W: CryptoInput + CryptoOutput + ServerTransport<T>,
    <W as Read>::Error: Into<<W as ServerTransport<T>>::Error>,
    <W as CryptoInput>::LevelError: Into<<W as ServerTransport<T>>::Error>,
    <W as Write<()>>::Error: Into<<W as ServerTransport<T>>::Error>,
{
    fn convert_read_error(error: <W as Read>::Error) -> <W as ServerTransport<T>>::Error {
        error.into()
    }

    fn convert_level_error(
        error: <W as CryptoInput>::LevelError,
    ) -> <W as ServerTransport<T>>::Error {
        error.into()
    }

    fn convert_write_error(error: <W as Write<()>>::Error) -> <W as ServerTransport<T>>::Error {
        error.into()
    }
}

/// Where the first ClientHello of a connection is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FirstMessage {
    /// Nothing has read it: the handshake reads it from the CRYPTO bytes.
    NotRead,
    /// It was read before the handshake.
    Read(FirstClientHello),
    /// Its bytes were read, and what they held is not here. They do not come
    /// again.
    ReadElsewhere,
}

/// Gives a handshake the first ClientHello, which a server may have read
/// before the connection existed.
#[capability]
pub trait FirstMessageSource: ReceiverFamily {
    /// Whether [`take_first_message`](Self::take_first_message) would answer
    /// [`FirstMessage::ReadElsewhere`]. It takes nothing.
    fn first_message_read_elsewhere<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> bool
    where
        Self: 'v;

    /// Takes the first message. After [`FirstMessage::Read`], the answer is
    /// [`FirstMessage::ReadElsewhere`].
    fn take_first_message<'v>(view: Pin<&mut Self::ReceiverView<'v>>) -> FirstMessage
    where
        Self: 'v;
}

/// Everything the server's handshake function asks of the connection: beyond
/// the CRYPTO bytes and the transport parameters, what the connection takes
/// from the handshake.
///
/// `C` is the backend, `T` the type of the selected target, and `F` the
/// failure the connection may be closed with, the same as in the
/// [`HandshakeError`] of the handshake.
#[capability]
pub trait ServerConnection<C: TlsCrypto, T, F>:
    ServerHandshakeCapability<T> + CryptoReceiveWindow + FirstMessageSource
{
    /// The record byte limit to advertise for tickets permitting 0-RTT.
    /// Absent by default. QUIC never consults this setting.
    fn record_early_data_limit<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Option<crate::extension::early_data::MaxEarlyDataSize>
    where
        Self: 'v,
    {
        let _ = view;
        None
    }

    /// The first ClientHello offered early data. The record adapter can
    /// now open its bounded rejection window, including across a retry.
    fn record_early_data_offered<'v>(view: Pin<&mut Self::ReceiverView<'v>>)
    where
        Self: 'v,
    {
        let _ = view;
    }

    /// Confirm a record boundary and install the handshake receive key.
    fn end_early_input<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v,
    {
        let _ = view;
        Ok(())
    }

    /// Installs the Handshake keys, and the 0-RTT key when the handshake
    /// admits 0-RTT, once the ServerHello is written. The connection opens
    /// its window at Handshake, of at least `receive_window` bytes.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the window is too small,
    /// which [`check_configuration`] tells beforehand.
    fn handshake_keys<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        hello: ServerHelloWritten<T>,
        receive_window: usize,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Installs the 1-RTT key to send with, once the server's Finished is
    /// written.
    ///
    /// # Errors
    ///
    /// As the implementation documents.
    fn one_rtt_send_key<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        aead: AeadAlgorithm,
        secret: OneRttSendTrafficSecret,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Completes the handshake, once the client's Finished is verified:
    /// installs the 1-RTT key to receive with.
    ///
    /// # Errors
    ///
    /// As the implementation documents, also when the connection has closed.
    fn complete<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        completed: ServerHandshakeCompleted<C, T>,
    ) -> Result<(), <Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// The error a use of the connection fails with once it has a reason to
    /// close, whoever gave it, or `None` while it is open. It is `Some`
    /// whenever [`poll_closing`](ServerConnection::poll_closing) is ready.
    fn closed<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
    ) -> Option<<Self as ServerTransport<T>>::Error>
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
    ) -> Poll<<Self as ServerTransport<T>>::Error>
    where
        Self: 'v;

    /// Closes the connection, which is open, for `error`: with its alert,
    /// with PROTOCOL_VIOLATION, or as the connection's own error says.
    fn fail<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        error: &HandshakeError<F, <Self as ServerTransport<T>>::Error>,
    ) where
        Self: 'v;
}

/// What a server's handshake has once it has written the ServerHello, which
/// [`ServerConnection::handshake_keys`] takes: the Handshake traffic secrets,
/// the selected target with its application protocol and, when the server
/// admitted 0-RTT, the secret to receive 0-RTT with.
///
/// `T` is the type of the selected target.
#[doc(alias = "HandshakeTrafficSecrets")]
pub struct ServerHelloWritten<T> {
    /// The AEAD of the cipher suite, for every secret of the handshake.
    pub aead: AeadAlgorithm,
    /// The Handshake traffic secrets.
    pub secrets: HandshakeTrafficSecrets,
    /// The selected target and application protocol, which hold for the
    /// rest of the handshake.
    pub selected: SelectedTarget<T>,
    /// The 0-RTT secret, `None` when 0-RTT is not admitted.
    pub zero_rtt: Option<ZeroRttReceiveTrafficSecret>,
}

/// What a server's handshake has once it has verified the client's Finished,
/// which [`ServerConnection::complete`] takes: the handshake is complete.
///
/// `C` is the backend and `T` the type of the selected target.
pub struct ServerHandshakeCompleted<C: TlsCrypto, T> {
    /// The client's 1-RTT secret, the server's to receive with.
    pub one_rtt_receive: OneRttReceiveTrafficSecret,
    /// The exporter of the connection.
    pub exporter: Exporter<C>,
    /// The selected target and application protocol.
    pub selected: SelectedTarget<T>,
    /// Whether the server authenticated with the PSK of a ticket.
    pub resumed: bool,
}

/// How issuing a single session ticket failed without closing the connection.
#[derive(Debug, Snafu)]
#[snafu(module(ticket_issue_error), visibility(pub(crate)))]
pub enum TicketIssueError<K> {
    /// The backend gave no random bytes for `ticket_age_add`.
    #[snafu(display("ticket random generation failed"))]
    Random {
        /// The failure.
        source: RandomError,
    },
    /// The ticket policy could not seal the ticket.
    #[snafu(display("ticket sealing failed"))]
    Seal {
        /// The failure.
        source: K,
    },
}

/// Learns of session tickets that could not be issued.
///
/// The handshake skips such a ticket and goes on, and the connection does not
/// learn of it. A ticket that is not sent because the connection closes is no
/// failure. `()` ignores the failures. `E` is the failure of the ticket policy
/// to seal a ticket.
pub trait TicketIssueFailureObserver<E> {
    /// A ticket was skipped for `error`.
    fn ticket_issue_failed(&self, error: TicketIssueError<E>);
}

impl<E> TicketIssueFailureObserver<E> for () {
    fn ticket_issue_failed(&self, _error: TicketIssueError<E>) {}
}

impl<E, O: TicketIssueFailureObserver<E> + ?Sized> TicketIssueFailureObserver<E> for &O {
    fn ticket_issue_failed(&self, error: TicketIssueError<E>) {
        (**self).ticket_issue_failed(error);
    }
}

impl<E, O: TicketIssueFailureObserver<E> + ?Sized> TicketIssueFailureObserver<E> for Arc<O> {
    fn ticket_issue_failed(&self, error: TicketIssueError<E>) {
        (**self).ticket_issue_failed(error);
    }
}

/// What a server's handshake is run with.
#[derive(Clone, Copy, Debug)]
pub struct ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, U> {
    /// The cryptographic backend, a [`TlsCrypto`].
    pub backend: B,
    /// Which cipher suite and group to use, a
    /// [`ParameterChoice`].
    pub choice: N,
    /// The session tickets, a
    /// [`TicketPolicy`].
    pub tickets: K,
    /// The encrypted layers of the ClientHello, a [`HelloLayers`].
    pub layers: L,
    /// The target the ClientHello asks for, a [`TargetSelection`].
    pub targets: S,
    /// The certificate and its key, a [`CertificateSelection`].
    pub identity: P,
    /// The time, a [`Clock`].
    pub clock: Z,
    /// Receives the secrets, a [`KeyLog`]; `()` for
    /// none.
    pub key_log: G,
    /// Learns of tickets that could not be issued, a
    /// [`TicketIssueFailureObserver`]; `()` for none.
    pub ticket_issue_failures: O,
    /// Configures the connection for the selected application protocol, a
    /// [`ProtocolConfiguration`];
    /// `()` for no change.
    pub protocol_configuration: U,
    /// The fixed choices. The limits also hold for the first ClientHello,
    /// when the handshake reads it.
    pub settings: ServerHandshakeSettings,
}

/// A mistake in what the host set up for a server's handshake.
///
/// `W` is the connection's failure to provide a receive window.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(server_handshake_configuration_error))]
pub enum ServerHandshakeConfigurationError<W> {
    /// The window at Initial does not hold the longest ClientHello allowed.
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
    /// The first ClientHello was read, and its content is not with the
    /// connection. Only a handshake function that has it can go on.
    #[snafu(display("first ClientHello read elsewhere"))]
    FirstMessageReadElsewhere,
}

/// Checks what the host set up for a server's handshake on `io` with the
/// `limits` of its messages: the receive windows at Initial and Handshake,
/// and whether the first ClientHello can still be had.
///
/// The window at Initial matters also when the first ClientHello has been
/// read, since a second one follows a HelloRetryRequest. The check reads
/// nothing, takes nothing and changes nothing, so it can be repeated. It does
/// not say whether the connection is open.
///
/// # Errors
///
/// [`ServerHandshakeConfigurationError`].
pub fn check_configuration<W>(
    io: &mut impl LentAccess<Family = W>,
    limits: &MessageLimits,
) -> Result<(), ServerHandshakeConfigurationError<W::WindowError>>
where
    W: CryptoReceiveWindow + FirstMessageSource,
{
    use server_handshake_configuration_error::*;
    let mut check = |level| {
        let required = limits.server_receive_window(level);
        io.with(|view| W::check_receive_window(view.into_pin(), level, required))
    };
    check(CryptoLevel::Initial).context(InitialWindowSnafu)?;
    check(CryptoLevel::Handshake).context(HandshakeWindowSnafu)?;
    let read_elsewhere = io.with(|view| W::first_message_read_elsewhere(view.into_pin()));
    ensure!(!read_elsewhere, FirstMessageReadElsewhereSnafu);
    Ok(())
}

/// The failure of a server's handshake with the layers `L`, the targets `S`
/// and the identity `P`, which the connection and the caller share.
pub type SharedServerAlertError<L, S, P> = Arc<
    ServerAlertError<
        <L as HelloLayers>::Error,
        <S as TargetSelection>::Error,
        <<P as CertificateSelection<<S as TargetSelection>::Target>>::Key as SigningKey>::Error,
    >,
>;

/// How [`handshake`](fn@handshake) fails on the access `A` with the
/// configuration `G`, the shared failure `F` and the connection's error `E`.
pub type RunServerHandshakeError<A, G, F, E> = RunHandshakeError<
    ReturnedHandshakeError<
        A,
        G,
        ServerHandshakeConfigurationError<
            <<A as ReceiverAccess>::Family as CryptoReceiveWindow>::WindowError,
        >,
    >,
    F,
    E,
>;

/// Runs a server handshake over TLS records, including 1-RTT resumption and
/// ticket issuance. The adapter checks its configuration before calling and
/// provides the first ClientHello through the input stream. When sharing a
/// ticket policy with QUIC, the adapter uses a distinct [`ResumptionScope`].
///
/// The adapter receives the first opened ClientHello's legacy session ID
/// through `on_hello` for the compatibility ChangeCipherSpec (RFC 8446
/// Appendix D.4). The handshake checks both ClientHellos on retry. Early
/// data requires a record limit and the ticket policy's replay admission.
///
/// # Errors
///
/// Returns failures directly to the adapter, which sends any required alert.
/// The connection must be discarded on failure or cancellation.
#[allow(clippy::type_complexity)]
pub async fn record_handshake<A, W, B, N, K, L, S, P, Z, G, O, U>(
    io: &mut A,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, U>,
    on_hello: impl FnOnce(
        &mut A,
        LegacySessionId,
    ) -> Result<(), <W as ServerTransport<S::Target>>::Error>,
) -> Result<
    (),
    HandshakeError<
        ServerAlertError<L::Error, S::Error, <P::Key as SigningKey>::Error>,
        <W as ServerTransport<S::Target>>::Error,
    >,
>
where
    A: LentAccess<Family = W>,
    W: ServerConnection<B, S::Target, SharedServerAlertError<L, S, P>>,
    B: TlsCrypto + Clone,
    N: ParameterChoice<B, S::Target>,
    K: TicketPolicy<S::Target>,
    L: HelloLayers,
    L::Error: CallsForAlert,
    S: TargetSelection,
    S::Error: CallsForAlert,
    S::Target: Clone + PartialEq,
    P: CertificateSelection<S::Target>,
    Z: Clock,
    G: KeyLog,
    O: TicketIssueFailureObserver<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error>,
    U: ProtocolConfiguration<W, <W as ServerTransport<S::Target>>::Error>,
{
    let issuance = function::complete(RecordProfile, io, config, None, on_hello, None).await?;
    function::issue_tickets(RecordProfile, io, issuance).await
}

/// Like [`record_handshake`], requesting a client certificate when configured.
/// An enabled policy disables PSK acceptance and issuance. On success the
/// result contains the authenticated DER chain, leaf first, or an empty
/// vector for an anonymous client.
///
/// # Errors
///
/// Like [`record_handshake`]. The adapter maps client authentication failures
/// through `on_error` and must send the corresponding fatal alert.
#[allow(clippy::type_complexity)]
pub async fn record_handshake_with_auth<A, W, B, N, K, L, S, P, Z, G, O, U>(
    io: &mut A,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, U>,
    on_hello: impl FnOnce(
        &mut A,
        LegacySessionId,
    ) -> Result<(), <W as ServerTransport<S::Target>>::Error>,
    auth: Option<crate::client_auth::ServerClientAuth>,
    on_error: fn(crate::client_auth::ClientAuthError) -> <W as ServerTransport<S::Target>>::Error,
) -> Result<
    alloc::vec::Vec<Bytes>,
    HandshakeError<
        ServerAlertError<L::Error, S::Error, <P::Key as SigningKey>::Error>,
        <W as ServerTransport<S::Target>>::Error,
    >,
>
where
    A: LentAccess<Family = W>,
    W: ServerConnection<B, S::Target, SharedServerAlertError<L, S, P>>,
    B: TlsCrypto + Clone,
    N: ParameterChoice<B, S::Target>,
    K: TicketPolicy<S::Target>,
    L: HelloLayers,
    L::Error: CallsForAlert,
    S: TargetSelection,
    S::Error: CallsForAlert,
    S::Target: Clone + PartialEq,
    P: CertificateSelection<S::Target>,
    Z: Clock,
    G: KeyLog,
    O: TicketIssueFailureObserver<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error>,
    U: ProtocolConfiguration<W, <W as ServerTransport<S::Target>>::Error>,
{
    let mut chain = alloc::vec::Vec::new();
    let client_auth = auth.map(|policy| function::ClientAuthentication {
        policy,
        on_error,
        chain: &mut chain,
    });
    let issuance =
        function::complete(RecordProfile, io, config, None, on_hello, client_auth).await?;
    function::issue_tickets(RecordProfile, io, issuance).await?;
    Ok(chain)
}
