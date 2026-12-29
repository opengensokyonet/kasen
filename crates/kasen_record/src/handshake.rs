//! Records are sealed at acceptance, before callbacks can change epochs.
mod input;

use crate::{
    AlertLevel, RecordError, StreamError, TlsError, TlsStream,
    record::{self, Fragment, Protection},
    wire::{Wire, deliver},
};
use bytes::{Buf, BufMut, Bytes};
use core::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll, ready},
};
use kasen_handshake::{
    alert::{AlertDescription as Alert, CallsForAlert},
    cipher_suite::CipherSuite,
    client::{
        checks::{client_hello::EarlyDataOffered, server_hello::ServerHelloRead},
        handshake::{
            self as client, ClientAlertError, ClientConnection, ClientHandshakeConfiguration,
            ClientTransport, EncryptedExtensionsRead, ServerFinishedRead, ServerIdentity,
            TicketReception,
        },
        offering::Offering,
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::{CryptoInput, CryptoLevel, CryptoOutput},
    extension::{OpaqueData, alpn::ProtocolName},
    handshake::{CryptoReceiveWindow, HandshakeError},
    key_log::KeyLog,
    message::LegacySessionId,
    resumption::ResumptionScope,
    schedule::{Exporter, HandshakeTrafficSecrets, OneRttSendTrafficSecret},
    server::{
        choice::ParameterChoice,
        handshake::{
            self as server, FirstMessage, FirstMessageSource, Negotiated, ServerAlertError,
            ServerConnection, ServerHandshakeCompleted, ServerHandshakeConfiguration,
            ServerHelloWritten, ServerTransport, TicketIssueFailureObserver,
        },
        identity::CertificateSelection,
        layers::HelloLayers,
        targets::{SelectedTarget, TargetSelection},
        ticket::{Issuing, TicketPolicy, TicketSlot, TicketState},
    },
    verify::CertificateVerifier,
};
use nitori_call::{
    AccessPlan, AtHand, BorrowedReceiver, Direct, DirectAccess, Lent, ProvideAccess, Receiver,
    ReceiverFamily, ViewLoan, ViewProjection, project_access,
};
use nitori_crypto::{Aead, AeadAlgorithm, SigningKey};
use nitori_io::{Flush, Read, ReadResult, Write, WriteResult};

/// Client record settings. Defaults to an empty legacy session ID, no
/// compatibility record and the default ticket partition.
#[derive(Clone, Debug)]
pub struct ClientRecordOptions {
    session_id: LegacySessionId,
    common: Options,
}

impl Default for ClientRecordOptions {
    fn default() -> Self {
        Self {
            session_id: LegacySessionId::EMPTY,
            common: Options::default(),
        }
    }
}

/// Server record settings. The server always echoes the client's session ID
/// and sends a compatibility record for a nonempty ID (RFC 8446 Appendix D.4).
#[derive(Clone, Debug, Default)]
pub struct ServerRecordOptions {
    common: Options,
}

#[derive(Clone, Debug, Default)]
struct Options {
    send_ccs: bool,
    scope: ResumptionScope,
}

impl ClientRecordOptions {
    /// Send this ID in both ClientHellos and require the server to echo it.
    /// For middlebox compatibility supply a fresh unpredictable 32-byte ID.
    #[must_use]
    pub fn with_session_id(mut self, id: LegacySessionId) -> Self {
        self.session_id = id;
        self
    }

    /// Use the default record settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Send a dummy ChangeCipherSpec before the second flight.
    #[must_use]
    pub fn with_send_ccs(mut self, enabled: bool) -> Self {
        self.common.send_ccs = enabled;
        self
    }

    /// Partition tickets within the TLS record domain. Use distinct
    /// scopes for different trust policies.
    #[must_use]
    pub fn with_scope(mut self, scope: ResumptionScope) -> Self {
        self.common.scope = scope;
        self
    }
}

impl ServerRecordOptions {
    /// Use the default record settings.
    pub fn new() -> Self {
        Self::default()
    }

    /// Send a dummy ChangeCipherSpec even for an empty client session ID.
    #[must_use]
    pub fn with_send_ccs(mut self, enabled: bool) -> Self {
        self.common.send_ccs = enabled;
        self
    }

    /// Partition tickets within the TLS record domain. Use distinct
    /// scopes for different trust policies.
    #[must_use]
    pub fn with_scope(mut self, scope: ResumptionScope) -> Self {
        self.common.scope = scope;
        self
    }
}

pub(super) struct Negotiation<B: TlsCrypto> {
    pub alpn: Option<ProtocolName<Bytes>>,
    pub suite: CipherSuite,
    pub exporter: Exporter<B>,
    pub resumed: bool,
}

enum Flight {
    Client,
    ClientReply,
    Server,
    Exchanged,
}
struct Handshake<I, B: TlsCrypto + Aead> {
    wire: Wire<I, B>,
    scope: ResumptionScope,
    flight: Flight,
    send_ccs: bool,
    input: input::Input,
    pending: Bytes,
    dirty: bool,
    negotiated: Option<Negotiation<B>>,
}

// Only the transport is pinned when polling. Crypto and policy fields
// have no structural pinning guarantees.
impl<I: Unpin, B: TlsCrypto + Aead> Unpin for Handshake<I, B> {}
nitori_call::family_receiver!(impl [I,B:TlsCrypto+Aead] for Handshake<I,B>);

// Reborrow the owned adapter for each synchronous capability poll. No
// connection view survives a Pending return or a handshake service call.
struct Access<H> {
    receiver: DirectAccess<H>,
    projection: (),
}
impl<H: Receiver<Family = H> + ReceiverFamily + Unpin> ViewProjection<Lent<Direct<H>>>
    for Access<H>
{
    type State = ();
    type Family = H;
    fn project<'v>(view: ViewLoan<'v, Direct<H>>, _: &'v mut ()) -> H::ReceiverView<'v>
    where
        Lent<Direct<H>>: 'v,
        H: 'v,
    {
        view.project(|v| v.into_pin().get_pin_mut()).view()
    }
}
impl<H: Receiver<Family = H> + ReceiverFamily + Unpin> ProvideAccess for Access<H> {
    type AccessFamily = H;
    type Lentness = AtHand;
    fn access_plan<'a>(&'a mut self) -> impl AccessPlan<'a, Family = H, Lentness = AtHand> {
        project_access::<_, Self>(&mut self.receiver, &mut self.projection)
    }
}

type View<'a, 'v, H> = Pin<&'a mut BorrowedReceiver<'v, H>>;

impl<I: Receiver + Unpin, B: TlsCrypto + Aead> Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    fn start(io: I, backend: B, options: Options, flight: Flight) -> Access<Self> {
        let scope = ResumptionScope::new(Bytes::from(
            [b"tls13 record\0".as_slice(), options.scope.as_bytes()].concat(),
        ));
        Access {
            receiver: DirectAccess(Self {
                wire: Wire::new(io, backend),
                scope,
                flight,
                send_ccs: options.send_ccs,
                input: input::Input::default(),
                pending: Bytes::new(),
                dirty: false,
                negotiated: None,
            }),
            projection: (),
        }
    }
    fn boundary(&self) -> Result<(), StreamError<I>> {
        if self.input.fragmented() || !self.pending.is_empty() {
            return Err(RecordError::Boundary.into());
        }
        Ok(())
    }
    fn hello(&mut self, id: LegacySessionId) -> Result<(), StreamError<I>> {
        self.boundary()?;
        self.send_ccs |= id != LegacySessionId::EMPTY;
        self.flight = Flight::Exchanged;
        Ok(())
    }
    fn install(
        &mut self,
        algorithm: AeadAlgorithm,
        secrets: HandshakeTrafficSecrets,
    ) -> Result<(), StreamError<I>> {
        self.boundary()?;
        self.wire.send = Some(Protection::new(
            &self.wire.backend,
            algorithm,
            secrets.send,
        )?);
        self.wire.receive = Some(Protection::new(
            &self.wire.backend,
            algorithm,
            secrets.receive,
        )?);
        Ok(())
    }
    fn finish(&mut self, alpn: Option<ProtocolName<Bytes>>, exporter: Exporter<B>, resumed: bool) {
        let suite = match self
            .wire
            .send
            .as_ref()
            .expect("application sending key")
            .algorithm()
        {
            AeadAlgorithm::Aes128Gcm => CipherSuite::TLS_AES_128_GCM_SHA256,
            AeadAlgorithm::Aes256Gcm => CipherSuite::TLS_AES_256_GCM_SHA384,
            AeadAlgorithm::ChaCha20Poly1305 => CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        };
        self.negotiated = Some(Negotiation {
            suite,
            exporter,
            alpn,
            resumed,
        });
    }
    async fn resolve<T, E: CallsForAlert>(
        &mut self,
        result: Result<T, HandshakeError<E, StreamError<I>>>,
    ) -> Result<T, HandshakeError<E, StreamError<I>>> {
        match result {
            Ok(value) => {
                poll_fn(|cx| self.wire.flush(cx))
                    .await
                    .map_err(|source| HandshakeError::Transport { source })?;
                Ok(value)
            }
            Err(error) => {
                // This adapter queues only handshake and compatibility
                // records. A sealed message already consumed its sequence
                // number. Drain that prefix before enqueuing the alert.
                if let Some(alert) = error.alert().or_else(|| error.transport()?.alert())
                    && poll_fn(|cx| self.wire.drain(cx)).await.is_ok()
                    && self.wire.alert(alert).is_ok()
                {
                    // Preserve the originating failure if the alert cannot be delivered.
                    let _ = poll_fn(|cx| self.wire.flush(cx)).await;
                }
                Err(error)
            }
        }
    }
}

impl<I: Receiver + Unpin, B: TlsCrypto + Aead> Read for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    type Error = StreamError<I>;
    type Metadata = ();
    fn poll_read<'v, O: BufMut + ?Sized>(
        view: View<'_, 'v, Self>,
        cx: &mut Context<'_>,
        out: &mut O,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        let h = view.get_pin_mut().get_mut();
        if !out.has_remaining_mut() {
            return Poll::Ready(Ok(None));
        }
        if h.dirty {
            ready!(h.wire.flush(cx))?;
            h.dirty = false;
            if matches!(h.flight, Flight::Client) {
                h.flight = Flight::ClientReply;
            }
        }
        while h.pending.is_empty() {
            match ready!(h.wire.read(cx, h.input.fragmented()))? {
                Fragment::Handshake(data) => {
                    h.input.handshake(&data)?;
                    h.pending = data;
                }
                Fragment::ChangeCipherSpec => h
                    .input
                    .compatibility_record(!matches!(h.flight, Flight::Server))?,
                Fragment::Alert {
                    level: AlertLevel::Warning,
                    description: Alert::USER_CANCELED,
                } => h.input.cancellation()?,
                Fragment::Alert { level, description } => {
                    return Poll::Ready(Err(TlsError::PeerAlert { level, description }));
                }
                Fragment::Data(_) => {
                    return Poll::Ready(
                        Err(RecordError::ContentType { kind: record::DATA }.into()),
                    );
                }
            }
        }
        Poll::Ready(Ok(deliver(&mut h.pending, out)))
    }
}

impl<I: Receiver + Unpin, B: TlsCrypto + Aead> Write<()> for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    type Error = StreamError<I>;
    type Report = ();
    fn poll_write<'v, D: Buf + ?Sized>(
        view: View<'_, 'v, Self>,
        cx: &mut Context<'_>,
        input: &mut D,
        _: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        let h = view.get_pin_mut().get_mut();
        h.boundary()?;
        if matches!(h.flight, Flight::ClientReply) && core::mem::take(&mut h.send_ccs) {
            h.wire.output.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        }
        let result = ready!(h.wire.write(cx, record::HANDSHAKE, input))?;
        h.dirty = true;
        // The handshake writes one complete message at a time. Append the
        // dummy record immediately after the first server message (D.4).
        if matches!(h.flight, Flight::Exchanged)
            && !input.has_remaining()
            && core::mem::take(&mut h.send_ccs)
        {
            h.wire.output.extend_from_slice(&[20, 3, 3, 0, 1, 1]);
        }
        Poll::Ready(Ok(result))
    }
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead> CryptoInput for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    type LevelError = StreamError<I>;
    fn move_input_to<'v>(view: View<'_, 'v, Self>, _: CryptoLevel) -> Result<(), Self::LevelError>
    where
        Self: 'v,
    {
        view.get_pin_mut().boundary()
    }
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead> CryptoOutput for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    fn move_output_to<'v>(_: View<'_, 'v, Self>, _: CryptoLevel)
    where
        Self: 'v,
    {
    }
}
impl<I, B: TlsCrypto + Aead> CryptoReceiveWindow for Handshake<I, B> {
    type WindowError = !;
    fn check_receive_window<'v>(_: View<'_, 'v, Self>, _: CryptoLevel, _: usize) -> Result<(), !>
    where
        Self: 'v,
    {
        Ok(())
    }
}
impl<I, B: TlsCrypto + Aead> FirstMessageSource for Handshake<I, B> {
    fn first_message_read_elsewhere<'v>(_: View<'_, 'v, Self>) -> bool
    where
        Self: 'v,
    {
        false
    }
    fn take_first_message<'v>(_: View<'_, 'v, Self>) -> FirstMessage
    where
        Self: 'v,
    {
        FirstMessage::NotRead
    }
}

fn empty() -> OpaqueData<Bytes> {
    OpaqueData::new(Bytes::new()).expect("empty extension fits")
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead> ClientTransport for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    type Error = StreamError<I>;
    fn local<'v>(_: View<'_, 'v, Self>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        empty()
    }
    fn resumption_scope<'v>(view: View<'_, 'v, Self>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_pin_mut().scope.clone()
    }
    fn peer<'v>(view: View<'_, 'v, Self>, _: &[u8]) -> Result<ResumptionScope, Self::Error>
    where
        Self: 'v,
    {
        Ok(view.get_pin_mut().scope.clone())
    }
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead, T> ServerTransport<T> for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    type Error = StreamError<I>;
    fn resumption_scope<'v>(view: View<'_, 'v, Self>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_pin_mut().scope.clone()
    }
    fn negotiate<'v>(
        view: View<'_, 'v, Self>,
        _: &[u8],
        _: &SelectedTarget<T>,
        _: Option<&TicketState<T>>,
    ) -> Result<Negotiated, Self::Error>
    where
        Self: 'v,
    {
        Ok(Negotiated {
            local: empty(),
            early_data: false,
            resumption_scope: view.get_pin_mut().scope.clone(),
        })
    }
}

// Exclusive ownership means no independent close source. The record entry
// points return errors directly and cancellation drops the whole handshake.
macro_rules! exclusive {
    () => {
        fn closed<'v>(_: View<'_, 'v, Self>) -> Option<StreamError<I>>
        where
            Self: 'v,
        {
            None
        }
        fn poll_closing<'v>(_: View<'_, 'v, Self>, _: &mut Context<'_>) -> Poll<StreamError<I>>
        where
            Self: 'v,
        {
            Poll::Pending
        }
        fn fail<'v>(_: View<'_, 'v, Self>, _: &HandshakeError<E, StreamError<I>>)
        where
            Self: 'v,
        {
        }
    };
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead, E> ClientConnection<B, E> for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    exclusive!();
    fn early_data<'v>(
        _: View<'_, 'v, Self>,
        _: Option<EarlyDataOffered>,
    ) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        Ok(())
    }
    fn reject_early_data<'v>(_: View<'_, 'v, Self>) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        Ok(())
    }
    fn handshake_keys<'v>(
        view: View<'_, 'v, Self>,
        hello: ServerHelloRead,
        _: usize,
    ) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        view.get_pin_mut()
            .get_mut()
            .install(hello.aead, hello.secrets)
    }
    fn complete<'v>(
        view: View<'_, 'v, Self>,
        aead: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<B>,
        _: usize,
    ) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        let h = view.get_pin_mut().get_mut();
        h.wire.send = Some(Protection::new(
            &h.wire.backend,
            aead,
            finished.secrets.send,
        )?);
        h.wire.receive = Some(Protection::new(
            &h.wire.backend,
            aead,
            finished.secrets.receive,
        )?);
        h.finish(
            extensions.application_protocol,
            finished.exporter,
            matches!(finished.identity, ServerIdentity::Resumed(_)),
        );
        Ok(())
    }
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead, T, E> ServerConnection<B, T, E> for Handshake<I, B>
where
    I::Family: Read + Write<()> + Flush,
{
    exclusive!();
    fn handshake_keys<'v>(
        view: View<'_, 'v, Self>,
        hello: ServerHelloWritten<T>,
        _: usize,
    ) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        view.get_pin_mut()
            .get_mut()
            .install(hello.aead, hello.secrets)
    }
    fn one_rtt_send_key<'v>(
        view: View<'_, 'v, Self>,
        aead: AeadAlgorithm,
        secret: OneRttSendTrafficSecret,
    ) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        let h = view.get_pin_mut().get_mut();
        h.wire.send = Some(Protection::new(&h.wire.backend, aead, secret.0)?);
        Ok(())
    }
    fn complete<'v>(
        view: View<'_, 'v, Self>,
        done: ServerHandshakeCompleted<B, T>,
    ) -> Result<(), StreamError<I>>
    where
        Self: 'v,
    {
        let h = view.get_pin_mut().get_mut();
        h.boundary()?;
        let aead = h
            .wire
            .send
            .as_ref()
            .expect("application sending key")
            .algorithm();
        h.wire.receive = Some(Protection::new(
            &h.wire.backend,
            aead,
            done.one_rtt_receive.0,
        )?);
        h.finish(
            done.selected.application_protocol,
            done.exporter,
            done.resumed,
        );
        Ok(())
    }
}

/// Connects to an authenticated server. The ticket store also receives
/// NewSessionTicket messages during reads. Early data is never sent.
/// Cancellation releases the transport and any consumed ticket.
#[allow(clippy::type_complexity)]
pub async fn connect<I, B, F, K, V, Z, G>(
    io: I,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, ()>,
    options: ClientRecordOptions,
) -> Result<
    TlsStream<I, B, TicketReception<B, K, Z>>,
    HandshakeError<ClientAlertError<V::Error>, StreamError<I>>,
>
where
    I: Receiver + Unpin,
    I::Family: Read + Write<()> + Flush,
    B: TlsCrypto + Aead + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
{
    let id = options.session_id;
    let limit = config.settings.limits.new_session_ticket;
    let prepared = config
        .offering
        .offer(&config.backend, &config.target, &config.verifier.support())
        .map_err(|source| HandshakeError::Alert {
            source: ClientAlertError::Offer { source },
        })?;
    let mut access = Handshake::start(io, config.backend.clone(), options.common, Flight::Client);
    let result = client::record_handshake(&mut access, config, prepared, id).await;
    let mut h = access.receiver.into_inner();
    let client::RecordHandshakeCompleted {
        tickets,
        peer_certificates: chain,
    } = h.resolve(result).await?;
    Ok(TlsStream::new(
        h.wire,
        h.negotiated.expect("completed handshake"),
        chain,
        tickets,
        Some(limit),
    ))
}

/// Accepts a TLS client, including a possible retry and PSK resumption.
/// The server's ticket policy controls issuance after the client's Finished.
/// Cancellation releases the transport.
#[allow(clippy::type_complexity)]
pub async fn accept<I, B, N, K, L, S, P, Z, G, O>(
    io: I,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, ()>,
    options: ServerRecordOptions,
) -> Result<
    TlsStream<I, B, ()>,
    HandshakeError<
        ServerAlertError<L::Error, S::Error, <P::Key as SigningKey>::Error>,
        StreamError<I>,
    >,
>
where
    I: Receiver + Unpin,
    I::Family: Read + Write<()> + Flush,
    B: TlsCrypto + Aead + Clone,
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
{
    let mut access = Handshake::start(io, config.backend.clone(), options.common, Flight::Server);
    let result = server::record_handshake(&mut access, config, |access, id| {
        access.receiver.0.hello(id)
    })
    .await;
    let mut h = access.receiver.into_inner();
    h.resolve(result).await?;
    Ok(TlsStream::new(
        h.wire,
        h.negotiated.expect("completed handshake"),
        alloc::vec::Vec::new(),
        (),
        None,
    ))
}
