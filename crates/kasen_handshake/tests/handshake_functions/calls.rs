//! The handshake functions as calls that yield what each function hands its
//! connection, in that order. The crate names the functions `under_test`.
//!
//! The connection in memory records what a function hands over; the call
//! yields it at the next poll.

use crate::common::streams::{
    ClientSide, ConnectionState, Fault, Parameters, ServerSide, Side, TicketOutcome, index,
};
use crate::under_test;
use core::{
    any::Any,
    future::poll_fn,
    pin::{Pin, pin},
    task::{Context, Poll},
};
use kasen_handshake::{
    alert::CallsForAlert,
    client::{
        ServerTarget,
        checks::{client_hello::EarlyDataOffered, server_hello::ServerHelloRead},
        handshake::{
            ClientAlertError, ClientConnection, ClientHandshakeConfiguration,
            ClientHandshakeConfigurationError, ClientHandshakeSettings, ClientTransport,
            EncryptedExtensionsRead, ServerFinishedRead, SharedClientAlertError,
        },
        offering::Offering,
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::CryptoLevel,
    extension::alpn::ProtocolNameList,
    handshake::{CryptoReceiveWindow, HandshakeError, ProtocolConfiguration, RunHandshakeError},
    key_log::KeyLog,
    message::MessageLimits,
    schedule::OneRttSendTrafficSecret,
    server::{
        choice::ParameterChoice,
        handshake::{
            FirstMessage, FirstMessageSource, ServerAlertError, ServerConnection,
            ServerHandshakeCompleted, ServerHandshakeConfiguration,
            ServerHandshakeConfigurationError, ServerHandshakeSettings, ServerHelloWritten,
            ServerTransport, SharedServerAlertError, TicketIssueError, TicketIssueFailureObserver,
        },
        hello::FirstClientHello,
        identity::CertificateSelection,
        layers::HelloLayers,
        targets::TargetSelection,
        ticket::{Issuing, SealTicketError, TicketPolicy, TicketSlot},
    },
    verify::CertificateVerifier,
};
use nitori_call::{LentAccess, ReceiverFamily, call};
use nitori_crypto::{AeadAlgorithm, SigningKey};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

/// What the server's function hands over, in this order.
pub enum ServerEvent<C: TlsCrypto, T> {
    /// The Handshake keys, after the ServerHello.
    ServerHelloWritten(ServerHelloWritten<T>),
    /// The 1-RTT key to send with, after the server's Finished.
    ServerFinishedWritten(OneRttSendTrafficSecret),
    /// The completion, after the client's Finished.
    Completed(ServerHandshakeCompleted<C, T>),
}

/// What the client's function hands over, in this order.
pub enum ClientEvent<C: TlsCrypto> {
    /// The 0-RTT key, after a ClientHello that offers 0-RTT.
    EarlyDataOffered(EarlyDataOffered),
    /// The Handshake keys, after the ServerHello.
    ServerHelloRead(ServerHelloRead),
    /// What EncryptedExtensions said, with the completion.
    EncryptedExtensionsRead(EncryptedExtensionsRead),
    /// The 1-RTT keys, the exporter and the server's identity.
    ServerFinishedRead(ServerFinishedRead<C>),
}

/// The view of a side.
type View<'a, 'v, W> = Pin<&'a mut <W as ReceiverFamily>::ReceiverView<'v>>;

/// A side whose connection the calls below look into.
pub trait Recording: ReceiverFamily {
    /// Borrow the connection state through a receiver view.
    fn connection<'a, 'v>(view: View<'a, 'v, Self>) -> &'a mut ConnectionState
    where
        Self: 'v;
}

impl<P: Parameters> Recording for Side<P> {
    fn connection<'a, 'v>(view: View<'a, 'v, Self>) -> &'a mut ConnectionState
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().parameters.connection()
    }
}

/// Takes the window handed over with the keys of `level`.
fn take_window(
    parameters: &mut impl Parameters,
    level: CryptoLevel,
    receive_window: usize,
) -> Result<(), Fault> {
    let connection = parameters.connection();
    connection.handed_windows.push((level, receive_window));
    check_window(parameters, level, receive_window)
}

/// Whether the window of `level` holds `required` bytes.
fn check_window(
    parameters: &mut impl Parameters,
    level: CryptoLevel,
    required: usize,
) -> Result<(), Fault> {
    if parameters.connection().close_at_window {
        parameters.connection().close();
    }
    match parameters.connection().windows {
        Some(windows) if windows[index(level)] < required => Err(Fault::Window(level)),
        _ => Ok(()),
    }
}

/// Records `event`, unless the connection has closed.
fn hand_over(
    parameters: &mut impl Parameters,
    label: &'static str,
    event: impl Any + Send,
) -> Result<(), Fault> {
    let connection = parameters.connection();
    connection.log.push(label);
    if connection.closed.is_some() {
        return Err(Fault::Closed);
    }
    connection.events.lock().unwrap().push_back(Box::new(event));
    Ok(())
}

fn fail<F: Clone + Send + 'static>(
    parameters: &mut impl Parameters,
    error: &HandshakeError<F, Fault>,
) {
    let connection = parameters.connection();
    connection.log.push("fail");
    assert!(connection.closed.is_none(), "the connection is open");
    connection.failures += 1;
    connection.close_for(*error.transport().unwrap_or(&Fault::Closed));
    connection.reported = Some(Box::new(error.failure().cloned()));
}

macro_rules! receive_window {
    ($side:ty) => {
        impl CryptoReceiveWindow for $side {
            type WindowError = Fault;

            fn check_receive_window<'v>(
                view: View<'_, 'v, Self>,
                level: CryptoLevel,
                required: usize,
            ) -> Result<(), Fault>
            where
                Self: 'v,
            {
                check_window(
                    &mut view.get_pin_mut().get_mut().parameters,
                    level,
                    required,
                )
            }
        }
    };
}
receive_window!(ServerSide);
receive_window!(ClientSide);

impl FirstMessageSource for ServerSide {
    fn first_message_read_elsewhere<'v>(view: View<'_, 'v, Self>) -> bool
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().parameters.connection.first
            == Some(FirstMessage::ReadElsewhere)
    }

    fn take_first_message<'v>(view: View<'_, 'v, Self>) -> FirstMessage
    where
        Self: 'v,
    {
        let parameters = &mut view.get_pin_mut().get_mut().parameters;
        parameters.connection.log.push("take first message");
        match &mut parameters.connection.first {
            Some(first @ FirstMessage::Read(_)) => {
                core::mem::replace(first, FirstMessage::ReadElsewhere)
            }
            Some(first) => first.clone(),
            None => FirstMessage::NotRead,
        }
    }
}

impl<C, F> ServerConnection<C, &'static str, F> for ServerSide
where
    C: TlsCrypto + Send + 'static,
    F: Clone + Send + 'static,
{
    fn handshake_keys<'v>(
        view: View<'_, 'v, Self>,
        hello: ServerHelloWritten<&'static str>,
        receive_window: usize,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        // The keys of a level come before the move to it.
        assert_eq!(side.output.current, CryptoLevel::Initial);
        take_window(&mut side.parameters, CryptoLevel::Handshake, receive_window)?;
        hand_over(
            &mut side.parameters,
            "handshake keys",
            ServerEvent::<C, &'static str>::ServerHelloWritten(hello),
        )
    }

    fn one_rtt_send_key<'v>(
        view: View<'_, 'v, Self>,
        _: AeadAlgorithm,
        secret: OneRttSendTrafficSecret,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        hand_over(
            &mut view.get_pin_mut().get_mut().parameters,
            "1-RTT send key",
            ServerEvent::<C, &'static str>::ServerFinishedWritten(secret),
        )
    }

    fn complete<'v>(
        view: View<'_, 'v, Self>,
        completed: ServerHandshakeCompleted<C, &'static str>,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        assert_eq!(side.input.current, CryptoLevel::Handshake);
        assert_eq!(side.output.current, CryptoLevel::Handshake);
        hand_over(
            &mut side.parameters,
            "complete",
            ServerEvent::Completed(completed),
        )
    }

    fn closed<'v>(view: View<'_, 'v, Self>) -> Option<Fault>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().parameters.connection.closed
    }

    fn poll_closing<'v>(view: View<'_, 'v, Self>, cx: &mut Context<'_>) -> Poll<Fault>
    where
        Self: 'v,
    {
        let parameters = &mut view.get_pin_mut().get_mut().parameters;
        parameters.connection.poll_closing(cx)
    }

    fn fail<'v>(view: View<'_, 'v, Self>, error: &HandshakeError<F, Fault>)
    where
        Self: 'v,
    {
        fail(&mut view.get_pin_mut().get_mut().parameters, error);
    }
}

/// 0-RTT was rejected, by a HelloRetryRequest or by EncryptedExtensions.
pub struct EarlyDataRejected;

impl<C, F> ClientConnection<C, F> for ClientSide
where
    C: TlsCrypto + Send + 'static,
    F: Clone + Send + 'static,
{
    fn early_data<'v>(
        view: View<'_, 'v, Self>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        match offered {
            Some(offered) => hand_over(
                &mut view.get_pin_mut().get_mut().parameters,
                "early data",
                ClientEvent::<C>::EarlyDataOffered(offered),
            ),
            None => Ok(()),
        }
    }

    fn reject_early_data<'v>(view: View<'_, 'v, Self>) -> Result<(), Fault>
    where
        Self: 'v,
    {
        hand_over(
            &mut view.get_pin_mut().get_mut().parameters,
            "reject early data",
            EarlyDataRejected,
        )
    }

    fn handshake_keys<'v>(
        view: View<'_, 'v, Self>,
        hello: ServerHelloRead,
        receive_window: usize,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        assert_eq!(side.input.current, CryptoLevel::Initial);
        take_window(&mut side.parameters, CryptoLevel::Handshake, receive_window)?;
        hand_over(
            &mut side.parameters,
            "handshake keys",
            ClientEvent::<C>::ServerHelloRead(hello),
        )
    }

    fn complete<'v>(
        view: View<'_, 'v, Self>,
        _: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<C>,
        receive_window: usize,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        assert_eq!(side.input.current, CryptoLevel::Handshake);
        take_window(&mut side.parameters, CryptoLevel::OneRtt, receive_window)?;
        hand_over(
            &mut side.parameters,
            "complete",
            ClientEvent::<C>::EncryptedExtensionsRead(extensions),
        )?;
        hand_over(
            &mut side.parameters,
            "1-RTT keys",
            ClientEvent::ServerFinishedRead(finished),
        )
    }

    fn closed<'v>(view: View<'_, 'v, Self>) -> Option<Fault>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().parameters.connection.closed
    }

    fn poll_closing<'v>(view: View<'_, 'v, Self>, cx: &mut Context<'_>) -> Poll<Fault>
    where
        Self: 'v,
    {
        let parameters = &mut view.get_pin_mut().get_mut().parameters;
        parameters.connection.poll_closing(cx)
    }

    fn fail<'v>(view: View<'_, 'v, Self>, error: &HandshakeError<F, Fault>)
    where
        Self: 'v,
    {
        fail(&mut view.get_pin_mut().get_mut().parameters, error);
    }
}

/// The configuration of the server's function, built from its parts.
pub struct ServerHandshake<B, N, K, L, S, P, Z, G>(
    /// The configuration passed to the server function.
    pub ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, (), ()>,
);

impl<B, N, K, L, S, P, Z, G> ServerHandshake<B, N, K, L, S, P, Z, G> {
    /// Assemble the server configuration without a ticket failure observer.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        backend: B,
        choice: N,
        tickets: K,
        layers: L,
        targets: S,
        identity: P,
        clock: Z,
        key_log: G,
        settings: ServerHandshakeSettings,
    ) -> Self {
        Self(ServerHandshakeConfiguration {
            backend,
            choice,
            tickets,
            layers,
            targets,
            identity,
            clock,
            key_log,
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings,
        })
    }
}

/// The configuration of the client's function, built from its parts.
pub struct ClientHandshake<B, F, K, V, Z, G>(
    /// The configuration passed to the client function.
    pub ClientHandshakeConfiguration<B, F, K, V, Z, G, ()>,
);

impl<B, F, K, V, Z, G> ClientHandshake<B, F, K, V, Z, G> {
    /// Assemble the client configuration for the given target and protocol offer.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        backend: B,
        offering: F,
        tickets: K,
        verifier: V,
        clock: Z,
        key_log: G,
        target: ServerTarget,
        application_protocols: Option<ProtocolNameList<bytes::Bytes>>,
        settings: ClientHandshakeSettings,
    ) -> Self {
        Self(ClientHandshakeConfiguration {
            backend,
            offering,
            tickets,
            verifier,
            clock,
            key_log,
            protocol_configuration: (),
            target,
            application_protocols,
            settings,
        })
    }
}

/// The failure of a configuration that calls for an alert.
pub trait Fails {
    /// The error that determines the TLS alert.
    type AlertError: CallsForAlert;
}

type KeyError<P, T> = <<P as CertificateSelection<T>>::Key as SigningKey>::Error;

impl<B, N, K, L, S, P, Z, G> Fails for ServerHandshake<B, N, K, L, S, P, Z, G>
where
    L: HelloLayers<Error: CallsForAlert>,
    S: TargetSelection<Error: CallsForAlert>,
    P: CertificateSelection<S::Target>,
{
    type AlertError = ServerAlertError<L::Error, S::Error, KeyError<P, S::Target>>;
}

impl<B, F, K, V, Z, G> Fails for ClientHandshake<B, F, K, V, Z, G>
where
    V: CertificateVerifier<Error: CallsForAlert>,
{
    type AlertError = ClientAlertError<V::Error>;
}

/// The failures of a server's function, no longer shared.
pub type ServerFailed<E, W> =
    HandshakeError<<E as Fails>::AlertError, <W as ServerTransport<&'static str>>::Error>;

/// The failures of a client's function, no longer shared.
pub type ClientFailed<E, W> =
    HandshakeError<<E as Fails>::AlertError, <W as ClientTransport>::Error>;

/// The failure of the side, which the connection reported, no longer shared.
fn unshare<F: Send + Sync + 'static>(
    connection: &mut ConnectionState,
    error: HandshakeError<Arc<F>, Fault>,
) -> HandshakeError<F, Fault> {
    assert!(connection.closed.is_some(), "the connection has closed");
    assert!(connection.failures <= 1);
    if let Some(reported) = connection.reported.take() {
        let reported = *reported.downcast::<Option<Arc<F>>>().unwrap();
        // The same failure, not one like it.
        assert_eq!(
            reported.as_ref().map(Arc::as_ptr),
            error.failure().map(Arc::as_ptr)
        );
    }
    error.map(
        |shared| Arc::into_inner(shared).expect("one failure"),
        |error| error,
    )
}

type Events = Arc<Mutex<VecDeque<Box<dyn Any + Send>>>>;

/// Records which tickets were skipped among those issued.
pub struct RecordTickets(Arc<Mutex<Vec<TicketOutcome>>>);

impl TicketIssueFailureObserver<SealTicketError> for RecordTickets {
    fn ticket_issue_failed(&self, error: TicketIssueError<SealTicketError>) {
        self.0.lock().unwrap().push(match error {
            TicketIssueError::Seal {
                source: SealTicketError::TableFull,
            } => TicketOutcome::TableFull,
            TicketIssueError::Seal {
                source: SealTicketError::Random { .. },
            } => TicketOutcome::RandomError,
            _ => TicketOutcome::OtherError,
        });
    }
}

/// What the connection holds when the server's function starts.
#[derive(Default)]
pub struct ServerStart {
    /// The first message supplied by the connection, if any.
    pub first: Option<FirstMessage>,
    /// An optional shared log of ticket issuance outcomes.
    pub tickets: Option<Arc<Mutex<Vec<TicketOutcome>>>>,
}

/// Changes the connection or the configuration after a mistake.
pub trait Repair<G, H>: FnMut(&mut ConnectionState, &mut G, H) {}
impl<G, H, R: FnMut(&mut ConnectionState, &mut G, H)> Repair<G, H> for R {}

/// Runs the server's function, again after each mistake in the configuration
/// once `repair` has seen it.
#[call(yields = ServerEvent<B, &'static str>)]
#[allow(clippy::type_complexity)]
pub async fn server_run<W, B, N, K, L, S, P, Z, G, O, U, R>(
    host: &mut impl LentAccess<Family = W>,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, U>,
    start: ServerStart,
    repair: R,
) -> Result<
    (),
    HandshakeError<ServerAlertError<L::Error, S::Error, KeyError<P, &'static str>>, Fault>,
>
where
    W: ServerConnection<B, &'static str, SharedServerAlertError<L, S, P>, WindowError = Fault>
        + ServerTransport<&'static str, Error = Fault>
        + Recording,
    B: TlsCrypto + Clone + Send + 'static,
    N: ParameterChoice<B, &'static str>,
    K: TicketPolicy<&'static str>,
    L: HelloLayers<Error: CallsForAlert + Send + Sync + 'static>,
    S: TargetSelection<Target = &'static str, Error: CallsForAlert + Send + Sync + 'static>,
    P: CertificateSelection<&'static str, Key: SigningKey<Error: Send + Sync + 'static>>,
    Z: Clock,
    G: KeyLog,
    O: TicketIssueFailureObserver<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error>,
    U: ProtocolConfiguration<W, Fault>,
    R: Repair<
            ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, U>,
            ServerHandshakeConfigurationError<Fault>,
        >,
{
    let (mut config, mut repair) = (config, repair);
    let events: Events = host.with(|view| {
        let connection = W::connection(view.into_pin());
        if start.first.is_some() {
            connection.first = start.first;
        }
        if let Some(tickets) = start.tickets {
            connection.tickets = tickets;
        }
        Arc::clone(&connection.events)
    });
    let io = &mut *host;
    let end = loop {
        let end = {
            let mut run = pin!(under_test::server(&mut *io, config));
            loop {
                let end = poll_fn(|cx| match run.as_mut().poll(cx) {
                    Poll::Ready(end) => Poll::Ready(Some(end)),
                    Poll::Pending if !events.lock().unwrap().is_empty() => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                })
                .await;
                loop {
                    let event = events.lock().unwrap().pop_front();
                    let Some(event) = event else { break };
                    match event.downcast::<ServerEvent<B, &'static str>>() {
                        Ok(event) => yield *event,
                        Err(event) => assert!(event.is::<EarlyDataRejected>()),
                    }
                }
                if let Some(end) = end {
                    break end;
                }
            }
        };
        match end {
            Ok(()) => break Ok(()),
            Err(RunHandshakeError::Handshake { source }) => break Err(source),
            Err(RunHandshakeError::Configuration { source: returned }) => {
                config = returned.config;
                let mistake = returned.source;
                returned
                    .io
                    .with(|view| repair(W::connection(view.into_pin()), &mut config, mistake));
            }
        }
    };
    host.with(|view| {
        let connection = W::connection(view.into_pin());
        end.map_err(|error| unshare(connection, error))
            .inspect(|()| assert_eq!(connection.failures, 0))
    })
}

/// Runs the client's function, again after each mistake in the configuration
/// once `repair` has seen it, and returns what `closed` answers when the
/// connection closed after the handshake.
#[call(yields = ClientEvent<B>)]
#[allow(clippy::type_complexity)]
pub async fn client_run<W, B, F, K, V, Z, G, U, R, T>(
    host: &mut impl LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
    repair: R,
    closed: fn() -> T,
) -> Result<T, HandshakeError<ClientAlertError<V::Error>, Fault>>
where
    W: ClientConnection<B, SharedClientAlertError<V>, WindowError = Fault>
        + ClientTransport<Error = Fault>
        + Recording,
    B: TlsCrypto + Clone + Send + 'static,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier<Error: CallsForAlert + Send + Sync + 'static>,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, Fault>,
    R: Repair<
            ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
            ClientHandshakeConfigurationError<Fault>,
        >,
{
    let (mut config, mut repair) = (config, repair);
    let events: Events = host.with(|view| Arc::clone(&W::connection(view.into_pin()).events));
    let io = &mut *host;
    let end = loop {
        let end = {
            let mut run = pin!(under_test::client(&mut *io, config));
            loop {
                let end = poll_fn(|cx| match run.as_mut().poll(cx) {
                    Poll::Ready(end) => Poll::Ready(Some(end)),
                    Poll::Pending if !events.lock().unwrap().is_empty() => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                })
                .await;
                loop {
                    let event = events.lock().unwrap().pop_front();
                    let Some(event) = event else { break };
                    match event.downcast::<ClientEvent<B>>() {
                        Ok(event) => yield *event,
                        Err(event) => assert!(event.is::<EarlyDataRejected>()),
                    }
                }
                if let Some(end) = end {
                    break end;
                }
            }
        };
        match end {
            Ok(()) => break Ok(()),
            Err(RunHandshakeError::Handshake { source }) => break Err(source),
            Err(RunHandshakeError::Configuration { source: returned }) => {
                config = returned.config;
                let mistake = returned.source;
                returned
                    .io
                    .with(|view| repair(W::connection(view.into_pin()), &mut config, mistake));
            }
        }
    };
    host.with(|view| {
        let connection = W::connection(view.into_pin());
        end.map_err(|error| unshare(connection, error))
            .inspect(|()| assert_eq!(connection.failures, 0))
    })
    .map(|()| closed())
}

/// The repair of a configuration without a mistake.
type NoRepair<G, H> = fn(&mut ConnectionState, &mut G, H);

fn no_repair<G, H: core::fmt::Debug>(_: &mut ConnectionState, _: &mut G, mistake: H) {
    panic!("a mistake in the configuration: {mistake:?}")
}

type ServerConfiguration<B, N, K, L, S, P, Z, G, O> =
    ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, ()>;

/// The run of a [`ServerHandshake`] with the observer `O`.
type ServerCall<B, N, K, L, S, P, Z, G, O> = ServerRun<
    B,
    L,
    S,
    P,
    N,
    K,
    Z,
    G,
    O,
    (),
    NoRepair<
        ServerConfiguration<B, N, K, L, S, P, Z, G, O>,
        ServerHandshakeConfigurationError<Fault>,
    >,
>;

/// A call that runs the server's function from a [`ServerHandshake`].
macro_rules! server_call {
    (
        $(#[$doc:meta])* $name:ident, $observer:ty,
        |$tls:ident, $($argument:ident: $type:ty),*| $run:expr
    ) => {
        $(#[$doc])*
        pub struct $name;

        #[allow(clippy::new_ret_no_self, clippy::type_complexity)]
        impl $name {
            /// Build a call that runs the configured server handshake.
            pub fn new<B, N, K, L, S, P, Z, G>(
                $tls: ServerHandshake<B, N, K, L, S, P, Z, G>,
                $($argument: $type),*
            ) -> ServerCall<B, N, K, L, S, P, Z, G, $observer>
            where
                B: TlsCrypto + Clone + Send + 'static,
                N: ParameterChoice<B, &'static str>,
                K: TicketPolicy<&'static str>,
                L: HelloLayers<Error: CallsForAlert + Send + Sync + 'static>,
                S: TargetSelection<
                        Target = &'static str,
                        Error: CallsForAlert + Send + Sync + 'static,
                    >,
                P: CertificateSelection<
                        &'static str,
                        Key: SigningKey<Error: Send + Sync + 'static>,
                    >,
                Z: Clock,
                G: KeyLog,
                $observer: TicketIssueFailureObserver<
                    <<K::Issuing as Issuing>::Slot as TicketSlot>::Error,
                >,
            {
                $run
            }
        }
    };
}

server_call! {
    /// Runs the server's function, which reads the first ClientHello.
    Serve, (),
    |tls, limits: MessageLimits| {
        let mut config = tls.0;
        config.settings.limits = limits;
        ServerRun::new(config, ServerStart::default(), no_repair)
    }
}

server_call! {
    /// Runs the server's function from a first ClientHello read before.
    ServeFrom, (),
    |tls, first: FirstClientHello| {
        let start = ServerStart {
            first: Some(FirstMessage::Read(first)),
            ..Default::default()
        };
        ServerRun::new(tls.0, start, no_repair)
    }
}

server_call! {
    /// Runs the server's function and records what happens to each ticket.
    ServeRecordingTickets, RecordTickets,
    |tls, limits: MessageLimits, outcomes: Arc<Mutex<Vec<TicketOutcome>>>| {
        let config = tls.0;
        let config = ServerHandshakeConfiguration {
            backend: config.backend,
            choice: config.choice,
            tickets: config.tickets,
            layers: config.layers,
            targets: config.targets,
            identity: config.identity,
            clock: config.clock,
            key_log: config.key_log,
            ticket_issue_failures: RecordTickets(Arc::clone(&outcomes)),
            protocol_configuration: (),
            settings: ServerHandshakeSettings {
                limits,
                ..config.settings
            },
        };
        let start = ServerStart {
            tickets: Some(outcomes),
            ..Default::default()
        };
        ServerRun::new(config, start, no_repair)
    }
}

/// Runs the client's function; it ends only when it fails, as nothing closes
/// the connection after the handshake.
pub struct Connect;

#[allow(clippy::new_ret_no_self, clippy::type_complexity)]
impl Connect {
    /// Build a call that runs the configured client handshake.
    pub fn new<B, F, K, V, Z, G>(
        tls: ClientHandshake<B, F, K, V, Z, G>,
    ) -> ClientRun<
        B,
        V,
        F,
        K,
        Z,
        G,
        (),
        NoRepair<
            ClientHandshakeConfiguration<B, F, K, V, Z, G, ()>,
            ClientHandshakeConfigurationError<Fault>,
        >,
        !,
    >
    where
        B: TlsCrypto + Clone + Send + 'static,
        F: Offering<B>,
        K: ClientTicketStore,
        V: CertificateVerifier<Error: CallsForAlert + Send + Sync + 'static>,
        Z: Clock,
        G: KeyLog,
    {
        ClientRun::new(tls.0, no_repair, || panic!("the connection closed"))
    }
}
