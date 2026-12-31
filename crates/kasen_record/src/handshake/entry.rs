//! Record handshake entry points and opt-in settings.
use super::*;
use kasen_handshake::client_auth::{ClientIdentity, ServerClientAuth};

/// Settings for [`connect_with_client_identity`]. The identity is supplied
/// only when requested by the authenticated server.
#[derive(Clone, Debug)]
pub struct ClientIdentityOptions {
    options: ClientRecordOptions,
    identity: ClientIdentity,
}

/// Settings for [`accept_with_client_auth`]. Keeping the policy in a
/// distinct type prevents accidentally passing it to a path without client authentication.
#[derive(Clone, Debug)]
pub struct ClientAuthOptions {
    options: ServerRecordOptions,
    auth: ServerClientAuth,
}

impl ClientRecordOptions {
    /// Enable early output with [`connect_with_early_data`]. The handshake
    /// settings must also permit it. [`connect`] always uses 1-RTT.
    #[must_use = "use the returned options to apply this setting"]
    pub fn with_early_data(mut self, enabled: bool) -> Self {
        self.common.enabled = enabled;
        self
    }
    /// Present this identity when requested. This disables ticket use.
    #[must_use = "use the returned options to apply this setting"]
    pub fn with_client_identity(self, identity: ClientIdentity) -> ClientIdentityOptions {
        ClientIdentityOptions {
            options: self,
            identity,
        }
    }
}
impl ServerRecordOptions {
    /// Advertise a byte allowance on tickets whose policy permits 0-RTT
    /// and enable admission up to the original ticket limit. Zero disables
    /// admission and restores the default 16 KiB rejection window for
    /// outstanding tickets. The server buffers accepted data until Finished.
    /// Choose a limit appropriate to the per-connection memory budget.
    #[must_use = "use the returned options to apply this setting"]
    pub fn with_max_early_data_size(mut self, limit: MaxEarlyDataSize) -> Self {
        self.common.limit = (limit.get() != 0).then_some(limit);
        self.common.enabled = self.common.limit.is_some();
        self
    }
    /// Enable or reject current 0-RTT offers without changing the advertised
    /// allowance. Call after [`Self::with_max_early_data_size`].
    #[must_use = "use the returned options to apply this setting"]
    pub fn with_early_data(mut self, enabled: bool) -> Self {
        self.common.enabled = enabled;
        self
    }
    /// Request a fresh certificate. Disables PSK resumption and issuance.
    #[must_use = "use the returned options to apply this setting"]
    pub fn with_client_auth(self, auth: ServerClientAuth) -> ClientAuthOptions {
        ClientAuthOptions {
            options: self,
            auth,
        }
    }
}

fn stream_only<E>(error: HandshakeIoError<E>) -> E {
    match error {
        HandshakeIoError::Stream { source } => source,
        // These failures can arise only from an explicit client request
        // or an authentication policy. Neither is passed by these callers.
        _ => unreachable!("no client identity, request or authentication policy"),
    }
}
/// Connects to an authenticated server. The ticket store also receives
/// NewSessionTicket messages during reads. Early data is never sent.
/// Tickets refused by [`CertificateVerifier::allow_resumption`] are
/// discarded. If none remain, the client authenticates by certificate.
/// Cancellation releases the transport and any consumed ticket.
///
/// See the [transport requirements](crate#transport-requirements).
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
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
    B: TlsCrypto + Aead + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
{
    connect_inner(io, config, options, ClientMode::OneRtt)
        .await
        .map_err(|err| err.map(core::convert::identity, stream_only))
}

/// Offer the complete request as replayable application data. With no
/// compatible ticket, when all tickets fail the verifier's resumption
/// check, or when disabled, complete an ordinary handshake without sending
/// the request.
/// Check [`TlsStream::early_data_accepted`] before deciding whether to retry.
/// A request exceeding the ticket allowance fails without a partial send.
/// Cancellation or failure can leave a request in flight.
///
/// See the [transport requirements](crate#transport-requirements).
#[allow(clippy::type_complexity)]
pub async fn connect_with_early_data<I, B, F, K, V, Z, G>(
    io: I,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, ()>,
    options: ClientRecordOptions,
    data: Bytes,
) -> Result<
    TlsStream<I, B, TicketReception<B, K, Z>>,
    HandshakeError<ClientAlertError<V::Error>, HandshakeIoError<StreamError<I>>>,
>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
    B: TlsCrypto + Aead + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
{
    connect_inner(io, config, options, ClientMode::Early(data)).await
}

/// Perform a full handshake with a client identity. Neither offers
/// resumption nor saves tickets, as they lack an identity binding.
///
/// See the [transport requirements](crate#transport-requirements).
#[allow(clippy::type_complexity)]
pub async fn connect_with_client_identity<I, B, F, K, V, Z, G>(
    io: I,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, ()>,
    options: ClientIdentityOptions,
) -> Result<
    TlsStream<I, B, TicketReception<B, K, Z>>,
    HandshakeError<ClientAlertError<V::Error>, HandshakeIoError<StreamError<I>>>,
>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
    B: TlsCrypto + Aead + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
{
    connect_inner(
        io,
        config,
        options.options,
        ClientMode::Identity(options.identity),
    )
    .await
}

enum ClientMode {
    OneRtt,
    Early(Bytes),
    Identity(ClientIdentity),
}

#[allow(clippy::type_complexity)]
async fn connect_inner<I, B, F, K, V, Z, G>(
    io: I,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, ()>,
    options: ClientRecordOptions,
    mode: ClientMode,
) -> Result<
    TlsStream<I, B, TicketReception<B, K, Z>>,
    HandshakeError<ClientAlertError<V::Error>, HandshakeIoError<StreamError<I>>>,
>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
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
    let identity = match mode {
        ClientMode::Early(data) if access.receiver.0.enabled => {
            access.receiver.0.early = Early::Request(data);
            None
        }
        ClientMode::Identity(identity) => Some(identity),
        _ => None,
    };
    let result =
        client::record_handshake_with_auth(&mut access, config, prepared, id, identity, |source| {
            HandshakeIoError::ClientAuth { source }
        })
        .await;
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
///
/// See the [transport requirements](crate#transport-requirements).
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
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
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
    accept_inner(io, config, options, None)
        .await
        .map_err(|err| err.map(core::convert::identity, stream_only))
}

/// Request a client certificate and verify any presented identity. The
/// verified chain is available through [`TlsStream::peer_certificates`].
/// A PSK cannot satisfy the request, so no tickets are used or issued.
///
/// See the [transport requirements](crate#transport-requirements).
#[allow(clippy::type_complexity)]
pub async fn accept_with_client_auth<I, B, N, K, L, S, P, Z, G, O>(
    io: I,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, ()>,
    options: ClientAuthOptions,
) -> Result<
    TlsStream<I, B, ()>,
    HandshakeError<
        ServerAlertError<L::Error, S::Error, <P::Key as SigningKey>::Error>,
        HandshakeIoError<StreamError<I>>,
    >,
>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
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
    accept_inner(io, config, options.options, Some(options.auth)).await
}
#[allow(clippy::type_complexity)]
async fn accept_inner<I, B, N, K, L, S, P, Z, G, O>(
    io: I,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Z, G, O, ()>,
    options: ServerRecordOptions,
    auth: Option<ServerClientAuth>,
) -> Result<
    TlsStream<I, B, ()>,
    HandshakeError<
        ServerAlertError<L::Error, S::Error, <P::Key as SigningKey>::Error>,
        HandshakeIoError<StreamError<I>>,
    >,
>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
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
    let result = server::record_handshake_with_auth(
        &mut access,
        config,
        |access, id| access.receiver.0.hello(id).map_err(Into::into),
        auth,
        |source| HandshakeIoError::ClientAuth { source },
    )
    .await;
    let mut h = access.receiver.into_inner();
    let chain = h.resolve(result).await?;
    Ok(TlsStream::new(
        h.wire,
        h.negotiated.expect("completed handshake"),
        chain,
        (),
        None,
    ))
}
