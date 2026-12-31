// Compiled together with handshake_io outside the crate by
// tests/external_handshake.rs, using only the public API.

use crate::{
    alert::CallsForAlert,
    client::{
        ServerTarget,
        checks::{
            certificate::AuthenticatedServer,
            client_hello::{ClientHelloInput, ClientHelloToSend, client_hello_for},
            encrypted_extensions::{
                EarlyDataOutcome, EncryptedExtensionsParts, ServerAuthentication,
            },
            new_session_ticket::{
                CheckedNewSessionTicket, TicketOrigin, check_post_handshake_message,
                check_record_ticket,
            },
            server_hello::{AcceptedServerHello, ServerReply},
        },
        handshake::{
            ClientAlertError, ClientConnection, ClientHandshakeCapability,
            ClientHandshakeConfiguration, ClientTransport, ClientTransportExt as _,
            EncryptedExtensionsRead, RunClientHandshakeError, ServerFinishedRead, ServerIdentity,
            SharedClientAlertError, check_configuration,
        },
        offering::{OfferAttempt, Offering, PreparedOffer},
        ticket::ClientTicketStore,
    },
    client_auth::{ClientAuthError, ClientIdentity},
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::{CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _},
    extension::OpaqueData,
    handshake::{
        HandshakeError, ProtocolConfiguration, ProtocolViolationError, ReturnedHandshakeError,
        RunHandshakeError,
    },
    handshake_io::{
        alert, encode_certificate, encode_certificate_verify, finish_handshake, transport,
        unless_closed,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HandshakeType, LegacySessionId, MessageLimits, ReceivedMessageType,
        certificate::{Certificate, CertificateEntry, CertificateList, codec::write_certificate},
        codec::{ReadHandshakeMessageError, read_expected_handshake_message},
        new_session_ticket::codec::ReadNewSessionTicketError,
    },
    profile::{QuicProfile, RecordProfile, TransportProfile},
    resumption::ResumptionScope,
    role::Client,
    schedule::{ClientFinishedToSend, ResumptionSecret, VerifiedServerFinished},
    verify::CertificateVerifier,
};
use alloc::vec::Vec;
use bytes::Bytes;
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::HashAlgorithm;
use nitori_io::calls::{WriteAllError, WriteAllExt as _};

/// Runs a client's handshake on `io`, and then keeps the session tickets the
/// server sends until the connection closes.
///
/// It first checks what the host set up, as
/// [`check_configuration`] does. It discards tickets refused by
/// [`CertificateVerifier::allow_resumption`] before writing the first
/// ClientHello. Without a ticket it performs a full handshake. If the
/// client opts in and offers 0-RTT, the connection receives the 0-RTT key
/// once the ClientHello is written. It receives the Handshake keys once
/// the ServerHello is checked and the 1-RTT keys once its own Finished is
/// written, and moves to a level
/// only after that. When the server rejects 0-RTT, the connection learns of it
/// at once.
///
/// If the server sends a valid CertificateRequest during the handshake,
/// the client sends an empty Certificate followed by Finished, without
/// CertificateVerify (RFC 9846 §4.5.1).
///
/// `Ok(())` means that the handshake completed, and that the connection has
/// closed since.
///
/// While it waits for the certificate verifier, it also waits for
/// [`poll_closing`](ClientConnection::poll_closing). When the connection
/// closes first, it drops the verification and returns the connection's
/// error. An answer that is there when the function is polled is taken, also
/// when the connection has closed by then. If it is a failure, the function
/// still ends with the connection's error, as the close came first.
///
/// The handshake is given up by dropping the future. After it completed, that
/// leaves nobody to read what the server sends at 1-RTT.
///
/// # Errors
///
/// [`RunHandshakeError::Configuration`], with `io` and `config`, for a
/// mistake of the host; the connection is open and nothing was read, written
/// or taken. [`RunHandshakeError::Handshake`] once the connection has a reason
/// to close: the function reported the failure, which may also be that of a
/// message after the handshake, or the connection closed before the handshake
/// completed.
#[allow(clippy::type_complexity)]
pub async fn handshake<A, W, B, F, K, V, Z, G, U>(
    mut io: A,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
) -> Result<
    (),
    RunClientHandshakeError<
        A,
        ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
        SharedClientAlertError<V>,
        <W as ClientTransport>::Error,
    >,
>
where
    A: LentAccess<Family = W>,
    W: ClientConnection<B, SharedClientAlertError<V>>,
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ClientTransport>::Error>,
{
    let checked = check_configuration(&mut io, &config);
    // After the check: a connection that closed is not given back, also when
    // it closed during the check.
    if let Some(source) = io.with(|view| W::closed(view.into_pin())) {
        return Err(RunHandshakeError::Handshake {
            source: transport(source),
        });
    }
    let prepared = match checked {
        Ok(checked) => checked,
        Err(source) => {
            return Err(RunHandshakeError::Configuration {
                source: ReturnedHandshakeError { io, config, source },
            });
        }
    };

    let (completed, error) =
        match complete(&mut io, config, prepared, QuicProfile, (), |_| {}, None).await {
            Ok(reception) => {
                let Err(error) = keep_tickets(&mut io, reception).await;
                (true, error)
            }
            Err(error) => (false, error),
        };
    finish_handshake!(io, W, completed, error)
}

/// How the handshake fails with the verifier's failure `V`, before the
/// failure is shared.
type Failed<V, W> = HandshakeError<ClientAlertError<V>, <W as ClientTransport>::Error>;

/// Runs a TLS record-layer handshake through the client's Finished and
/// moves the connection to the application traffic keys. The caller supplies
/// the offer returned by [`check_configuration`] for this configuration, a
/// session ID per RFC 8446 §4.1.2 and a resumption scope distinct from QUIC.
/// The record layer handles alerts and delivers NewSessionTicket messages
/// to [`TicketReception::receive`]. Early data requires explicit record adapter support.
///
/// # Errors
///
/// Returns a TLS alert or a transport failure. On failure or cancellation,
/// discard the connection.
#[allow(clippy::type_complexity)]
pub async fn record_handshake<W, B, F, K, V, Z, G, U>(
    io: &mut impl LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
    prepared: PreparedOffer<B, F::Attempt>,
    session_id: LegacySessionId,
) -> Result<
    RecordHandshakeCompleted<B, K, Z>,
    HandshakeError<ClientAlertError<V::Error>, <W as ClientTransport>::Error>,
>
where
    W: ClientConnection<B, SharedClientAlertError<V>>,
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ClientTransport>::Error>,
{
    record_handshake_with_auth(io, config, prepared, session_id, None, |_| {
        // Invariant: only a selected identity can fail to encode or sign.
        unreachable!("no client identity configured")
    })
    .await
}

/// Like [`record_handshake`], presenting the configured identity only when
/// requested by the authenticated server. A configured identity disables
/// PSK lookup and storage because tickets do not bind client credentials.
///
/// # Errors
///
/// Like [`record_handshake`]. The adapter maps signing and encoding failures
/// through `on_error` and must send the corresponding fatal alert.
#[allow(clippy::type_complexity)]
pub async fn record_handshake_with_auth<W, B, F, K, V, Z, G, U>(
    io: &mut impl LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
    prepared: PreparedOffer<B, F::Attempt>,
    session_id: LegacySessionId,
    identity: Option<ClientIdentity>,
    on_error: fn(ClientAuthError) -> <W as ClientTransport>::Error,
) -> Result<
    RecordHandshakeCompleted<B, K, Z>,
    HandshakeError<ClientAlertError<V::Error>, <W as ClientTransport>::Error>,
>
where
    W: ClientConnection<B, SharedClientAlertError<V>>,
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ClientTransport>::Error>,
{
    let auth = identity.map(|identity| ClientAuthentication { identity, on_error });
    let mut peer_certificates = Vec::new();
    let tickets = complete(
        io,
        config,
        prepared,
        RecordProfile,
        session_id,
        |entries| {
            peer_certificates = entries.iter().map(|entry| entry.data().clone()).collect();
        },
        auth,
    )
    .await?;
    move_to(io, CryptoLevel::OneRtt)?;
    Ok(RecordHandshakeCompleted {
        tickets,
        peer_certificates,
    })
}

/// Record-only outputs of the authenticated client handshake.
pub struct RecordHandshakeCompleted<B: TlsCrypto, K, Z> {
    /// Session ticket reception for this connection.
    pub tickets: TicketReception<B, K, Z>,
    /// DER certificates presented by the peer. Empty on PSK resumption.
    pub peer_certificates: Vec<Bytes>,
}

/// A completed client handshake and the state to receive session tickets.
pub struct TicketReception<B: TlsCrypto, K, Z> {
    tickets: K,
    store_tickets: bool,
    clock: Z,
    target: ServerTarget,
    limits: MessageLimits,
    hash: HashAlgorithm,
    origin: TicketOrigin,
    scope: ResumptionScope,
    resumption: ResumptionSecret<Client, B>,
}

impl<B: TlsCrypto, K: ClientTicketStore, Z: Clock> TicketReception<B, K, Z> {
    /// Receives a NewSessionTicket over the TLS record layer and stores it
    /// for 1-RTT resumption if usable.
    ///
    /// # Errors
    ///
    /// [`ReadNewSessionTicketError`] for a malformed ticket or another message.
    pub fn receive(&mut self, message: &HandshakeMessage) -> Result<(), ReadNewSessionTicketError> {
        self.store(check_record_ticket(message)?);
        Ok(())
    }

    fn store(&self, checked: Option<CheckedNewSessionTicket>) {
        if self.store_tickets
            && let Some(ticket) = checked
        {
            let ticket = ticket.stored_ticket(&self.resumption, &self.origin, self.clock.now());
            self.tickets.store(&self.target, &self.scope, ticket);
        }
    }
}

struct ClientAuthentication<E> {
    identity: ClientIdentity,
    on_error: fn(ClientAuthError) -> E,
}

/// Runs the handshake until it is complete.
#[allow(clippy::type_complexity)]
async fn complete<W, B, F, K, V, Z, G, U, P: TransportProfile>(
    io: &mut impl LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<B, F, K, V, Z, G, U>,
    PreparedOffer { offer, attempt }: PreparedOffer<B, F::Attempt>,
    profile: P,
    session_id: P::SessionId,
    keep_chain: impl FnOnce(&[CertificateEntry<Bytes>]),
    client_auth: Option<ClientAuthentication<<W as ClientTransport>::Error>>,
) -> Result<TicketReception<B, K, Z>, Failed<V::Error, W>>
where
    W: ClientConnection<B, SharedClientAlertError<V>>,
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ClientTransport>::Error>,
{
    let ClientHandshakeConfiguration {
        backend,
        offering,
        tickets,
        verifier,
        clock,
        key_log,
        protocol_configuration,
        target,
        application_protocols,
        settings,
    } = config;
    drop(offering);
    let limits = settings.limits;

    // The first ClientHello.
    let scope = io.resumption_scope();
    // A connection that closed during configuration may have returned an
    // empty scope in place of its own.
    if let Some(source) = io.with(|view| W::closed(view.into_pin())) {
        return Err(transport(source));
    }
    let store_tickets = client_auth.is_none();
    let ticket = if store_tickets {
        core::iter::from_fn(|| tickets.take(&target, &scope))
            .find(|ticket| verifier.allow_resumption(&target, &ticket.identity))
    } else {
        None
    };
    let input = ClientHelloInput {
        target,
        offer,
        transport_parameters: if P::QUIC {
            io.local()
        } else {
            // An empty vector always fits a TLS extension.
            OpaqueData::new(Bytes::new()).expect("empty transport parameters")
        },
        application_protocols,
        ticket,
        early_data: settings.early_data
            && (P::QUIC || io.with(|view| W::record_early_data_enabled(view.into_pin()))),
    };
    let ClientHelloToSend {
        encoded,
        early_data,
        sent,
    } = client_hello_for(profile, backend, input, &clock, session_id)
        .map_err(|source| alert(source.into()))?;
    write_message(io, &encoded).await?;
    let random = *sent.offered().random();
    if let Some(offered) = &early_data {
        key_log.log(
            KeyLogLabel::ClientEarlyTrafficSecret,
            &random,
            offered.secret.0.as_bytes(),
        );
    }
    let mut sending_early = early_data.is_some();
    io.with(|view| W::early_data(view.into_pin(), early_data))
        .map_err(transport)?;

    // The ServerHello, or a HelloRetryRequest and the ServerHello after the
    // second ClientHello.
    let reply = read_message(io, limits, None, &[ReceivedMessageType::ServerHello]).await?;
    let mut retried = None;
    let accepted = match sent
        .check_reply(&reply)
        .map_err(|source| alert(source.into()))?
    {
        ServerReply::ServerHello(accepted) => accepted,
        ServerReply::HelloRetryRequest(request) => {
            // A HelloRetryRequest rejects 0-RTT (RFC 9001 §4.6.2).
            if sending_early {
                sending_early = false;
                io.with(|view| W::reject_early_data(view.into_pin()))
                    .map_err(transport)?;
            }
            retried = request.requested_group().map(|group| (attempt, group));
            let second = request
                .client_hello(&clock)
                .map_err(|source| alert(source.into()))?;
            write_message(io, &second.encoded).await?;
            let reply = read_message(io, limits, None, &[ReceivedMessageType::ServerHello]).await?;
            second
                .sent
                .check_server_hello(&reply)
                .map_err(|source| alert(source.into()))?
        }
    };
    let AcceptedServerHello { keys, checked } = accepted;
    key_log.log(
        KeyLogLabel::ClientHandshakeTrafficSecret,
        &random,
        keys.secrets.send.as_bytes(),
    );
    key_log.log(
        KeyLogLabel::ServerHandshakeTrafficSecret,
        &random,
        keys.secrets.receive.as_bytes(),
    );
    let aead = keys.aead;
    let receive_window = limits.client_receive_window(CryptoLevel::Handshake);
    io.with(|view| W::handshake_keys(view.into_pin(), keys, receive_window))
        .map_err(transport)?;
    move_to(io, CryptoLevel::Handshake)?;

    // EncryptedExtensions.
    let suite = *checked.suite();
    let hash = suite.hash().algorithm();
    let message = read_message(
        io,
        limits,
        Some(hash),
        &[ReceivedMessageType::EncryptedExtensions],
    )
    .await?;
    let checked = checked
        .check_encrypted_extensions(&message)
        .map_err(|source| alert(source.into()))?;
    let target = checked.offered().target().clone();
    let EncryptedExtensionsParts {
        authentication,
        application_protocol,
        early_data,
        peer_transport_parameters,
    } = checked.into_parts();
    io.with(|view| {
        protocol_configuration.configure(view.into_pin(), application_protocol.as_ref())
    })
    .map_err(transport)?;
    let scope = if P::QUIC {
        io.peer(&peer_transport_parameters).map_err(transport)?
    } else {
        scope
    };
    if sending_early && early_data == EarlyDataOutcome::Rejected {
        io.with(|view| W::reject_early_data(view.into_pin()))
            .map_err(transport)?;
    }

    // The server's Certificate and CertificateVerify, unless the PSK
    // authenticates it.
    let mut selected = None;
    let (authenticated, identity, resumed_authenticated_at, certificate_requested) =
        match authentication {
            ServerAuthentication::Certificate(awaiting) => {
                let message = read_message(
                    io,
                    limits,
                    Some(hash),
                    &[
                        ReceivedMessageType::CertificateRequest,
                        ReceivedMessageType::Certificate,
                    ],
                )
                .await?;
                let verified = if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
                    let requested = awaiting
                        .certificate_request(&message)
                        .map_err(|source| alert(source.into()))?;
                    if let Some(auth) = client_auth
                        && let Some(scheme) = auth.identity.select(requested.request())
                    {
                        selected = Some((auth, scheme));
                    }
                    let message =
                        read_message(io, limits, Some(hash), &[ReceivedMessageType::Certificate])
                            .await?;
                    unless_closed!(
                        io,
                        W,
                        requested.certificate_with_chain(&verifier, &message, keep_chain)
                    )
                } else {
                    unless_closed!(
                        io,
                        W,
                        awaiting.certificate_with_chain(&verifier, &message, keep_chain)
                    )
                };
                let awaiting = verified.map_err(|source| alert(source.into()))?;
                let message = read_message(
                    io,
                    limits,
                    Some(hash),
                    &[ReceivedMessageType::CertificateVerify],
                )
                .await?;
                let AuthenticatedServer {
                    handshake,
                    identity,
                    certificate_requested,
                } = awaiting
                    .certificate_verify(&message)
                    .map_err(|source| alert(source.into()))?;
                (
                    handshake,
                    ServerIdentity::Verified(identity),
                    None,
                    certificate_requested,
                )
            }
            ServerAuthentication::Resumed {
                handshake,
                identity,
                authenticated_at,
            } => (
                handshake,
                ServerIdentity::Resumed(identity),
                Some(authenticated_at),
                false,
            ),
        };

    // The server's Finished.
    let message = read_message(io, limits, Some(hash), &[ReceivedMessageType::Finished]).await?;
    let VerifiedServerFinished {
        mut main,
        one_rtt: secrets,
    } = authenticated
        .server_finished(&message)
        .map_err(|source| alert(ClientAlertError::Finished { source }))?;
    if let Some((attempt, group)) = retried {
        attempt.retried(group);
    }
    key_log.log(
        KeyLogLabel::ClientTrafficSecret0,
        &random,
        secrets.send.as_bytes(),
    );
    key_log.log(
        KeyLogLabel::ServerTrafficSecret0,
        &random,
        secrets.receive.as_bytes(),
    );
    main.log_exporter_secret(&key_log, &random);
    let (ServerIdentity::Verified(key) | ServerIdentity::Resumed(key)) = &identity;
    let origin = TicketOrigin {
        suite: suite.suite(),
        application_protocol: application_protocol.clone(),
        transport_parameters: peer_transport_parameters,
        identity: key.clone(),
        authenticated_at: resumed_authenticated_at.unwrap_or_else(|| clock.now()),
    };
    if !P::QUIC && early_data == EarlyDataOutcome::Accepted {
        let end = crate::message::codec::END_OF_EARLY_DATA;
        write_message(io, &end).await?;
        main = main.add(&end);
        io.with(|view| W::end_early_output(view.into_pin()));
    }
    let finished = ServerFinishedRead {
        secrets,
        exporter: main.exporter(),
        identity,
    };

    // Only disclose the client identity after authenticating the server's Finished.
    if let Some((auth, scheme)) = selected {
        let fail = |error| transport((auth.on_error)(error));
        let encoded = encode_certificate(
            auth.identity.certificates(),
            |source| ClientAuthError::Entry { source },
            |source| ClientAuthError::Chain { source },
        )
        .map_err(fail)?;
        write_message(io, &encoded).await?;
        main = main.add(&encoded);
        let content = main.client_certificate_verify_content();
        let signature =
            unless_closed!(io, W, auth.identity.sign(scheme, &content)).map_err(fail)?;
        let encoded = encode_certificate_verify(scheme, &signature)
            .map_err(|source| fail(ClientAuthError::SignatureLength { source }))?;
        write_message(io, &encoded).await?;
        main = main.add(&encoded);
    } else if certificate_requested {
        let encoded = encode_empty_certificate();
        write_message(io, &encoded).await?;
        main = main.add(&encoded);
    }
    let ClientFinishedToSend {
        resumption,
        finished: client_finished,
    } = main.client_finished();
    write_message(io, client_finished.encoded()).await?;
    let extensions = EncryptedExtensionsRead {
        application_protocol,
        early_data,
    };
    let receive_window = limits.client_receive_window(CryptoLevel::OneRtt);
    io.with(|view| W::complete(view.into_pin(), aead, extensions, finished, receive_window))
        .map_err(transport)?;
    Ok(TicketReception {
        tickets,
        store_tickets,
        clock,
        target,
        limits,
        hash,
        origin,
        scope,
        resumption,
    })
}

fn encode_empty_certificate() -> Vec<u8> {
    let certificate = Certificate::<Bytes>::new(Bytes::new(), CertificateList::X509(Vec::new()))
        // invariant: an empty list fits the message.
        .expect("an empty Certificate");
    let mut encoded = Vec::with_capacity(certificate.encoded_len());
    write_certificate(&mut encoded, &certificate);
    encoded
}

#[test]
fn empty_certificate_has_no_request_context_or_entries() {
    assert_eq!(
        encode_empty_certificate(),
        [
            11, 0, 0, 4, // Certificate header
            0, // certificate_request_context
            0, 0, 0, // certificate_list
        ]
    );
}

/// Keeps the tickets the server sends; it ends only when it fails.
async fn keep_tickets<W, B, K, Z, V, F>(
    io: &mut impl LentAccess<Family = W>,
    reception: TicketReception<B, K, Z>,
) -> Result<!, Failed<V, W>>
where
    W: ClientConnection<B, F>,
    B: TlsCrypto + Clone,
    K: ClientTicketStore,
    Z: Clock,
{
    let TicketReception { limits, hash, .. } = reception;
    move_to(io, CryptoLevel::OneRtt)?;
    let expected = &[ReceivedMessageType::NewSessionTicket];
    loop {
        let message = match read_message(io, limits, Some(hash), expected).await {
            // Refused for its type, whatever its length (RFC 9001 §4.4).
            Err(HandshakeError::Alert {
                source:
                    ClientAlertError::Message {
                        source: ReadHandshakeMessageError::Unexpected { source },
                    },
            }) if source.message_type() == HandshakeType::CERTIFICATE_REQUEST => {
                return Err(HandshakeError::ProtocolViolation {
                    source: ProtocolViolationError::PostHandshakeCertificateRequest,
                });
            }
            result => result?,
        };
        reception.store(check_post_handshake_message(&message)?);
    }
}

/// Collects one handshake message of a type in `expected`.
async fn read_message<W: ClientHandshakeCapability, V>(
    io: &mut impl ReceiverAccess<Family = W>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    expected: &[ReceivedMessageType],
) -> Result<HandshakeMessage, Failed<V, W>> {
    read_expected_handshake_message(io, limits, hash, expected)
        .await
        .map_err(|error| match error.split_host_error() {
            Ok(source) => alert(ClientAlertError::Message { source }),
            Err(error) => transport(W::convert_read_error(error)),
        })
}

/// Writes the bytes of one message.
async fn write_message<W: ClientHandshakeCapability, V>(
    io: &mut impl ReceiverAccess<Family = W>,
    message: &[u8],
) -> Result<(), Failed<V, W>> {
    io.write_all(message, ())
        .await
        .map_err(|error| match error {
            WriteAllError::WriteZero { source } => {
                alert(ClientAlertError::OutputStopped { source })
            }
            WriteAllError::Receiver { source, .. } => transport(W::convert_write_error(source)),
        })
}

/// Moves both streams to `level`, whose keys the connection has.
fn move_to<W: ClientHandshakeCapability, V>(
    io: &mut impl LentAccess<Family = W>,
    level: CryptoLevel,
) -> Result<(), Failed<V, W>> {
    io.move_output_to(level);
    io.move_input_to(level)
        .map_err(|error| transport(W::convert_level_error(error)))
}
