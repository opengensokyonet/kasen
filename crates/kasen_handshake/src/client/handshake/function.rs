// This file names only public items of the crate, by their `crate::` paths:
// `tests/external_handshake.rs` compiles it a second time outside the crate.

use crate::{
    alert::CallsForAlert,
    client::{
        ServerTarget,
        checks::{
            certificate::AuthenticatedServer,
            client_hello::{ClientHelloInput, ClientHelloToSend, client_hello},
            encrypted_extensions::{
                EarlyDataOutcome, EncryptedExtensionsParts, ServerAuthentication,
            },
            new_session_ticket::{TicketOrigin, check_post_handshake_message},
            server_hello::{AcceptedServerHello, ServerReply},
        },
        handshake::{
            ClientAlertError, ClientConnection, ClientHandshakeCapability,
            ClientHandshakeConfiguration, ClientTransport, ClientTransportExt as _,
            EncryptedExtensionsRead, RunClientHandshakeError, ServerFinishedRead, ServerIdentity,
            SharedClientAlertError, check_configuration,
        },
        identity::ClientCertificateSelection,
        offering::{Offer, OfferAttempt, Offering},
        ticket::ClientTicketStore,
    },
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::{CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _},
    handshake::{
        HandshakeError, ProtocolConfiguration, ProtocolViolationError, ReturnedHandshakeError,
        RunHandshakeError,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HandshakeType, MessageLimits, ReceivedMessageType,
        certificate::{Certificate, CertificateList, codec::write_certificate},
        codec::{ReadHandshakeMessageError, read_expected_handshake_message},
    },
    resumption::ResumptionScope,
    role::Client,
    schedule::ResumptionSecret,
    verify::CertificateVerifier,
};
use alloc::{sync::Arc, vec::Vec};
use bytes::Bytes;
use core::{future::poll_fn, pin::pin, task::Poll};
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::HashAlgorithm;
use nitori_io::calls::{WriteAllError, WriteAllExt as _};

/// What `$service`, the future of a service outside the connection, answers,
/// unless the connection closes before it does: then the future is dropped
/// and the function returns the connection's error. The service is polled
/// first, and [`poll_closing`](ClientConnection::poll_closing) while it
/// is pending.
macro_rules! unless_closed {
    ($io:ident, $service:expr) => {{
        let mut service = pin!($service);
        poll_fn(|cx| match service.as_mut().poll(cx) {
            Poll::Ready(answer) => Poll::Ready(Ok(answer)),
            Poll::Pending => $io
                .with(|view| W::poll_closing(view.into_pin(), cx))
                .map(Err),
        })
        .await
        .map_err(transport)?
    }};
}

/// Runs a client's handshake on `io`, and then keeps the session tickets the
/// server sends until the connection closes.
///
/// It first checks what the host set up, as
/// [`check_configuration`] does. Then it takes a ticket for the server and
/// writes the ClientHello. It hands the connection the 0-RTT key once the
/// ClientHello is written, the Handshake keys once the ServerHello is checked
/// and the 1-RTT keys once its own Finished is written, and moves to a level
/// only after that. When the server rejects 0-RTT, the connection learns of it
/// at once.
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
pub async fn handshake<A, W, B, F, K, V, P, Z, G, U>(
    mut io: A,
    config: ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>,
) -> Result<
    (),
    RunClientHandshakeError<
        A,
        ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>,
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
    P: ClientCertificateSelection<Presented = !>,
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
    let (offer, attempt) = match checked {
        Ok(checked) => checked,
        Err(source) => {
            return Err(RunHandshakeError::Configuration {
                source: ReturnedHandshakeError { io, config, source },
            });
        }
    };

    let (completed, error) = match complete(&mut io, config, offer, attempt).await {
        Ok(reception) => {
            let Err(error) = keep_tickets(&mut io, reception).await;
            (true, error)
        }
        Err(error) => (false, error),
    };
    let error = error.map(Arc::new, |error| error);
    let closed = io.with(|view| {
        let mut view = view.into_pin();
        let closed = W::closed(view.as_mut());
        if closed.is_none() {
            W::fail(view, &error);
        }
        closed
    });
    let source = match (closed, error) {
        (Some(_), _) if completed => return Ok(()),
        // The connection closed first, for a reason of its own: nobody is told
        // what the handshake found after that.
        (Some(source), HandshakeError::Alert { .. } | HandshakeError::ProtocolViolation { .. }) => {
            transport(source)
        }
        (_, error) => error,
    };
    Err(RunHandshakeError::Handshake { source })
}

/// How the handshake fails with the verifier's failure `V`, before the
/// failure is shared.
type Failed<V, W> = HandshakeError<ClientAlertError<V>, <W as ClientTransport>::Error>;

/// What keeping tickets needs of the completed handshake.
struct TicketReception<B: TlsCrypto, K, Z> {
    tickets: K,
    clock: Z,
    target: ServerTarget,
    limits: MessageLimits,
    hash: HashAlgorithm,
    origin: TicketOrigin,
    scope: ResumptionScope,
    resumption: ResumptionSecret<Client, B>,
}

/// Runs the handshake until it is complete.
#[allow(clippy::type_complexity)]
async fn complete<W, B, F, K, V, P, Z, G, U>(
    io: &mut impl LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<B, F, K, V, P, Z, G, U>,
    offer: Offer<B>,
    attempt: F::Attempt,
) -> Result<TicketReception<B, K, Z>, Failed<V::Error, W>>
where
    W: ClientConnection<B, SharedClientAlertError<V>>,
    B: TlsCrypto + Clone,
    F: Offering<B>,
    K: ClientTicketStore,
    V: CertificateVerifier,
    V::Error: CallsForAlert,
    P: ClientCertificateSelection<Presented = !>,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ClientTransport>::Error>,
{
    let ClientHandshakeConfiguration {
        backend,
        offering,
        tickets,
        verifier,
        identity: certificates,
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
    let ticket = tickets.take(&target, &scope);
    let input = ClientHelloInput {
        target,
        offer,
        transport_parameters: io.local(),
        application_protocols,
        ticket,
        early_data: settings.early_data,
    };
    let ClientHelloToSend {
        encoded,
        early_data,
        sent,
    } = client_hello(backend, input, &clock).map_err(|source| alert(source.into()))?;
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
    let scope = io.peer(&peer_transport_parameters).map_err(transport)?;
    if sending_early && early_data == EarlyDataOutcome::Rejected {
        io.with(|view| W::reject_early_data(view.into_pin()))
            .map_err(transport)?;
    }

    // The server's Certificate and CertificateVerify, unless the PSK
    // authenticates it.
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
                    if let Some(never) = certificates.select(&target, requested.request()) {
                        match never {}
                    }
                    let message =
                        read_message(io, limits, Some(hash), &[ReceivedMessageType::Certificate])
                            .await?;
                    unless_closed!(io, requested.certificate(&verifier, &message))
                } else {
                    unless_closed!(io, awaiting.certificate(&verifier, &message))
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
    let (mut main, secrets) = authenticated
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
    let finished = ServerFinishedRead {
        secrets,
        exporter: main.exporter(),
        identity,
    };

    // The client's Certificate, which is empty, and Finished.
    if certificate_requested {
        let certificate =
            Certificate::<Bytes>::new(Bytes::new(), CertificateList::X509(Vec::new()))
                // invariant: an empty list fits the message.
                .expect("an empty Certificate");
        let mut encoded = Vec::with_capacity(certificate.encoded_len());
        write_certificate(&mut encoded, &certificate);
        write_message(io, &encoded).await?;
        main = main.add(&encoded);
    }
    let (resumption, client_finished) = main.client_finished();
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
        clock,
        target,
        limits,
        hash,
        origin,
        scope,
        resumption,
    })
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
    let TicketReception {
        tickets,
        clock,
        target,
        limits,
        hash,
        origin,
        scope,
        resumption,
    } = reception;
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
        if let Some(ticket) = check_post_handshake_message(&message)? {
            let ticket = ticket.stored_ticket(&resumption, &origin, clock.now());
            tickets.store(&target, &scope, ticket);
        }
    }
}

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

fn transport<F, E>(source: E) -> HandshakeError<F, E> {
    HandshakeError::Transport { source }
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
