// This file names only public items of the crate, by their `crate::` paths:
// `tests/external_handshake.rs` compiles it a second time outside the crate.

use crate::{
    alert::CallsForAlert,
    clock::Clock,
    crypto::TlsCrypto,
    crypto_stream::{CryptoInputExt as _, CryptoLevel, CryptoOutputExt as _},
    extension::{early_data::MaxEarlyDataSize, key_share::KeyShareEntry},
    handshake::{
        HandshakeError, LegacySessionIdError, ProtocolConfiguration, ReturnedHandshakeError,
        RunHandshakeError,
    },
    key_log::{KeyLog, KeyLogLabel},
    message::{
        HandshakeMessage, HelloRandom, MessageLimits, ReceivedMessageType,
        certificate::{Certificate, CertificateEntry, CertificateList, codec::write_certificate},
        certificate_verify::{CertificateVerify, codec::write_certificate_verify},
        client_hello::{ClientHello, ClientHelloExtension},
        codec::read_expected_handshake_message,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension, TicketNonce,
            codec::write_new_session_ticket,
        },
        server_hello::{
            HelloRetryRequest, HelloRetryRequestExtension, ServerHello, ServerHelloExtension,
            codec::{write_hello_retry_request, write_server_hello},
        },
    },
    role::Server,
    schedule::ResumptionSecret,
    server::{
        choice::ParameterChoice,
        handshake::{
            FirstMessage, Negotiated, RunServerHandshakeError, ServerAlertError, ServerConnection,
            ServerHandshakeCapability, ServerHandshakeCompleted, ServerHandshakeConfiguration,
            ServerHandshakeConfigurationError, ServerHelloWritten, ServerTransport,
            ServerTransportExt as _, SharedServerAlertError, TicketIssueError,
            TicketIssueFailureObserver, check_configuration,
        },
        hello::{CheckedClientHello, FirstClientHello, read_first_client_hello},
        identity::CertificateSelection,
        layers::{AcceptedHello, HelloLayers},
        peer::PeerAuthentication,
        resumption::{ResumptionDecision, VerifiedResumption},
        selection::{RetryRequest, Selection, SelectionOutcome, ServerHelloSecrets},
        targets::TargetSelection,
        ticket::{Issuing, RemainingResumption, Resumable, TicketPolicy, TicketSlot},
    },
    version::ProtocolVersion,
};
use alloc::{sync::Arc, vec, vec::Vec};
use bytes::Bytes;
use core::{future::poll_fn, pin::pin, task::Poll, time::Duration};
use nitori_call::{LentAccess, ReceiverAccess};
use nitori_crypto::{HashAlgorithm, Random, SignatureScheme, SigningKey};
use nitori_io::calls::{WriteAllError, WriteAllExt as _};
use time::UtcDateTime;

/// What `$service`, the future of a service outside the connection, answers,
/// unless the connection closes before it does: then the future is dropped
/// and the function returns the connection's error. The service is polled
/// first, and [`poll_closing`](ServerConnection::poll_closing) while it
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

/// Runs a server's handshake on `io`, from the first ClientHello to the last
/// session ticket the ticket policy issues.
///
/// It first checks what the host set up, as
/// [`check_configuration`] does. Then it takes the first ClientHello from the
/// connection, or reads it. It hands the connection the Handshake keys once
/// the ServerHello is written, the 1-RTT key to send with once its own
/// Finished is written and the one to receive with once the client's is
/// verified, and moves to a level only after that. It completes the handshake
/// before it issues tickets. A ticket that cannot be issued is
/// skipped, and `config.ticket_issue_failures` learns why.
///
/// `Ok(())` means that the handshake completed: also when the connection
/// closes while tickets are issued.
///
/// While it waits for the layers, the target selection, the ticket policy or
/// the signing key, it also waits for
/// [`poll_closing`](ServerConnection::poll_closing). When the connection
/// closes first, it drops the future it waits for and ends as for any close:
/// with the connection's error before the handshake completes, with `Ok(())`
/// after it. An answer that is there when the function is polled is taken,
/// also when the connection has closed by then. If it is a failure, the
/// function still ends as for the close, which came first.
///
/// The handshake is given up by dropping the future.
///
/// # Errors
///
/// [`RunHandshakeError::Configuration`], with `io` and `config`, for a
/// mistake of the host; the connection is open and nothing was read, written
/// or taken. [`RunHandshakeError::Handshake`] once the connection has a reason
/// to close: the function reported the failure, or the connection closed
/// before the handshake completed.
#[allow(clippy::type_complexity)]
pub async fn handshake<A, W, B, N, K, L, S, P, Q, Z, G, O, U>(
    mut io: A,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>,
) -> Result<
    (),
    RunServerHandshakeError<
        A,
        ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>,
        SharedServerAlertError<L, S, P>,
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
    Q: PeerAuthentication<S::Target, Request = !>,
    Z: Clock,
    G: KeyLog,
    O: TicketIssueFailureObserver<<<K::Issuing as Issuing>::Slot as TicketSlot>::Error>,
    U: ProtocolConfiguration<W, <W as ServerTransport<S::Target>>::Error>,
{
    let checked = check_configuration(&mut io, &config.settings.limits);
    // After the check: a connection that closed is not given back, also when
    // it closed during the check.
    if let Some(source) = io.with(|view| W::closed(view.into_pin())) {
        return Err(RunHandshakeError::Handshake {
            source: transport(source),
        });
    }
    let first = match checked {
        Ok(()) => match io.with(|view| W::take_first_message(view.into_pin())) {
            FirstMessage::NotRead => Ok(None),
            FirstMessage::Read(first) => Ok(Some(first)),
            FirstMessage::ReadElsewhere => {
                Err(ServerHandshakeConfigurationError::FirstMessageReadElsewhere)
            }
        },
        Err(source) => Err(source),
    };
    let first = match first {
        Ok(first) => first,
        Err(source) => {
            return Err(RunHandshakeError::Configuration {
                source: ReturnedHandshakeError { io, config, source },
            });
        }
    };

    let (completed, error) = match complete(&mut io, config, first).await {
        Ok(issuance) => match issue_tickets(&mut io, issuance).await {
            Ok(()) => return Ok(()),
            Err(error) => (true, error),
        },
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

/// How the handshake fails, before the failure is shared.
type Failed<L, S, P, W> = HandshakeError<
    ServerAlertError<
        <L as HelloLayers>::Error,
        <S as TargetSelection>::Error,
        <<P as CertificateSelection<<S as TargetSelection>::Target>>::Key as SigningKey>::Error,
    >,
    <W as ServerTransport<<S as TargetSelection>::Target>>::Error,
>;

/// What issuing tickets needs of the completed handshake.
struct TicketIssuance<B: TlsCrypto, I, Z, O> {
    backend: B,
    clock: Z,
    failures: O,
    issuing: I,
    resumption: ResumptionSecret<Server, B>,
    authenticated_at: UtcDateTime,
    max_resumption_lifetime: Option<Duration>,
}

/// Runs the handshake until it is complete. `None` when the client can use no
/// ticket.
#[allow(clippy::type_complexity)]
async fn complete<W, B, N, K, L, S, P, Q, Z, G, O, U>(
    io: &mut impl LentAccess<Family = W>,
    config: ServerHandshakeConfiguration<B, N, K, L, S, P, Q, Z, G, O, U>,
    first: Option<FirstClientHello>,
) -> Result<Option<TicketIssuance<B, K::Issuing, Z, O>>, Failed<L, S, P, W>>
where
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
    Q: PeerAuthentication<S::Target, Request = !>,
    Z: Clock,
    G: KeyLog,
    U: ProtocolConfiguration<W, <W as ServerTransport<S::Target>>::Error>,
{
    let ServerHandshakeConfiguration {
        backend,
        choice,
        tickets,
        layers,
        targets,
        identity,
        peer,
        clock,
        key_log,
        ticket_issue_failures,
        protocol_configuration,
        settings,
    } = config;
    let limits = settings.limits;

    // The first ClientHello, the target, and the parameters.
    let first = match first {
        Some(first) => first,
        None => read_first_client_hello(io, limits)
            .await
            .map_err(|error| error.map(ServerAlertError::from, W::convert_read_error))?,
    };
    let accepted = unless_closed!(io, layers.open(AcceptedHello::from_first(first, ()), None))
        .map_err(|source| alert(ServerAlertError::Layers { source }))?;
    let hello = CheckedClientHello::check(accepted)?;
    let selected = unless_closed!(io, targets.select(hello.client_hello()))
        .map_err(|source| alert(ServerAlertError::Target { source }))?;
    let outcome = Selection::check(&backend, hello, selected, &choice)
        .map_err(|source| alert(source.into()))?;
    drop((choice, targets));

    // A HelloRetryRequest and the second ClientHello.
    let selection = match outcome {
        SelectionOutcome::Selected(selection) => selection,
        SelectionOutcome::Retry(request) => {
            let retry = encode_hello_retry_request(&request);
            write_message(io, &retry).await?;
            let second = read_message(io, limits, None, ReceivedMessageType::ClientHello).await?;
            let hello = AcceptedHello::decode(second, ())
                .map_err(|source| alert(ServerAlertError::ClientHello { source }))?;
            // The ClientHello as received, before the layers replace it.
            LegacySessionIdError::check(*hello.client_hello().legacy_session_id()).map_err(
                |source| HandshakeError::ProtocolViolation {
                    source: source.into(),
                },
            )?;
            let accepted = unless_closed!(io, layers.open(hello, Some(request.hello().accepted())))
                .map_err(|source| alert(ServerAlertError::Layers { source }))?;
            request
                .check_retried(&retry, CheckedClientHello::check(accepted)?)
                .map_err(|source| alert(source.into()))?
        }
    };
    drop(layers);
    io.with(|view| {
        protocol_configuration.configure(
            view.into_pin(),
            selection.selected().application_protocol.as_ref(),
        )
    })
    .map_err(transport)?;

    // The offered ticket. A binder that does not match ends the handshake.
    let psk_dhe = selection.hello().psk_dhe();
    let opened = match selection.hello().offered_psks() {
        Some(offered) => unless_closed!(io, tickets.open(offered)),
        None => None,
    };
    let scope = io.resumption_scope();
    let decision = VerifiedResumption::verify(
        &backend,
        selection,
        opened,
        &scope,
        settings.max_resumption_lifetime,
        &clock,
    )
    .map_err(|source| alert(source.into()))?;
    let resumed_authenticated_at = decision
        .ticket_state()
        .map(|state| state.resumable.authenticated_at);

    // The transport parameters, and 0-RTT.
    let negotiated = io
        .negotiate(
            decision.selection().hello().transport_parameters(),
            decision.selection().selected(),
            decision.ticket_state(),
        )
        .map_err(transport)?;
    let (early, zero_rtt) = match decision {
        ResumptionDecision::Verified(resumption) => {
            let admission = unless_closed!(
                io,
                resumption.admit_early_data(&negotiated, &clock, settings.ticket_age_tolerance)
            );
            (admission.secret, admission.zero_rtt)
        }
        ResumptionDecision::Declined { selection, .. } => (selection.without_psk(), None),
    };
    let early_data = zero_rtt.is_some();
    let Negotiated {
        local,
        resumption_scope,
        early_data: _,
    } = negotiated;

    // The ServerHello and the Handshake secrets.
    let agreement = early
        .agree_key(&backend)
        .map_err(|source| alert(ServerAlertError::KeyExchange { source }))?;
    let random =
        Random::random(&backend).map_err(|source| alert(ServerAlertError::Random { source }))?;
    let mut extensions = vec![
        ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
        ServerHelloExtension::KeyShare(
            KeyShareEntry::new(
                early.selection().group().algorithm(),
                Bytes::copy_from_slice(agreement.server_share().as_bytes()),
            )
            // invariant: a backend's share is the size of its group's share.
            .expect("a key share of the group"),
        ),
    ];
    let resumed = early.psk_index().is_some();
    if let Some(index) = early.psk_index() {
        extensions.push(ServerHelloExtension::PreSharedKey(index));
    }
    let server_hello = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom(random),
        *early.selection().hello().client_hello().legacy_session_id(),
        early.selection().suite().suite(),
        extensions,
    )
    // invariant: three short extensions fit the block, and a random equal to
    // that of a HelloRetryRequest is a broken backend.
    .expect("a ServerHello of three extensions");
    let encoded = encode(server_hello.encoded_len(), |sink| {
        write_server_hello(sink, &server_hello);
    });
    write_message(io, &encoded).await?;
    let ServerHelloSecrets {
        handshake,
        traffic: secrets,
        hello,
        selected,
        suite,
    } = early.server_hello(agreement, &encoded);
    let aead = suite.aead();
    let random = *hello.client_hello().random();
    if let Some(early) = &zero_rtt {
        key_log.log(
            KeyLogLabel::ClientEarlyTrafficSecret,
            &random,
            early.0.as_bytes(),
        );
    }
    key_log.log(
        KeyLogLabel::ClientHandshakeTrafficSecret,
        &random,
        secrets.receive.as_bytes(),
    );
    key_log.log(
        KeyLogLabel::ServerHandshakeTrafficSecret,
        &random,
        secrets.send.as_bytes(),
    );
    let written = ServerHelloWritten {
        aead,
        secrets,
        selected: selected.clone(),
        zero_rtt,
    };
    let receive_window = limits.server_receive_window(CryptoLevel::Handshake);
    io.with(|view| W::handshake_keys(view.into_pin(), written, receive_window))
        .map_err(transport)?;
    move_to(io, CryptoLevel::Handshake)?;

    // EncryptedExtensions.
    let mut extensions = Vec::new();
    // RFC 6066 §3: the answer to a name that guided the selection, never in a
    // resumed handshake. The selection does not say whether it used the name.
    if !resumed && hello.client_hello().server_name().is_some() {
        extensions.push(EncryptedExtensionsExtension::ServerName);
    }
    if let Some(protocol) = &selected.application_protocol {
        extensions.push(
            EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(protocol.clone()),
        );
    }
    if early_data {
        extensions.push(EncryptedExtensionsExtension::EarlyData);
    }
    extensions.push(EncryptedExtensionsExtension::QuicTransportParameters(
        local.clone(),
    ));
    let encrypted = EncryptedExtensions::new(extensions)
        .map_err(|source| alert(ServerAlertError::EncryptedExtensions { source }))?;
    let encoded = encode(encrypted.encoded_len(), |sink| {
        write_encrypted_extensions(sink, &encrypted);
    });
    write_message(io, &encoded).await?;
    let mut handshake = handshake.add(&encoded);

    // Certificate and CertificateVerify, unless the PSK authenticates.
    if !resumed {
        if let Some(never) = peer.request(&selected) {
            match never {}
        }
        let offered = hello
            .signature_algorithms()
            .map_err(|source| alert(source.into()))?;
        let presented = identity
            .select(
                &selected,
                offered,
                certificate_schemes(hello.client_hello(), offered),
            )
            .map_err(|source| alert(ServerAlertError::NoCommonScheme { source }))?;
        let entries = presented
            .certificates()
            .iter()
            .map(|certificate| CertificateEntry::new(certificate.clone(), Vec::new()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| alert(ServerAlertError::CertificateEntry { source }))?;
        let certificate = Certificate::new(Bytes::new(), CertificateList::X509(entries))
            .map_err(|source| alert(ServerAlertError::Certificate { source }))?;
        let encoded = encode(certificate.encoded_len(), |sink| {
            write_certificate(sink, &certificate);
        });
        write_message(io, &encoded).await?;
        handshake = handshake.add(&encoded);
        let content = handshake.certificate_verify_content();
        let signature = unless_closed!(io, presented.sign(content.as_bytes()))
            .map_err(|source| alert(ServerAlertError::Signing { source }))?;
        let verify = CertificateVerify::new(
            presented.scheme(),
            Bytes::copy_from_slice(signature.as_bytes()),
        )
        .map_err(|source| alert(ServerAlertError::SignatureLength { source }))?;
        let encoded = encode(verify.encoded_len(), |sink| {
            write_certificate_verify(sink, &verify);
        });
        write_message(io, &encoded).await?;
        handshake = handshake.add(&encoded);
    }
    drop((identity, peer, hello));

    // The server's Finished.
    let (main, finished, one_rtt_send) = handshake.server_finished();
    main.log_client_traffic_secret(&key_log, &random);
    key_log.log(
        KeyLogLabel::ServerTrafficSecret0,
        &random,
        one_rtt_send.0.as_bytes(),
    );
    main.log_exporter_secret(&key_log, &random);
    write_message(io, finished.encoded()).await?;
    io.with(|view| W::one_rtt_send_key(view.into_pin(), aead, one_rtt_send))
        .map_err(transport)?;

    // The client's Finished.
    let hash = Some(suite.hash().algorithm());
    let received = read_message(io, limits, hash, ReceivedMessageType::Finished).await?;
    let (resumption, completed) = main
        .client_finished(&received)
        .map_err(|source| alert(ServerAlertError::Finished { source }))?;
    let authenticated_at = resumed_authenticated_at.unwrap_or_else(|| clock.now());
    let issuing = psk_dhe.then(|| {
        tickets.issuing(&Resumable {
            suite: suite.suite(),
            application_protocol: selected.application_protocol.clone(),
            target: selected.target.clone(),
            transport_parameters: local.data().clone(),
            scope: resumption_scope,
            authenticated_at,
        })
    });
    let completed = ServerHandshakeCompleted {
        one_rtt_receive: completed.one_rtt_receive,
        exporter: completed.exporter,
        selected,
        resumed,
    };
    io.with(|view| W::complete(view.into_pin(), completed))
        .map_err(transport)?;
    Ok(issuing.map(|issuing| TicketIssuance {
        backend,
        clock,
        failures: ticket_issue_failures,
        issuing,
        resumption,
        authenticated_at,
        max_resumption_lifetime: settings.max_resumption_lifetime,
    }))
}

/// Moves to 1-RTT, whether or not there are tickets to issue: a client that
/// sent more at Handshake than its Finished fails here (RFC 9001 §4.1.3). Then
/// writes the session tickets the policy issues.
async fn issue_tickets<T, W, B, I, Z, O, V, D, X, F>(
    io: &mut impl LentAccess<Family = W>,
    issuance: Option<TicketIssuance<B, I, Z, O>>,
) -> Result<(), HandshakeError<ServerAlertError<V, D, X>, <W as ServerTransport<T>>::Error>>
where
    W: ServerConnection<B, T, F>,
    B: TlsCrypto + Clone,
    I: Issuing,
    Z: Clock,
    O: TicketIssueFailureObserver<<I::Slot as TicketSlot>::Error>,
{
    move_to(io, CryptoLevel::OneRtt)?;
    let Some(TicketIssuance {
        backend,
        clock,
        failures,
        mut issuing,
        resumption,
        authenticated_at,
        max_resumption_lifetime,
    }) = issuance
    else {
        return Ok(());
    };
    let remaining = |now| RemainingResumption::at(authenticated_at, now, max_resumption_lifetime);
    // The nonces of a connection's tickets differ (RFC 9846 §4.7.1).
    let mut count: u64 = 0;
    while remaining(clock.now()).is_some()
        && let Some(slot) = unless_closed!(io, issuing.next())
    {
        // invariant: eight bytes are within the 255 of a nonce.
        let nonce = TicketNonce::new(Bytes::copy_from_slice(&count.to_be_bytes()))
            .expect("an eight-byte nonce");
        count += 1;
        let ticket_age_add = match Random::random(&backend) {
            Ok(bytes) => u32::from_be_bytes(bytes),
            Err(source) => {
                failures.ticket_issue_failed(TicketIssueError::Random { source });
                continue;
            }
        };
        let psk = resumption.ticket_psk(&nonce);
        // Waiting for the slot may have taken time.
        let Some(left) = remaining(clock.now()) else {
            break;
        };
        let ticket = match unless_closed!(io, slot.seal(psk, &nonce, ticket_age_add, left)) {
            Ok(ticket) => ticket,
            Err(source) => {
                failures.ticket_issue_failed(TicketIssueError::Seal { source });
                continue;
            }
        };
        if ticket.lifetime().seconds() == 0 {
            continue;
        }
        // Sealing may have taken time.
        let Some(remaining) = remaining(clock.now()) else {
            break;
        };
        let extensions = match ticket.early_data() {
            true => vec![NewSessionTicketExtension::EarlyData(MaxEarlyDataSize::QUIC)],
            false => Vec::new(),
        };
        let message = NewSessionTicket::new(
            remaining.cap(left.cap(ticket.lifetime())),
            ticket_age_add,
            nonce,
            ticket.ticket().clone(),
            extensions,
        )
        // invariant: `Ticket` holds 1 to 65535 bytes, and one extension fits
        // the block.
        .expect("a NewSessionTicket of a ticket");
        let encoded = encode(message.encoded_len(), |sink| {
            write_new_session_ticket(sink, &message);
        });
        write_message(io, &encoded).await?;
    }
    Ok(())
}

/// The schemes the client takes for the signatures in certificates, where
/// `offered` is its `signature_algorithms` (RFC 9846 §4.3.3).
fn certificate_schemes<'a>(
    hello: &'a ClientHello<Bytes>,
    offered: &'a [SignatureScheme],
) -> &'a [SignatureScheme] {
    hello
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            ClientHelloExtension::SignatureAlgorithmsCert(schemes) => Some(schemes.as_slice()),
            _ => None,
        })
        .unwrap_or(offered)
}

fn encode_hello_retry_request<C: TlsCrypto + Clone, T, S>(
    request: &RetryRequest<C, T, S>,
) -> Bytes {
    let retry = HelloRetryRequest::new(
        ProtocolVersion::TLS_1_2,
        *request.hello().client_hello().legacy_session_id(),
        request.suite().suite(),
        vec![
            HelloRetryRequestExtension::<Bytes>::SupportedVersions(ProtocolVersion::TLS_1_3),
            HelloRetryRequestExtension::KeyShare(request.group().algorithm()),
        ],
    )
    // invariant: two short extensions fit the block.
    .expect("a HelloRetryRequest of two extensions");
    encode(retry.encoded_len(), |sink| {
        write_hello_retry_request(sink, &retry);
    })
}

fn encode(len: usize, write: impl FnOnce(&mut Vec<u8>)) -> Bytes {
    let mut encoded = Vec::with_capacity(len);
    write(&mut encoded);
    Bytes::from(encoded)
}

fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

fn transport<F, E>(source: E) -> HandshakeError<F, E> {
    HandshakeError::Transport { source }
}

/// Collects one handshake message of the type `expected`.
async fn read_message<T, W, V, D, X>(
    io: &mut impl ReceiverAccess<Family = W>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    expected: ReceivedMessageType,
) -> Result<
    HandshakeMessage,
    HandshakeError<ServerAlertError<V, D, X>, <W as ServerTransport<T>>::Error>,
>
where
    W: ServerHandshakeCapability<T>,
{
    read_expected_handshake_message(io, limits, hash, &[expected])
        .await
        .map_err(|error| match error.split_host_error() {
            Ok(source) => alert(ServerAlertError::Message { source }),
            Err(error) => transport(W::convert_read_error(error)),
        })
}

/// Writes the bytes of one message.
async fn write_message<T, W, V, D, X>(
    io: &mut impl ReceiverAccess<Family = W>,
    message: &[u8],
) -> Result<(), HandshakeError<ServerAlertError<V, D, X>, <W as ServerTransport<T>>::Error>>
where
    W: ServerHandshakeCapability<T>,
{
    io.write_all(message, ())
        .await
        .map_err(|error| match error {
            WriteAllError::WriteZero { source } => {
                alert(ServerAlertError::OutputStopped { source })
            }
            WriteAllError::Receiver { source, .. } => transport(W::convert_write_error(source)),
        })
}

/// Moves both streams to `level`, whose keys the connection has.
fn move_to<T, W, F>(
    io: &mut impl LentAccess<Family = W>,
    level: CryptoLevel,
) -> Result<(), HandshakeError<F, <W as ServerTransport<T>>::Error>>
where
    W: ServerHandshakeCapability<T>,
{
    io.move_output_to(level);
    io.move_input_to(level)
        .map_err(|error| transport(W::convert_level_error(error)))
}
