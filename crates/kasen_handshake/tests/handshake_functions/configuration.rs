//! What the functions check of the host's configuration before they start,
//! and what they give back; and the configuration for the selected protocol.

use crate::{
    calls::{
        ClientEvent, ClientHandshake, ClientRun, Connect, Recording, Serve, ServerHandshake,
        ServerRun, ServerStart,
    },
    common::{
        pki::{self, leaf_key, verifier},
        streams::{ClientSide, ConnectionState, Fault, LEVELS, ServerSide, index},
    },
    suite::{
        Connection, Endpoints, Sender, Wire, agreed, h3, messages, offering, run, sni_targets,
        unchanged,
    },
};
use bytes::Bytes;
use core::{
    ops::ControlFlow,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        checks::encrypted_extensions::EarlyDataOutcome,
        handshake::{
            ClientHandshakeConfiguration, ClientHandshakeConfigurationError,
            ClientHandshakeSettings, ServerIdentity,
        },
        offering::{InvalidOfferError, PreferenceOffering},
        ticket::ClientTicketStore as _,
    },
    crypto_stream::CryptoLevel,
    extension::alpn::{ProtocolName, ProtocolNameList},
    handshake::{HandshakeError, ProtocolConfiguration, ReturnedHandshakeError},
    message::{HandshakeType, MessageLimit, MessageLimits},
    resumption::ResumptionScope,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{
            FirstMessage, ServerHandshakeConfiguration, ServerHandshakeConfigurationError,
            ServerHandshakeSettings,
        },
        hello::ReadFirstClientHello,
        identity::CertifiedKey,
        layers::PassThroughLayers,
    },
};
use nitori_call::{LentCall, Receiver};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
use std::sync::{Arc, Mutex};

/// The defaults of the lengths a server's Initial and Handshake windows
/// hold, and a client's of every level.
const CLIENT_HELLO: usize = 4 + 16 * 1024;
const LONGEST_FINISHED: usize = 4 + 48;
const SERVER_HELLO: usize = 4 + 16 * 1024;
const CERTIFICATE: usize = 4 + 64 * 1024;
const NEW_SESSION_TICKET: usize = 4 + 16 * 1024;

/// Polls the client's call once.
macro_rules! poll_client {
    ($client:expr, $wire:expr) => {{
        let wire: &mut Wire = $wire;
        let mut side = pin!(Pin::new(&mut wire.client).view());
        $client
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    }};
}

/// Runs `$server` and `$client` against each other over `$wire`.
macro_rules! run_both {
    ($wire:expr, $server:expr, $client:expr) => {{
        let mut server = pin!(LentCall::<ServerSide, _>::new($server));
        let mut client = pin!(LentCall::<ClientSide, _>::new($client));
        run(
            $wire,
            |wire| poll_server!(server, wire),
            |wire| poll_client!(client, wire),
            unchanged,
        )
    }};
}

#[test]
fn the_windows_hold_the_longest_message_of_each_level() {
    let limits = MessageLimits::default();
    let server = LEVELS.map(|level| limits.server_receive_window(level));
    assert_eq!(server, [CLIENT_HELLO, LONGEST_FINISHED, 0]);
    let client = LEVELS.map(|level| limits.client_receive_window(level));
    assert_eq!(client, [SERVER_HELLO, CERTIFICATE, NEW_SESSION_TICKET]);

    // At Handshake a client takes several messages, and Finished has no
    // limit of its own.
    let small = MessageLimit::new(20).unwrap();
    let limits = MessageLimits {
        encrypted_extensions: small,
        certificate_request: small,
        certificate: small,
        certificate_verify: small,
        ..limits
    };
    let level = CryptoLevel::Handshake;
    assert_eq!(limits.client_receive_window(level), LONGEST_FINISHED);
    for set in [
        |limits: &mut MessageLimits, limit| limits.encrypted_extensions = limit,
        |limits: &mut MessageLimits, limit| limits.certificate_request = limit,
        |limits: &mut MessageLimits, limit| limits.certificate = limit,
        |limits: &mut MessageLimits, limit| limits.certificate_verify = limit,
    ] {
        let mut limits = limits;
        set(&mut limits, MessageLimit::new(1000).unwrap());
        assert_eq!(limits.client_receive_window(level), 1004);
    }
}

/// Each window one byte too small is a mistake of its own; what the function
/// gives back goes on once it is right.
#[test]
fn a_server_gives_the_connection_back_until_its_windows_suffice() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    wire.server.parameters.connection.windows = Some([CLIENT_HELLO - 1, LONGEST_FINISHED - 1, 0]);
    let mistakes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&mistakes);
    let server = ServerRun::new(
        server_handshake!(&endpoints).0,
        ServerStart::default(),
        move |connection: &mut ConnectionState, _: &mut _, mistake| {
            seen.lock().unwrap().push(mistake);
            // Nothing was taken, nor asked of the connection.
            assert!(connection.log.is_empty());
            assert!(connection.closed.is_none());
            let windows = connection.windows.as_mut().unwrap();
            match mistake {
                ServerHandshakeConfigurationError::InitialWindow { .. } => {
                    windows[0] = CLIENT_HELLO;
                }
                _ => windows[1] = LONGEST_FINISHED,
            }
        },
    );
    let client = Connect::new(client_handshake!(&endpoints, "example.com"));
    let run = run_both!(&mut wire, server, client);
    assert!(matches!(run.server_end, Some(Ok(()))));
    agreed(&run.server_events, &run.client_events);
    assert_eq!(
        *mistakes.lock().unwrap(),
        [
            ServerHandshakeConfigurationError::InitialWindow {
                source: Fault::Window(CryptoLevel::Initial)
            },
            ServerHandshakeConfigurationError::HandshakeWindow {
                source: Fault::Window(CryptoLevel::Handshake)
            },
        ]
    );
}

/// The limits may be corrected instead of the window.
#[test]
fn a_server_goes_on_with_a_corrected_configuration() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    wire.server.parameters.connection.windows = Some([4 + 4096, LONGEST_FINISHED, 0]);
    let server = ServerRun::new(
        server_handshake!(&endpoints).0,
        ServerStart::default(),
        |_: &mut ConnectionState,
         config: &mut ServerHandshakeConfiguration<_, _, _, _, _, _, _, _, _, _>,
         _| {
            config.settings.limits.client_hello = MessageLimit::new(4096).unwrap();
        },
    );
    let client = Connect::new(client_handshake!(&endpoints, "example.com"));
    let run = run_both!(&mut wire, server, client);
    assert!(matches!(run.server_end, Some(Ok(()))));
}

/// Reads the first ClientHello of `wire` as a server does that decides by it.
macro_rules! read_first {
    ($wire:expr) => {{
        let mut read = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
            MessageLimits::default()
        )));
        match poll_server!(read, $wire) {
            Poll::Ready(ControlFlow::Break(Ok(first))) => first,
            _ => panic!("the ClientHello is not read"),
        }
    }};
}

/// A second ClientHello may follow the first, so the window at Initial
/// matters although the first was read; and the first is not lost.
#[test]
fn a_first_message_read_before_does_not_spare_the_initial_window() {
    let mut endpoints = Endpoints::new();
    endpoints.offering = offering(&[NamedGroup::SECP256R1]);
    endpoints.group_preference = GroupPreference::TableOrder;
    let mut wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(
        client_handshake!(&endpoints, "example.com")
    )));
    assert!(poll_client!(client, &mut wire).is_pending());
    assert!(wire.deliver(&mut unchanged));
    let first = read_first!(&mut wire);

    wire.server.parameters.connection.windows = Some([CLIENT_HELLO - 1, LONGEST_FINISHED, 0]);
    let mistakes = Arc::new(Mutex::new(0));
    let seen = Arc::clone(&mistakes);
    let expected = FirstMessage::Read(first.clone());
    let server = ServerRun::new(
        server_handshake!(&endpoints).0,
        ServerStart {
            first: Some(FirstMessage::Read(first)),
            ..Default::default()
        },
        move |connection: &mut ConnectionState, _: &mut _, mistake| {
            assert!(matches!(
                mistake,
                ServerHandshakeConfigurationError::InitialWindow { .. }
            ));
            assert_eq!(connection.first.as_ref(), Some(&expected));
            connection.windows = None;
            *seen.lock().unwrap() += 1;
        },
    );
    let mut server = pin!(LentCall::<ServerSide, _>::new(server));
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| poll_client!(client, wire),
        unchanged,
    );
    assert!(matches!(run.server_end, Some(Ok(()))));
    assert_eq!(*mistakes.lock().unwrap(), 1);
    // The HelloRetryRequest and the ServerHello.
    let sent = wire.seen(Sender::Server, HandshakeType::SERVER_HELLO);
    assert_eq!(sent, 2);
}

#[test]
fn a_first_message_read_elsewhere_is_a_mistake_until_it_is_there() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(
        client_handshake!(&endpoints, "example.com")
    )));
    assert!(poll_client!(client, &mut wire).is_pending());
    assert!(wire.deliver(&mut unchanged));
    let first = read_first!(&mut wire);
    let mut supply = Some(first);
    let server = ServerRun::new(
        server_handshake!(&endpoints).0,
        ServerStart {
            first: Some(FirstMessage::ReadElsewhere),
            ..Default::default()
        },
        move |connection: &mut ConnectionState, _: &mut _, mistake| {
            assert_eq!(
                mistake,
                ServerHandshakeConfigurationError::FirstMessageReadElsewhere
            );
            assert!(connection.log.is_empty());
            connection.first = supply.take().map(FirstMessage::Read);
        },
    );
    let mut server = pin!(LentCall::<ServerSide, _>::new(server));
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| poll_client!(client, wire),
        unchanged,
    );
    assert!(matches!(run.server_end, Some(Ok(()))));
    agreed(&run.server_events, &run.client_events);
}

/// The client's windows, then its offer; the ticket for the server is still
/// there afterwards.
#[test]
fn a_client_gives_the_connection_back_until_its_configuration_is_right() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let mut wire = Wire::new();
    wire.client.parameters.connection.windows =
        Some([SERVER_HELLO - 1, CERTIFICATE - 1, NEW_SESSION_TICKET - 1]);
    let mut config = client_handshake!(&endpoints, "example.com").0;
    // A suite the backend does not know leaves nothing to offer.
    config.offering = PreferenceOffering::new(
        vec![CipherSuite::new(0x13ff)],
        vec![NamedGroup::X25519],
        vec![NamedGroup::X25519],
    )
    .unwrap();
    let mistakes = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&mistakes);
    let right = endpoints.offering.clone();
    let client = ClientRun::new(
        config,
        move |connection: &mut ConnectionState,
              config: &mut ClientHandshakeConfiguration<_, _, _, _, _, _, _>,
              mistake| {
            seen.lock().unwrap().push(mistake);
            assert!(connection.log.is_empty());
            assert!(connection.closed.is_none());
            let windows = connection.windows.as_mut().unwrap();
            match mistake {
                ClientHandshakeConfigurationError::InitialWindow { .. } => {
                    windows[0] = SERVER_HELLO;
                }
                ClientHandshakeConfigurationError::HandshakeWindow { .. } => {
                    windows[1] = CERTIFICATE;
                }
                ClientHandshakeConfigurationError::OneRttWindow { .. } => {
                    windows[2] = NEW_SESSION_TICKET;
                }
                ClientHandshakeConfigurationError::Offer { .. } => {
                    config.offering = right.clone();
                }
            }
        },
        || panic!("the connection closed"),
    );
    let server = Serve::new(server_handshake!(&endpoints), MessageLimits::default());
    let run = run_both!(&mut wire, server, client);
    assert!(agreed(&run.server_events, &run.client_events).resumed);
    assert_eq!(
        *mistakes.lock().unwrap(),
        [
            ClientHandshakeConfigurationError::InitialWindow {
                source: Fault::Window(CryptoLevel::Initial)
            },
            ClientHandshakeConfigurationError::HandshakeWindow {
                source: Fault::Window(CryptoLevel::Handshake)
            },
            ClientHandshakeConfigurationError::OneRttWindow {
                source: Fault::Window(CryptoLevel::OneRtt)
            },
            ClientHandshakeConfigurationError::Offer {
                source: InvalidOfferError::NoSuite
            },
        ]
    );
    let _: Option<Result<!, _>> = run.client_end;
}

/// A connection that closes before it gives its scope gives an empty one,
/// under which no ticket is taken.
#[test]
fn closing_before_the_ticket_is_taken_keeps_the_tickets_of_both_scopes() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let empty = ResumptionScope::empty();
    let scope = ResumptionScope::from_static(b"scope");
    // Move one of the two tickets to the open connection's scope.
    let tickets = &endpoints.client_tickets;
    let ticket = tickets.take(&target, &empty).unwrap();
    tickets.store(&target, &scope, ticket);

    let mut wire = Wire::new();
    wire.client.parameters.take_scope = scope.clone();
    wire.client.parameters.close_at_scope = true;
    let client = client_handshake!(&endpoints, "example.com");
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
    assert!(matches!(
        poll_client!(client, &mut wire),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert!(tickets.take(&target, &empty).is_some());
    assert!(tickets.take(&target, &scope).is_some());
}

/// The error shows the mistake and its causes, without `Debug` for the
/// connection or the configuration.
#[test]
fn a_returned_configuration_shows_the_mistake() {
    struct Opaque;
    let error = ReturnedHandshakeError {
        io: Opaque,
        config: Opaque,
        source: ServerHandshakeConfigurationError::<InvalidOfferError>::FirstMessageReadElsewhere,
    };
    assert_eq!(
        format!("{error:?}"),
        "ReturnedHandshakeError { source: FirstMessageReadElsewhere, .. }"
    );
    let error: Box<dyn core::error::Error> = Box::new(error);
    assert_eq!(
        error.source().unwrap().to_string(),
        "first ClientHello read elsewhere"
    );
}

/// Records the protocol it is called with, and may refuse it.
struct RecordProtocol(
    Arc<Mutex<Vec<Option<ProtocolName<Bytes>>>>>,
    Result<(), Fault>,
);

impl<W: Recording> ProtocolConfiguration<W, Fault> for RecordProtocol {
    fn configure<'v>(
        self,
        view: Pin<&mut W::ReceiverView<'v>>,
        protocol: Option<&ProtocolName<Bytes>>,
    ) -> Result<(), Fault>
    where
        W: 'v,
    {
        W::connection(view).log.push("configure");
        self.0.lock().unwrap().push(protocol.cloned());
        self.1
    }
}

/// `config` with `protocol_configuration`.
macro_rules! with_protocol_configuration {
    (server $config:expr, $hook:expr) => {{
        let config = $config;
        ServerHandshakeConfiguration {
            backend: config.backend,
            choice: config.choice,
            tickets: config.tickets,
            layers: config.layers,
            targets: config.targets,
            identity: config.identity,
            clock: config.clock,
            key_log: config.key_log,
            ticket_issue_failures: (),
            protocol_configuration: $hook,
            settings: config.settings,
        }
    }};
    (client $config:expr, $hook:expr) => {{
        let config = $config;
        ClientHandshakeConfiguration {
            backend: config.backend,
            offering: config.offering,
            tickets: config.tickets,
            verifier: config.verifier,
            clock: config.clock,
            key_log: config.key_log,
            protocol_configuration: $hook,
            target: config.target,
            application_protocols: config.application_protocols,
            settings: config.settings,
        }
    }};
}

fn no_mistake<G, H: core::fmt::Debug>(_: &mut ConnectionState, _: &mut G, mistake: H) {
    panic!("{mistake:?}")
}

/// The order in which each function uses its connection: the application
/// configures it before the transport parameters are settled, the keys of a
/// level come before the move to it, and the handshake completes before the
/// move to 1-RTT. A client stops 0-RTT that EncryptedExtensions rejects before
/// it reads on.
#[test]
fn the_functions_use_the_connection_in_order() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let protocols = Arc::new(Mutex::new(Vec::new()));
    let hook = || RecordProtocol(Arc::clone(&protocols), Ok(()));
    let mut wire = Wire::new();
    wire.server.parameters.early_data = false;
    let server = ServerRun::new(
        with_protocol_configuration!(server server_handshake!(&endpoints).0, hook()),
        ServerStart::default(),
        no_mistake,
    );
    let client = ClientRun::new(
        with_protocol_configuration!(client client_handshake!(&endpoints, "example.com").0, hook()),
        no_mistake,
        || panic!("the connection closed"),
    );
    let run = run_both!(&mut wire, server, client);
    let _: Option<Result<!, _>> = run.client_end;
    let agreed = agreed(&run.server_events, &run.client_events);
    assert_eq!(agreed.early_data, EarlyDataOutcome::Rejected);
    assert_eq!(*protocols.lock().unwrap(), [Some(h3()), Some(h3())]);
    assert_eq!(
        wire.server.parameters.connection.log,
        [
            "take first message",
            "configure",
            "negotiate",
            "ServerHello",
            "handshake keys",
            "to Handshake",
            "EncryptedExtensions",
            "Finished",
            "1-RTT send key",
            "complete",
            "to 1-RTT",
            "NewSessionTicket",
            "NewSessionTicket",
        ]
    );
    assert_eq!(
        wire.client.parameters.connection.log,
        [
            "local",
            "ClientHello",
            "early data",
            "handshake keys",
            "to Handshake",
            "configure",
            "peer",
            "reject early data",
            "Finished",
            "complete",
            "1-RTT keys",
            "to 1-RTT",
        ]
    );
    // Each level comes with the window checked before the handshake.
    assert_eq!(
        wire.server.parameters.connection.handed_windows,
        [(CryptoLevel::Handshake, LONGEST_FINISHED)]
    );
    assert_eq!(
        wire.client.parameters.connection.handed_windows,
        [
            (CryptoLevel::Handshake, CERTIFICATE),
            (CryptoLevel::OneRtt, NEW_SESSION_TICKET),
        ]
    );
}

/// A HelloRetryRequest rejects 0-RTT at once, and EncryptedExtensions do not
/// again.
#[test]
fn a_retry_rejects_0_rtt_before_the_second_client_hello() {
    let mut endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;
    let connection = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert_eq!(
        connection.wire.client.parameters.connection.log,
        [
            "local",
            "ClientHello",
            "early data",
            "reject early data",
            "ClientHello",
            "handshake keys",
            "to Handshake",
            "peer",
            "Finished",
            "complete",
            "1-RTT keys",
            "to 1-RTT",
        ]
    );
}

/// 0-RTT that EncryptedExtensions reject stops when they arrive, before the
/// server's Finished, which the handshake still waits for.
#[test]
fn encrypted_extensions_alone_reject_0_rtt() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let mut wire = Wire::new();
    wire.server.parameters.early_data = false;
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server_handshake!(&endpoints),
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let (mut server_events, mut client_events) = (Vec::new(), Vec::new());
    while let Poll::Ready(ControlFlow::Continue(event)) = poll_client!(client, &mut wire) {
        client_events.push(event);
    }
    assert!(wire.deliver(&mut unchanged));
    while let Poll::Ready(ControlFlow::Continue(event)) = poll_server!(server, &mut wire) {
        server_events.push(event);
    }

    // Of the server's Handshake flight, EncryptedExtensions alone arrives.
    let handshake = index(CryptoLevel::Handshake);
    let mut flight = core::mem::take(&mut wire.server.output.levels[handshake]);
    let (message_type, range) = messages(&flight).swap_remove(0);
    assert_eq!(message_type, HandshakeType::ENCRYPTED_EXTENSIONS);
    let rest = flight.split_off(range.end);
    assert!(!rest.is_empty());
    assert!(wire.deliver(&mut unchanged));
    wire.client.input.levels[handshake].extend(flight);
    while let Poll::Ready(ControlFlow::Continue(event)) = poll_client!(client, &mut wire) {
        client_events.push(event);
    }
    assert!(matches!(poll_client!(client, &mut wire), Poll::Pending));
    assert_eq!(
        wire.client.parameters.connection.log,
        [
            "local",
            "ClientHello",
            "early data",
            "handshake keys",
            "to Handshake",
            "peer",
            "reject early data",
        ]
    );
    assert!(matches!(
        client_events[..],
        [
            ClientEvent::EarlyDataOffered(_),
            ClientEvent::ServerHelloRead(_)
        ]
    ));
    assert_eq!(
        wire.client.parameters.peer.as_deref(),
        Some(&b"server parameters"[..])
    );

    wire.client.input.levels[handshake].extend(rest);
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| poll_client!(client, wire),
        unchanged,
    );
    server_events.extend(run.server_events);
    client_events.extend(run.client_events);
    assert!(matches!(run.server_end, Some(Ok(()))));
    let agreed = agreed(&server_events, &client_events);
    assert!(agreed.resumed && !agreed.zero_rtt);
    assert_eq!(agreed.early_data, EarlyDataOutcome::Rejected);
    assert_eq!(agreed.identity, ServerIdentity::Resumed(leaf_key()));
}

/// Without application protocols the connection is still configured; a
/// refusal closes it before it has keys.
#[test]
fn a_protocol_configuration_may_refuse() {
    let mut endpoints = Endpoints::new();
    endpoints.server_protocols.clear();
    let protocols = Arc::new(Mutex::new(Vec::new()));
    let refused = || RecordProtocol(Arc::clone(&protocols), Err(Fault::Parameters));
    let mut config = client_handshake!(&endpoints, "example.com");
    config.0.application_protocols = None;
    let server = ServerRun::new(
        with_protocol_configuration!(server server_handshake!(&endpoints).0, refused()),
        ServerStart::default(),
        no_mistake,
    );
    let mut wire = Wire::new();
    let run = run_both!(&mut wire, server, Connect::new(config));
    assert!(matches!(
        run.server_end,
        Some(Err(HandshakeError::Transport {
            source: Fault::Parameters
        }))
    ));
    assert!(run.server_events.is_empty());
    assert_eq!(*protocols.lock().unwrap(), [None]);
    assert_eq!(
        wire.server.parameters.connection.log,
        ["take first message", "configure", "fail"]
    );
}

#[test]
fn an_optional_ticket_that_overflows_the_block_leaves_a_full_handshake() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let tickets = &endpoints.client_tickets;
    let mut ticket = tickets.take(&target, &scope).unwrap();
    // The ticket fits pre_shared_key alone. With the transport parameters
    // the extension block would exceed 65535 bytes even without early data.
    ticket.ticket = Bytes::from(vec![1; 4096]);
    tickets.store(&target, &scope, ticket);

    let mut wire = Wire::new();
    wire.client.parameters.local = Bytes::from(vec![2; 62_000]);
    let limits = MessageLimits {
        client_hello: MessageLimit::new(70_000).unwrap(),
        ..MessageLimits::default()
    };
    let server = Serve::new(server_handshake!(&endpoints), limits);
    let client = Connect::new(client_handshake!(&endpoints, "example.com"));
    let result = run_both!(&mut wire, server, client);
    assert!(matches!(result.server_end, Some(Ok(()))));
    let agreed = agreed(&result.server_events, &result.client_events);
    assert!(!agreed.resumed);
    assert_eq!(agreed.early_data, EarlyDataOutcome::NotOffered);
    assert_eq!(wire.seen(Sender::Client, HandshakeType::CLIENT_HELLO), 1);
}
