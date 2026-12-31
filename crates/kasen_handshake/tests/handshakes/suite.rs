//! The tests of the handshake, on the calls that run the functions the test
//! crate names `under_test`.

use crate::{calls, common};
use bytes::Bytes;
use calls::{ClientHandshake, Connect, Serve, ServeFrom, ServerHandshake};
use common::{
    now,
    pki::{self, leaf_key, verifier},
    ready,
    streams::{
        ClientParameters, ClientSide, Fault, Incoming, LEVELS, Outgoing, ServerParameters,
        ServerSide, index,
    },
};
use core::{
    ops::ControlFlow,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        checks::{
            certificate::{
                CheckCertificateRequestError, ServerSignatureError, VerifyServerCertificateError,
            },
            client_hello::EarlyDataOffered,
            encrypted_extensions::{CheckEncryptedExtensionsError, EarlyDataOutcome},
            server_hello::{
                CheckReplyError, CheckRetriedServerHelloError, HelloFieldError, RetryRequestError,
                ServerHelloError, ServerHelloRead,
            },
        },
        handshake::{
            ClientAlertError, ClientHandshakeSettings, EncryptedExtensionsRead, ServerFinishedRead,
            ServerIdentity,
        },
        offering::{Offering, PreferenceOffering},
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    crypto_stream::CryptoLevel,
    extension::{
        ExtensionType,
        alpn::{ProtocolName, ProtocolNameList},
    },
    handshake::{HandshakeError, ProtocolViolationError},
    message::{HandshakeType, new_session_ticket::TicketLifetime},
    resumption::ResumptionScope,
    schedule::{CertificateVerifyError, ExporterLabel, FinishedError},
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{
            ServerAlertError, ServerHandshakeCompleted, ServerHandshakeSettings, ServerHelloWritten,
        },
        hello::{
            ClientHelloRequirementError, MissingSignatureAlgorithmsError, ReadFirstClientHello,
        },
        identity::CertifiedKey,
        layers::{AcceptedHello, HelloLayers, PassThroughLayers, PreopenedLayers},
        resumption::ResumptionError,
        selection::{RetryError, SelectionError},
        targets::{PreselectedTarget, SniTargets, TargetSelection as _},
        ticket::ZeroRttOnceTicketTable,
    },
};
use kasen_handshake::{
    code_point::{ByteCodePointList, CodePointList},
    extension::{
        OpaqueData,
        key_share::{ClientShares, KeyShareEntry},
        psk_key_exchange_modes::PskKeyExchangeMode,
        server_name::ServerName,
    },
    message::{
        HandshakeMessage, HelloRandom, LegacySessionId, MessageLimits,
        client_hello::{ClientHello, ClientHelloExtension, codec::write_client_hello},
        codec::ReadHandshakeMessageHostExt as _,
        server_hello::{ServerHelloMessage, codec::read_server_hello_message},
    },
    version::ProtocolVersion,
};
use nitori_call::{LentCall, Receiver};
use nitori_crypto::{ExpandLength, NamedGroup};
use nitori_crypto::{HashAlgorithm, KeyExchange, SignatureScheme, StartedExchange as _};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use std::{
    collections::VecDeque,
    hash::RandomState,
    sync::{Arc, Mutex},
    time::Duration,
};

/// Who sent bytes on their way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Sender {
    Server,
    Client,
}

/// The receivers of both sides.
pub(crate) struct Wire {
    pub(crate) server: ServerSide,
    pub(crate) client: ClientSide,
    /// The messages that went past, by sender and level.
    pub(crate) seen: Vec<(Sender, CryptoLevel, HandshakeType)>,
}

impl Wire {
    pub(crate) fn new() -> Self {
        Self {
            server: ServerSide {
                input: Incoming::default(),
                output: Outgoing::default(),
                parameters: ServerParameters {
                    local: Bytes::from_static(b"server parameters"),
                    peer: None,
                    early_data: true,
                    refuse: false,
                    ..Default::default()
                },
            },
            client: ClientSide {
                input: Incoming::default(),
                output: Outgoing::default(),
                parameters: ClientParameters {
                    local: Bytes::from_static(b"client parameters"),
                    peer: None,
                    ..Default::default()
                },
            },
            seen: Vec::new(),
        }
    }

    /// Moves what each side sent to the other, through `change`; whether
    /// anything moved.
    pub(crate) fn deliver(
        &mut self,
        change: &mut impl FnMut(Sender, CryptoLevel, &mut Vec<u8>),
    ) -> bool {
        let mut moved = false;
        for (from, out, into) in [
            (
                Sender::Server,
                &mut self.server.output,
                &mut self.client.input,
            ),
            (
                Sender::Client,
                &mut self.client.output,
                &mut self.server.input,
            ),
        ] {
            for level in LEVELS {
                let mut bytes = core::mem::take(&mut out.levels[index(level)]);
                if bytes.is_empty() {
                    continue;
                }
                for (message_type, _) in messages(&bytes) {
                    self.seen.push((from, level, message_type));
                }
                change(from, level, &mut bytes);
                into.levels[index(level)].extend(bytes);
                moved = true;
            }
        }
        moved
    }

    pub(crate) fn seen(&self, from: Sender, message_type: HandshakeType) -> usize {
        self.seen
            .iter()
            .filter(|&&(sender, _, seen)| sender == from && seen == message_type)
            .count()
    }
}

/// The whole messages in `bytes`, with their ranges.
pub(crate) fn messages(bytes: &[u8]) -> Vec<(HandshakeType, core::ops::Range<usize>)> {
    let mut found = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        let len = u32::from_be_bytes([0, bytes[at + 1], bytes[at + 2], bytes[at + 3]]) as usize;
        let end = (at + 4 + len).min(bytes.len());
        found.push((HandshakeType::new(bytes[at]), at..end));
        at = end;
    }
    found
}

/// Flips the last byte of each message of `message_type` in `bytes`.
fn flip_last(bytes: &mut [u8], message_type: HandshakeType) {
    for (found, range) in messages(bytes) {
        if found == message_type {
            bytes[range.end - 1] ^= 1;
        }
    }
}

/// What a run of both sides left.
pub(crate) struct Run<SE, SF, CE, CF> {
    pub(crate) server_events: Vec<SE>,
    pub(crate) server_end: Option<SF>,
    pub(crate) client_events: Vec<CE>,
    pub(crate) client_end: Option<CF>,
}

/// Polls `server` and `client` in turns, delivering what they send through
/// `change`, until neither moves.
pub(crate) fn run<SE, SF, CE, CF>(
    wire: &mut Wire,
    mut server: impl FnMut(&mut Wire) -> Poll<ControlFlow<SF, SE>>,
    mut client: impl FnMut(&mut Wire) -> Poll<ControlFlow<CF, CE>>,
    mut change: impl FnMut(Sender, CryptoLevel, &mut Vec<u8>),
) -> Run<SE, SF, CE, CF> {
    let mut result = Run {
        server_events: Vec::new(),
        server_end: None,
        client_events: Vec::new(),
        client_end: None,
    };
    for _ in 0..64 {
        let mut progress = false;
        while result.client_end.is_none() {
            match client(wire) {
                Poll::Ready(ControlFlow::Continue(event)) => result.client_events.push(event),
                Poll::Ready(ControlFlow::Break(end)) => result.client_end = Some(end),
                Poll::Pending => break,
            }
            progress = true;
        }
        progress |= wire.deliver(&mut change);
        while result.server_end.is_none() {
            match server(wire) {
                Poll::Ready(ControlFlow::Continue(event)) => result.server_events.push(event),
                Poll::Ready(ControlFlow::Break(end)) => result.server_end = Some(end),
                Poll::Pending => break,
            }
            progress = true;
        }
        progress |= wire.deliver(&mut change);
        if !progress {
            return result;
        }
    }
    panic!("the handshake does not settle");
}

/// What both sides keep across connections.
pub(crate) struct Endpoints {
    pub(crate) clock: Arc<ManualClock<MutexSynchronization>>,
    pub(crate) server_tickets: ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        Arc<ManualClock<MutexSynchronization>>,
        MutexSynchronization,
        RandomState,
    >,
    pub(crate) client_tickets: Arc<
        TakeOnceTicketMap<
            Arc<ManualClock<MutexSynchronization>>,
            MutexSynchronization,
            RandomState,
        >,
    >,
    pub(crate) offering: PreferenceOffering<MutexSynchronization, RandomState>,
    pub(crate) server_protocols: Vec<ProtocolName<Bytes>>,
    pub(crate) group_preference: GroupPreference,
    pub(crate) server_groups: Vec<NamedGroup>,
    /// Whether the server serves its one target to every name.
    pub(crate) fallback: bool,
}

impl Endpoints {
    pub(crate) fn new() -> Self {
        let clock = Arc::new(ManualClock::new(now()));
        Self {
            server_tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                Arc::clone(&clock),
                2,
                TicketLifetime::new(3600).unwrap(),
                true,
                16,
            ),
            client_tickets: Arc::new(TakeOnceTicketMap::new(
                Arc::clone(&clock),
                Duration::from_secs(86_400),
                4,
            )),
            offering: offering(&[NamedGroup::X25519]),
            server_protocols: vec![h3()],
            group_preference: GroupPreference::KeyShareFirst,
            server_groups: vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            fallback: false,
            clock,
        }
    }
}

pub(crate) fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

pub(crate) fn offering(
    key_shares: &[NamedGroup],
) -> PreferenceOffering<MutexSynchronization, RandomState> {
    PreferenceOffering::new(
        vec![
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
        ],
        vec![NamedGroup::X25519, NamedGroup::SECP256R1],
        key_shares.to_vec(),
    )
    .unwrap()
}

type ServerEvent = calls::ServerEvent<AwsLcBackend, &'static str>;
type ClientEvent = calls::ClientEvent<AwsLcBackend>;

/// The events and final values of one connection between the endpoints.
pub(crate) struct Connection<SF, CF> {
    pub(crate) wire: Wire,
    pub(crate) server_events: Vec<ServerEvent>,
    pub(crate) server_end: Option<SF>,
    pub(crate) client_events: Vec<ClientEvent>,
    pub(crate) client_end: Option<CF>,
}

/// The targets of `endpoints`: example.com, and every name when
/// `fallback` is set.
pub(crate) fn sni_targets(endpoints: &Endpoints) -> SniTargets<&'static str> {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", endpoints.server_protocols.clone());
    if endpoints.fallback {
        targets.set_fallback("web", endpoints.server_protocols.clone());
    }
    targets
}

/// The server's handshake of `endpoints`, which serves example.com, with
/// `layers` and `targets`, and with `identity`, when they are given.
macro_rules! server_handshake {
    ($endpoints:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        server_handshake!(endpoints, PassThroughLayers, sni_targets(endpoints))
    }};
    ($endpoints:expr, $layers:expr, $targets:expr) => {{
        let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
        server_handshake!($endpoints, $layers, $targets, identity)
    }};
    ($endpoints:expr, $layers:expr, $targets:expr, $identity:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        ServerHandshake::new(
            AwsLcBackend,
            PreferenceTable::new(
                vec![
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    CipherSuite::TLS_AES_256_GCM_SHA384,
                ],
                endpoints.server_groups.clone(),
                endpoints.group_preference,
            ),
            endpoints.server_tickets.clone(),
            $layers,
            $targets,
            $identity,
            Arc::clone(&endpoints.clock),
            (),
            ServerHandshakeSettings::default(),
        )
    }};
}

/// The client's handshake of `endpoints` to `host`.
macro_rules! client_handshake {
    ($endpoints:expr, $host:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        client_handshake!(endpoints, $host, verifier(&endpoints.clock))
    }};
    ($endpoints:expr, $host:expr, $verifier:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        ClientHandshake::new(
            AwsLcBackend,
            endpoints.offering.clone(),
            Arc::clone(&endpoints.client_tickets),
            $verifier,
            Arc::clone(&endpoints.clock),
            (),
            ServerTarget::from_host_name($host).unwrap(),
            Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            ClientHandshakeSettings {
                early_data: true,
                ..Default::default()
            },
        )
    }};
}

/// Polls `server`, a pinned call of [`server_handshake!`], on the server's
/// receivers of `wire`.
macro_rules! poll_server {
    ($server:expr, $wire:expr) => {{
        let wire: &mut Wire = $wire;
        let mut side = pin!(Pin::new(&mut wire.server).view());
        $server
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    }};
}

/// Runs one connection to `host` with the server's parameters as `wire`
/// has them, through `change`.
macro_rules! connect {
    ($endpoints:expr, $wire:expr, $host:expr, $change:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        let server = server_handshake!(endpoints);
        let client = client_handshake!(endpoints, $host);
        connect!(@run server, client, $wire, $change)
    }};
    (@run $server:expr, $client:expr, $wire:expr, $change:expr) => {{
        let mut wire: Wire = $wire;
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            $server,
            MessageLimits::default()
        )));
        let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new($client)));
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| {
                let mut side = pin!(Pin::new(&mut wire.client).view());
                client
                    .as_mut()
                    .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
            },
            $change,
        );
        Connection {
            wire,
            server_events: run.server_events,
            server_end: run.server_end,
            client_events: run.client_events,
            client_end: run.client_end,
        }
    }};
}

pub(crate) fn unchanged(_: Sender, _: CryptoLevel, _: &mut Vec<u8>) {}

/// What a HelloRetryRequest says: its cipher suite, the group it asks for,
/// and whether it has a cookie.
pub(crate) type RetryFields = (CipherSuite, Option<NamedGroup>, bool);

/// Changes nothing, and records what each HelloRetryRequest that passes says.
pub(crate) fn record_retries(
    retries: &mut Vec<RetryFields>,
) -> impl FnMut(Sender, CryptoLevel, &mut Vec<u8>) {
    |from, level, bytes| {
        if from != Sender::Server || level != CryptoLevel::Initial {
            return;
        }
        for (_, range) in messages(bytes) {
            let message = read_server_hello_message(&mut &bytes[range]).unwrap();
            if let ServerHelloMessage::HelloRetryRequest(request) = message {
                retries.push((
                    request.cipher_suite(),
                    request.key_share(),
                    request.cookie().is_some(),
                ));
            }
        }
    }
}

/// The secrets and facts of a completed connection, checked to agree on
/// both sides.
pub(crate) struct Agreed {
    pub(crate) resumed: bool,
    pub(crate) zero_rtt: bool,
    pub(crate) identity: ServerIdentity,
    pub(crate) early_data: EarlyDataOutcome,
}

pub(crate) fn agreed(server_events: &[ServerEvent], client_events: &[ClientEvent]) -> Agreed {
    let mut server = server_events.iter();
    let mut client = client_events.iter();
    let label = ExporterLabel::new(b"EXPORTER-test").unwrap();
    let len = ExpandLength::new(32).unwrap();

    let Some(ServerEvent::ServerHelloWritten(ServerHelloWritten {
        aead: server_aead,
        secrets: server_secrets,
        selected: selected_at_hello,
        zero_rtt,
    })) = server.next()
    else {
        panic!("no Handshake secrets from the server")
    };
    let mut client_event = client.next();
    let zero_rtt_sent = match client_event {
        Some(ClientEvent::EarlyDataOffered(EarlyDataOffered { aead, secret, .. })) => {
            if let Some(received) = zero_rtt {
                assert_eq!(received.0.as_bytes(), secret.0.as_bytes());
                assert_eq!(aead, server_aead);
            }
            client_event = client.next();
            true
        }
        _ => false,
    };
    let Some(ClientEvent::ServerHelloRead(ServerHelloRead {
        aead: client_aead,
        secrets: client_secrets,
    })) = client_event
    else {
        panic!("no Handshake secrets for the client")
    };
    assert_eq!(server_aead, client_aead);
    assert_eq!(
        server_secrets.send.as_bytes(),
        client_secrets.receive.as_bytes()
    );
    assert_eq!(
        server_secrets.receive.as_bytes(),
        client_secrets.send.as_bytes()
    );
    assert_ne!(
        server_secrets.send.as_bytes(),
        server_secrets.receive.as_bytes()
    );

    let Some(ServerEvent::ServerFinishedWritten(server_send)) = server.next() else {
        panic!("no 1-RTT secret from the server")
    };
    let Some(ServerEvent::Completed(ServerHandshakeCompleted {
        one_rtt_receive,
        exporter: server_exporter,
        selected,
        resumed,
    })) = server.next()
    else {
        panic!("the server did not complete")
    };
    let Some(ClientEvent::EncryptedExtensionsRead(EncryptedExtensionsRead {
        application_protocol,
        early_data,
    })) = client.next()
    else {
        panic!("the client did not read EncryptedExtensions")
    };
    let Some(ClientEvent::ServerFinishedRead(ServerFinishedRead {
        secrets,
        exporter: client_exporter,
        identity,
    })) = client.next()
    else {
        panic!("the client did not read ServerFinished")
    };
    assert!(server.next().is_none() && client.next().is_none());
    assert_eq!(server_send.0.as_bytes(), secrets.receive.as_bytes());
    assert_eq!(one_rtt_receive.0.as_bytes(), secrets.send.as_bytes());
    assert_ne!(secrets.send.as_bytes(), client_secrets.send.as_bytes());
    assert_eq!(
        server_exporter.export(&label, b"context", len).as_bytes(),
        client_exporter.export(&label, b"context", len).as_bytes()
    );
    assert_ne!(
        server_exporter.export(&label, b"context", len).as_bytes(),
        client_exporter.export(&label, b"other", len).as_bytes()
    );
    assert_eq!(selected.target, "web");
    assert_eq!(selected.application_protocol, Some(h3()));
    assert_eq!(selected_at_hello, selected);
    assert_eq!(application_protocol, &Some(h3()));
    assert_eq!(
        zero_rtt.is_some(),
        *early_data == EarlyDataOutcome::Accepted
    );
    if !zero_rtt_sent {
        assert_eq!(*early_data, EarlyDataOutcome::NotOffered);
    }
    Agreed {
        resumed: *resumed,
        zero_rtt: zero_rtt.is_some(),
        identity: identity.clone(),
        early_data: *early_data,
    }
}

/// The alert a side ended with.
pub(crate) fn alert_of<T, F: kasen_handshake::alert::CallsForAlert, E: core::fmt::Debug>(
    end: Option<Result<T, HandshakeError<F, E>>>,
) -> AlertDescription {
    match end {
        Some(Err(error)) => error.alert().expect("an alert"),
        Some(Ok(_)) => panic!("the side succeeded"),
        None => panic!("the side did not end"),
    }
}

/// The extension of a server message that `error` rejects as unsolicited.
fn unsolicited<V>(error: &ClientAlertError<V>) -> Option<ExtensionType> {
    let source = match error {
        ClientAlertError::Reply {
            source:
                CheckReplyError::ServerHello {
                    source: ServerHelloError::Field { source },
                }
                | CheckReplyError::HelloRetryRequest {
                    source: RetryRequestError::Field { source },
                },
        }
        | ClientAlertError::RetriedReply {
            source:
                CheckRetriedServerHelloError::ServerHello {
                    source: ServerHelloError::Field { source },
                },
        } => match source {
            HelloFieldError::Unsolicited { source } => source,
            _ => return None,
        },
        ClientAlertError::EncryptedExtensions {
            source: CheckEncryptedExtensionsError::Unsolicited { source },
        }
        | ClientAlertError::Certificate {
            source: VerifyServerCertificateError::Unsolicited { source },
        } => source,
        _ => return None,
    };
    Some(source.extension())
}

/// Replaces the first occurrence of `pattern` in `bytes` with `replacement`
/// of the same length.
fn replace(bytes: &mut [u8], pattern: &[u8], replacement: &[u8]) {
    let at = bytes
        .windows(pattern.len())
        .position(|window| window == pattern)
        .expect("the pattern");
    bytes[at..at + pattern.len()].copy_from_slice(replacement);
}

/// Takes `N` whole messages from what `incoming` holds at `level`, or
/// nothing while fewer have arrived.
fn take_messages<const N: usize>(
    incoming: &mut Incoming,
    level: CryptoLevel,
) -> Option<[Vec<u8>; N]> {
    let buffer = &mut incoming.levels[index(level)];
    let bytes: Vec<u8> = buffer.iter().copied().collect();
    let mut taken = Vec::new();
    let mut end = 0;
    for (_, range) in messages(&bytes).into_iter().take(N) {
        let len = u32::from_be_bytes([
            0,
            bytes[range.start + 1],
            bytes[range.start + 2],
            bytes[range.start + 3],
        ]);
        if range.len() != 4 + len as usize {
            return None;
        }
        end = range.end;
        taken.push(bytes[range].to_vec());
    }
    let taken = taken.try_into().ok()?;
    buffer.drain(..end);
    Some(taken)
}

/// `bytes`, one whole message of the suite's hash, SHA-256.
fn whole(mut bytes: &[u8]) -> HandshakeMessage {
    bytes
        .sync_read_handshake_message_unpin(MessageLimits::default(), Some(HashAlgorithm::Sha256))
        .unwrap()
}

// After the macros above, which the modules use.
mod admit_key;
mod certificate_context;
mod certificate_schemes;
mod early_data_parameters;
mod failures;
mod full_handshake;
mod hostile_client;
mod key_schedule;
mod layers_state;
mod post_handshake;
mod protocol_offer;
mod resumption;
mod resumption_lifetime;
mod resumption_scope;
mod resumption_trust;
mod retry_early_data;
mod retry_preference;
mod scripted_client;
mod server_checks;
mod server_name;
mod share_lengths;
mod ticket_full;
mod ticket_isolation;
mod ticket_messages;
mod unsolicited_extensions;
