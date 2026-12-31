//! A client's and a server's handshake functions run against each other over
//! CRYPTO streams in memory, while the input edits the messages on the way:
//! changes, truncations, deletions, repetitions, reorderings and
//! insertions.
//!
//! Input layout:
//!
//! - octet 0: bit 0 the server takes only secp256r1, which the client has no
//!   share for, so the server sends a HelloRetryRequest; bit 1 a second
//!   connection resumes from the first's tickets; bit 2 the edits are made on
//!   that second connection rather than the first; bit 3 the server refuses
//!   0-RTT;
//! - then up to three edits of six octets (see `Edit`).
//!
//! Properties:
//!
//! - nothing panics, and the two sides settle;
//! - with no message changed, on this connection or the one whose tickets it
//!   uses, both sides complete and the second connection resumes, offering
//!   0-RTT, which the server accepts unless bit 3 is set (the client offers
//!   the group a first HelloRetryRequest asked for, so the second connection
//!   has none);
//! - a connection after one whose NewSessionTickets arrived unchanged, and
//!   itself unchanged, completes; after changed tickets it completes or the
//!   server ends it with decrypt_error, the binder's (§4.3.11.2);
//! - a side completes only if every handshake octet it depends on arrived as
//!   the other side sent it: both transcripts are the same, or a Finished
//!   fails (RFC 9846 §4.5.3, the Finished of RFC 8446 §4.4.4);
//! - whenever both hellos arrived unchanged, the sides agree on the Handshake
//!   secrets, and on the 0-RTT secret when the server admits 0-RTT;
//! - whenever the server's flight arrived unchanged, the sides agree on
//!   whether 0-RTT was accepted;
//! - whenever both sides complete, they also agree on the 1-RTT secrets and
//!   the exporter.
//!
//! The receivers, the certificate and the calls that run the functions are
//! those of the crate's integration tests.
#![no_main]
#![feature(impl_trait_in_assoc_type, yield_expr)]

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../crates/kasen_handshake/tests/common/mod.rs"]
mod common;

/// The functions under test.
mod under_test {
    pub use kasen_handshake::{client::handshake as client, server::handshake as server};
}

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../crates/kasen_handshake/tests/handshake_functions/calls.rs"]
mod calls;

use bytes::Bytes;
use calls::{ClientEvent, ClientHandshake, Connect, Serve, ServerEvent, ServerHandshake};
use common::{
    now,
    pki::{self, verifier},
    streams::{
        ClientParameters, ClientSide, Incoming, LEVELS, Outgoing, ServerParameters, ServerSide,
        index,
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
        checks::encrypted_extensions::EarlyDataOutcome,
        handshake::{ClientHandshakeSettings, ServerFinishedRead},
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    crypto_stream::CryptoLevel,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::{MessageLimits, new_session_ticket::TicketLifetime},
    schedule::ExporterLabel,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{ServerHandshakeCompleted, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use libfuzzer_sys::fuzz_target;
use nitori_call::{LentCall, Receiver as _};
use nitori_crypto::{ExpandLength, NamedGroup};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use std::{hash::RandomState, sync::Arc, time::Duration};

const SERVER: usize = 0;
const CLIENT: usize = 1;

/// The octets of each sender at each level.
type Streams = [[Vec<u8>; 3]; 2];

/// One edit, of six octets: bit 7 of the first names the sender (set for the
/// client) and its value modulo 8 the kind; then which of the sender's
/// messages modulo 8, an offset `at` in two octets, `value` and `count`.
///
/// The kinds: 0 XORs `value` into the octet at `at`; 1 truncates the message
/// at `at`; 2 removes up to `count + 1` octets of the body from `at` and
/// fixes the header; 3 drops the message; 4 sends it twice; 5 holds it until
/// after the sender's next one; 6 inserts before it a message of type
/// `value` with `count % 40` octets of `at`; 7 inserts `count % 8 + 1`
/// octets of `value` into the body at `at` and fixes the header.
#[derive(Clone, Copy)]
struct Edit {
    from: usize,
    kind: u8,
    which: usize,
    at: usize,
    value: u8,
    count: u8,
}

impl Edit {
    fn read(octets: &[u8; 6]) -> Self {
        let [first, which, a, b, value, count] = *octets;
        Self {
            from: usize::from(first >> 7),
            kind: first % 8,
            which: usize::from(which % 8),
            at: usize::from(u16::from_be_bytes([a, b])),
            value,
            count,
        }
    }
}

/// Puts the length of the body of `message` in its header.
fn frame(message: &mut [u8]) {
    let len = (message.len() - 4) as u32;
    message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
}

/// What the network does with what each side sends.
struct Network<'e> {
    edits: &'e [Edit],
    /// The messages seen from each sender.
    messages: [usize; 2],
    /// Messages held back until the sender's next one has gone.
    held: [Vec<u8>; 2],
    sent: Streams,
    delivered: Streams,
}

impl<'e> Network<'e> {
    fn new(edits: &'e [Edit]) -> Self {
        Self {
            edits,
            messages: [0; 2],
            held: Default::default(),
            sent: Default::default(),
            delivered: Default::default(),
        }
    }

    fn pass(&mut self, from: usize, level: usize, chunk: Vec<u8>) -> Vec<u8> {
        self.sent[from][level].extend_from_slice(&chunk);
        let mut out = Vec::new();
        let mut rest = &chunk[..];
        while !rest.is_empty() {
            assert!(rest.len() >= 4, "a side wrote part of a message");
            let len = u32::from_be_bytes([0, rest[1], rest[2], rest[3]]) as usize;
            let (message, after) = rest.split_at(4 + len);
            rest = after;
            let number = self.messages[from];
            self.messages[from] += 1;
            let mut message = message.to_vec();
            let held_before = core::mem::take(&mut self.held[from]);
            let mut copies = 1;
            let mut hold = false;
            for edit in self.edits {
                if edit.from != from || edit.which != number || message.is_empty() {
                    continue;
                }
                let at = edit.at % message.len();
                let body = 4 + edit.at % message.len().saturating_sub(3).max(1);
                match edit.kind {
                    0 => message[at] ^= edit.value,
                    1 => message.truncate(at),
                    2 if message.len() > 4 && body < message.len() => {
                        let end = (body + usize::from(edit.count) + 1).min(message.len());
                        message.drain(body..end);
                        frame(&mut message);
                    }
                    3 => copies = 0,
                    4 => copies = 2,
                    5 => hold = true,
                    6 => {
                        // A message of type `value` before this one.
                        let len = usize::from(edit.count % 40);
                        out.extend_from_slice(&[edit.value, 0, 0, len as u8]);
                        out.extend(core::iter::repeat_n(edit.at as u8, len));
                    }
                    7 if message.len() >= 4 && body <= message.len() => {
                        let grown =
                            core::iter::repeat_n(edit.value, usize::from(edit.count % 8) + 1);
                        message.splice(body..body, grown);
                        frame(&mut message);
                    }
                    _ => {}
                }
            }
            if hold {
                self.held[from] = message;
            } else {
                for _ in 0..copies {
                    out.extend_from_slice(&message);
                }
            }
            out.extend(held_before);
        }
        self.delivered[from][level].extend_from_slice(&out);
        out
    }

    /// Whether what `from` sent at `level` arrived first and unchanged.
    fn arrived(&self, from: usize, level: CryptoLevel) -> bool {
        self.delivered[from][index(level)].starts_with(&self.sent[from][index(level)])
    }

    fn unchanged(&self) -> bool {
        self.sent == self.delivered
    }

    /// Whether the server's 1-RTT handshake octets, its NewSessionTickets,
    /// arrived as it sent them.
    fn tickets_intact(&self) -> bool {
        let level = index(CryptoLevel::OneRtt);
        self.delivered[SERVER][level] == self.sent[SERVER][level]
    }
}

/// The receivers of both sides.
struct Wire {
    server: ServerSide,
    client: ClientSide,
}

impl Wire {
    fn new(early_data: bool) -> Self {
        Self {
            server: ServerSide {
                input: Incoming::default(),
                output: Outgoing::default(),
                parameters: ServerParameters {
                    local: Bytes::from_static(b"server parameters"),
                    early_data,
                    ..Default::default()
                },
            },
            client: ClientSide {
                input: Incoming::default(),
                output: Outgoing::default(),
                parameters: ClientParameters {
                    local: Bytes::from_static(b"client parameters"),
                    ..Default::default()
                },
            },
        }
    }

    /// Moves what each side sent to the other through `network`; whether
    /// anything moved.
    fn deliver(&mut self, network: &mut Network<'_>) -> bool {
        let mut moved = false;
        for (from, out, into) in [
            (SERVER, &mut self.server.output, &mut self.client.input),
            (CLIENT, &mut self.client.output, &mut self.server.input),
        ] {
            for level in LEVELS {
                let chunk = core::mem::take(&mut out.levels[index(level)]);
                if chunk.is_empty() {
                    continue;
                }
                into.levels[index(level)].extend(network.pass(from, index(level), chunk));
                moved = true;
            }
        }
        moved
    }
}

type Clock = Arc<ManualClock<MutexSynchronization>>;

/// What both sides keep across connections.
struct Endpoints {
    clock: Clock,
    server_tickets: ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        Clock,
        MutexSynchronization,
        RandomState,
    >,
    client_tickets: Arc<TakeOnceTicketMap<Clock, MutexSynchronization, RandomState>>,
    offering: PreferenceOffering<MutexSynchronization, RandomState>,
    server_groups: Vec<NamedGroup>,
}

impl Endpoints {
    fn new(retry: bool) -> Self {
        let clock: Clock = Arc::new(ManualClock::new(now()));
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
            offering: PreferenceOffering::new(
                vec![
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    CipherSuite::TLS_AES_256_GCM_SHA384,
                ],
                vec![NamedGroup::X25519, NamedGroup::SECP256R1],
                vec![NamedGroup::X25519],
            )
            .unwrap(),
            server_groups: if retry {
                vec![NamedGroup::SECP256R1]
            } else {
                vec![NamedGroup::X25519, NamedGroup::SECP256R1]
            },
            clock,
        }
    }
}

fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// What a connection leaves to the next, which uses its tickets.
#[derive(Clone, Copy)]
struct Past {
    /// Nothing was changed, on it or before it.
    untouched: bool,
    /// Its NewSessionTickets arrived as the server sent them.
    tickets_intact: bool,
}

/// Runs one connection, after the one that left `past` if any, and checks the
/// properties of the module documentation. What it leaves, and, when both
/// sides completed, whether with a PSK.
fn connect(
    endpoints: &Endpoints,
    early_data: bool,
    edits: &[Edit],
    past: Option<Past>,
) -> (Past, Option<bool>) {
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", vec![h3()]);
    let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
    let server = ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            endpoints.server_groups.clone(),
            GroupPreference::KeyShareFirst,
        ),
        endpoints.server_tickets.clone(),
        PassThroughLayers,
        targets,
        identity,
        Arc::clone(&endpoints.clock),
        (),
        ServerHandshakeSettings::default(),
    );
    let client = ClientHandshake::new(
        AwsLcBackend,
        endpoints.offering.clone(),
        Arc::clone(&endpoints.client_tickets),
        verifier(&endpoints.clock),
        Arc::clone(&endpoints.clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        ClientHandshakeSettings {
            early_data: true,
            ..Default::default()
        },
    );
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));

    let mut wire = Wire::new(early_data);
    let mut network = Network::new(edits);
    let mut server_events = Vec::new();
    let mut client_events = Vec::new();
    let (mut server_end, mut client_end) = (None, None);
    let mut rounds = 0;
    loop {
        rounds += 1;
        assert!(rounds < 64, "the handshake does not settle");
        let mut progress = false;
        while client_end.is_none() {
            let polled = {
                let mut side = pin!(Pin::new(&mut wire.client).view());
                client
                    .as_mut()
                    .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
            };
            match polled {
                Poll::Ready(ControlFlow::Continue(event)) => client_events.push(event),
                Poll::Ready(ControlFlow::Break(end)) => client_end = Some(end),
                Poll::Pending => break,
            }
            progress = true;
        }
        progress |= wire.deliver(&mut network);
        while server_end.is_none() {
            let polled = {
                let mut side = pin!(Pin::new(&mut wire.server).view());
                server
                    .as_mut()
                    .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
            };
            match polled {
                Poll::Ready(ControlFlow::Continue(event)) => server_events.push(event),
                Poll::Ready(ControlFlow::Break(end)) => server_end = Some(end),
                Poll::Pending => break,
            }
            progress = true;
        }
        progress |= wire.deliver(&mut network);
        if !progress {
            break;
        }
    }

    let server_completed = server_events.iter().find_map(|event| match event {
        ServerEvent::Completed(completed) => Some(completed),
        _ => None,
    });
    let client_completed = client_events.iter().find_map(|event| match event {
        ClientEvent::ServerFinishedRead(read) => Some(read),
        _ => None,
    });

    if client_completed.is_some() || server_completed.is_some() {
        assert!(network.arrived(CLIENT, CryptoLevel::Initial), "ClientHello");
        assert!(network.arrived(SERVER, CryptoLevel::Initial), "ServerHello");
        assert!(
            network.arrived(SERVER, CryptoLevel::Handshake),
            "the server's flight"
        );
    }
    if server_completed.is_some() {
        assert!(
            network.arrived(CLIENT, CryptoLevel::Handshake),
            "the client's Finished"
        );
    }
    early_secrets(
        &network,
        &server_events,
        &client_events,
        &wire.client.parameters.connection.log,
    );
    let resumed = match (server_completed, client_completed) {
        (Some(server), Some(client)) => {
            agree(server, client, &server_events);
            Some(server.resumed)
        }
        _ => None,
    };
    let untouched = network.unchanged();
    let clean = past.is_none_or(|past| past.untouched);
    // A changed ticket makes a later handshake fail, as a PSK the server does
    // not hold does (RFC 9846 §4.3.11).
    if untouched && past.is_some_and(|past| !past.tickets_intact) {
        // Its PSK, which the binder is checked with, is not the server's.
        assert!(
            resumed.is_some()
                || matches!(&server_end, Some(Err(error)) if error.alert() == Some(AlertDescription::DECRYPT_ERROR)),
            "a handshake after changed tickets fails otherwise than by its binder"
        );
    } else if untouched {
        assert!(resumed.is_some(), "an untouched handshake fails");
        assert!(matches!(server_end, Some(Ok(()))));
        assert!(client_end.is_none(), "the client stops reading tickets");
    }
    if untouched && clean {
        let (offered, outcome) = early_data_of(&client_events);
        let expected = match past {
            // There is no ticket to offer 0-RTT with.
            None => EarlyDataOutcome::NotOffered,
            // The server accepts it unless it refuses. A HelloRetryRequest
            // would reject it (RFC 9846 §4.3.10), but the client offers the
            // group the first connection was asked for, so none comes.
            Some(_) if early_data => EarlyDataOutcome::Accepted,
            Some(_) => EarlyDataOutcome::Rejected,
        };
        assert_eq!(offered, past.is_some(), "0-RTT offered");
        assert_eq!(outcome, Some(expected), "0-RTT");
    }
    let left = Past {
        untouched: untouched && clean,
        tickets_intact: network.tickets_intact(),
    };
    (left, resumed)
}

/// Whether the client offered 0-RTT, and what it read of the server's answer.
fn early_data_of(client_events: &[ClientEvent<AwsLcBackend>]) -> (bool, Option<EarlyDataOutcome>) {
    let offered = client_events
        .iter()
        .any(|event| matches!(event, ClientEvent::EarlyDataOffered(_)));
    let outcome = client_events.iter().find_map(|event| match event {
        ClientEvent::EncryptedExtensionsRead(read) => Some(read.early_data),
        _ => None,
    });
    (offered, outcome)
}

/// The Handshake and 0-RTT secrets, which the functions do not use on the
/// messages they pass, so that a handshake completes even if they differ, and
/// the server's answer to 0-RTT. The client hands over what
/// EncryptedExtensions said only with its completion, but stops 0-RTT that
/// they reject at once, which `client_log` records.
fn early_secrets(
    network: &Network<'_>,
    server_events: &[ServerEvent<AwsLcBackend, &'static str>],
    client_events: &[ClientEvent<AwsLcBackend>],
    client_log: &[&str],
) {
    let written = server_events.iter().find_map(|event| match event {
        ServerEvent::ServerHelloWritten(written) => Some(written),
        _ => None,
    });
    let Some(written) = written else { return };
    let (offered, outcome) = early_data_of(client_events);
    if let Some(outcome) = outcome {
        // The answer is in EncryptedExtensions, which the client reads before
        // the Finished shows a change to it.
        if network.arrived(SERVER, CryptoLevel::Handshake) {
            assert_eq!(
                outcome == EarlyDataOutcome::Accepted,
                written.zero_rtt.is_some(),
                "0-RTT accepted by one side"
            );
        }
        if !offered {
            assert_eq!(outcome, EarlyDataOutcome::NotOffered);
        }
    }
    if offered && network.arrived(SERVER, CryptoLevel::Handshake) {
        let rejected = client_log.contains(&"reject early data");
        if rejected {
            assert!(written.zero_rtt.is_none(), "0-RTT rejected by one side");
        }
        // The client has read EncryptedExtensions once it has the server's
        // transport parameters.
        if client_log.contains(&"peer") && written.zero_rtt.is_none() {
            assert!(rejected, "a rejection of 0-RTT not acted on");
        }
    }
    // The 0-RTT secret comes of the ClientHello, the Handshake secrets of
    // both hellos.
    if !network.arrived(CLIENT, CryptoLevel::Initial) {
        return;
    }
    if let Some(received) = &written.zero_rtt {
        let sent = client_events.iter().find_map(|event| match event {
            ClientEvent::EarlyDataOffered(offered) => Some(offered),
            _ => None,
        });
        let sent = sent.expect("0-RTT admitted but not offered");
        assert_eq!(received.0.as_bytes(), sent.secret.0.as_bytes(), "0-RTT");
        assert_eq!(written.aead, sent.aead);
    }
    if !network.arrived(SERVER, CryptoLevel::Initial) {
        return;
    }
    let read = client_events.iter().find_map(|event| match event {
        ClientEvent::ServerHelloRead(read) => Some(read),
        _ => None,
    });
    if let Some(read) = read {
        assert_eq!(written.aead, read.aead);
        assert_eq!(
            written.secrets.send.as_bytes(),
            read.secrets.receive.as_bytes(),
            "the server's Handshake secret"
        );
        assert_eq!(
            written.secrets.receive.as_bytes(),
            read.secrets.send.as_bytes(),
            "the client's Handshake secret"
        );
    }
}

/// The secrets and the exporter of two completed sides.
fn agree(
    server: &ServerHandshakeCompleted<AwsLcBackend, &'static str>,
    client: &ServerFinishedRead<AwsLcBackend>,
    server_events: &[ServerEvent<AwsLcBackend, &'static str>],
) {
    let Some(ServerEvent::ServerFinishedWritten(send)) = server_events
        .iter()
        .find(|event| matches!(event, ServerEvent::ServerFinishedWritten(_)))
    else {
        panic!("no 1-RTT secret from the server")
    };
    assert_eq!(send.0.as_bytes(), client.secrets.receive.as_bytes());
    assert_eq!(
        server.one_rtt_receive.0.as_bytes(),
        client.secrets.send.as_bytes()
    );
    assert_ne!(
        client.secrets.send.as_bytes(),
        client.secrets.receive.as_bytes()
    );
    let label = ExporterLabel::new(b"EXPORTER-fuzz").unwrap();
    let len = ExpandLength::new(32).unwrap();
    assert_eq!(
        server.exporter.export(&label, b"context", len).as_bytes(),
        client.exporter.export(&label, b"context", len).as_bytes()
    );
}

fuzz_target!(|data: &[u8]| {
    let [flags, rest @ ..] = data else { return };
    let edits: Vec<Edit> = rest
        .as_chunks::<6>()
        .0
        .iter()
        .take(3)
        .map(Edit::read)
        .collect();
    let endpoints = Endpoints::new(flags & 1 != 0);
    let early_data = flags & 8 == 0;
    let resume = flags & 2 != 0;
    let second = resume && flags & 4 != 0;

    let first_edits: &[Edit] = if second { &[] } else { &edits };
    let (left, _) = connect(&endpoints, early_data, first_edits, None);
    if resume {
        let edits: &[Edit] = if second { &edits } else { &[] };
        let (both, resumed) = connect(&endpoints, early_data, edits, Some(left));
        if both.untouched {
            assert_eq!(resumed, Some(true), "no resumption after a clean one");
        }
    }
});
