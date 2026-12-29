//! Limits on records that can be consumed without delivering data.

use super::{
    CCS, ClientTickets, Clock, Endpoints, H2, Session, Stream,
    interop::{self, Peer},
    receive, send,
    test_cipher::{Shape, provider},
    wire::{cancel, pair, ready, run},
};
use kasen_handshake::{alert::AlertDescription as Alert, client::handshake::TicketReception};
use kasen_record::{AlertLevel, RecordError, TlsError, accept, connect};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::prelude::*;
use rustls::ServerConnection;
use std::{
    pin::{Pin, pin},
    sync::Arc,
};

const CANCELED: &[u8] = &[21, 3, 3, 0, 2, 1, 90];

fn server_rejects(input: &[u8], expected: Alert) -> RecordError {
    let (a, b) = pair(1);
    a.output.edit(|bytes| bytes.extend_from_slice(input));
    let response = b.output.clone();
    let Err(error) = ready(accept(
        b,
        Endpoints::new().server(H2, NamedGroup::X25519),
        Default::default(),
    )) else {
        panic!("unexpected successful handshake")
    };
    assert_eq!(
        response.records(0),
        [vec![21, 3, 3, 0, 2, 2, expected.get()]]
    );
    let kasen_handshake::handshake::HandshakeError::Transport {
        source: TlsError::Record { source },
    } = error
    else {
        panic!("{error:?}")
    };
    assert_eq!(source.alert(), expected);
    source
}

#[test]
fn warnings_before_client_hello_have_a_total_limit() {
    assert!(matches!(
        server_rejects(&CANCELED.repeat(3), Alert::UNEXPECTED_MESSAGE),
        RecordError::HandshakeWarningLimit
    ));
}

#[test]
fn handshake_alert_level_and_description_are_both_checked() {
    for value in [0, 255] {
        let error = server_rejects(&[21, 3, 3, 0, 2, value, 0], Alert::ILLEGAL_PARAMETER);
        assert!(matches!(error,RecordError::InvalidAlertLevel{value:seen} if seen==value));
    }
    for (level, description) in [
        (AlertLevel::Fatal, Alert::CLOSE_NOTIFY),
        (AlertLevel::Fatal, Alert::USER_CANCELED),
        (AlertLevel::Warning, Alert::BAD_CERTIFICATE),
        (AlertLevel::Warning, Alert::new(255)),
    ] {
        let (a, b) = pair(1);
        // A fatal peer alert preempts even a partial handshake header.
        a.output.edit(|bytes| {
            bytes.extend_from_slice(&[
                22,
                3,
                3,
                0,
                1,
                1,
                21,
                3,
                3,
                0,
                2,
                level as u8,
                description.get(),
            ])
        });
        let response = b.output.clone();
        let Err(error) = ready(accept(
            b,
            Endpoints::new().server(H2, NamedGroup::X25519),
            Default::default(),
        )) else {
            panic!("peer alert ignored")
        };
        assert!(
            matches!(error.transport(),Some(TlsError::PeerAlert{level:seen,description:code}) if *seen==level && *code==description)
        );
        assert_eq!(response.len(), 0);
    }
}

#[test]
fn client_rejects_second_ccs_and_third_cancellation() {
    for (input, ccs) in [(CCS.repeat(2), true), (CANCELED.repeat(3), false)] {
        let (a, b) = pair(1);
        let sent = a.output.clone();
        let mut client = pin!(connect(a, Endpoints::new().client(), Default::default()));
        cancel(client.as_mut());
        let offset = sent.len();
        b.output.edit(|bytes| bytes.extend(input));
        let Err(error) = ready(client) else {
            panic!("excessive controls accepted")
        };
        assert!(matches!(
            (ccs, error.transport()),
            (
                true,
                Some(TlsError::Record {
                    source: RecordError::RepeatedChangeCipherSpec
                })
            ) | (
                false,
                Some(TlsError::Record {
                    source: RecordError::HandshakeWarningLimit
                })
            )
        ));
        assert_eq!(sent.records(offset), [vec![21, 3, 3, 0, 2, 2, 10]]);
    }
}

#[test]
fn control_records_cannot_interrupt_a_fragmented_hello() {
    for split in [1, 2, 3, 4, 5, 40] {
        for control in [CCS, CANCELED, &[21, 3, 3, 0, 2, 1, 0], &[23, 3, 3, 0, 1, 0]] {
            let (a, _) = pair(1);
            let sent = a.output.clone();
            cancel(connect(a, Endpoints::new().client(), Default::default()));
            let record = &sent.records(0)[0];
            let (first, second) = record[5..].split_at(split);
            let mut input = Vec::new();
            for part in [first, second] {
                if !input.is_empty() {
                    input.extend_from_slice(control);
                }
                input.extend_from_slice(&[22, 3, 3]);
                input.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
                input.extend_from_slice(part);
            }
            assert!(matches!(
                server_rejects(&input, Alert::UNEXPECTED_MESSAGE),
                RecordError::Boundary
            ));
        }
    }
}

#[test]
fn controls_at_the_handshake_limits_are_accepted() {
    let endpoints = Endpoints::new();
    let (a, b) = pair(1);
    let sent = a.output.clone();
    let mut client = pin!(connect(a, endpoints.client(), Default::default()));
    cancel(client.as_mut());
    sent.edit(|records| {
        let hello = std::mem::take(records);
        let body = &hello[5..];
        records.extend_from_slice(&CANCELED.repeat(2));
        for part in body.chunks(3) {
            records.extend_from_slice(&[22, 3, 3, 0, part.len() as u8]);
            records.extend_from_slice(part);
        }
        records.extend_from_slice(CCS);
    });
    let (client, server) = run(
        client,
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            Default::default(),
        ),
    );
    client.unwrap();
    server.unwrap();
}

#[test]
fn key_updates_are_bounded_across_cancelled_reads_and_reset_by_delivery() {
    let Session {
        mut client,
        mut server,
        ..
    } = Endpoints::new().open(1);
    let mut out = Vec::new();
    for round in 0..2 {
        for _ in 0..8 {
            ready(client.key_update(false)).unwrap();
            cancel(Pin::new(&mut server).read(&mut out));
            assert!(out.is_empty());
        }
        if round == 0 {
            send(&mut client, b"progress");
            receive(&mut server, b"progress");
        }
    }
    ready(client.key_update(false)).unwrap();
    assert!(matches!(
        ready(Pin::new(&mut server).read(&mut out)),
        Err(TlsError::Record {
            source: RecordError::KeyUpdateLimit
        })
    ));
    assert!(matches!(
        ready(Pin::new(&mut client).read(&mut out)),
        Err(TlsError::PeerAlert {
            level: AlertLevel::Fatal,
            description: Alert::UNEXPECTED_MESSAGE
        })
    ));
    assert!(out.is_empty());
}

struct Connected {
    client: Stream<TicketReception<AwsLcBackend, ClientTickets, Clock>>,
    peer: Peer,
    sent: super::wire::Trace,
}

impl Connected {
    fn new() -> Self {
        let (a, b) = pair(usize::MAX);
        let sent = a.output.clone();
        let mut config = interop::server(provider(Shape::TypedPayload));
        config.send_tls13_tickets = 0;
        let (client, peer) = run(
            connect(a, Endpoints::new().client(), Default::default()),
            Peer::handshake(b, ServerConnection::new(Arc::new(config)).unwrap()),
        );
        Self {
            client: client.unwrap(),
            peer,
            sent,
        }
    }

    fn reject(&mut self, expected: Alert) -> RecordError {
        let mut out = Vec::new();
        let error = ready(Pin::new(&mut self.client).read(&mut out)).unwrap_err();
        assert!(out.is_empty());
        assert_eq!(error.alert(), Some(expected));
        let TlsError::Record { source } = error else {
            panic!("{error:?}")
        };
        assert_eq!(
            ready(self.peer.receive()).unwrap_err(),
            rustls::Error::AlertReceived(expected.get().into())
        );
        assert!(matches!(
            ready(Pin::new(&mut self.client).read(&mut out)),
            Err(TlsError::Closed)
        ));
        source
    }
}

// Each input starts with the inner type. The ticket has a zero lifetime
// and must count even though the client discards it immediately.
const EMPTY: &[u8] = &[23];
const WARNING: &[u8] = &[21, 1, 90];
const TICKET: &[u8] = &[22, 4, 0, 0, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0];

#[test]
fn empty_data_warnings_and_tickets_share_a_persistent_budget() {
    for pattern in [
        &[EMPTY][..],
        &[WARNING],
        &[TICKET],
        &[EMPTY, WARNING, TICKET],
    ] {
        let mut connection = Connected::new();
        for round in 0..2 {
            for index in 0..32 {
                connection.peer.send(pattern[index % pattern.len()]);
                let mut out = Vec::new();
                cancel(Pin::new(&mut connection.client).read(&mut out));
                assert!(out.is_empty());
            }
            if round == 0 {
                connection.peer.send(&[23, 42]);
                receive(&mut connection.client, &[42]);
            }
        }
        connection.peer.send(pattern[0]);
        assert!(matches!(
            connection.reject(Alert::UNEXPECTED_MESSAGE),
            RecordError::ControlRecordLimit
        ));
    }
}

#[test]
fn each_ticket_fragment_counts_before_reassembly() {
    let mut connection = Connected::new();
    // Each fragment carries one byte of the same unfinished ticket.
    for &byte in [4, 0, 0, 64].iter().chain(&[0; 29]) {
        connection.peer.send(&[22, byte]);
    }
    assert!(matches!(
        connection.reject(Alert::UNEXPECTED_MESSAGE),
        RecordError::ControlRecordLimit
    ));
}

#[test]
fn malformed_encrypted_alerts_are_rejected() {
    for value in [0, 255] {
        let mut connection = Connected::new();
        connection.peer.send(&[21, value, 0]);
        assert!(
            matches!(connection.reject(Alert::ILLEGAL_PARAMETER),RecordError::InvalidAlertLevel{value:seen} if seen==value)
        );
    }
}

#[test]
fn peer_fatal_alerts_never_signal_eof_or_trigger_a_reply() {
    for (level, description) in [
        (AlertLevel::Fatal, Alert::CLOSE_NOTIFY),
        (AlertLevel::Fatal, Alert::USER_CANCELED),
        (AlertLevel::Warning, Alert::DECRYPT_ERROR),
        (AlertLevel::Warning, Alert::new(254)),
    ] {
        for fragmented in [false, true] {
            let Connected {
                mut client,
                mut peer,
                sent,
            } = Connected::new();
            let before = sent.len();
            if fragmented {
                peer.send(&[22, 4, 0]);
            }
            peer.send(&[21, level as u8, description.get()]);
            let error = ready(Pin::new(&mut client).read(&mut Vec::new())).unwrap_err();
            assert!(
                matches!(error,TlsError::PeerAlert{level:l,description:d} if (l,d)==(level,description))
            );
            assert!(matches!(ready(client.shutdown()), Err(TlsError::Closed)));
            assert_eq!(sent.len(), before);
        }
    }
}

#[test]
fn oversized_ticket_header_sends_illegal_parameter_before_body() {
    let mut connection = Connected::new();
    connection.peer.send(&[22, 4, 0, 64, 1]);
    assert!(matches!(
        connection.reject(Alert::ILLEGAL_PARAMETER),
        RecordError::PostHandshake {
            source: kasen_handshake::message::key_update::PostHandshakeError::TicketLimit {
                len: 16385,
                limit: 16384
            }
        }
    ));
}

#[test]
fn retry_does_not_replenish_handshake_budgets() {
    for warning in [false, true] {
        let endpoints = Endpoints::new();
        let (a, b) = pair(1);
        let sent = a.output.clone();
        let reply = b.output.clone();
        let mut client = pin!(connect(a, endpoints.client(), Default::default()));
        cancel(client.as_mut());
        let after_first = sent.len();
        cancel(accept(
            b,
            endpoints.server(H2, NamedGroup::SECP256R1),
            Default::default(),
        ));
        reply.edit(|records| {
            let retry = std::mem::take(records);
            if warning {
                records.extend(CANCELED.repeat(2));
            } else {
                records.extend_from_slice(CCS);
            }
            records.extend(retry);
        });
        cancel(client.as_mut());
        assert_eq!(sent.records(after_first)[0][5], 1);
        let offset = sent.len();
        reply.edit(|records| records.extend_from_slice(if warning { CANCELED } else { CCS }));
        let Err(error) = ready(client) else {
            panic!("retry reset control limit")
        };
        assert!(matches!(
            (warning, error.transport()),
            (
                false,
                Some(TlsError::Record {
                    source: RecordError::RepeatedChangeCipherSpec
                })
            ) | (
                true,
                Some(TlsError::Record {
                    source: RecordError::HandshakeWarningLimit
                })
            )
        ));
        assert_eq!(sent.records(offset), [vec![21, 3, 3, 0, 2, 2, 10]]);
    }
}

#[test]
fn key_updates_contribute_to_the_shared_control_limit() {
    let mut connection = Connected::new();
    for _ in 0..32 {
        connection.peer.send(EMPTY);
    }
    connection.peer.send(&[22, 24, 0, 0, 1, 0]);
    assert!(matches!(
        connection.reject(Alert::UNEXPECTED_MESSAGE),
        RecordError::ControlRecordLimit
    ));
}

#[test]
fn controls_cannot_interrupt_a_ticket() {
    for control in [EMPTY, WARNING, &[21, 1, 0]] {
        let mut connection = Connected::new();
        connection.peer.send(&TICKET[..7]);
        connection.peer.send(control);
        assert!(matches!(
            connection.reject(Alert::UNEXPECTED_MESSAGE),
            RecordError::Boundary
        ));
    }
}

#[test]
fn malformed_and_encrypted_ccs_have_distinct_causes() {
    for len in [0, 2] {
        assert!(matches!(
            server_rejects(&[20,3,3,0,len],Alert::UNEXPECTED_MESSAGE),
            RecordError::ChangeCipherSpecLength{len:seen} if seen==usize::from(len)
        ));
    }
    for value in [0, 2] {
        assert!(matches!(
            server_rejects(&[20,3,3,0,1,value],Alert::UNEXPECTED_MESSAGE),
            RecordError::ChangeCipherSpecValue{value:seen} if seen==value
        ));
    }
    for body in [&[20][..], &[20, 1]] {
        let mut connection = Connected::new();
        connection.peer.send(body);
        assert!(matches!(
            connection.reject(Alert::UNEXPECTED_MESSAGE),
            RecordError::ProtectedChangeCipherSpec
        ));
    }
}

#[test]
fn warnings_and_empty_data_do_not_replenish_the_key_update_budget() {
    let mut connection = Connected::new();
    for _ in 0..8 {
        connection.peer.update();
        connection.peer.send(EMPTY);
        connection.peer.send(WARNING);
        cancel(Pin::new(&mut connection.client).read(&mut Vec::new()));
    }
    connection.peer.update();
    assert!(matches!(
        connection.reject(Alert::UNEXPECTED_MESSAGE),
        RecordError::KeyUpdateLimit
    ));
}

#[test]
fn unsolicited_authentication_and_end_of_early_data_after_finished_are_fatal() {
    use kasen_handshake::message::{HandshakeType, key_update::PostHandshakeError};
    for kind in [
        HandshakeType::CERTIFICATE_REQUEST,
        HandshakeType::END_OF_EARLY_DATA,
    ] {
        let mut connection = Connected::new();
        connection.peer.send(&[22, kind.get(), 0, 0, 0]);
        assert!(matches!(
            connection.reject(Alert::UNEXPECTED_MESSAGE),
            RecordError::PostHandshake { source: PostHandshakeError::Unexpected { kind: received } }
                if received == kind
        ));
    }
}
