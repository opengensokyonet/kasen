//! Ticket issuance, replay admission and the transition from early to
//! handshake keys, including both forms of rejection in RFC 8446 §4.2.10.
use super::{
    CCS, Endpoints, H1, H2, SESSION,
    boundaries::expect_alert,
    compatibility,
    interop::{self, Peer, exchange},
    receive, send,
    test_cipher::{self, Shape},
    wire::{cancel, pair, ready, run},
};
use bytes::Bytes;
use kasen_handshake::{alert::AlertDescription as Alert, extension::early_data::MaxEarlyDataSize};
use kasen_record::{
    AlertLevel, HandshakeIoError, RecordError, ServerRecordOptions, TlsError, accept, connect,
    connect_with_early_data,
};
use nitori_crypto::NamedGroup;
use rustls::{
    ClientConnection, Connection, HandshakeKind, ServerConnection, crypto::CryptoProvider,
    pki_types::ServerName,
};
use std::{
    io::{Read as _, Write as _},
    sync::Arc,
};

fn server_options(limit: u32) -> ServerRecordOptions {
    ServerRecordOptions::new().with_max_early_data_size(MaxEarlyDataSize::new(limit))
}

fn with_ticket(limit: u32) -> Endpoints {
    let endpoints = Endpoints::with_early_data();
    let (a, b) = pair(usize::MAX);
    let (client, server) = run(
        connect(a, endpoints.client(), compatibility()),
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            server_options(limit),
        ),
    );
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    assert!(!client.early_data_accepted() && !server.early_data_accepted());
    send(&mut server, b"tickets");
    receive(&mut client, b"tickets");
    endpoints
}

#[test]
fn removing_the_root_withholds_both_the_psk_and_the_early_request() {
    use kasen_handshake::message::client_hello::{ClientHelloExtension, codec::read_client_hello};
    let endpoints = with_ticket(5);
    let config = endpoints.client_with_early_data();
    config.verifier.anchors().replace([]).unwrap();
    let (a, b) = pair(1);
    let sent = a.output.clone();
    let mut client = std::pin::pin!(connect_with_early_data(
        a,
        config,
        compatibility().with_early_data(true),
        Bytes::from_static(b"early"),
    ));
    cancel(client.as_mut());
    let records = sent.records(0);
    assert_eq!(records.len(), 1);
    let hello = read_client_hello(&mut &records[0][5..]).unwrap();
    assert!(hello.pre_shared_key().is_none());
    assert!(
        !hello
            .extensions()
            .contains(&ClientHelloExtension::EarlyData)
    );
    let (result, server) = run(
        client,
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            server_options(5),
        ),
    );
    let Err(error) = result else {
        panic!("accepted the removed root")
    };
    assert_eq!(error.alert(), Some(Alert::UNKNOWN_CA));
    assert!(server.is_err());
}

#[test]
fn exact_limit_across_records_can_be_accepted_declined_or_retried() {
    let limit = 16385;
    let data = Bytes::from(vec![42; limit as usize]);
    for (enabled, group, alpn, accepted) in [
        (true, NamedGroup::X25519, H2, true),
        (false, NamedGroup::X25519, H2, false),
        (true, NamedGroup::SECP256R1, H2, false),
        (true, NamedGroup::X25519, H1, false),
    ] {
        let endpoints = with_ticket(limit);
        let (a, b) = pair(1);
        let sent = a.output.clone();
        let (client, server) = run(
            connect_with_early_data(
                a,
                endpoints.client_with_early_data(),
                compatibility().with_early_data(true),
                data.clone(),
            ),
            accept(
                b,
                endpoints.server(alpn, group),
                server_options(limit).with_early_data(enabled),
            ),
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        assert_eq!(client.alpn(), Some(alpn));
        assert!(client.resumed() && server.resumed());
        assert_eq!(client.early_data_accepted(), accepted);
        assert_eq!(server.early_data_accepted(), accepted);
        assert_eq!(
            server.early_data(),
            if accepted { data.as_ref() } else { &[] }
        );
        let records = sent.records(0);
        assert_eq!(records[1], CCS);
        assert_eq!(records[2].len(), 5 + 16384 + 1 + 16);
        assert_eq!(records[3].len(), 5 + 1 + 1 + 16);
        if accepted {
            // A separate, protected EndOfEarlyData with no payload.
            assert_eq!(records[4].len(), 5 + 4 + 1 + 16);
        } else if group == NamedGroup::SECP256R1 {
            assert_eq!(&records[4][..1], &[22]);
        }
        // A rejected request is never silently replayed on the stream.
        send(&mut client, b"first 1-RTT");
        receive(&mut server, b"first 1-RTT");
        send(&mut server, b"response");
        receive(&mut client, b"response");
    }
}

#[test]
fn ordinary_connect_never_sends_early_data() {
    let endpoints = with_ticket(7);
    let (a, b) = pair(usize::MAX);
    let (client, server) = run(
        connect(
            a,
            endpoints.client_with_early_data(),
            compatibility().with_early_data(true),
        ),
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            server_options(7),
        ),
    );
    let client = client.unwrap();
    assert!(client.resumed());
    assert!(!client.early_data_accepted());
    assert!(!server.unwrap().early_data_accepted());
}

#[test]
fn invalid_server_hello_during_early_output_gets_a_plaintext_fatal_alert() {
    use kasen_handshake::client::{
        checks::server_hello::{CheckReplyError, HelloFieldError, ServerHelloError},
        handshake::ClientAlertError,
    };
    let endpoints = with_ticket(5);
    let (a, b) = pair(1);
    let sent = a.output.clone();
    let reply = b.output.clone();
    let mut client = std::pin::pin!(connect_with_early_data(
        a,
        endpoints.client_with_early_data(),
        compatibility().with_early_data(true),
        Bytes::from_static(b"early"),
    ));
    cancel(client.as_mut());
    assert_eq!(sent.records(0)[2][0], 23);
    let before = sent.len();
    cancel(accept(
        b,
        endpoints.server(H2, NamedGroup::X25519),
        server_options(5),
    ));
    reply.edit(|bytes| {
        // Skip the record and handshake headers, legacy_version and random.
        let echo = &mut bytes[5 + 4 + 2 + 32..];
        assert_eq!(&echo[1..=SESSION.len()], SESSION);
        echo[1] ^= 1;
    });
    let Err(error) = ready(client) else {
        panic!("accepted the wrong session ID")
    };
    assert!(matches!(
        error.failure(),
        Some(ClientAlertError::Reply {
            source: CheckReplyError::ServerHello {
                source: ServerHelloError::Field {
                    source: HelloFieldError::SessionIdEcho
                }
            }
        })
    ));
    assert_eq!(
        sent.records(before),
        [vec![
            21,
            3,
            3,
            0,
            2,
            AlertLevel::Fatal as u8,
            Alert::ILLEGAL_PARAMETER.get()
        ]]
    );
}

#[test]
fn zero_limit_skips_early_data_from_an_old_ticket_and_resumes() {
    let endpoints = with_ticket(5);
    let (a, b) = pair(1);
    let sent = a.output.clone();
    let (client, server) = run(
        connect_with_early_data(
            a,
            endpoints.client_with_early_data(),
            compatibility().with_early_data(true),
            Bytes::from_static(b"early"),
        ),
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            server_options(0),
        ),
    );
    let records = sent.records(0);
    assert_eq!(records[2][0], 23);
    assert_eq!(records[2].len(), 5 + 5 + 1 + 16);
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    assert!(client.resumed() && server.resumed());
    assert!(!client.early_data_accepted() && !server.early_data_accepted());
    assert!(server.early_data().is_empty());
    send(&mut client, b"later");
    receive(&mut server, b"later");
}

#[test]
fn oversized_early_request_fails_locally_without_writing() {
    let endpoints = with_ticket(4);
    let (a, _) = pair(1);
    let sent = a.output.clone();
    let Err(error) = ready(connect_with_early_data(
        a,
        endpoints.client_with_early_data(),
        compatibility().with_early_data(true),
        Bytes::from_static(b"12345"),
    )) else {
        panic!("sent an oversized request")
    };
    let source = error.transport().unwrap();
    assert!(
        matches!(source, HandshakeIoError::EarlyDataLimit { len: 5, limit } if limit.get() == 4),
        "{source:?}"
    );
    assert_eq!(source.alert(), None);
    assert_eq!(sent.len(), 0);
}

#[test]
fn rustls_server_accepts_or_rejects_a_kasen_request() {
    for accepted in [true, false] {
        let endpoints = Endpoints::new();
        let mut config = interop::server(interop::provider());
        config.max_early_data_size = 1024;
        let config = Arc::new(config);
        let (a, b) = pair(usize::MAX);
        let (client, mut peer) = run(
            connect(a, endpoints.client(), compatibility()),
            Peer::handshake(b, ServerConnection::new(config.clone()).unwrap()),
        );
        peer.send(b"tickets");
        receive(&mut client.unwrap(), b"tickets");

        let mut tls = ServerConnection::new(config).unwrap();
        if !accepted {
            tls.reject_early_data();
        }
        let (a, b) = pair(usize::MAX);
        let sent = a.output.clone();
        let (client, mut peer) = run(
            connect_with_early_data(
                a,
                endpoints.client_with_early_data(),
                compatibility().with_early_data(true),
                Bytes::from_static(b"hello"),
            ),
            Peer::handshake(b, tls),
        );
        let client = client.unwrap();
        assert_eq!(client.early_data_accepted(), accepted);
        let Connection::Server(tls) = &mut peer.tls else {
            unreachable!()
        };
        assert_eq!(tls.early_data().is_some(), accepted);
        if accepted {
            let mut data = Vec::new();
            tls.early_data().unwrap().read_to_end(&mut data).unwrap();
            assert_eq!(data, b"hello");
        }
        assert_eq!(sent.records(0)[2].len(), 5 + 5 + 1 + 16);
        exchange(client, peer, &sent, H2, HandshakeKind::Resumed);
    }
}

fn resuming_client(
    endpoints: &Endpoints,
    provider: Arc<CryptoProvider>,
    limit: u32,
) -> ClientConnection {
    let mut config = interop::client_config(provider);
    config.enable_early_data = true;
    let config = Arc::new(config);
    let name = ServerName::try_from("example.com").unwrap();
    let (a, b) = pair(usize::MAX);
    let (server, mut peer) = run(
        accept(
            a,
            endpoints.server(H2, NamedGroup::X25519),
            server_options(limit),
        ),
        Peer::handshake(
            b,
            ClientConnection::new(config.clone(), name.clone()).unwrap(),
        ),
    );
    send(&mut server.unwrap(), b"tickets");
    ready(peer.receive()).unwrap();
    let mut client = ClientConnection::new(config, name).unwrap();
    assert_eq!(client.early_data().unwrap().bytes_left(), limit as usize);
    client
}

#[test]
fn kasen_server_accepts_or_rejects_multiple_rustls_records() {
    for accepted in [true, false] {
        let endpoints = Endpoints::with_early_data();
        let mut client = resuming_client(&endpoints, interop::provider(), 5);
        client.early_data().unwrap().write_all(b"12").unwrap();
        client.early_data().unwrap().write_all(b"345").unwrap();
        let (a, b) = pair(usize::MAX);
        let sent = a.output.clone();
        let (server, peer) = run(
            accept(
                a,
                endpoints.server(H2, NamedGroup::X25519),
                server_options(5).with_early_data(accepted),
            ),
            Peer::handshake(b, client),
        );
        let server = server.unwrap();
        assert_eq!(server.early_data_accepted(), accepted);
        assert_eq!(
            server.early_data(),
            if accepted { b"12345".as_slice() } else { &[] }
        );
        let Connection::Client(tls) = &peer.tls else {
            unreachable!()
        };
        assert_eq!(tls.is_early_data_accepted(), accepted);
        exchange(server, peer, &sent, H2, HandshakeKind::Resumed);
    }
}

#[test]
fn authenticated_invalid_end_of_early_data_is_fatal() {
    // Each entry starts with the desired inner content type. rustls seals
    // these records with the early traffic key before the server flight.
    for (records, expected) in [
        // Nonempty EndOfEarlyData, contiguous or split across records.
        (vec![vec![22, 5, 0, 0, 1, 42]], Alert::DECODE_ERROR),
        (
            vec![vec![22, 5, 0], vec![22, 0, 2, 42, 43]],
            Alert::DECODE_ERROR,
        ),
        // Finished under the wrong key, a trailing message, or interleaved data.
        (vec![vec![22, 20, 0, 0, 0]], Alert::UNEXPECTED_MESSAGE),
        (vec![vec![22, 5, 0, 0, 0, 20]], Alert::UNEXPECTED_MESSAGE),
        (
            vec![vec![22, 5, 0], vec![23, 42], vec![22, 0, 0]],
            Alert::UNEXPECTED_MESSAGE,
        ),
    ] {
        let endpoints = Endpoints::with_early_data();
        let mut client =
            resuming_client(&endpoints, test_cipher::provider(Shape::TypedPayload), 128);
        for record in records {
            client.early_data().unwrap().write_all(&record).unwrap();
        }
        let (a, b) = pair(usize::MAX);
        let (server, ()) = run(
            accept(
                a,
                endpoints.server(H2, NamedGroup::X25519),
                server_options(128),
            ),
            expect_alert(b, client, expected),
        );
        let Err(error) = server else {
            panic!("invalid early handshake accepted")
        };
        assert_eq!(
            error.alert().or_else(|| error.transport()?.alert()),
            Some(expected),
            "{error:?}"
        );
    }
}

#[test]
fn over_limit_payload_is_fatal_even_if_ticket_limit_has_since_increased() {
    for enabled in [true, false] {
        let endpoints = Endpoints::with_early_data();
        let mut client = resuming_client(&endpoints, test_cipher::provider(Shape::ExtraByte), 4);
        client.early_data().unwrap().write_all(b"1234").unwrap();
        let (a, b) = pair(usize::MAX);
        let (server, ()) = run(
            accept(
                a,
                endpoints.server(H2, NamedGroup::X25519),
                server_options(8).with_early_data(enabled),
            ),
            expect_alert(b, client, Alert::UNEXPECTED_MESSAGE),
        );
        let Err(error) = server else {
            panic!("exceeded the original ticket limit")
        };
        assert!(matches!(
            error.transport(),
            Some(TlsError::Record {
                source: RecordError::ContentType { kind: 23 }
            })
        ));
        assert_eq!(
            error.transport().unwrap().alert(),
            Some(Alert::UNEXPECTED_MESSAGE)
        );
    }
}

#[test]
fn rejected_record_count_is_bounded_even_before_the_second_hello() {
    for group in [NamedGroup::X25519, NamedGroup::SECP256R1] {
        let endpoints = with_ticket(1024);
        let (a, b) = pair(1);
        let sent = a.output.clone();
        let reply = b.output.clone();
        cancel(connect_with_early_data(
            a,
            endpoints.client_with_early_data(),
            compatibility().with_early_data(true),
            Bytes::from_static(b"x"),
        ));
        let first = sent.records(0);
        assert_eq!(first[2][0], 23);
        sent.edit(|wire| {
            for _ in 0..256 {
                wire.extend_from_slice(&first[2]);
            }
        });
        let Err(error) = ready(accept(
            b,
            endpoints.server(H2, group),
            server_options(1024).with_early_data(false),
        )) else {
            panic!("rejection window remained open")
        };
        assert!(matches!(
            error.transport(),
            Some(TlsError::Record {
                source: RecordError::ControlRecordLimit
            })
        ));
        assert_eq!(
            error.transport().unwrap().alert(),
            Some(Alert::UNEXPECTED_MESSAGE)
        );
        let records = reply.records(0);
        let alert = records.last().unwrap();
        if group == NamedGroup::SECP256R1 {
            assert_eq!(alert, &[21, 3, 3, 0, 2, 2, 10]);
        } else {
            assert_eq!(&alert[..5], &[23, 3, 3, 0, 19]);
        }
    }
}

#[test]
fn no_ticket_or_disabled_client_never_replays_the_request() {
    for (endpoints, handshake_enabled, record_enabled) in [
        (Endpoints::new(), true, true),
        (with_ticket(5), false, true),
        (with_ticket(5), true, false),
        (with_ticket(0), true, true),
    ] {
        let (a, b) = pair(1);
        let mut config = endpoints.client();
        config.settings.early_data = handshake_enabled;
        let (client, server) = run(
            connect_with_early_data(
                a,
                config,
                compatibility().with_early_data(record_enabled),
                Bytes::from_static(b"early"),
            ),
            accept(
                b,
                endpoints.server(H2, NamedGroup::X25519),
                server_options(5),
            ),
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        assert!(!client.early_data_accepted() && !server.early_data_accepted());
        assert!(server.early_data().is_empty());
        send(&mut client, b"later");
        receive(&mut server, b"later");
    }
}

#[test]
fn both_flights_can_progress_through_bounded_pipes() {
    for (accepted, group) in [
        (true, NamedGroup::X25519),
        (false, NamedGroup::X25519),
        (false, NamedGroup::SECP256R1),
    ] {
        let endpoints = with_ticket(33000);
        let (a, b) = pair(usize::MAX);
        a.output.set_capacity(113);
        // Smaller than the handshake flight, large enough for post-handshake tickets.
        b.output.set_capacity(192);
        let data = Bytes::from(vec![9; 33000]);
        let (client, server) = run(
            connect_with_early_data(
                a,
                endpoints.client_with_early_data(),
                compatibility().with_early_data(true),
                data.clone(),
            ),
            accept(
                b,
                endpoints.server(H2, group),
                server_options(33000).with_early_data(accepted),
            ),
        );
        let client = client.unwrap();
        let mut server = server.unwrap();
        assert_eq!(client.early_data_accepted(), accepted);
        assert_eq!(server.early_data_accepted(), accepted);
        assert_eq!(
            server.take_early_data(),
            if accepted { data } else { Bytes::new() }
        );
        assert!(server.early_data().is_empty());
        assert_eq!(server.early_data_accepted(), accepted);
    }
}

#[test]
fn admission_spends_the_ticket_before_reading_early_ciphertext() {
    let endpoints = with_ticket(12);
    let before = endpoints.server_tickets.len();
    let (a, b) = pair(usize::MAX);
    let sent = a.output.clone();
    cancel(connect_with_early_data(
        a,
        endpoints.client_with_early_data(),
        compatibility().with_early_data(true),
        Bytes::from_static(b"request"),
    ));
    let records = sent.records(0);
    assert_eq!(records[2][0], 23);
    sent.edit(|wire| *wire.last_mut().unwrap() ^= 1);
    let Err(error) = ready(accept(
        b,
        endpoints.server(H2, NamedGroup::X25519),
        server_options(12),
    )) else {
        panic!("accepted unauthenticated data")
    };
    assert!(matches!(
        error.transport(),
        Some(TlsError::Record {
            source: RecordError::Open { .. }
        })
    ));
    assert_eq!(
        error.transport().unwrap().alert(),
        Some(Alert::BAD_RECORD_MAC)
    );
    assert_eq!(endpoints.server_tickets.len(), before - 1);
}

#[test]
fn stale_age_declines_early_data_but_can_still_resume() {
    use kasen_handshake::clock::{Clock as _, ManualClock};
    use std::time::Duration;
    let endpoints = with_ticket(5);
    let mut config = endpoints.server(H2, NamedGroup::X25519);
    config.clock = Arc::new(ManualClock::new(
        endpoints.clock.now() + Duration::from_secs(30),
    ));
    let (a, b) = pair(1);
    let (client, server) = run(
        connect_with_early_data(
            a,
            endpoints.client_with_early_data(),
            compatibility().with_early_data(true),
            Bytes::from_static(b"hello"),
        ),
        accept(b, config, server_options(5)),
    );
    let client = client.unwrap();
    let server = server.unwrap();
    assert!(client.resumed() && server.resumed());
    assert!(!client.early_data_accepted() && !server.early_data_accepted());
    assert!(server.early_data().is_empty());
}

#[test]
fn a_prior_ticket_cannot_replace_required_client_authentication() {
    use kasen_record::accept_with_client_auth;
    use nitori_io::prelude::*;
    use std::pin::Pin;
    let endpoints = with_ticket(5);
    let (a, b) = pair(1);
    let (client, server) = run(
        connect_with_early_data(
            a,
            endpoints.client_with_early_data(),
            compatibility().with_early_data(true),
            Bytes::from_static(b"hello"),
        ),
        accept_with_client_auth(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            server_options(5).with_client_auth(super::mtls::required()),
        ),
    );
    let mut client = client.unwrap();
    assert!(!client.resumed() && !client.early_data_accepted());
    let Err(error) = server else {
        panic!("resumed an unauthenticated session")
    };
    assert_eq!(
        error.transport().unwrap().alert(),
        Some(Alert::CERTIFICATE_REQUIRED)
    );
    let error = ready(Pin::new(&mut client).read(&mut Vec::new())).unwrap_err();
    assert!(matches!(
        error,
        TlsError::PeerAlert {
            level: AlertLevel::Fatal,
            description: Alert::CERTIFICATE_REQUIRED
        }
    ));
}
