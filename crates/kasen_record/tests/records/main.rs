//! TLS over a byte stream, exercised through the public handshake and IO APIs.
#![forbid(unsafe_code)]

mod boundaries;
mod controls;
mod early_data;
mod interop;
mod mtls;
mod openssl;
#[allow(dead_code)]
#[path = "../../../kasen_handshake/tests/common/pki.rs"]
mod pki;
mod test_cipher;
mod wire;

use bytes::Bytes;
use kasen_handshake::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{ClientHandshakeConfiguration, TicketReception},
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::ManualClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    message::{LegacySessionId, new_session_ticket::TicketLifetime},
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::ServerHandshakeConfiguration,
        identity::CertifiedKey,
        layers::PassThroughLayers,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use kasen_record::{
    ClientRecordOptions, ReceiveTicket, ServerRecordOptions, TlsError, TlsStream, accept, connect,
};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_io::prelude::*;
use nitori_sync::MutexSynchronization;
use std::{hash::RandomState, pin::Pin, sync::Arc, time::Duration};
use time::UtcDateTime;
use wire::{cancel, pair, ready, run};

const H2: &[u8] = b"h2";
const H1: &[u8] = b"http/1.1";
const CCS: &[u8] = &[20, 3, 3, 0, 1, 1];
const SESSION: &[u8] = &[0x5a; 32];
const SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
];

type Clock = Arc<ManualClock<MutexSynchronization>>;
type ClientTickets = Arc<TakeOnceTicketMap<Clock, MutexSynchronization, RandomState>>;
type ServerTickets =
    ZeroRttOnceTicketTable<&'static str, AwsLcBackend, Clock, MutexSynchronization, RandomState>;
type ClientConfig = ClientHandshakeConfiguration<
    AwsLcBackend,
    PreferenceOffering<MutexSynchronization, RandomState>,
    ClientTickets,
    pki::Verifier,
    Clock,
    (),
    (),
>;
type ServerConfig = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<Ed25519SigningKey>,
    Clock,
    (),
    (),
    (),
>;

struct Endpoints {
    clock: Clock,
    client_tickets: ClientTickets,
    server_tickets: ServerTickets,
}

struct Session {
    client: Stream<TicketReception<AwsLcBackend, ClientTickets, Clock>>,
    server: Stream<()>,
    sent: wire::Trace,
    received: wire::Trace,
}

fn protocol(name: &'static [u8]) -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(name)).unwrap()
}

impl Endpoints {
    fn new() -> Self {
        Self::with_ticket_policy(false)
    }

    fn with_early_data() -> Self {
        Self::with_ticket_policy(true)
    }

    fn with_ticket_policy(early_data: bool) -> Self {
        let clock = Arc::new(ManualClock::new(
            UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_793_750_400),
        ));
        Self {
            client_tickets: Arc::new(TakeOnceTicketMap::new(
                clock.clone(),
                Duration::from_secs(86400),
                4,
            )),
            server_tickets: ZeroRttOnceTicketTable::new(
                AwsLcBackend,
                clock.clone(),
                2,
                TicketLifetime::new(3600).unwrap(),
                early_data,
                16,
            ),
            clock,
        }
    }

    fn open(&self, chunk: usize) -> Session {
        let (a, b) = pair(chunk);
        let sent = a.output.clone();
        let received = b.output.clone();
        let (client, server) = run(
            connect(a, self.client(), ClientRecordOptions::default()),
            accept(
                b,
                self.server(H2, NamedGroup::X25519),
                ServerRecordOptions::default(),
            ),
        );
        Session {
            client: client.unwrap(),
            server: server.unwrap(),
            sent,
            received,
        }
    }

    fn client(&self) -> ClientConfig {
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            offering: PreferenceOffering::new(
                SUITES.to_vec(),
                vec![NamedGroup::X25519, NamedGroup::SECP256R1],
                vec![NamedGroup::X25519],
            )
            .unwrap(),
            tickets: self.client_tickets.clone(),
            verifier: pki::verifier(&self.clock),
            clock: self.clock.clone(),
            key_log: (),
            protocol_configuration: (),
            target: ServerTarget::from_host_name("example.com").unwrap(),
            application_protocols: Some(
                ProtocolNameList::new(vec![protocol(H2), protocol(H1)]).unwrap(),
            ),
            settings: Default::default(),
        }
    }

    fn server(&self, alpn: &'static [u8], group: NamedGroup) -> ServerConfig {
        let mut targets = SniTargets::new();
        targets.insert("example.com", "web", vec![protocol(alpn)]);
        ServerHandshakeConfiguration {
            backend: AwsLcBackend,
            choice: PreferenceTable::new(SUITES.to_vec(), vec![group], GroupPreference::TableOrder),
            tickets: self.server_tickets.clone(),
            layers: PassThroughLayers,
            targets,
            identity: CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
            clock: self.clock.clone(),
            key_log: (),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: Default::default(),
        }
    }
}

fn compatibility() -> ClientRecordOptions {
    ClientRecordOptions::new()
        .with_session_id(LegacySessionId::new(SESSION).unwrap())
        .with_send_ccs(true)
}

type Stream<T> = TlsStream<wire::Io, AwsLcBackend, T>;

#[track_caller]
fn send(stream: &mut Stream<impl ReceiveTicket>, data: &[u8]) {
    ready(Pin::new(&mut *stream).write_all(data, ())).unwrap();
    ready(Pin::new(stream).flush()).unwrap();
}

#[track_caller]
fn receive(stream: &mut Stream<impl ReceiveTicket>, expected: &[u8]) {
    let mut bytes = Vec::new();
    ready(Pin::new(stream).read_exact(&mut bytes, expected.len())).unwrap();
    assert_eq!(bytes, expected);
}

#[track_caller]
fn expect_eof(stream: &mut Stream<impl ReceiveTicket>) {
    let mut bytes = Vec::new();
    assert!(ready(Pin::new(stream).read(&mut bytes)).unwrap().is_none());
    assert!(bytes.is_empty());
}

#[test]
fn retry_and_middlebox_compatibility_over_single_byte_io() {
    let endpoints = Endpoints::new();
    let (a, b) = pair(1);
    let sent = a.output.clone();
    let received = b.output.clone();
    let (client, server) = run(
        connect(a, endpoints.client(), compatibility()),
        accept(
            b,
            endpoints.server(H1, NamedGroup::SECP256R1),
            ServerRecordOptions::new().with_send_ccs(true),
        ),
    );
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    assert_eq!(client.alpn(), Some(H1));
    assert_eq!(server.alpn(), Some(H1));
    assert_eq!(client.peer_certificates(), &[Bytes::from(pki::leaf())]);
    assert!(server.peer_certificates().is_empty());
    assert!(!client.resumed() && !server.resumed());

    // RFC 8446 Appendix D.4. Both second flights start after the dummy CCS.
    for (trace, hello_type) in [(&sent, 1), (&received, 2)] {
        let records = trace.records(0);
        assert_eq!(records[1], CCS);
        assert_eq!(records.iter().filter(|r| r[0] == 20).count(), 1);
        for record in [&records[0], &records[2]] {
            assert_eq!(record[0], 22);
            assert_eq!(record[5], hello_type);
            // Record header, handshake header, legacy_version and random.
            let session = &record[5 + 4 + 2 + 32..];
            assert_eq!(usize::from(session[0]), SESSION.len());
            assert_eq!(&session[1..=SESSION.len()], SESSION);
        }
        assert_eq!(&records[2][1..3], &[3, 3]);
    }

    // A read also consumes the post-handshake tickets, one byte at a time.
    send(&mut server, b"ok");
    receive(&mut client, b"ok");
    for trace in [&sent, &received] {
        assert_eq!(trace.reads(), trace.len());
    }
}

#[test]
fn resumption_fragmentation_crossed_updates_and_half_close() {
    let endpoints = Endpoints::new();
    let data: Vec<u8> = (0..=65536).map(|i| (i % 251) as u8).collect();
    for resumed in [false, true] {
        let Session {
            mut client,
            mut server,
            sent,
            received,
        } = endpoints.open(usize::MAX);
        assert_eq!(client.alpn(), Some(H2));
        assert_eq!(server.alpn(), Some(H2));
        assert_eq!(client.cipher_suite(), server.cipher_suite());
        assert_eq!(client.resumed(), resumed);
        assert_eq!(client.peer_certificates().is_empty(), resumed);
        assert_eq!(server.resumed(), resumed);

        // RFC 8446 §4.6.3. The requests cross. Each peer must then answer
        // before its next application data record, advancing twice in all.
        let c = sent.len();
        let s = received.len();
        ready(client.key_update(true)).unwrap();
        ready(server.key_update(true)).unwrap();
        send(&mut client, b"a");
        send(&mut server, b"b");
        receive(&mut server, b"a");
        receive(&mut client, b"b");
        send(&mut client, data.as_slice());
        let records = sent.records(c);
        assert_eq!(records.len(), 3 + data.len().div_ceil(16384));
        assert!(
            records
                .iter()
                .all(|r| r[0] == 23 && r.len() <= 5 + 16384 + 256)
        );
        ready(client.shutdown()).unwrap();
        assert!(matches!(
            ready(Pin::new(&mut client).write(&mut &b"x"[..], &())),
            Err(TlsError::WriteClosed)
        ));
        // Any further input after close_notify is ignored, even an
        // otherwise fatal CCS. EOF persists across application reads.
        sent.edit(|bytes| bytes.extend_from_slice(CCS));
        receive(&mut server, &data);
        expect_eof(&mut server);
        expect_eof(&mut server);

        // The server can still write, including the reply to the KeyUpdate.
        send(&mut server, b"reply");
        assert_eq!(received.records(s).len(), 4);
        ready(server.shutdown()).unwrap();
        receive(&mut client, b"reply");
        expect_eof(&mut client);
    }
}

#[test]
fn rejected_records_are_fatal_and_reported_to_the_peer() {
    use kasen_record::RecordError;

    #[derive(Debug, Clone, Copy)]
    enum Fault {
        Tag,
        OutOfOrder,
        Short,
        Overflow,
        LateCcs,
    }

    for (fault, alert) in [
        (Fault::Tag, AlertDescription::BAD_RECORD_MAC),
        (Fault::OutOfOrder, AlertDescription::BAD_RECORD_MAC),
        (Fault::Short, AlertDescription::BAD_RECORD_MAC),
        (Fault::Overflow, AlertDescription::RECORD_OVERFLOW),
        (Fault::LateCcs, AlertDescription::UNEXPECTED_MESSAGE),
    ] {
        let Session {
            mut client,
            mut server,
            sent: trace,
            ..
        } = Endpoints::new().open(usize::MAX);
        send(&mut client, b"first");
        let offset = trace.len();
        send(&mut client, b"second");
        let second = trace.len() - offset;
        trace.edit(|bytes| match fault {
            Fault::Tag => {
                let first_end = bytes.len() - second;
                bytes[first_end - 1] ^= 1;
            }
            Fault::OutOfOrder => bytes.rotate_right(second),
            Fault::Short => *bytes = vec![23, 3, 3, 0, 1, 0],
            // The header alone must suffice to reject this record.
            Fault::Overflow => *bytes = vec![23, 3, 3, 0x41, 1],
            Fault::LateCcs => *bytes = CCS.to_vec(),
        });

        let mut out = Vec::new();
        let error = ready(Pin::new(&mut server).read(&mut out)).unwrap_err();
        assert_eq!(error.alert(), Some(alert), "{fault:?}: {error:?}");
        let TlsError::Record { source } = error else {
            panic!("{error:?}")
        };
        match fault {
            Fault::Tag | Fault::OutOfOrder => assert!(matches!(source, RecordError::Open { .. })),
            Fault::Short => assert!(matches!(source, RecordError::MissingTag)),
            Fault::Overflow => assert!(matches!(
                source,
                RecordError::Overflow {
                    len: 16641,
                    limit: 16640
                }
            )),
            Fault::LateCcs => assert!(matches!(source, RecordError::ChangeCipherSpec)),
        }
        assert!(matches!(
            ready(Pin::new(&mut server).read(&mut out)),
            Err(TlsError::Closed)
        ));
        assert!(matches!(
            ready(Pin::new(&mut server).write(&mut &b"x"[..], &())),
            Err(TlsError::Closed)
        ));
        let before = trace.len();
        let received = ready(Pin::new(&mut client).read(&mut out)).unwrap_err();
        assert!(
            matches!(received, TlsError::PeerAlert { description, level: kasen_record::AlertLevel::Fatal } if description == alert),
            "{fault:?}: {received:?}"
        );
        assert_eq!(received.alert(), None);
        assert!(matches!(
            ready(Pin::new(&mut client).write(&mut &b"x"[..], &())),
            Err(TlsError::Closed)
        ));
        assert!(out.is_empty());
        assert_eq!(trace.len(), before, "a peer alert must not be echoed");
    }
}

#[test]
fn transport_eof_inside_a_record_is_not_close_notify() {
    let Session {
        mut client,
        mut server,
        sent: trace,
        ..
    } = Endpoints::new().open(usize::MAX);
    send(&mut client, b"incomplete");
    trace.edit(|bytes| {
        bytes.pop().unwrap();
    });
    trace.end();
    let mut out = Vec::new();
    assert!(matches!(
        ready(Pin::new(&mut server).read(&mut out)),
        Err(TlsError::Truncated)
    ));
    assert!(out.is_empty());
}

#[test]
fn initial_record_errors_use_plaintext_fatal_alerts() {
    for (record, alert) in [
        // No ClientHello yet, so the compatibility window is closed.
        (CCS, AlertDescription::UNEXPECTED_MESSAGE),
        (&[22, 3, 3, 0x40, 1][..], AlertDescription::RECORD_OVERFLOW),
        // RFC 8446 §5.1 forbids coalescing two alerts in one record.
        (
            &[21, 3, 3, 0, 4, 2, 40, 2, 80][..],
            AlertDescription::DECODE_ERROR,
        ),
    ] {
        let (mut a, b) = pair(1);
        let response = b.output.clone();
        ready(Pin::new(&mut a).write_all(record, ())).unwrap();
        let result = ready(accept(
            b,
            Endpoints::new().server(H2, NamedGroup::X25519),
            ServerRecordOptions::default(),
        ));
        let Err(error) = result else {
            panic!("accepted invalid initial record")
        };
        let Some(TlsError::Record { source }) = error.transport() else {
            panic!("{error:?}")
        };
        assert_eq!(source.alert(), alert);
        match record[0] {
            20 => assert!(matches!(
                source,
                kasen_record::RecordError::ChangeCipherSpec
            )),
            21 => assert!(matches!(
                source,
                kasen_record::RecordError::AlertLength { len: 4 }
            )),
            22 => assert!(matches!(
                source,
                kasen_record::RecordError::Overflow {
                    len: 16385,
                    limit: 16384
                }
            )),
            _ => unreachable!(),
        }
        assert_eq!(response.records(0), [vec![21, 3, 3, 0, 2, 2, alert.get()]]);
    }
}

#[test]
fn cancelled_reads_keep_the_consumed_prefix_without_releasing_plaintext() {
    let Session {
        mut client,
        mut server,
        sent: trace,
        ..
    } = Endpoints::new().open(1);
    let offset = trace.len();
    ready(client.key_update(false)).unwrap();
    send(&mut client, b"complete");
    let mut pending = Vec::new();
    trace.edit(|bytes| pending = std::mem::take(bytes));
    let (&last, prefix) = pending.split_last().unwrap();
    let mut out = Vec::new();
    for &byte in prefix {
        trace.edit(|bytes| bytes.push(byte));
        cancel(Pin::new(&mut server).read(&mut out));
    }
    assert_eq!(trace.reads(), offset + prefix.len());
    assert!(out.is_empty());
    trace.edit(|bytes| bytes.push(last));
    receive(&mut server, b"complete");
    assert_eq!(trace.reads(), trace.len());
}

#[test]
fn cancelled_control_writes_resume_once_with_the_right_keys() {
    let Session {
        mut client,
        mut server,
        sent,
        ..
    } = Endpoints::new().open(usize::MAX);
    let start = sent.len();
    sent.pause_after(1);
    cancel(client.key_update(false));
    assert_eq!(sent.len(), start + 1);
    send(&mut client, b"after update");
    receive(&mut server, b"after update");

    let after_data = sent.len();
    sent.pause_after(6);
    cancel(client.shutdown());
    assert_eq!(sent.len(), after_data + 6);
    ready(client.shutdown()).unwrap();
    expect_eof(&mut server);
    assert_eq!(sent.records(start).len(), 3);
}

#[test]
fn fatal_error_does_not_release_buffered_application_data() {
    for delivered in [0, 1] {
        let Session {
            mut server,
            sent,
            received,
            ..
        } = Endpoints::new().open(usize::MAX);
        let offset = received.len();
        ready(Pin::new(&mut server).write_all(&b"buffered"[..], ())).unwrap();
        if delivered > 0 {
            received.pause_after(delivered);
            cancel(Pin::new(&mut server).flush());
        }
        sent.edit(|bytes| bytes.extend_from_slice(CCS));
        let error = ready(Pin::new(&mut server).read(&mut Vec::new())).unwrap_err();
        assert_eq!(error.alert(), Some(AlertDescription::UNEXPECTED_MESSAGE));
        assert!(matches!(
            ready(Pin::new(&mut server).flush()),
            Err(TlsError::Closed)
        ));
        assert_eq!(received.len(), offset + delivered);
    }
}

#[test]
fn cancelled_fatal_alert_is_flushed_only_once() {
    let Session {
        mut server,
        mut client,
        sent,
        received,
    } = Endpoints::new().open(usize::MAX);
    let offset = received.len();
    sent.edit(|bytes| bytes.extend_from_slice(CCS));
    received.pause_after(1);
    cancel(Pin::new(&mut server).read(&mut Vec::new()));
    let error = ready(Pin::new(&mut server).flush()).unwrap_err();
    assert_eq!(error.alert(), Some(AlertDescription::UNEXPECTED_MESSAGE));
    assert!(matches!(
        ready(Pin::new(&mut server).flush()),
        Err(TlsError::Closed)
    ));
    assert_eq!(received.records(offset).len(), 1);
    assert!(matches!(
        ready(Pin::new(&mut client).read(&mut Vec::new())),
        Err(TlsError::PeerAlert {
            description: AlertDescription::UNEXPECTED_MESSAGE,
            level: kasen_record::AlertLevel::Fatal
        })
    ));
}

#[test]
fn session_partition_prevents_cross_policy_resumption() {
    let endpoints = Endpoints::new();
    let Session {
        mut client,
        mut server,
        ..
    } = endpoints.open(4096);
    send(&mut server, b"tickets");
    receive(&mut client, b"tickets");
    let (a, b) = pair(4096);
    let options = ClientRecordOptions::new().with_scope(
        kasen_handshake::resumption::ResumptionScope::from_static(b"other trust policy"),
    );
    let (client, server) = run(
        connect(a, endpoints.client(), options),
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            ServerRecordOptions::default(),
        ),
    );
    assert!(!client.unwrap().resumed());
    assert!(!server.unwrap().resumed());
}

#[test]
fn hello_must_end_at_a_record_boundary() {
    let endpoints = Endpoints::new();
    let (a, b) = pair(4096);
    let sent = a.output.clone();
    let response = b.output.clone();
    cancel(connect(
        a,
        endpoints.client(),
        ClientRecordOptions::default(),
    ));
    sent.edit(|bytes| {
        let len = u16::from_be_bytes([bytes[3], bytes[4]]);
        bytes[3..5].copy_from_slice(&(len + 1).to_be_bytes());
        bytes.push(1);
    });
    let Err(error) = ready(accept(
        b,
        endpoints.server(H2, NamedGroup::X25519),
        ServerRecordOptions::default(),
    )) else {
        panic!("extra handshake byte accepted")
    };
    assert!(matches!(
        error.transport(),
        Some(TlsError::Record {
            source: kasen_record::RecordError::Boundary
        })
    ));
    assert_eq!(response.records(0), [vec![21, 3, 3, 0, 2, 2, 10]]);
}

#[test]
fn nonempty_id_requires_server_ccs_and_client_can_omit_it() {
    let endpoints = Endpoints::new();
    let (a, b) = pair(4096);
    let sent = a.output.clone();
    let received = b.output.clone();
    let options = ClientRecordOptions::new().with_session_id(LegacySessionId::new(&[7]).unwrap());
    let (client, server) = run(
        connect(a, endpoints.client(), options),
        accept(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            ServerRecordOptions::default(),
        ),
    );
    assert!(client.is_ok() && server.is_ok());
    assert!(sent.records(0).iter().all(|r| r[0] != 20));
    assert_eq!(received.records(0)[1], CCS);
}
