//! Shared TLS endpoints for record and stream tests.
use super::{
    pki,
    wire::{self, pair, ready, run},
};
use bytes::Bytes;
use kasen_handshake::{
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
    ClientRecordOptions, ReceiveTicket, ServerRecordOptions, TlsStream, accept, connect,
};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_io::prelude::*;
use nitori_sync::MutexSynchronization;
use std::{hash::RandomState, pin::Pin, sync::Arc, time::Duration, vec, vec::Vec};
use time::UtcDateTime;

pub(super) const H2: &[u8] = b"h2";
pub(super) const H1: &[u8] = b"http/1.1";
pub(super) const CCS: &[u8] = &[20, 3, 3, 0, 1, 1];
pub(super) const SESSION: &[u8] = &[0x5a; 32];
const SUITES: [CipherSuite; 2] = [
    CipherSuite::TLS_AES_128_GCM_SHA256,
    CipherSuite::TLS_AES_256_GCM_SHA384,
];

pub(super) type Clock = Arc<ManualClock<MutexSynchronization>>;
pub(super) type ClientTickets = Arc<TakeOnceTicketMap<Clock, MutexSynchronization, RandomState>>;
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

pub(super) struct Endpoints {
    pub(super) clock: Clock,
    client_tickets: ClientTickets,
    pub(super) server_tickets: ServerTickets,
}

pub(super) struct Session {
    pub(super) client: Stream<TicketReception<AwsLcBackend, ClientTickets, Clock>>,
    pub(super) server: Stream<()>,
    pub(super) sent: wire::Trace,
    pub(super) received: wire::Trace,
}

fn protocol(name: &'static [u8]) -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(name)).unwrap()
}

impl Endpoints {
    pub(super) fn new() -> Self {
        Self::with_ticket_policy(false)
    }

    pub(super) fn with_early_data() -> Self {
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

    pub(super) fn open(&self, chunk: usize) -> Session {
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

    pub(super) fn client_with_early_data(&self) -> ClientConfig {
        let mut client = self.client();
        client.settings.early_data = true;
        client
    }

    pub(super) fn client(&self) -> ClientConfig {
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

    pub(super) fn server(&self, alpn: &'static [u8], group: NamedGroup) -> ServerConfig {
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

pub(super) fn compatibility() -> ClientRecordOptions {
    ClientRecordOptions::new()
        .with_session_id(LegacySessionId::new(SESSION).unwrap())
        .with_send_ccs(true)
}

pub(super) type Stream<T> = TlsStream<wire::Io, AwsLcBackend, T>;

#[track_caller]
pub(super) fn send(stream: &mut Stream<impl ReceiveTicket>, data: &[u8]) {
    ready(Pin::new(&mut *stream).write_all(data, ())).unwrap();
    ready(Pin::new(stream).flush()).unwrap();
}

#[track_caller]
pub(super) fn receive(stream: &mut Stream<impl ReceiveTicket>, expected: &[u8]) {
    let mut bytes = Vec::new();
    ready(Pin::new(stream).read_exact(&mut bytes, expected.len())).unwrap();
    assert_eq!(bytes, expected);
}

#[track_caller]
pub(super) fn expect_eof(stream: &mut Stream<impl ReceiveTicket>) {
    let mut bytes = Vec::new();
    assert!(ready(Pin::new(stream).read(&mut bytes)).unwrap().is_none());
    assert!(bytes.is_empty());
}
