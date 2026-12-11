//! Tests for `ZeroRttOnceTicketTable` full-table policies (`Skip` vs
//! `EvictOldest`) and per-ticket non-fatal reporting via `write_next_ticket`.

use super::*;
use kasen_handshake::client::ticket::ClientTicketStore as _;
use kasen_handshake::server::{
    engine::{TicketIssueError, TicketWriteOutcome},
    ticket::{SealTicketError, TableFullPolicy},
};
use nitori_call::LentAccess;

#[derive(Clone, Debug, PartialEq, Eq)]
enum ObservedTicketOutcome {
    Issued,
    TableFull,
    RandomError,
    OtherError,
}

#[nitori_call::call(
    yields = steps::ServerEvent<
        <E as kasen_handshake::server::engine::ServerHandshakeSteps>::Crypto,
        <E as kasen_handshake::server::engine::ServerHandshakeSteps>::Target,
    >
)]
async fn server_steps_collecting_ticket_outcomes<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
    limits: MessageLimits,
    outcomes: Arc<Mutex<Vec<ObservedTicketOutcome>>>,
) -> Result<(), steps::ServerFailed<E, W>>
where
    E: kasen_handshake::server::engine::ServerHandshakeSteps<
            TicketIssueError = TicketIssueError<SealTicketError>,
        >,
    W: kasen_handshake::server::engine::ServerHandshakeCapability<E::Target>,
{
    let first = kasen_handshake::server::engine::read_first_client_hello(host, limits)
        .await
        .map_err(|error| error.map(Into::into, W::convert_read_error))?;
    let kasen_handshake::server::engine::ServerHelloWriteOutcome::ServerHello(written, state) =
        tls.write_server_hello(first, host).await?
    else {
        unreachable!("no HRR expected in ticket_full tests");
    };
    yield steps::ServerEvent::ServerHelloWritten(written);
    let (send, state) = E::write_server_finished(state, host).await?;
    yield steps::ServerEvent::ServerFinishedWritten(send);
    let (completed, mut state) = E::read_client_finished(state, host).await?;
    yield steps::ServerEvent::Completed(completed);
    while let Some((outcome, next)) = E::write_next_ticket(state, host).await? {
        let recorded = match outcome {
            TicketWriteOutcome::Issued => ObservedTicketOutcome::Issued,
            TicketWriteOutcome::Failed(TicketIssueError::Seal {
                source: SealTicketError::TableFull,
            }) => ObservedTicketOutcome::TableFull,
            TicketWriteOutcome::Failed(TicketIssueError::Seal {
                source: SealTicketError::Random { .. },
            }) => ObservedTicketOutcome::RandomError,
            TicketWriteOutcome::Failed(_) => ObservedTicketOutcome::OtherError,
        };
        outcomes.lock().unwrap().push(recorded);
        state = next;
    }
    Ok(())
}

type TestServerHandshake = ServerHandshake<
    AwsLcBackend,
    PreferenceTable,
    ZeroRttOnceTicketTable<
        &'static str,
        AwsLcBackend,
        Arc<ManualClock<MutexSynchronization>>,
        MutexSynchronization,
        RandomState,
    >,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<nitori_crypto_aws_lc::Ed25519SigningKey>,
    NoCertificateRequest,
    Arc<ManualClock<MutexSynchronization>>,
    (),
>;

type TestClientHandshake = ClientHandshake<
    AwsLcBackend,
    PreferenceOffering<MutexSynchronization, RandomState>,
    Arc<
        TakeOnceTicketMap<
            Arc<ManualClock<MutexSynchronization>>,
            MutexSynchronization,
            RandomState,
        >,
    >,
    pki::Verifier,
    NoClientCertificate,
    Arc<ManualClock<MutexSynchronization>>,
    (),
>;

type TestConnection = Connection<
    Result<(), steps::ServerFailed<TestServerHandshake, ServerSide>>,
    Result<!, steps::ClientFailed<TestClientHandshake, ClientSide>>,
>;

fn connect_observing_tickets(
    endpoints: &Endpoints,
) -> (TestConnection, Vec<ObservedTicketOutcome>) {
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let server = server_handshake!(endpoints);
    let client = client_handshake!(endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(
        ServerStepsCollectingTicketOutcomes::new(
            server,
            MessageLimits::default(),
            Arc::clone(&outcomes),
        )
    ));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
    let mut wire = Wire::new();
    let res = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        unchanged,
    );
    let recorded = outcomes.lock().unwrap().clone();
    (
        Connection {
            wire,
            server_events: res.server_events,
            server_end: res.server_end,
            client_events: res.client_events,
            client_end: res.client_end,
        },
        recorded,
    )
}

#[test]
fn full_table_with_default_skip_reports_non_fatal_failure_and_preserves_existing_tickets() {
    let mut endpoints = Endpoints::new();
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        1,
    );

    // First connection fills the 1-slot table.
    let (c1, o1) = connect_observing_tickets(&endpoints);
    assert!(matches!(c1.server_end, Some(Ok(()))));
    assert_eq!(o1, vec![ObservedTicketOutcome::Issued]);
    assert_eq!(endpoints.server_tickets.len(), 1);

    // Hold onto the ticket from connection 1 so connection 2 is a full handshake
    // that attempts to store a 2nd ticket while the table is full.
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let first_ticket = endpoints.client_tickets.take(&target, &scope).unwrap();

    let (c2, o2) = connect_observing_tickets(&endpoints);
    assert!(matches!(c2.server_end, Some(Ok(()))));
    assert_eq!(o2, vec![ObservedTicketOutcome::TableFull]);
    assert_eq!(
        c2.wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        0
    );

    // Restore the first ticket to the client and verify it still resumes.
    endpoints
        .client_tickets
        .store(&target, &scope, first_ticket);
    let (c3, _) = connect_observing_tickets(&endpoints);
    assert!(matches!(c3.server_end, Some(Ok(()))));
    assert!(agreed(&c3.server_events, &c3.client_events).resumed);
}

#[test]
fn full_table_with_evict_oldest_evicts_oldest_and_issues_new_ticket() {
    let mut endpoints = Endpoints::new();
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        1,
    )
    .with_full_policy(TableFullPolicy::EvictOldest);

    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();

    // Connection 1 stores ticket 1; Connection 2 evicts ticket 1 and stores ticket 2.
    let (c1, o1) = connect_observing_tickets(&endpoints);
    assert!(matches!(c1.server_end, Some(Ok(()))));
    assert_eq!(o1, vec![ObservedTicketOutcome::Issued]);
    let _ticket1 = endpoints.client_tickets.take(&target, &scope).unwrap();

    let (c2, o2) = connect_observing_tickets(&endpoints);
    assert!(matches!(c2.server_end, Some(Ok(()))));
    assert_eq!(o2, vec![ObservedTicketOutcome::Issued]);
    assert_eq!(
        c2.wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        1
    );

    // Ticket 2 (still in client_tickets) resumes successfully.
    let (c3, _) = connect_observing_tickets(&endpoints);
    assert!(matches!(c3.server_end, Some(Ok(()))));
    assert!(agreed(&c3.server_events, &c3.client_events).resumed);
    let _ = endpoints.client_tickets.take(&target, &scope);

    // Now verify the oldest ticket was actually evicted:
    // store ticket_a, overwrite with ticket_b, then offer ticket_a -> full handshake.
    let (ca, _) = connect_observing_tickets(&endpoints);
    assert!(matches!(ca.server_end, Some(Ok(()))));
    let ticket_a = endpoints.client_tickets.take(&target, &scope).unwrap();

    let (cb, _) = connect_observing_tickets(&endpoints);
    assert!(matches!(cb.server_end, Some(Ok(()))));
    let _ticket_b = endpoints.client_tickets.take(&target, &scope).unwrap();

    endpoints.client_tickets.store(&target, &scope, ticket_a);
    let (cc, _) = connect_observing_tickets(&endpoints);
    assert!(matches!(cc.server_end, Some(Ok(()))));
    assert!(!agreed(&cc.server_events, &cc.client_events).resumed);
}

#[test]
fn zero_capacity_with_evict_oldest_safely_reports_table_full() {
    let mut endpoints = Endpoints::new();
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        0,
    )
    .with_full_policy(TableFullPolicy::EvictOldest);

    let (conn, outcomes) = connect_observing_tickets(&endpoints);
    assert!(matches!(conn.server_end, Some(Ok(()))));
    assert_eq!(outcomes, vec![ObservedTicketOutcome::TableFull]);
    assert_eq!(
        conn.wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        0
    );
}

#[test]
fn multi_ticket_table_full_reports_failed_then_continues_remaining_slots() {
    let mut endpoints = Endpoints::new();
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        3,
        TicketLifetime::new(3600).unwrap(),
        true,
        1,
    );

    let (conn, outcomes) = connect_observing_tickets(&endpoints);
    assert!(matches!(conn.server_end, Some(Ok(()))));
    assert_eq!(
        outcomes,
        vec![
            ObservedTicketOutcome::Issued,
            ObservedTicketOutcome::TableFull,
            ObservedTicketOutcome::TableFull,
        ]
    );
    assert_eq!(
        conn.wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        1
    );
}

#[test]
fn multi_ticket_random_failure_reports_failed_then_advances_to_issue_next_slot() {
    use core::sync::atomic::{AtomicUsize, Ordering};
    use nitori_crypto::{Random, RandomError};

    #[derive(Clone)]
    struct FailFirstRandom {
        calls: Arc<AtomicUsize>,
    }

    impl Random for FailFirstRandom {
        fn random<const N: usize>(&self) -> Result<[u8; N], RandomError> {
            if self.calls.fetch_add(1, Ordering::Relaxed) == 0 {
                return Err(RandomError);
            }
            AwsLcBackend.random()
        }
    }

    let endpoints = Endpoints::new();
    let table =
        ZeroRttOnceTicketTable::<&'static str, _, _, MutexSynchronization, RandomState>::new(
            FailFirstRandom {
                calls: Arc::new(AtomicUsize::new(0)),
            },
            Arc::clone(&endpoints.clock),
            2,
            TicketLifetime::new(3600).unwrap(),
            true,
            16,
        );
    let server = ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            endpoints.server_groups.clone(),
            endpoints.group_preference,
        ),
        table,
        PassThroughLayers,
        sni_targets(&endpoints),
        CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
        NoCertificateRequest,
        Arc::clone(&endpoints.clock),
        (),
        ServerHandshakeSettings::default(),
    );
    let client = client_handshake!(&endpoints, "example.com");
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let mut server = pin!(LentCall::<ServerSide, _>::new(
        ServerStepsCollectingTicketOutcomes::new(
            server,
            MessageLimits::default(),
            Arc::clone(&outcomes),
        )
    ));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
    let mut wire = Wire::new();
    let res = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        unchanged,
    );
    assert!(matches!(res.server_end, Some(Ok(()))));
    assert_eq!(
        *outcomes.lock().unwrap(),
        vec![
            ObservedTicketOutcome::RandomError,
            ObservedTicketOutcome::Issued,
        ]
    );
    assert_eq!(
        wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        1
    );
    assert!(
        endpoints
            .client_tickets
            .take(
                &ServerTarget::from_host_name("example.com").unwrap(),
                &ResumptionScope::empty(),
            )
            .is_some()
    );
}
