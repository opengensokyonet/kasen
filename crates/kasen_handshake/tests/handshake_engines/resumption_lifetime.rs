//! Tests for bounded continuous resumption lifetime (`max_resumption_lifetime`)
//! across both server and client engines.

use super::*;
use kasen_handshake::client::ticket::ClientTicketStore as _;

fn endpoints_with_max_resumption(
    ticket_lifetime_secs: u32,
    max_resumption_lifetime: Option<Duration>,
) -> Endpoints {
    let clock = Arc::new(ManualClock::new(now()));
    let mut endpoints = Endpoints::new();
    endpoints.clock = Arc::clone(&clock);
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&clock),
        1,
        TicketLifetime::new(ticket_lifetime_secs).unwrap(),
        true,
        16,
    )
    .with_max_resumption_lifetime(max_resumption_lifetime);
    endpoints.client_tickets = Arc::new(
        TakeOnceTicketMap::new(Arc::clone(&clock), Duration::from_secs(30 * 86_400), 4)
            .with_max_resumption_lifetime(max_resumption_lifetime),
    );
    endpoints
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

fn connect_with_settings(
    endpoints: &Endpoints,
    max_resumption_lifetime: Option<Duration>,
) -> TestConnection {
    let settings = ServerHandshakeSettings {
        max_resumption_lifetime,
        ..Default::default()
    };
    let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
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
        endpoints.server_tickets.clone(),
        PassThroughLayers,
        sni_targets(endpoints),
        identity,
        NoCertificateRequest,
        Arc::clone(&endpoints.clock),
        (),
        settings,
    );
    let client = client_handshake!(endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
    let mut wire = Wire::new();
    let run = run(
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
    Connection {
        wire,
        server_events: run.server_events,
        server_end: run.server_end,
        client_events: run.client_events,
        client_end: run.client_end,
    }
}

#[test]
fn continuous_resumption_inherits_authenticated_at_and_stops_at_max_lifetime() {
    let limit = Some(Duration::from_secs(5000));
    let endpoints = endpoints_with_max_resumption(3000, limit);
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let auth_time = now();

    // Round 1: full handshake at t = 0.
    let first = connect_with_settings(&endpoints, limit);
    assert!(matches!(first.server_end, Some(Ok(()))));
    let a1 = agreed(&first.server_events, &first.client_events);
    assert!(!a1.resumed);

    // Peek at stored ticket to verify authenticated_at == auth_time and lifetime == 3000.
    let t1 = endpoints.client_tickets.take(&target).unwrap();
    assert_eq!(t1.authenticated_at, auth_time);
    assert_eq!(t1.lifetime.seconds(), 3000);
    endpoints.client_tickets.store(&target, t1);

    // Round 2 at t = +2500s: resumes, renewed ticket lifetime clamped to 2500s (5000 - 2500).
    endpoints.clock.advance(Duration::from_secs(2500)).unwrap();
    let second = connect_with_settings(&endpoints, limit);
    assert!(matches!(second.server_end, Some(Ok(()))));
    let a2 = agreed(&second.server_events, &second.client_events);
    assert!(a2.resumed);

    let t2 = endpoints.client_tickets.take(&target).unwrap();
    assert_eq!(t2.authenticated_at, auth_time);
    assert_eq!(t2.lifetime.seconds(), 2500);
    endpoints.client_tickets.store(&target, t2);

    // Round 3 at t = +4500s: resumes, renewed ticket lifetime clamped to 500s (5000 - 4500).
    endpoints.clock.advance(Duration::from_secs(2000)).unwrap();
    let third = connect_with_settings(&endpoints, limit);
    assert!(matches!(third.server_end, Some(Ok(()))));
    let a3 = agreed(&third.server_events, &third.client_events);
    assert!(a3.resumed);

    let t3 = endpoints.client_tickets.take(&target).unwrap();
    assert_eq!(t3.authenticated_at, auth_time);
    assert_eq!(t3.lifetime.seconds(), 500);
    endpoints.client_tickets.store(&target, t3);

    // Advance to t = +4999.5s (< 1s left): if client still holds a ticket and
    // resumes, the server stops issuing new tickets (< 1s remaining).
    endpoints
        .clock
        .advance(Duration::from_millis(499_500))
        .unwrap();
    let fourth = connect_with_settings(&endpoints, limit);
    assert!(matches!(fourth.server_end, Some(Ok(()))));
    let a4 = agreed(&fourth.server_events, &fourth.client_events);
    assert!(a4.resumed);
    assert_eq!(
        fourth
            .wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        0
    );

    // Also verify: if a ticket exists in both stores when t reaches +5000s,
    // client's TakeOnceTicketMap drops it and falls back to full handshake,
    // and even if a client still sends it, server rejects resumption.
    let endpoints_server_reject = endpoints_with_max_resumption(3000, limit);
    let c1 = connect_with_settings(&endpoints_server_reject, limit);
    assert!(matches!(c1.server_end, Some(Ok(()))));
    // Keep a copy of the ticket before client store drops it at +5000s.
    let saved = endpoints_server_reject
        .client_tickets
        .take(&target)
        .unwrap();
    endpoints_server_reject
        .clock
        .advance(Duration::from_secs(5000))
        .unwrap();
    // Client store with `None` hands out `saved`, forcing it onto the wire,
    // while server enforces `limit` and falls back to full certificate auth.
    let unlimited_client_map = Arc::new(
        TakeOnceTicketMap::new(
            Arc::clone(&endpoints_server_reject.clock),
            Duration::from_secs(30 * 86_400),
            4,
        )
        .with_max_resumption_lifetime(None),
    );
    unlimited_client_map.store(&target, saved);
    let mut endpoints_mixed = endpoints_server_reject;
    endpoints_mixed.client_tickets = unlimited_client_map;
    let rejected = connect_with_settings(&endpoints_mixed, limit);
    assert!(matches!(rejected.server_end, Some(Ok(()))));
    let a_rej = agreed(&rejected.server_events, &rejected.client_events);
    assert!(!a_rej.resumed);
    assert_eq!(a_rej.identity, ServerIdentity::Verified(leaf_key()));
}

#[test]
fn unlimited_max_resumption_lifetime_allows_continuous_resumption_past_seven_days() {
    let endpoints = endpoints_with_max_resumption(86_400, None);
    let c1 = connect_with_settings(&endpoints, None);
    assert!(matches!(c1.server_end, Some(Ok(()))));
    assert!(!agreed(&c1.server_events, &c1.client_events).resumed);

    for _ in 0..10 {
        endpoints
            .clock
            .advance(Duration::from_secs(80_000))
            .unwrap();
        let next = connect_with_settings(&endpoints, None);
        assert!(matches!(next.server_end, Some(Ok(()))));
        let a = agreed(&next.server_events, &next.client_events);
        assert!(a.resumed);
        assert_eq!(
            next.wire
                .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
            1
        );
    }
}

#[test]
fn engine_clamps_custom_ticket_policy_lifetime_to_remaining_resumption_window() {
    use core::future::{Ready, ready};
    use kasen_handshake::{
        extension::pre_shared_key::{OfferedPsks, PskIndex},
        message::new_session_ticket::TicketNonce,
        schedule::ResumptionPsk,
        server::ticket::{Issuing, Resumable, Ticket, TicketPolicy, TicketSlot},
    };

    struct LongTicketPolicy;
    struct LongIssuing(bool);
    struct LongSlot;

    impl TicketSlot for LongSlot {
        type Error = !;
        type Sealing = Ready<Result<Ticket, !>>;

        fn seal<N: AsRef<[u8]>>(
            self,
            _psk: ResumptionPsk,
            _nonce: &TicketNonce<N>,
            _ticket_age_add: u32,
        ) -> Self::Sealing {
            // Policy tries to issue a 7-day ticket regardless of remaining window.
            ready(Ok(Ticket::new(
                TicketLifetime::MAX,
                Bytes::from_static(&[0x11; 16]),
                false,
            )
            .unwrap()))
        }
    }

    impl Issuing for LongIssuing {
        type Slot = LongSlot;
        type Next<'a> = Ready<Option<LongSlot>>;

        fn next(&mut self) -> Self::Next<'_> {
            if self.0 {
                return ready(None);
            }
            self.0 = true;
            ready(Some(LongSlot))
        }
    }

    impl TicketPolicy<&'static str> for LongTicketPolicy {
        type Issuing = LongIssuing;
        type Opened = kasen_handshake::server::ticket::TableOpened<
            &'static str,
            MutexSynchronization,
            RandomState,
        >;
        type Opening<'a, B: 'a> = Ready<Option<(PskIndex, Self::Opened)>>;

        fn issuing(&self, _session: &Resumable<&'static str>) -> Self::Issuing {
            LongIssuing(false)
        }

        fn open<'a, B: AsRef<[u8]> + 'a>(
            &'a self,
            _offered: &'a OfferedPsks<B>,
        ) -> Self::Opening<'a, B> {
            ready(None)
        }
    }

    let endpoints = endpoints_with_max_resumption(3600, Some(Duration::from_secs(1200)));
    let settings = ServerHandshakeSettings {
        max_resumption_lifetime: Some(Duration::from_secs(1200)),
        ..Default::default()
    };
    let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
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
        LongTicketPolicy,
        PassThroughLayers,
        sni_targets(&endpoints),
        identity,
        NoCertificateRequest,
        Arc::clone(&endpoints.clock),
        (),
        settings,
    );
    let client = client_handshake!(&endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
        server,
        MessageLimits::default()
    )));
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

    let stored = endpoints
        .client_tickets
        .take(&ServerTarget::from_host_name("example.com").unwrap())
        .unwrap();
    assert_eq!(stored.lifetime.seconds(), 1200);
}
