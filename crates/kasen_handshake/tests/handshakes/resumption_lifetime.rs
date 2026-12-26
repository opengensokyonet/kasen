//! Tests for bounded continuous resumption lifetime (`max_resumption_lifetime`)
//! on both the server and the client.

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
    Result<(), calls::ServerFailed<TestServerHandshake, ServerSide>>,
    Result<!, calls::ClientFailed<TestClientHandshake, ClientSide>>,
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
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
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
    let scope = ResumptionScope::empty();
    let auth_time = now();

    // Round 1: full handshake at t = 0.
    let first = connect_with_settings(&endpoints, limit);
    assert!(matches!(first.server_end, Some(Ok(()))));
    let a1 = agreed(&first.server_events, &first.client_events);
    assert!(!a1.resumed);

    // Peek at stored ticket to verify authenticated_at == auth_time and lifetime == 3000.
    let t1 = endpoints.client_tickets.take(&target, &scope).unwrap();
    assert_eq!(t1.authenticated_at, auth_time);
    assert_eq!(t1.lifetime.seconds(), 3000);
    endpoints.client_tickets.store(&target, &scope, t1);

    // Round 2 at t = +2500s: resumes, renewed ticket lifetime clamped to 2500s (5000 - 2500).
    endpoints.clock.advance(Duration::from_secs(2500)).unwrap();
    let second = connect_with_settings(&endpoints, limit);
    assert!(matches!(second.server_end, Some(Ok(()))));
    let a2 = agreed(&second.server_events, &second.client_events);
    assert!(a2.resumed);

    let t2 = endpoints.client_tickets.take(&target, &scope).unwrap();
    assert_eq!(t2.authenticated_at, auth_time);
    assert_eq!(t2.lifetime.seconds(), 2500);
    endpoints.client_tickets.store(&target, &scope, t2);

    // Round 3 at t = +4500s: resumes, renewed ticket lifetime clamped to 500s (5000 - 4500).
    endpoints.clock.advance(Duration::from_secs(2000)).unwrap();
    let third = connect_with_settings(&endpoints, limit);
    assert!(matches!(third.server_end, Some(Ok(()))));
    let a3 = agreed(&third.server_events, &third.client_events);
    assert!(a3.resumed);

    let t3 = endpoints.client_tickets.take(&target, &scope).unwrap();
    assert_eq!(t3.authenticated_at, auth_time);
    assert_eq!(t3.lifetime.seconds(), 500);
    endpoints.client_tickets.store(&target, &scope, t3);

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
        .take(&target, &scope)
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
    unlimited_client_map.store(&target, &scope, saved);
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
fn the_server_clamps_custom_ticket_policy_lifetime_to_remaining_resumption_window() {
    use core::future::{Ready, ready};
    use kasen_handshake::{
        extension::pre_shared_key::{OfferedPsks, PskIndex},
        message::new_session_ticket::TicketNonce,
        schedule::ResumptionPsk,
        server::ticket::{
            Issuing, RemainingResumption, Resumable, Ticket, TicketPolicy, TicketSlot,
        },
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
            _remaining: RemainingResumption,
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
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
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
        .take(
            &ServerTarget::from_host_name("example.com").unwrap(),
            &ResumptionScope::empty(),
        )
        .unwrap();
    assert_eq!(stored.lifetime.seconds(), 1200);
}

#[test]
fn clock_rollback_with_zero_resumption_window_or_zero_lifetime_does_not_fail_open_or_emit_tickets()
{
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let auth_time = now();

    // 1. Server configured with TicketLifetime(0) emits no tickets.
    let zero_life = endpoints_with_max_resumption(0, Some(Duration::from_secs(3600)));
    let c_zero_life = connect_with_settings(&zero_life, Some(Duration::from_secs(3600)));
    assert!(matches!(c_zero_life.server_end, Some(Ok(()))));
    assert_eq!(
        c_zero_life
            .wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        0
    );

    // 2. Issue a valid ticket at `auth_time`, then roll the clock back by 1s
    // while both endpoints enforce `max_resumption_lifetime = Some(Duration::ZERO)`.
    let endpoints = endpoints_with_max_resumption(3600, Some(Duration::from_secs(3600)));
    let c1 = connect_with_settings(&endpoints, Some(Duration::from_secs(3600)));
    assert!(matches!(c1.server_end, Some(Ok(()))));
    let saved = endpoints.client_tickets.take(&target, &scope).unwrap();

    endpoints.clock.set(auth_time - Duration::from_secs(1));

    // Client store with Some(Duration::ZERO) rejects on rollback (no fail-open).
    let zero_client_map = Arc::new(
        TakeOnceTicketMap::<_, MutexSynchronization, RandomState>::new(
            Arc::clone(&endpoints.clock),
            Duration::from_secs(30 * 86_400),
            4,
        )
        .with_max_resumption_lifetime(Some(Duration::ZERO)),
    );
    zero_client_map.store(&target, &scope, saved);
    assert!(zero_client_map.take(&target, &scope).is_none());

    // Even if an unlimited client forces the ticket onto the wire, a server
    // with `Some(Duration::ZERO)` does not fail-open on rollback and emits
    // zero tickets.
    let mut ep = endpoints_with_max_resumption(3600, Some(Duration::from_secs(3600)));
    let c = connect_with_settings(&ep, Some(Duration::from_secs(3600)));
    assert!(matches!(c.server_end, Some(Ok(()))));
    let t = ep.client_tickets.take(&target, &scope).unwrap();
    ep.clock.set(auth_time - Duration::from_secs(1));
    ep.server_tickets = ep
        .server_tickets
        .with_max_resumption_lifetime(Some(Duration::ZERO));
    let unlimited_client = Arc::new(
        TakeOnceTicketMap::new(Arc::clone(&ep.clock), Duration::from_secs(30 * 86_400), 4)
            .with_max_resumption_lifetime(None),
    );
    unlimited_client.store(&target, &scope, t);
    ep.client_tickets = unlimited_client;
    let res = connect_with_settings(&ep, Some(Duration::ZERO));
    assert!(matches!(res.server_end, Some(Ok(()))));
    let a = agreed(&res.server_events, &res.client_events);
    assert!(!a.resumed);
    assert_eq!(a.identity, ServerIdentity::Verified(leaf_key()));
    assert_eq!(
        res.wire
            .seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        0
    );
}

#[test]
fn write_next_ticket_skips_zero_lifetime_slot_and_issues_subsequent_valid_slot() {
    use core::future::{Ready, ready};
    use kasen_handshake::{
        extension::pre_shared_key::{OfferedPsks, PskIndex},
        message::new_session_ticket::TicketNonce,
        schedule::ResumptionPsk,
        server::ticket::{
            Issuing, RemainingResumption, Resumable, Ticket, TicketPolicy, TicketSlot,
        },
    };

    struct ZeroThenValidPolicy;
    struct ZeroThenValidIssuing(u8);
    struct FixedSlot(u32);

    impl TicketSlot for FixedSlot {
        type Error = !;
        type Sealing = Ready<Result<Ticket, !>>;

        fn seal<N: AsRef<[u8]>>(
            self,
            _psk: ResumptionPsk,
            _nonce: &TicketNonce<N>,
            _ticket_age_add: u32,
            _remaining: RemainingResumption,
        ) -> Self::Sealing {
            ready(Ok(Ticket::new(
                TicketLifetime::new(self.0).unwrap(),
                Bytes::from_static(&[0x22; 16]),
                false,
            )
            .unwrap()))
        }
    }

    impl Issuing for ZeroThenValidIssuing {
        type Slot = FixedSlot;
        type Next<'a> = Ready<Option<FixedSlot>>;

        fn next(&mut self) -> Self::Next<'_> {
            match self.0 {
                0 => {
                    self.0 = 1;
                    ready(Some(FixedSlot(0)))
                }
                1 => {
                    self.0 = 2;
                    ready(Some(FixedSlot(600)))
                }
                _ => ready(None),
            }
        }
    }

    impl TicketPolicy<&'static str> for ZeroThenValidPolicy {
        type Issuing = ZeroThenValidIssuing;
        type Opened = kasen_handshake::server::ticket::TableOpened<
            &'static str,
            MutexSynchronization,
            RandomState,
        >;
        type Opening<'a, B: 'a> = Ready<Option<(PskIndex, Self::Opened)>>;

        fn issuing(&self, _session: &Resumable<&'static str>) -> Self::Issuing {
            ZeroThenValidIssuing(0)
        }

        fn open<'a, B: AsRef<[u8]> + 'a>(
            &'a self,
            _offered: &'a OfferedPsks<B>,
        ) -> Self::Opening<'a, B> {
            ready(None)
        }
    }

    let endpoints = endpoints_with_max_resumption(3600, Some(Duration::from_secs(3600)));
    let settings = ServerHandshakeSettings {
        max_resumption_lifetime: Some(Duration::from_secs(3600)),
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
        ZeroThenValidPolicy,
        PassThroughLayers,
        sni_targets(&endpoints),
        identity,
        NoCertificateRequest,
        Arc::clone(&endpoints.clock),
        (),
        settings,
    );
    let client = client_handshake!(&endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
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
        wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        1
    );
    let stored = endpoints
        .client_tickets
        .take(
            &ServerTarget::from_host_name("example.com").unwrap(),
            &ResumptionScope::empty(),
        )
        .unwrap();
    assert_eq!(stored.lifetime.seconds(), 600);
}

/// The lifetimes the client keeps for the tickets of two connections, the
/// second made once the first's ticket has expired, with a table that holds
/// one ticket for `table_seconds` and a handshake that allows resumption for
/// `limit_seconds`.
fn lifetimes_from_a_table_of_one(table_seconds: u32, limit_seconds: u64) -> [Option<u32>; 2] {
    let mut endpoints = endpoints_with_max_resumption(table_seconds, None);
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        1,
        TicketLifetime::new(table_seconds).unwrap(),
        true,
        1,
    );
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let limit = Duration::from_secs(limit_seconds);
    let shorter = Duration::from_secs(limit_seconds.min(table_seconds.into()));
    core::array::from_fn(|_| {
        let connection = connect_with_settings(&endpoints, Some(limit));
        assert!(matches!(connection.server_end, Some(Ok(()))));
        let ticket = endpoints.client_tickets.take(&target, &scope);
        endpoints.clock.advance(shorter).unwrap();
        ticket.map(|ticket| ticket.lifetime.seconds())
    })
}

#[test]
fn the_table_drops_a_ticket_when_its_announced_lifetime_ends() {
    assert_eq!(lifetimes_from_a_table_of_one(3600, 10), [Some(10); 2]);
}

#[test]
fn a_shorter_lifetime_of_the_table_stays() {
    assert_eq!(lifetimes_from_a_table_of_one(10, 3600), [Some(10); 2]);
}
