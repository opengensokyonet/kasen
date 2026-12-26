//! What the server writes in its NewSessionTicket messages, and when it stops.

use super::*;
use common::{
    random::WatchedRandomBackend,
    streams::{TicketOutcome, TicketOutcome::Issued},
};
use core::{
    future::{Ready, ready},
    sync::atomic::{AtomicUsize, Ordering},
};
use kasen_handshake::{
    clock::Clock as _,
    extension::pre_shared_key::{OfferedPsks, PskIndex},
    message::new_session_ticket::{NewSessionTicket, TicketNonce, codec::read_new_session_ticket},
    schedule::ResumptionPsk,
    server::ticket::{
        Issuing, RemainingResumption, Resumable, TableOpened, Ticket, TicketPolicy, TicketSlot,
    },
};

/// Runs one connection of a server with `$backend`, `$tickets` and
/// `$settings`, by the call `$call` with the arguments `$argument` after the
/// limits; the tickets it wrote.
macro_rules! tickets_of {
    (
        $endpoints:expr, $backend:expr, $tickets:expr, $settings:expr,
        $call:ident $(, $argument:expr)*
    ) => {{
        let endpoints: &Endpoints = $endpoints;
        let server = ServerHandshake::new(
            $backend,
            PreferenceTable::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                endpoints.server_groups.clone(),
                endpoints.group_preference,
            ),
            $tickets,
            PassThroughLayers,
            sni_targets(endpoints),
            CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
            NoCertificateRequest,
            Arc::clone(&endpoints.clock),
            (),
            $settings,
        );
        let mut server = pin!(LentCall::<ServerSide, _>::new(calls::$call::new(
            server,
            MessageLimits::default()
            $(, $argument)*
        )));
        let client = client_handshake!(endpoints, "example.com");
        let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
        let mut written = Vec::new();
        let run = run(
            &mut Wire::new(),
            |wire| poll_server!(server, wire),
            |wire| {
                let mut side = pin!(Pin::new(&mut wire.client).view());
                client
                    .as_mut()
                    .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
            },
            |from, level, bytes: &mut Vec<u8>| {
                if from == Sender::Server && level == CryptoLevel::OneRtt {
                    written.extend_from_slice(bytes);
                }
            },
        );
        assert!(matches!(run.server_end, Some(Ok(()))));
        assert!(run.client_end.is_none());
        read_tickets(&written)
    }};
}

fn read_tickets(written: &[u8]) -> Vec<NewSessionTicket<Bytes>> {
    messages(written)
        .into_iter()
        .map(|(_, range)| {
            read_new_session_ticket(&mut Bytes::copy_from_slice(&written[range])).unwrap()
        })
        .collect()
}

/// RFC 9846 §4.7.1: the nonce is unique among the tickets of a connection,
/// and each ticket gets a fresh ticket_age_add.
#[test]
fn each_ticket_has_its_own_nonce_and_a_fresh_age_add() {
    let endpoints = Endpoints::new();
    let backend = WatchedRandomBackend::default();
    let tickets = tickets_of!(
        &endpoints,
        backend.clone(),
        endpoints.server_tickets.clone(),
        ServerHandshakeSettings::default(),
        Serve
    );
    let [first, second] = &tickets[..] else {
        panic!("two tickets")
    };
    assert_ne!(first.ticket_nonce(), second.ticket_nonce());
    assert_eq!(
        backend.0.lock().unwrap().given,
        [first.ticket_age_add(), second.ticket_age_add()]
    );
}

#[test]
fn a_ticket_without_an_age_add_is_skipped_and_reported() {
    let endpoints = Endpoints::new();
    let backend = WatchedRandomBackend::default();
    backend.0.lock().unwrap().withheld = 1;
    let outcomes = Arc::new(Mutex::new(Vec::new()));
    let tickets = tickets_of!(
        &endpoints,
        backend.clone(),
        endpoints.server_tickets.clone(),
        ServerHandshakeSettings::default(),
        ServeRecordingTickets,
        Arc::clone(&outcomes)
    );
    assert_eq!(tickets.len(), 1);
    assert_eq!(
        *outcomes.lock().unwrap(),
        [TicketOutcome::OtherError, Issued]
    );
}

/// A policy whose tickets take time to seal: the seconds given, one ticket
/// after the other. The clock is set back for negative ones.
struct SlowPolicy {
    clock: Arc<ManualClock<MutexSynchronization>>,
    seconds: &'static [i64],
    asked: Arc<AtomicUsize>,
}

struct SlowIssuing {
    clock: Arc<ManualClock<MutexSynchronization>>,
    seconds: core::slice::Iter<'static, i64>,
    asked: Arc<AtomicUsize>,
}

struct SlowSlot {
    clock: Arc<ManualClock<MutexSynchronization>>,
    seconds: i64,
}

impl TicketSlot for SlowSlot {
    type Error = !;
    type Sealing = Ready<Result<Ticket, !>>;

    fn seal<N: AsRef<[u8]>>(
        self,
        _: ResumptionPsk,
        _: &TicketNonce<N>,
        _: u32,
        _: RemainingResumption,
    ) -> Self::Sealing {
        let sealed_at = self.clock.now() + time::Duration::seconds(self.seconds);
        self.clock.set(sealed_at);
        let ticket = Bytes::from_static(&[0x11; 16]);
        ready(Ok(Ticket::new(TicketLifetime::MAX, ticket, false).unwrap()))
    }
}

impl Issuing for SlowIssuing {
    type Slot = SlowSlot;
    type Next<'a> = Ready<Option<SlowSlot>>;

    fn next(&mut self) -> Self::Next<'_> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        ready(self.seconds.next().map(|&seconds| SlowSlot {
            clock: Arc::clone(&self.clock),
            seconds,
        }))
    }
}

impl TicketPolicy<&'static str> for SlowPolicy {
    type Issuing = SlowIssuing;
    type Opened = TableOpened<&'static str, MutexSynchronization, RandomState>;
    type Opening<'a, B: 'a> = Ready<Option<(PskIndex, Self::Opened)>>;

    fn issuing(&self, _: &Resumable<&'static str>) -> Self::Issuing {
        SlowIssuing {
            clock: Arc::clone(&self.clock),
            seconds: self.seconds.iter(),
            asked: Arc::clone(&self.asked),
        }
    }

    fn open<'a, B: AsRef<[u8]> + 'a>(&'a self, _: &'a OfferedPsks<B>) -> Self::Opening<'a, B> {
        ready(None)
    }
}

/// The lifetimes of the tickets of a [`SlowPolicy`] in a server that resumes
/// for `limit` seconds, and how often the policy was asked for one.
fn slow_tickets(limit: u64, seconds: &'static [i64]) -> (Vec<u32>, usize) {
    let endpoints = Endpoints::new();
    let asked = Arc::new(AtomicUsize::new(0));
    let tickets = tickets_of!(
        &endpoints,
        AwsLcBackend,
        SlowPolicy {
            clock: Arc::clone(&endpoints.clock),
            seconds,
            asked: Arc::clone(&asked),
        },
        ServerHandshakeSettings {
            max_resumption_lifetime: Some(Duration::from_secs(limit)),
            ..Default::default()
        },
        Serve
    );
    let lifetimes = tickets
        .iter()
        .map(|ticket| ticket.ticket_lifetime().seconds())
        .collect();
    (lifetimes, asked.load(Ordering::Relaxed))
}

/// A ticket is good for what remains once it is sealed, and one sealed too
/// late is not sent.
#[test]
fn the_time_to_seal_a_ticket_counts() {
    assert_eq!(slow_tickets(1000, &[400, 500, 100, 0]), (vec![600, 100], 3));
}

/// A clock set back during sealing does not lengthen what the policy was told.
#[test]
fn a_ticket_lives_no_longer_than_its_policy_was_told() {
    assert_eq!(slow_tickets(1000, &[400, -200]), (vec![600, 600], 3));
}

/// The policy is not asked for a ticket that could not be used.
#[test]
fn a_session_at_the_resumption_limit_asks_for_no_ticket() {
    assert_eq!(slow_tickets(0, &[0]), (vec![], 0));
}
