use super::{
    ClientHelloKey, Issuing, Opened, OpenedTicket, RemainingResumption, Resumable, SealTicketError,
    TableFullPolicy, TicketPolicy, TicketSlot, ZeroRttOnceTicketTable,
};
use crate::{
    cipher_suite::CipherSuite,
    clock::{Clock as _, ManualClock},
    extension::pre_shared_key::{OfferedPsks, PskBinderEntry, PskIdentity, PskIndex},
    message::new_session_ticket::{TicketLifetime, TicketNonce},
    resumption::ResumptionScope,
    schedule::ResumptionPsk,
    test_support::ready_now as now,
};
use alloc::sync::Arc;
use alloc::{collections::BTreeSet, vec::Vec};
use bytes::Bytes;
use core::time::Duration;
use nitori_crypto::{Digest, HashAlgorithm, Secret};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::{MutexSynchronization, SharedState as _};
use std::hash::RandomState;
use time::UtcDateTime;

type TestClock = ManualClock<MutexSynchronization>;
type Table = ZeroRttOnceTicketTable<
    &'static str,
    AwsLcBackend,
    Arc<TestClock>,
    MutexSynchronization,
    RandomState,
>;

fn table(clock: &Arc<TestClock>, early_data: bool, capacity: usize) -> Table {
    ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(clock),
        2,
        TicketLifetime::new(3600).unwrap(),
        early_data,
        capacity,
    )
}

fn clock() -> Arc<TestClock> {
    Arc::new(TestClock::new(
        UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
    ))
}

fn session(authenticated_at: UtcDateTime) -> Resumable<&'static str> {
    Resumable {
        suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        application_protocol: None,
        target: "example.com",
        transport_parameters: Bytes::from_static(&[1, 2, 3]),
        scope: ResumptionScope::empty(),
        authenticated_at,
    }
}

fn psk(byte: u8) -> ResumptionPsk {
    ResumptionPsk::new(Secret::new(&[byte; 32]).unwrap())
}

/// What a handshake without a limit gives.
fn no_limit() -> RemainingResumption {
    RemainingResumption::at(UtcDateTime::UNIX_EPOCH, UtcDateTime::UNIX_EPOCH, None).unwrap()
}

fn offered(identities: &[&[u8]]) -> OfferedPsks<Vec<u8>> {
    OfferedPsks::new(
        identities
            .iter()
            .map(|identity| PskIdentity::new(identity.to_vec(), 0).unwrap())
            .collect(),
        identities
            .iter()
            .map(|_| PskBinderEntry::new(vec![0; 32]).unwrap())
            .collect(),
    )
    .unwrap()
}

fn hello() -> ClientHelloKey {
    ClientHelloKey::new(Digest::new(HashAlgorithm::Sha256, &[7; 32]).unwrap())
}

fn issue(table: &Table, byte: u8) -> Bytes {
    let mut issuing = table.issuing(&session(table.clock.now()));
    let slot = now(issuing.next()).unwrap();
    let nonce = TicketNonce::new([byte]).unwrap();
    now(slot.seal(psk(byte), &nonce, 0x0102_0304, no_limit()))
        .unwrap()
        .ticket()
        .clone()
}

#[test]
fn each_connection_gets_the_configured_number_of_tickets() {
    let clk = clock();
    let table = table(&clk, true, 16);
    let mut issuing = table.issuing(&session(crate::clock::Clock::now(&clk)));
    let first = now(issuing.next()).unwrap();
    let second = now(issuing.next()).unwrap();
    assert!(now(issuing.next()).is_none());
    let nonce = TicketNonce::new([0]).unwrap();
    let a = now(first.seal(psk(1), &nonce, 1, no_limit())).unwrap();
    let b = now(second.seal(psk(2), &nonce, 2, no_limit())).unwrap();
    assert_ne!(a.ticket(), b.ticket());
    assert_eq!(a.ticket().len(), 16);
    assert_eq!(a.lifetime().seconds(), 3600);
    assert!(a.early_data());
    assert_eq!(table.len(), 2);
}

#[test]
fn an_offered_ticket_opens_with_its_psk_and_state() {
    let clock = clock();
    let table = table(&clock, true, 16);
    let ticket = issue(&table, 9);
    let OpenedTicket { index, opened } = now(table.open(&offered(&[b"unknown", &ticket]))).unwrap();
    assert_eq!(index, PskIndex::new(1));
    assert_eq!(opened.psk().secret().as_bytes(), &[9; 32]);
    let state = opened.state();
    assert_eq!(state.resumable, session(crate::clock::Clock::now(&clock)));
    assert_eq!(state.ticket_age_add, 0x0102_0304);
    assert_eq!(state.issued_at, crate::clock::Clock::now(&clock));
    assert!(now(table.open(&offered(&[b"unknown"]))).is_none());
}

#[test]
fn a_ticket_admits_early_data_once() {
    let table = table(&clock(), true, 16);
    let ticket = issue(&table, 1);
    let first = now(table.open(&offered(&[&ticket]))).unwrap().opened;
    let second = now(table.open(&offered(&[&ticket]))).unwrap().opened;
    assert!(now(first.admit_early_data(hello)));
    assert!(!now(second.admit_early_data(hello)));
    // Spent, the ticket no longer resumes.
    assert!(now(table.open(&offered(&[&ticket]))).is_none());
}

#[test]
fn resumption_alone_does_not_spend_a_ticket() {
    let table = table(&clock(), true, 16);
    let ticket = issue(&table, 1);
    drop(now(table.open(&offered(&[&ticket]))).unwrap());
    assert!(now(table.open(&offered(&[&ticket]))).is_some());
}

#[test]
fn a_ticket_without_early_data_does_not_admit_it() {
    let table = table(&clock(), false, 16);
    let ticket = issue(&table, 1);
    let opened = now(table.open(&offered(&[&ticket]))).unwrap().opened;
    assert!(!now(opened.admit_early_data(hello)));
}

#[test]
fn an_expired_ticket_does_not_open() {
    let clock = clock();
    let table = table(&clock, true, 16);
    let ticket = issue(&table, 1);
    clock.advance(Duration::from_secs(3599)).unwrap();
    assert!(now(table.open(&offered(&[&ticket]))).is_some());
    clock.advance(Duration::from_secs(1)).unwrap();
    assert!(now(table.open(&offered(&[&ticket]))).is_none());
    assert!(table.is_empty());
}

#[test]
fn a_full_table_refuses_until_tickets_expire() {
    let clock = clock();
    let table = table(&clock, true, 1);
    issue(&table, 1);
    let slot = now(table
        .issuing(&session(crate::clock::Clock::now(&clock)))
        .next())
    .unwrap();
    let nonce = TicketNonce::new([0]).unwrap();
    assert!(matches!(
        now(slot.seal(psk(2), &nonce, 0, no_limit())),
        Err(SealTicketError::TableFull)
    ));
    clock.advance(Duration::from_secs(3600)).unwrap();
    issue(&table, 3);
    assert_eq!(table.len(), 1);
}

#[test]
fn table_opened_does_not_evaluate_hello_key_closure() {
    let clock = clock();
    let table = table(&clock, true, 16);
    let ticket = issue(&table, 1);
    let opened = now(table.open(&offered(&[&ticket]))).unwrap().opened;
    assert!(now(opened.admit_early_data(|| -> ClientHelloKey {
        panic!("TableOpened must not compute ClientHelloKey");
    })));
}

#[test]
fn max_resumption_lifetime_clamps_ticket_lifetime_and_stops_past_window() {
    let clk = clock();
    let start = crate::clock::Clock::now(&clk);
    let policy = Table::new(
        AwsLcBackend,
        Arc::clone(&clk),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        16,
    )
    .with_max_resumption_lifetime(Some(Duration::from_secs(5000)));

    // At +4000s from authentication, only 1000s remain -> lifetime clamped to 1000s.
    clk.advance(Duration::from_secs(4000)).unwrap();
    let mut issuing = policy.issuing(&session(start));
    let slot = now(issuing.next()).unwrap();
    let ticket = now(slot.seal(psk(1), &TicketNonce::new([1]).unwrap(), 1, no_limit())).unwrap();
    assert_eq!(ticket.lifetime().seconds(), 1000);

    // Ticket opens before the absolute window expires.
    clk.advance(Duration::from_secs(999)).unwrap();
    assert!(now(policy.open(&offered(&[ticket.ticket()]))).is_some());

    // At +5000s (0s left < 1s), issuing stops and open filters out the expired entry.
    clk.advance(Duration::from_secs(1)).unwrap();
    assert!(now(policy.issuing(&session(start)).next()).is_none());
    assert!(now(policy.open(&offered(&[ticket.ticket()]))).is_none());
    assert!(policy.is_empty());

    // With `None`, issuing and opening continue past 7 days.
    let unlimited = policy.with_max_resumption_lifetime(None);
    clk.advance(Duration::from_secs(8 * 86_400)).unwrap();
    let mut issuing = unlimited.issuing(&session(start));
    let slot = now(issuing.next()).unwrap();
    let ticket = now(slot.seal(psk(2), &TicketNonce::new([2]).unwrap(), 2, no_limit())).unwrap();
    assert_eq!(ticket.lifetime().seconds(), 3600);
    assert!(now(unlimited.open(&offered(&[ticket.ticket()]))).is_some());
}

/// The entry keeps the lifetime of the ticket, which is what the handshake
/// said remains when that is the shortest.
#[test]
fn a_table_keeps_a_ticket_no_longer_than_what_remains() {
    let clk = clock();
    let table = table(&clk, true, 1);
    let start = clk.now();
    let remaining = RemainingResumption::at(start, start, Some(Duration::from_secs(10))).unwrap();
    let slot = now(table.issuing(&session(start)).next()).unwrap();
    let ticket = now(slot.seal(psk(1), &TicketNonce::new([1]).unwrap(), 1, remaining)).unwrap();
    assert_eq!(ticket.lifetime().seconds(), 10);

    clk.advance(Duration::from_secs(9)).unwrap();
    let opened = now(table.open(&offered(&[ticket.ticket()])))
        .unwrap()
        .opened;
    assert_eq!(opened.state().lifetime, ticket.lifetime());
    clk.advance(Duration::from_secs(1)).unwrap();
    assert!(now(table.open(&offered(&[ticket.ticket()]))).is_none());
}

#[test]
fn evict_oldest_replaces_oldest_entry_and_handles_zero_capacity() {
    let clk = clock();
    let policy = table(&clk, true, 2).with_full_policy(TableFullPolicy::EvictOldest);
    let first = issue(&policy, 1);
    let second = issue(&policy, 2);
    let third = issue(&policy, 3);
    assert_eq!(policy.len(), 2);
    // Oldest (`first`) was evicted; `second` and `third` remain openable.
    assert!(now(policy.open(&offered(&[&first]))).is_none());
    assert!(now(policy.open(&offered(&[&second]))).is_some());
    assert!(now(policy.open(&offered(&[&third]))).is_some());

    // Capacity 0 with EvictOldest safely returns TableFull without panicking.
    let zero = table(&clk, true, 0).with_full_policy(TableFullPolicy::EvictOldest);
    let slot = now(zero
        .issuing(&session(crate::clock::Clock::now(&clk)))
        .next())
    .unwrap();
    assert!(matches!(
        now(slot.seal(psk(4), &TicketNonce::new([4]).unwrap(), 4, no_limit())),
        Err(SealTicketError::TableFull)
    ));
}

#[test]
fn zero_lifetime_and_rollback_with_zero_window_do_not_fail_open_or_evict() {
    let clk = clock();
    let start = clk.now();

    // Configured lifetime == 0 yields no issuing slots.
    let zero_life = Table::new(
        AwsLcBackend,
        Arc::clone(&clk),
        2,
        TicketLifetime::new(0).unwrap(),
        true,
        4,
    );
    assert!(now(zero_life.issuing(&session(start)).next()).is_none());

    // Configured max_resumption_lifetime == Some(ZERO) with clock rollback
    // yields no slots and does not fail-open when opening.
    let existing = table(&clk, true, 1).with_full_policy(TableFullPolicy::EvictOldest);
    let valid_ticket = issue(&existing, 1);
    assert_eq!(existing.len(), 1);

    let zero_window = existing
        .clone()
        .with_max_resumption_lifetime(Some(Duration::ZERO));
    clk.set(start - Duration::from_secs(1));
    assert!(now(zero_window.issuing(&session(start)).next()).is_none());
    assert!(now(zero_window.open(&offered(&[&valid_ticket]))).is_none());
    assert!(existing.is_empty());

    // When a slot is acquired just before the window expires, sealing after the
    // window closes returns a 0-second ticket without sweeping or evicting an
    // existing valid entry.
    clk.set(start);
    let raced = Table::new(
        AwsLcBackend,
        Arc::clone(&clk),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        1,
    )
    .with_full_policy(TableFullPolicy::EvictOldest)
    .with_max_resumption_lifetime(Some(Duration::from_secs(10)));
    let kept = issue(&raced, 2);
    let mut issuing = raced.issuing(&session(start));
    let slot = now(issuing.next()).unwrap();
    clk.advance(Duration::from_secs(10)).unwrap();
    let sealed = now(slot.seal(psk(3), &TicketNonce::new([3]).unwrap(), 3, no_limit())).unwrap();
    assert_eq!(sealed.lifetime().seconds(), 0);
    // Reset clock within `kept`'s window (issued at `start`, limit 10s -> at start+5s still valid).
    clk.set(start + Duration::from_secs(5));
    assert_eq!(raced.len(), 1);
    assert!(now(raced.open(&offered(&[&kept]))).is_some());
}

/// Every index holds exactly the entries of the table.
#[track_caller]
fn assert_indexed(table: &Table) {
    table.entries.with(|entries| {
        let by_sequence: Vec<_> = entries.by_sequence.iter().map(|(&s, &k)| (s, k)).collect();
        let mut held: Vec<_> = entries.map.iter().map(|(&k, e)| (e.sequence, k)).collect();
        held.sort_unstable();
        assert_eq!(by_sequence, held);
        let ends: BTreeSet<_> = entries
            .map
            .values()
            .filter_map(|e| Some((e.lifetime_end()?, e.sequence)))
            .collect();
        assert_eq!(entries.by_expiry, ends);
        let authentications: BTreeSet<_> = entries
            .map
            .values()
            .map(|e| (e.meta.authenticated_at, e.sequence))
            .collect();
        assert_eq!(entries.by_authentication, authentications);
    });
}

/// Seals one ticket of a session that authenticated at `authenticated_at`.
fn issue_for(table: &Table, authenticated_at: UtcDateTime) -> Bytes {
    let mut issuing = table.issuing(&session(authenticated_at));
    let slot = now(issuing.next()).unwrap();
    let nonce = TicketNonce::new([0]).unwrap();
    now(slot.seal(psk(0), &nonce, 0, no_limit()))
        .unwrap()
        .ticket()
        .clone()
}

fn opens(table: &Table, ticket: &Bytes) -> bool {
    now(table.open(&offered(&[ticket]))).is_some()
}

#[test]
fn a_full_table_sweeps_every_expired_entry_and_no_other() {
    let clk = clock();
    let table = table(&clk, true, 3);
    let early = [issue(&table, 1), issue(&table, 2)];
    clk.advance(Duration::from_secs(1800)).unwrap();
    let late = issue(&table, 3);
    assert_indexed(&table);
    clk.advance(Duration::from_secs(1800)).unwrap();
    let new = issue(&table, 4);
    assert_eq!(table.len(), 2);
    assert_indexed(&table);
    assert!(early.iter().all(|ticket| !opens(&table, ticket)));
    assert!(opens(&table, &late) && opens(&table, &new));
}

/// The sweep takes the window of the table that seals, whichever clone
/// issued the entries.
#[test]
fn a_sweep_uses_the_window_of_the_sealing_table() {
    let clk = clock();
    let start = clk.now();
    let unlimited = table(&clk, true, 2).with_max_resumption_lifetime(None);
    let limited = unlimited
        .clone()
        .with_max_resumption_lifetime(Some(Duration::from_secs(1000)));
    let old = issue_for(&unlimited, start - Duration::from_secs(900));
    let young = issue_for(&unlimited, start);
    clk.advance(Duration::from_secs(100)).unwrap();
    // Without a window, the table stays full.
    let slot = now(unlimited.issuing(&session(start)).next()).unwrap();
    assert!(matches!(
        now(slot.seal(psk(2), &TicketNonce::new([0]).unwrap(), 0, no_limit())),
        Err(SealTicketError::TableFull)
    ));
    let new = issue_for(&limited, start);
    assert_indexed(&limited);
    assert!(!opens(&unlimited, &old));
    assert!(opens(&unlimited, &young) && opens(&unlimited, &new));
}

#[test]
fn eviction_takes_entries_in_the_order_they_were_issued() {
    let clk = clock();
    let start = clk.now();
    let table = table(&clk, true, 3).with_full_policy(TableFullPolicy::EvictOldest);
    // Neither the time of issue nor of authentication is in that order.
    let tickets: Vec<_> = [2, 0, 1, 3, 4]
        .into_iter()
        .map(|back| {
            clk.set(start - Duration::from_secs(back));
            issue_for(&table, start - Duration::from_secs(10 + back))
        })
        .collect();
    clk.set(start);
    assert_indexed(&table);
    let open: Vec<_> = tickets.iter().map(|ticket| opens(&table, ticket)).collect();
    assert_eq!(open, [false, false, true, true, true]);
}

#[test]
fn entries_removed_by_admitting_or_opening_leave_no_index_behind() {
    let clk = clock();
    let table = table(&clk, true, 2).with_full_policy(TableFullPolicy::EvictOldest);
    let spent = issue(&table, 1);
    let kept = issue(&table, 2);
    let opened = now(table.open(&offered(&[&spent]))).unwrap().opened;
    assert!(now(opened.admit_early_data(hello)));
    assert_indexed(&table);
    // The spent entry made room.
    let next = issue(&table, 3);
    assert!(opens(&table, &kept));
    let last = issue(&table, 4);
    assert!(!opens(&table, &kept));
    assert_indexed(&table);

    clk.advance(Duration::from_secs(3600)).unwrap();
    assert!(!opens(&table, &next));
    assert_eq!(table.len(), 1);
    assert_indexed(&table);
    let fresh = [issue(&table, 5), issue(&table, 6)];
    assert!(!opens(&table, &last));
    assert!(fresh.iter().all(|ticket| opens(&table, ticket)));
    assert_eq!(table.len(), 2);
    assert_indexed(&table);
}

/// A lifetime that ends past the range of `UtcDateTime` never passes.
#[test]
fn a_lifetime_past_the_range_of_time_does_not_expire() {
    let clk = clock();
    clk.set(UtcDateTime::MAX - Duration::from_secs(10));
    let table = table(&clk, true, 1);
    let ticket = issue(&table, 1);
    clk.set(UtcDateTime::MAX);
    let slot = now(table.issuing(&session(clk.now())).next()).unwrap();
    assert!(matches!(
        now(slot.seal(psk(2), &TicketNonce::new([0]).unwrap(), 0, no_limit())),
        Err(SealTicketError::TableFull)
    ));
    assert!(opens(&table, &ticket));
    assert_indexed(&table);
}

#[test]
fn opening_allows_identity_and_target_to_query_the_table() {
    use alloc::rc::Rc;
    use core::cell::{Cell, OnceCell};
    use nitori_sync::RefCellSynchronization;

    type LocalTable = ZeroRttOnceTicketTable<
        Target,
        AwsLcBackend,
        Arc<TestClock>,
        RefCellSynchronization,
        RandomState,
    >;
    struct Target(Rc<OnceCell<LocalTable>>, Rc<Cell<usize>>);
    impl Clone for Target {
        fn clone(&self) -> Self {
            if let Some(table) = self.0.get() {
                self.1.set(table.len());
            }
            Self(self.0.clone(), self.1.clone())
        }
    }
    struct Identity<'a>(&'a LocalTable, &'a Cell<usize>, &'a [u8]);
    impl AsRef<[u8]> for Identity<'_> {
        fn as_ref(&self) -> &[u8] {
            self.1.set(self.0.len());
            self.2
        }
    }

    let clock = clock();
    let table = LocalTable::new(AwsLcBackend, clock.clone(), 1, TicketLifetime::MAX, true, 1);
    let handle = Rc::new(OnceCell::new());
    let cloned = Rc::new(Cell::new(0));
    let session = Resumable {
        target: Target(handle.clone(), cloned.clone()),
        suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        application_protocol: None,
        transport_parameters: Bytes::new(),
        scope: ResumptionScope::empty(),
        authenticated_at: clock.now(),
    };
    let slot = now(table.issuing(&session).next()).unwrap();
    let ticket = now(slot.seal(psk(1), &TicketNonce::new([0]).unwrap(), 0, no_limit())).unwrap();
    let read = Cell::new(0);
    let offer = OfferedPsks::new(
        vec![PskIdentity::new(Identity(&table, &read, ticket.ticket()), 0).unwrap()],
        vec![PskBinderEntry::new(Identity(&table, &read, &[0; 32])).unwrap()],
    )
    .unwrap();
    read.set(0);
    assert!(handle.set(table.clone()).is_ok());
    let opened = now(table.open(&offer)).unwrap().opened;
    assert_eq!(read.get(), 1);
    assert_eq!(cloned.get(), 1);
    assert!(now(opened.admit_early_data(hello)));
    assert!(table.is_empty());
}

#[test]
fn sequence_exhaustion_preserves_the_oldest_ticket_and_indexes() {
    let table = table(&clock(), true, 1).with_full_policy(TableFullPolicy::EvictOldest);
    table
        .entries
        .with(|entries| entries.next_sequence = u64::MAX - 1);
    let first = issue(&table, 1);
    let slot = now(table.issuing(&session(table.clock.now())).next()).unwrap();
    let nonce = TicketNonce::new([2]).unwrap();
    assert!(matches!(
        now(slot.seal(psk(2), &nonce, 0, no_limit())),
        Err(SealTicketError::TableFull)
    ));
    assert!(opens(&table, &first));
    assert_indexed(&table);
}

#[test]
fn ticket_table_only_requires_target_to_be_send_under_mutex_synchronization() {
    use core::cell::Cell;

    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>() {}

    type CellTable = ZeroRttOnceTicketTable<
        Cell<u8>,
        AwsLcBackend,
        Arc<TestClock>,
        MutexSynchronization,
        RandomState,
    >;
    assert_send_sync::<CellTable>();
    assert_send::<super::TableOpened<Cell<u8>, MutexSynchronization, RandomState>>();
    assert_send::<
        super::TableSlot<Cell<u8>, AwsLcBackend, Arc<TestClock>, MutexSynchronization, RandomState>,
    >();
    assert_send::<
        super::TableIssuing<
            Cell<u8>,
            AwsLcBackend,
            Arc<TestClock>,
            MutexSynchronization,
            RandomState,
        >,
    >();
}

#[test]
fn admit_early_data_does_not_spend_a_replaced_entry_with_the_same_key() {
    let clk = clock();
    let table = table(&clk, true, 4);
    let first = issue(&table, 1);
    let key: [u8; super::TICKET_LEN] = first.as_ref().try_into().unwrap();
    let offer = OfferedPsks::new(
        vec![PskIdentity::new(first.clone(), 0).unwrap()],
        vec![PskBinderEntry::new(Bytes::from_static(&[0; 32])).unwrap()],
    )
    .unwrap();
    let stale = now(table.open(&offer)).unwrap().opened;
    // Simulate the same key being replaced by a newer insertion sequence.
    let (meta, target) = super::EntryMeta::from_state(super::TicketState {
        resumable: session(clk.now()),
        ticket_age_add: 0,
        issued_at: clk.now(),
        lifetime: TicketLifetime::new(3600).unwrap(),
        early_data: true,
    });
    table.entries.with(|entries| {
        let sequence = entries.next_sequence;
        entries.next_sequence += 1;
        entries.insert(
            key,
            super::Entry {
                sequence,
                psk: psk(2).into(),
                meta,
                target: <MutexSynchronization as nitori_sync::Synchronization>::share(target),
            },
        );
    });
    assert!(!now(stale.admit_early_data(hello)));
    assert_eq!(table.len(), 1);
    assert!(opens(&table, &first));
    assert_indexed(&table);
}

#[test]
fn concurrent_open_waits_for_same_ticket_target_clone_without_missing() {
    use core::hash::BuildHasher;
    use core::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, mpsc};

    struct BlockingTarget {
        block_first: Arc<AtomicBool>,
        entered: mpsc::Sender<()>,
        release: Arc<Mutex<mpsc::Receiver<()>>>,
        id: u8,
    }
    impl Clone for BlockingTarget {
        fn clone(&self) -> Self {
            if self.block_first.swap(false, Ordering::AcqRel) {
                let _ = self.entered.send(());
                let _ = self
                    .release
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5));
            }
            Self {
                block_first: Arc::clone(&self.block_first),
                entered: self.entered.clone(),
                release: Arc::clone(&self.release),
                id: self.id,
            }
        }
    }

    #[derive(Clone)]
    struct NotifyingHasher {
        inner: RandomState,
        notify_lookup: Arc<AtomicBool>,
        looked_up: mpsc::Sender<()>,
    }
    impl BuildHasher for NotifyingHasher {
        type Hasher = <RandomState as BuildHasher>::Hasher;
        fn build_hasher(&self) -> Self::Hasher {
            if self.notify_lookup.swap(false, Ordering::AcqRel) {
                let _ = self.looked_up.send(());
            }
            self.inner.build_hasher()
        }
    }

    let timeout = Duration::from_secs(5);
    let clk = clock();
    let block_first = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let notify_lookup = Arc::new(AtomicBool::new(false));
    let (looked_up_tx, looked_up_rx) = mpsc::channel();

    type ConcurrentTable = ZeroRttOnceTicketTable<
        BlockingTarget,
        AwsLcBackend,
        Arc<TestClock>,
        MutexSynchronization,
        NotifyingHasher,
    >;
    let table: ConcurrentTable = ZeroRttOnceTicketTable {
        entries: <MutexSynchronization as nitori_sync::Synchronization>::share(
            super::TableEntries {
                map: hashbrown::HashMap::with_hasher(NotifyingHasher {
                    inner: RandomState::new(),
                    notify_lookup: Arc::clone(&notify_lookup),
                    looked_up: looked_up_tx,
                }),
                by_sequence: alloc::collections::BTreeMap::new(),
                by_expiry: alloc::collections::BTreeSet::new(),
                by_authentication: alloc::collections::BTreeSet::new(),
                next_sequence: 0,
            },
        ),
        random: AwsLcBackend,
        clock: clk.clone(),
        settings: super::TableSettings {
            tickets_per_connection: 1,
            lifetime: TicketLifetime::MAX,
            early_data: true,
            capacity: 2,
            full_policy: TableFullPolicy::Skip,
            max_resumption_lifetime: None,
        },
    };

    let session = Resumable {
        target: BlockingTarget {
            block_first: Arc::clone(&block_first),
            entered: entered_tx,
            release: Arc::new(Mutex::new(release_rx)),
            id: 7,
        },
        suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        application_protocol: None,
        transport_parameters: Bytes::new(),
        scope: ResumptionScope::empty(),
        authenticated_at: clk.now(),
    };
    let slot = now(table.issuing(&session).next()).unwrap();
    let ticket = now(slot.seal(psk(1), &TicketNonce::new([0]).unwrap(), 0, no_limit())).unwrap();
    // Arm the stored target so only h1's clone blocks.
    block_first.store(true, Ordering::Release);

    let offer1 = OfferedPsks::new(
        vec![PskIdentity::new(ticket.ticket().clone(), 0).unwrap()],
        vec![PskBinderEntry::new(Bytes::from_static(&[0; 32])).unwrap()],
    )
    .unwrap();
    let offer2 = offer1.clone();
    let t1 = table.clone();
    let t2 = table.clone();
    let (done_tx, done_rx) = mpsc::channel();

    let h1 = std::thread::spawn(move || {
        let opened = now(t1.open(&offer1)).expect("first thread opens ticket");
        opened.opened.state().resumable.target.id
    });
    // Wait until h1 is inside `target.clone()` (outside table borrow).
    entered_rx
        .recv_timeout(timeout)
        .expect("h1 enters target.clone()");

    // Arm the hasher notification and spawn h2 while h1 holds the target slot.
    notify_lookup.store(true, Ordering::Release);
    let h2 = std::thread::spawn(move || {
        let id = now(t2.open(&offer2)).map(|o| o.opened.state().resumable.target.id);
        let _ = done_tx.send(id);
    });
    looked_up_rx
        .recv_timeout(timeout)
        .expect("h2 performs map lookup while h1 is cloning");
    // Acquiring the table lock here establishes happens-before after h2 released
    // the table borrow and confirms the table remains unblocked while h1 clones.
    assert_eq!(table.len(), 1);
    assert!(
        matches!(done_rx.try_recv(), Err(mpsc::TryRecvError::Empty)),
        "h2 must wait for h1's target clone rather than returning None early"
    );

    // Release h1; both threads must complete with the valid target.
    release_tx.send(()).unwrap();
    assert_eq!(h1.join().unwrap(), 7);
    assert_eq!(done_rx.recv_timeout(timeout).unwrap(), Some(7));
    h2.join().unwrap();
}
