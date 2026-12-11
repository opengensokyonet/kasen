use super::{
    ClientHelloKey, Issuing, Opened, Resumable, SealTicketError, TableFullPolicy, TicketPolicy,
    TicketSlot, ZeroRttOnceTicketTable,
};
use crate::{
    cipher_suite::CipherSuite,
    clock::{Clock as _, ManualClock},
    engine::ResumptionScope,
    extension::pre_shared_key::{OfferedPsks, PskBinderEntry, PskIdentity, PskIndex},
    message::new_session_ticket::{TicketLifetime, TicketNonce},
    schedule::ResumptionPsk,
    test_support::ready_now as now,
};
use alloc::sync::Arc;
use bytes::Bytes;
use core::time::Duration;
use nitori_crypto::{Digest, HashAlgorithm, Secret};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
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
    now(slot.seal(psk(byte), &nonce, 0x0102_0304))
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
    let a = now(first.seal(psk(1), &nonce, 1)).unwrap();
    let b = now(second.seal(psk(2), &nonce, 2)).unwrap();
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
    let (index, opened) = now(table.open(&offered(&[b"unknown", &ticket]))).unwrap();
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
    let (_, first) = now(table.open(&offered(&[&ticket]))).unwrap();
    let (_, second) = now(table.open(&offered(&[&ticket]))).unwrap();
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
    let (_, opened) = now(table.open(&offered(&[&ticket]))).unwrap();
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
        now(slot.seal(psk(2), &nonce, 0)),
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
    let (_, opened) = now(table.open(&offered(&[&ticket]))).unwrap();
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
    let ticket = now(slot.seal(psk(1), &TicketNonce::new([1]).unwrap(), 1)).unwrap();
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
    let ticket = now(slot.seal(psk(2), &TicketNonce::new([2]).unwrap(), 2)).unwrap();
    assert_eq!(ticket.lifetime().seconds(), 3600);
    assert!(now(unlimited.open(&offered(&[ticket.ticket()]))).is_some());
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
        now(slot.seal(psk(4), &TicketNonce::new([4]).unwrap(), 4)),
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
    let sealed = now(slot.seal(psk(3), &TicketNonce::new([3]).unwrap(), 3)).unwrap();
    assert_eq!(sealed.lifetime().seconds(), 0);
    // Reset clock within `kept`'s window (issued at `start`, limit 10s -> at start+5s still valid).
    clk.set(start + Duration::from_secs(5));
    assert_eq!(raced.len(), 1);
    assert!(now(raced.open(&offered(&[&kept]))).is_some());
}
