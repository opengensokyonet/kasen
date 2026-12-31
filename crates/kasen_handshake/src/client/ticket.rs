//! A client's session tickets.
//!
//! A client keeps the tickets servers send, each with what resuming needs,
//! and takes one out when it connects to the same target again. A ticket
//! taken out is not handed out again: a client should not reuse a ticket
//! (RFC 9001 §4.5). A [`ClientTicketStore`] keeps them per
//! [`ServerTarget`] and [`ResumptionScope`], so a ticket only resumes a
//! connection to the target and scope it came from; [`TakeOnceTicketMap`]
//! keeps them in memory.

use crate::{
    cipher_suite::CipherSuite,
    client::ServerTarget,
    clock::{Clock, elapsed},
    extension::alpn::ProtocolName,
    message::new_session_ticket::TicketLifetime,
    resumption::ResumptionScope,
    schedule::ResumptionPsk,
    verify::SubjectPublicKey,
};
use alloc::{collections::VecDeque, sync::Arc};
use bytes::Bytes;
use core::{hash::BuildHasher, time::Duration};
use hashbrown::{Equivalent, HashMap};
use nitori_sync::{SharedState as _, Synchronization};
use time::UtcDateTime;

/// A ticket a client received, with what it needs to resume with it.
///
/// A client's handshake stores independent copies of `ticket`,
/// `application_protocol` and `transport_parameters` rather than slices of
/// the received handshake message buffers.
pub struct StoredTicket {
    /// The ticket, the identity to offer.
    pub ticket: Bytes,
    /// The PSK of the ticket.
    pub psk: ResumptionPsk,
    /// The cipher suite of the connection the ticket came from; its hash
    /// must be the hash of the resumed connection's suite.
    pub suite: CipherSuite,
    /// The `ticket_age_add` of the ticket.
    pub ticket_age_add: u32,
    /// How long the server said the ticket is valid.
    pub lifetime: TicketLifetime,
    /// When the client received the ticket.
    pub received_at: UtcDateTime,
    /// Whether the ticket allows 0-RTT.
    pub early_data: bool,
    /// The application protocol of the connection the ticket came from.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// The server's transport parameters of that connection, which 0-RTT
    /// remembers (RFC 9000 §7.4.1). For record tickets this is the local
    /// state read by [`crate::profile::RecordProfile::ticket_limit`].
    pub transport_parameters: Bytes,
    /// The public key the server authenticated with on that connection,
    /// which a connection resumed with the ticket keeps as the server's
    /// identity. Preserve this value when storing and renewing tickets.
    /// Built-in verifiers share the verified path's trust information
    /// across tickets. They keep SHA-256 digests of the SPKIs, or the
    /// SPKIs themselves when the backend or distrust policy does not
    /// support digests. Reconstructing only the leaf key loses that
    /// evidence and requires a full handshake.
    pub identity: SubjectPublicKey,
    /// When the client originally authenticated the server with a
    /// certificate (not via PSK resumption). Resumed connections inherit
    /// this timestamp so continuous resumption is bounded by
    /// `max_resumption_lifetime`.
    pub authenticated_at: UtcDateTime,
}

impl StoredTicket {
    /// The obfuscated age to offer at `now`: the age in milliseconds plus
    /// `ticket_age_add`, modulo 2<sup>32</sup> (RFC 9846 §4.3.11.1).
    ///
    /// A `now` before the ticket was received counts as an age of zero.
    pub fn obfuscated_ticket_age(&self, now: UtcDateTime) -> u32 {
        let age = elapsed(self.received_at, now).unwrap_or_default();
        // The age is taken modulo 2^32 milliseconds, as the field holds it.
        (age.as_millis() as u32).wrapping_add(self.ticket_age_add)
    }

    /// Whether the ticket is past its lifetime at `now` and may not be
    /// offered (RFC 9846 §4.3.11.1). [`TicketLifetime`] is 7 days at most,
    /// the longest a client may keep a ticket (§4.7.1).
    ///
    /// A `now` before the ticket was received counts as an age of zero.
    pub fn expired(&self, now: UtcDateTime) -> bool {
        self.older_than(now, Duration::from_secs(self.lifetime.seconds().into()))
    }

    fn older_than(&self, now: UtcDateTime, limit: Duration) -> bool {
        elapsed(self.received_at, now).unwrap_or_default() >= limit
    }

    fn usable_at(
        &self,
        now: UtcDateTime,
        max_age: Duration,
        max_resumption_lifetime: Option<Duration>,
    ) -> bool {
        if self.expired(now) || self.older_than(now, max_age) {
            return false;
        }
        max_resumption_lifetime
            .is_none_or(|limit| elapsed(self.authenticated_at, now).unwrap_or_default() < limit)
    }
}

impl core::fmt::Debug for StoredTicket {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StoredTicket")
            .field("suite", &self.suite)
            .field("lifetime", &self.lifetime)
            .field("received_at", &self.received_at)
            .field("authenticated_at", &self.authenticated_at)
            .field("early_data", &self.early_data)
            .finish_non_exhaustive()
    }
}

/// Where a client keeps its tickets, per target and resumption scope.
pub trait ClientTicketStore {
    /// Takes a ticket for `target` in `scope` out of the store, or `None`
    /// when it has no usable one. The store does not hand the same ticket
    /// out again. The client may call this repeatedly to discard tickets
    /// refused by [`crate::verify::CertificateVerifier::allow_resumption`].
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket>;

    /// Keeps `ticket`, received from `target` under `scope`.
    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket);
}

impl<S: ClientTicketStore + ?Sized> ClientTicketStore for &S {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        (**self).take(target, scope)
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        (**self).store(target, scope, ticket);
    }
}

impl<S: ClientTicketStore + ?Sized> ClientTicketStore for Arc<S> {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        (**self).take(target, scope)
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        (**self).store(target, scope, ticket);
    }
}

/// Borrowed lookup key matching `(ServerTarget, ResumptionScope)` without cloning.
#[derive(Hash)]
struct TargetScopeRef<'a>(&'a ServerTarget, &'a ResumptionScope);

impl Equivalent<(ServerTarget, ResumptionScope)> for TargetScopeRef<'_> {
    fn equivalent(&self, key: &(ServerTarget, ResumptionScope)) -> bool {
        self.0 == &key.0 && self.1 == &key.1
    }
}

type TicketMap<S> = HashMap<(ServerTarget, ResumptionScope), VecDeque<StoredTicket>, S>;

/// Tickets in memory, a queue per target and resumption scope, each handed
/// out once.
///
/// `take` hands out the newest ticket of `(target, scope)` that is still
/// usable: younger than both its lifetime and the store's own maximum age,
/// by the clock `K`; the ones that are not are dropped on the way. Each
/// `(target, scope)` keeps at most a fixed number of tickets, the oldest
/// going first, and the store keeps at most
/// [`TakeOnceTicketMap::TARGET_CAPACITY`] `(target, scope)` entries, a new
/// one replacing an arbitrary one past it.
///
/// The table is shared state of the family `Y`, its entries hashed by `S`.
pub struct TakeOnceTicketMap<K, Y: Synchronization, S> {
    clock: K,
    max_age: Duration,
    max_resumption_lifetime: Option<Duration>,
    per_target: usize,
    tickets: Y::SharedState<TicketMap<S>>,
}

impl<K, Y: Synchronization, S> TakeOnceTicketMap<K, Y, S> {
    /// The most `(target, scope)` entries the store keeps tickets for.
    pub const TARGET_CAPACITY: usize = 1024;

    /// The default maximum time after full authentication during which
    /// stored tickets remain usable across continuous resumptions: 7 days.
    pub const DEFAULT_MAX_RESUMPTION_LIFETIME: Duration = Duration::from_secs(7 * 86_400);

    /// Sets the maximum time after full authentication during which stored
    /// tickets remain usable, or `None` for no limit.
    #[must_use = "use the returned value to apply the resumption lifetime limit"]
    pub fn with_max_resumption_lifetime(
        mut self,
        max_resumption_lifetime: Option<Duration>,
    ) -> Self {
        self.max_resumption_lifetime = max_resumption_lifetime;
        self
    }
}

impl<K, Y: Synchronization, S: BuildHasher + Default> TakeOnceTicketMap<K, Y, S> {
    /// A store that hands out tickets younger than `max_age` (and within
    /// `Some(Self::DEFAULT_MAX_RESUMPTION_LIFETIME)` of full
    /// authentication) and keeps at most `per_target` of them for each
    /// `(target, scope)` entry.
    pub fn new(clock: K, max_age: Duration, per_target: usize) -> Self {
        Self {
            clock,
            max_age,
            max_resumption_lifetime: Some(Self::DEFAULT_MAX_RESUMPTION_LIFETIME),
            per_target,
            tickets: Y::share(HashMap::default()),
        }
    }
}

impl<K: Clock, Y: Synchronization, S: BuildHasher> ClientTicketStore
    for TakeOnceTicketMap<K, Y, S>
{
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        let now = self.clock.now();
        let key = TargetScopeRef(target, scope);
        self.tickets.with(|tickets| {
            let queue = tickets.get_mut(&key)?;
            let found = core::iter::from_fn(|| queue.pop_back())
                .find(|ticket| ticket.usable_at(now, self.max_age, self.max_resumption_lifetime));
            if queue.is_empty() {
                tickets.remove(&key);
            }
            found
        })
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        if self.per_target == 0 {
            return;
        }
        let key = TargetScopeRef(target, scope);
        self.tickets.with(|tickets| {
            if tickets.len() >= Self::TARGET_CAPACITY
                && !tickets.contains_key(&key)
                && let Some(evicted) = tickets.keys().next().cloned()
            {
                tickets.remove(&evicted);
            }
            let queue = match tickets.get_mut(&key) {
                Some(queue) => queue,
                None => tickets.entry((target.clone(), scope.clone())).or_default(),
            };
            if queue.len() >= self.per_target {
                queue.pop_front();
            }
            queue.push_back(ticket);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{ClientTicketStore, StoredTicket, TakeOnceTicketMap};
    use crate::{
        cipher_suite::CipherSuite, client::ServerTarget, clock::ManualClock,
        message::new_session_ticket::TicketLifetime, resumption::ResumptionScope,
        schedule::ResumptionPsk, verify::SubjectPublicKey,
    };
    use alloc::vec;
    use bytes::Bytes;
    use core::time::Duration;
    use nitori_crypto::Secret;
    use nitori_sync::RefCellSynchronization;
    use std::hash::RandomState;
    use time::UtcDateTime;

    type Store<K> = TakeOnceTicketMap<K, RefCellSynchronization, RandomState>;
    type TestClock = ManualClock<RefCellSynchronization>;

    /// An Ed25519 SubjectPublicKeyInfo.
    const ED25519_SPKI: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 1, 2, 3, 4, 5, 6,
        7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 32,
    ];

    fn start() -> UtcDateTime {
        UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000)
    }

    fn ticket(byte: u8, received_at: UtcDateTime) -> StoredTicket {
        StoredTicket {
            ticket: Bytes::from(vec![byte; 8]),
            psk: ResumptionPsk::new(Secret::new(&[byte; 32]).unwrap()),
            suite: CipherSuite::TLS_AES_128_GCM_SHA256,
            ticket_age_add: 0xffff_ff00,
            lifetime: TicketLifetime::new(600).unwrap(),
            received_at,
            early_data: false,
            application_protocol: None,
            transport_parameters: Bytes::new(),
            identity: SubjectPublicKey::from_spki(ED25519_SPKI).unwrap(),
            authenticated_at: received_at,
        }
    }

    fn target(name: &str) -> ServerTarget {
        ServerTarget::from_host_name(name).unwrap()
    }

    #[test]
    fn a_ticket_is_taken_once_and_only_for_its_target() {
        let scope = ResumptionScope::empty();
        let store = Store::new(TestClock::new(start()), Duration::from_secs(3600), 4);
        store.store(&target("example.com"), &scope, ticket(1, start()));
        store.store(&target("example.com"), &scope, ticket(2, start()));
        assert!(store.take(&target("example.net"), &scope).is_none());
        assert_eq!(
            store.take(&target("Example.com"), &scope).unwrap().ticket[0],
            2
        );
        assert_eq!(
            store.take(&target("example.com"), &scope).unwrap().ticket[0],
            1
        );
        assert!(store.take(&target("example.com"), &scope).is_none());
    }

    #[test]
    fn tickets_under_same_target_are_isolated_by_resumption_scope() {
        let store = Store::new(TestClock::new(start()), Duration::from_secs(3600), 2);
        let example = target("example.com");
        let scope_a = ResumptionScope::from_static(b"v1");
        let scope_b = ResumptionScope::from_static(b"v2");

        store.store(&example, &scope_a, ticket(1, start()));
        store.store(&example, &scope_b, ticket(2, start()));

        assert!(store.take(&example, &ResumptionScope::empty()).is_none());
        assert_eq!(store.take(&example, &scope_a).unwrap().ticket[0], 1);
        assert!(store.take(&example, &scope_a).is_none());
        assert_eq!(store.take(&example, &scope_b).unwrap().ticket[0], 2);
        assert!(store.take(&example, &scope_b).is_none());
    }

    #[test]
    fn a_ticket_past_its_lifetime_or_the_maximum_age_is_dropped() {
        let scope = ResumptionScope::empty();
        let clock = TestClock::new(start());
        let store = Store::new(&clock, Duration::from_secs(300), 4);
        store.store(&target("example.com"), &scope, ticket(1, start()));
        clock.advance(Duration::from_secs(300)).unwrap();
        assert!(store.take(&target("example.com"), &scope).is_none());
        let long = Store::new(&clock, Duration::from_secs(3600), 4);
        long.store(&target("example.com"), &scope, ticket(1, start()));
        long.store(
            &target("example.com"),
            &scope,
            ticket(2, start() + Duration::from_secs(250)),
        );
        clock.advance(Duration::from_secs(400)).unwrap();
        // The newer ticket, received 450 s ago, is within its 600 s.
        assert_eq!(
            long.take(&target("example.com"), &scope).unwrap().ticket[0],
            2
        );
        assert!(long.take(&target("example.com"), &scope).is_none());
    }

    #[test]
    fn each_target_keeps_its_newest_tickets() {
        let scope = ResumptionScope::empty();
        let store = Store::new(TestClock::new(start()), Duration::from_secs(3600), 2);
        for byte in 1..=3 {
            store.store(&target("example.com"), &scope, ticket(byte, start()));
        }
        assert_eq!(
            store.take(&target("example.com"), &scope).unwrap().ticket[0],
            3
        );
        assert_eq!(
            store.take(&target("example.com"), &scope).unwrap().ticket[0],
            2
        );
        assert!(store.take(&target("example.com"), &scope).is_none());
    }

    #[test]
    fn the_obfuscated_ticket_age_adds_ticket_age_add() {
        let ticket = ticket(1, start());
        assert_eq!(ticket.obfuscated_ticket_age(start()), 0xffff_ff00);
        assert_eq!(
            ticket.obfuscated_ticket_age(start() + Duration::from_millis(0x101)),
            0x0000_0001
        );
        assert_eq!(
            ticket.obfuscated_ticket_age(start() - Duration::from_secs(1)),
            0xffff_ff00
        );
    }

    #[test]
    fn tickets_past_max_resumption_lifetime_are_dropped_unless_unlimited() {
        let scope = ResumptionScope::empty();
        let clock = TestClock::new(start());
        let store = Store::new(&clock, Duration::from_secs(3600), 4)
            .with_max_resumption_lifetime(Some(Duration::from_secs(500)));

        // Received at +400s with a 600s ticket lifetime, but authenticated at `start()`.
        let mut renewed = ticket(1, start() + Duration::from_secs(400));
        renewed.authenticated_at = start();
        store.store(&target("example.com"), &scope, renewed);

        clock.advance(Duration::from_secs(499)).unwrap();
        assert!(store.take(&target("example.com"), &scope).is_some());

        let mut renewed2 = ticket(2, start() + Duration::from_secs(400));
        renewed2.authenticated_at = start();
        store.store(&target("example.com"), &scope, renewed2);
        clock.advance(Duration::from_secs(1)).unwrap();
        // Still within ticket's own 600s lifetime (only 100s since received_at),
        // but past 500s since authenticated_at.
        assert!(store.take(&target("example.com"), &scope).is_none());

        // With `None`, total auth age is unbounded; only `received_at` + `min(lifetime, max_age)` applies.
        let unlimited =
            Store::new(&clock, Duration::from_secs(3600), 4).with_max_resumption_lifetime(None);
        let mut renewed3 = ticket(3, start() + Duration::from_secs(400));
        renewed3.authenticated_at = start();
        unlimited.store(&target("example.com"), &scope, renewed3);
        assert!(unlimited.take(&target("example.com"), &scope).is_some());
    }

    #[test]
    fn clock_rollback_does_not_fail_open_with_zero_lifetime_or_zero_resumption_window() {
        let scope = ResumptionScope::empty();
        let clock = TestClock::new(start());
        let target = target("example.com");

        let zero_window = Store::new(&clock, Duration::from_secs(3600), 4)
            .with_max_resumption_lifetime(Some(Duration::ZERO));
        zero_window.store(&target, &scope, ticket(1, start()));

        let zero_lifetime = Store::new(&clock, Duration::from_secs(3600), 4);
        let mut t = ticket(2, start());
        t.lifetime = TicketLifetime::new(0).unwrap();
        zero_lifetime.store(&target, &scope, t);

        clock.set(start() - Duration::from_secs(1));
        assert!(zero_window.take(&target, &scope).is_none());
        assert!(zero_lifetime.take(&target, &scope).is_none());
    }
}
