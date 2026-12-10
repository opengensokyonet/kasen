//! How a server issues session tickets and opens the ones clients offer.
//!
//! A [`TicketPolicy`] decides both. Issuing is one interaction per
//! connection: after the handshake, [`TicketPolicy::issuing`] begins an
//! [`Issuing`] for the session, which yields a [`TicketSlot`] for each
//! ticket to send, and the handshake seals each slot with the ticket's PSK
//! into the [`Ticket`] it sends. The handshake generates the nonce and
//! `ticket_age_add` of each ticket. Opening is one interaction per
//! ClientHello that offers PSKs: [`TicketPolicy::open`] finds the ticket an
//! identity names and returns it [`Opened`], with its PSK and the
//! [`TicketState`] it recorded.
//!
//! The handshake checks the binder, the ticket age, and that version,
//! suite and application protocol match; the connection checks that the
//! transport parameters are compatible. A policy that admits 0-RTT with
//! [`Opened::admit_early_data`] gives one necessary condition of several.
//! RFC 9846 §8 requires each server instance to accept a 0-RTT handshake at
//! most once, which the policy ensures there. Dropping an [`Opened`] means
//! nothing to the handshake: when a ticket counts as used is the policy's
//! decision.
//!
//! [`ZeroRttOnceTicketTable`] keeps tickets in memory, where the ticket is
//! the key of its entry, and spends a ticket when it admits 0-RTT with it.

use crate::{
    cipher_suite::CipherSuite,
    clock::{Clock, elapsed},
    extension::{alpn::ProtocolName, pre_shared_key::OfferedPsks, pre_shared_key::PskIndex},
    message::new_session_ticket::{TicketLifetime, TicketNonce},
    schedule::ResumptionPsk,
    vector::LengthOutOfRangeError,
    width::Width,
};
use bytes::Bytes;
use core::{
    future::{Future, Ready, ready},
    hash::BuildHasher,
    time::Duration,
};
use hashbrown::HashMap;
use nitori_crypto::{Digest, Random, RandomError, Secret};
use nitori_sync::{SharedState as _, Synchronization};
use snafu::{ResultExt, Snafu};
use time::UtcDateTime;

/// What a resumed connection must find again, as the handshake knows it
/// when it issues tickets (RFC 9846 §4.7.1, RFC 9000 §7.4.1,
/// RFC 9001 §4.6.3).
///
/// `T` is the type of the server's selected target, which carries the
/// application's configuration. Each ticket adds its own PSK,
/// `ticket_age_add` and time of issue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resumable<T> {
    /// The cipher suite of the connection.
    pub suite: CipherSuite,
    /// The negotiated application protocol.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// The selected target.
    pub target: T,
    /// The server's own transport parameters, as it sent them.
    pub transport_parameters: Bytes,
    /// When the client originally authenticated with a certificate (not via
    /// PSK resumption). Resumed connections inherit this timestamp so
    /// continuous resumption cannot extend authentication indefinitely.
    pub authenticated_at: UtcDateTime,
}

/// A ticket to send in a NewSessionTicket.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Ticket {
    lifetime: TicketLifetime,
    ticket: Bytes,
    early_data: bool,
}

impl Ticket {
    /// The ticket `ticket`, valid for `lifetime`, which allows 0-RTT when
    /// `early_data`.
    ///
    /// # Errors
    ///
    /// [`LengthOutOfRangeError`] for an empty ticket or one above 65535 bytes.
    pub fn new(
        lifetime: TicketLifetime,
        ticket: Bytes,
        early_data: bool,
    ) -> Result<Self, LengthOutOfRangeError> {
        LengthOutOfRangeError::check(ticket.len(), 1..=Width::U16.max())?;
        Ok(Self {
            lifetime,
            ticket,
            early_data,
        })
    }

    /// How long the ticket is valid.
    pub fn lifetime(&self) -> TicketLifetime {
        self.lifetime
    }

    /// The ticket, the identity a client offers to resume.
    pub fn ticket(&self) -> &Bytes {
        &self.ticket
    }

    /// Whether the ticket allows 0-RTT, which the NewSessionTicket states
    /// with `early_data`.
    pub fn early_data(&self) -> bool {
        self.early_data
    }
}

/// What a policy recorded of a ticket, found again when a client offers
/// it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TicketState<T> {
    /// The session the ticket resumes.
    pub resumable: Resumable<T>,
    /// The `ticket_age_add` of the ticket, to recover its age from the
    /// obfuscated age a client sends.
    pub ticket_age_add: u32,
    /// When the ticket was issued.
    pub issued_at: UtcDateTime,
    /// How long the ticket is valid.
    pub lifetime: TicketLifetime,
    /// Whether the ticket allows 0-RTT.
    pub early_data: bool,
}

/// What identifies a ClientHello for anti-replay: a hash the handshake
/// computes on demand over its authenticated prefix (excluding the PSK
/// binders, RFC 8446 §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ClientHelloKey(Digest);

impl ClientHelloKey {
    /// The key `hash`.
    pub fn new(hash: Digest) -> Self {
        Self(hash)
    }

    /// The hash.
    pub fn hash(&self) -> &Digest {
        &self.0
    }
}

/// How a server issues tickets and opens offered ones.
///
/// `T` is the type of the server's selected target.
pub trait TicketPolicy<T> {
    /// The issuing of tickets on one connection.
    type Issuing: Issuing;

    /// A ticket the policy recognized.
    type Opened: Opened<T>;

    /// The opening of the PSKs of one ClientHello.
    type Opening<'a, B: 'a>: Future<Output = Option<(PskIndex, Self::Opened)>> + 'a
    where
        Self: 'a;

    /// Begins issuing tickets for `session`.
    fn issuing(&self, session: &Resumable<T>) -> Self::Issuing;

    /// Finds a ticket among `offered`: the index of the identity that names
    /// it, with the ticket opened, or `None` when no identity names a
    /// ticket the policy accepts, for example one that expired.
    fn open<'a, B: AsRef<[u8]> + 'a>(&'a self, offered: &'a OfferedPsks<B>)
    -> Self::Opening<'a, B>;
}

/// The issuing of tickets on one connection.
pub trait Issuing {
    /// A ticket to seal.
    type Slot: TicketSlot;

    /// Waiting for the next ticket.
    type Next<'a>: Future<Output = Option<Self::Slot>> + 'a
    where
        Self: 'a;

    /// The next ticket to send, or `None` when the policy sends no more on
    /// this connection.
    fn next(&mut self) -> Self::Next<'_>;
}

/// One ticket to send, waiting for its secret.
pub trait TicketSlot {
    /// A failure to seal.
    type Error;

    /// Sealing in progress; it holds what it needs of the arguments.
    type Sealing: Future<Output = Result<Ticket, Self::Error>>;

    /// Seals `psk`, the PSK of the ticket with `nonce`, with the ticket's
    /// `ticket_age_add`: for a stateless ticket, encrypts them into the
    /// ticket; for a stateful one, stores them under the ticket.
    fn seal<N: AsRef<[u8]>>(
        self,
        psk: ResumptionPsk,
        nonce: &TicketNonce<N>,
        ticket_age_add: u32,
    ) -> Self::Sealing;
}

/// A ticket a policy recognized in a ClientHello.
pub trait Opened<T> {
    /// Deciding on 0-RTT.
    type Admitting: Future<Output = bool>;

    /// The PSK of the ticket.
    fn psk(&self) -> &ResumptionPsk;

    /// What the policy recorded of the ticket.
    fn state(&self) -> &TicketState<T>;

    /// Whether the policy lets 0-RTT in with this ticket for the
    /// ClientHello keyed by `hello`. A `true` from the same server instance
    /// comes at most once for one 0-RTT handshake (RFC 9846 §8).
    ///
    /// `hello` computes the [`ClientHelloKey`] on demand over the
    /// authenticated portion of the ClientHello (excluding the PSK
    /// binders, RFC 8446 §8.2), so policies that do not key on it avoid
    /// hashing.
    fn admit_early_data(self, hello: impl FnOnce() -> ClientHelloKey) -> Self::Admitting;
}

/// What [`ZeroRttOnceTicketTable`] does when sealing a ticket finds the
/// table full after sweeping expired entries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TableFullPolicy {
    /// Skip storing the new ticket and return [`SealTicketError::TableFull`].
    #[default]
    Skip,
    /// Evict the oldest inserted entry (by insertion order) to make room
    /// for the new ticket; if `capacity` is 0, still returns
    /// [`SealTicketError::TableFull`].
    EvictOldest,
}

/// Computes the whole seconds remaining until `authenticated_at +
/// max_resumption_lifetime` at `now`, returning `None` if less than 1 second
/// remains (or [`TicketLifetime::MAX`] when unlimited).
pub(crate) fn remaining_resumption_seconds(
    authenticated_at: UtcDateTime,
    now: UtcDateTime,
    max_resumption_lifetime: Option<Duration>,
) -> Option<u32> {
    let Some(limit) = max_resumption_lifetime else {
        return Some(TicketLifetime::MAX.seconds());
    };
    let age = elapsed(authenticated_at, now).unwrap_or_default();
    let remaining = limit.checked_sub(age)?;
    let secs = remaining.as_secs();
    if secs == 0 {
        return None;
    }
    Some(
        u32::try_from(secs)
            .unwrap_or(TicketLifetime::MAX.seconds())
            .min(TicketLifetime::MAX.seconds()),
    )
}

/// The length of the tickets of a [`ZeroRttOnceTicketTable`].
const TICKET_LEN: usize = 16;

/// Tickets kept in memory, each a random key of its entry, and spent when
/// they admit 0-RTT.
///
/// Each connection gets a fixed number of tickets with a fixed lifetime,
/// capped by the remaining `max_resumption_lifetime` since the session's
/// original full authentication (7 days by default). Opening finds the first
/// offered identity that names an entry that has not expired; it does not
/// spend the ticket, so a ticket resumes without 0-RTT until it expires.
/// Admitting 0-RTT removes the entry, so that a ticket admits 0-RTT once at
/// most; it admits only when the ticket allows 0-RTT. Clones share the
/// table, which holds at most a fixed number of entries: past it, after
/// sweeping expired ones, behavior is governed by [`TableFullPolicy`]
/// (skipping and returning [`SealTicketError::TableFull`] by default).
///
/// `R` generates the tickets and `K` tells the time. The table is shared
/// state of the family `Y`, its tickets hashed by `S`.
pub struct ZeroRttOnceTicketTable<T, R, K, Y: Synchronization, S> {
    entries: Y::SharedState<TableEntries<T, S>>,
    random: R,
    clock: K,
    settings: TableSettings,
}

/// The entries of a [`ZeroRttOnceTicketTable`], by ticket, with an insertion
/// sequence counter for oldest-entry eviction.
struct TableEntries<T, S> {
    map: HashMap<[u8; TICKET_LEN], Entry<T>, S>,
    next_sequence: u64,
}

impl<T, S: BuildHasher + Default> Default for TableEntries<T, S> {
    fn default() -> Self {
        Self {
            map: HashMap::default(),
            next_sequence: 0,
        }
    }
}

/// The fixed choices of a [`ZeroRttOnceTicketTable`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableSettings {
    tickets_per_connection: usize,
    lifetime: TicketLifetime,
    early_data: bool,
    capacity: usize,
    full_policy: TableFullPolicy,
    max_resumption_lifetime: Option<Duration>,
}

struct Entry<T> {
    sequence: u64,
    psk: StoredPsk,
    state: TicketState<T>,
}

/// The PSK of an entry, kept as a [`Secret`], which a [`ResumptionPsk`]
/// does not give up.
struct StoredPsk(Secret);

impl From<ResumptionPsk> for StoredPsk {
    fn from(psk: ResumptionPsk) -> Self {
        // invariant: the bytes come from a `Secret`.
        Self(Secret::new(psk.secret().as_bytes()).expect("a PSK fits a secret"))
    }
}

impl StoredPsk {
    fn copy(&self) -> ResumptionPsk {
        // invariant: the bytes come from a `Secret`.
        ResumptionPsk::new(Secret::new(self.0.as_bytes()).expect("a PSK fits a secret"))
    }
}

impl<T> Entry<T> {
    fn expired(&self, now: UtcDateTime, max_resumption_lifetime: Option<Duration>) -> bool {
        let lifetime = Duration::from_secs(u64::from(self.state.lifetime.seconds()));
        if elapsed(self.state.issued_at, now).is_some_and(|age| age >= lifetime) {
            return true;
        }
        max_resumption_lifetime.is_some_and(|limit| {
            elapsed(self.state.resumable.authenticated_at, now).is_some_and(|age| age >= limit)
        })
    }
}

impl<T, R, K, Y: Synchronization, S: BuildHasher + Default> ZeroRttOnceTicketTable<T, R, K, Y, S> {
    /// A table that issues `tickets_per_connection` tickets valid for
    /// `lifetime`, which allow 0-RTT when `early_data`, and holds at most
    /// `capacity` of them.
    ///
    /// Defaults to [`TableFullPolicy::Skip`] when full and
    /// `Some(Self::DEFAULT_MAX_RESUMPTION_LIFETIME)` (7 days) for the
    /// absolute resumption window.
    pub fn new(
        random: R,
        clock: K,
        tickets_per_connection: usize,
        lifetime: TicketLifetime,
        early_data: bool,
        capacity: usize,
    ) -> Self {
        Self {
            entries: Y::share(TableEntries::default()),
            random,
            clock,
            settings: TableSettings {
                tickets_per_connection,
                lifetime,
                early_data,
                capacity,
                full_policy: TableFullPolicy::Skip,
                max_resumption_lifetime: Some(Self::DEFAULT_MAX_RESUMPTION_LIFETIME),
            },
        }
    }
}

impl<T, R, K, Y: Synchronization, S> ZeroRttOnceTicketTable<T, R, K, Y, S> {
    /// The default maximum time over which resumed connections can continue
    /// to issue new tickets without re-authenticating: 7 days.
    pub const DEFAULT_MAX_RESUMPTION_LIFETIME: Duration = Duration::from_secs(7 * 86_400);

    /// Sets what the table does when sealing finds it full after sweeping
    /// expired entries.
    pub fn with_full_policy(mut self, policy: TableFullPolicy) -> Self {
        self.settings.full_policy = policy;
        self
    }

    /// Sets the maximum time after full authentication during which resumed
    /// connections may continue to issue tickets and resume, or `None` for
    /// no limit.
    pub fn with_max_resumption_lifetime(
        mut self,
        max_resumption_lifetime: Option<Duration>,
    ) -> Self {
        self.settings.max_resumption_lifetime = max_resumption_lifetime;
        self
    }

    /// The number of tickets the table holds, expired ones included until
    /// they are found or swept.
    pub fn len(&self) -> usize {
        self.entries.with(|entries| entries.map.len())
    }

    /// Whether the table holds no ticket.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T, R: Clone, K: Clone, Y: Synchronization, S> Clone for ZeroRttOnceTicketTable<T, R, K, Y, S> {
    fn clone(&self) -> Self {
        Self {
            entries: self.entries.clone(),
            random: self.random.clone(),
            clock: self.clock.clone(),
            settings: self.settings,
        }
    }
}

impl<T, R, K, Y, S> TicketPolicy<T> for ZeroRttOnceTicketTable<T, R, K, Y, S>
where
    T: Clone,
    R: Random + Clone,
    K: Clock + Clone,
    Y: Synchronization,
    S: BuildHasher,
{
    type Issuing = TableIssuing<T, R, K, Y, S>;
    type Opened = TableOpened<T, Y, S>;
    type Opening<'a, B: 'a>
        = Ready<Option<(PskIndex, TableOpened<T, Y, S>)>>
    where
        Self: 'a;

    fn issuing(&self, session: &Resumable<T>) -> TableIssuing<T, R, K, Y, S> {
        TableIssuing {
            table: self.clone(),
            resumable: session.clone(),
            remaining: self.settings.tickets_per_connection,
        }
    }

    fn open<'a, B: AsRef<[u8]> + 'a>(
        &'a self,
        offered: &'a OfferedPsks<B>,
    ) -> Self::Opening<'a, B> {
        let now = self.clock.now();
        let max_resumption_lifetime = self.settings.max_resumption_lifetime;
        let found = self.entries.with(|entries| {
            offered
                .identities()
                .iter()
                .enumerate()
                .find_map(|(index, identity)| {
                    let key = <[u8; TICKET_LEN]>::try_from(identity.identity().as_ref()).ok()?;
                    let entry = entries.map.get(&key)?;
                    if entry.expired(now, max_resumption_lifetime) {
                        entries.map.remove(&key);
                        return None;
                    }
                    // invariant: `PreSharedKey` holds at most 65535 bytes of
                    // identities, so the index fits in `u16`.
                    let index = PskIndex::new(u16::try_from(index).expect("index of an identity"));
                    let opened = TableOpened {
                        entries: self.entries.clone(),
                        key,
                        psk: entry.psk.copy(),
                        state: entry.state.clone(),
                    };
                    Some((index, opened))
                })
        });
        ready(found)
    }
}

/// The issuing of a [`ZeroRttOnceTicketTable`] on one connection.
pub struct TableIssuing<T, R, K, Y: Synchronization, S> {
    table: ZeroRttOnceTicketTable<T, R, K, Y, S>,
    resumable: Resumable<T>,
    remaining: usize,
}

impl<T, R, K, Y, S> Issuing for TableIssuing<T, R, K, Y, S>
where
    T: Clone,
    R: Random + Clone,
    K: Clock + Clone,
    Y: Synchronization,
    S: BuildHasher,
{
    type Slot = TableSlot<T, R, K, Y, S>;
    type Next<'a>
        = Ready<Option<TableSlot<T, R, K, Y, S>>>
    where
        Self: 'a;

    fn next(&mut self) -> Self::Next<'_> {
        if self.remaining == 0 {
            return ready(None);
        }
        let now = self.table.clock.now();
        if remaining_resumption_seconds(
            self.resumable.authenticated_at,
            now,
            self.table.settings.max_resumption_lifetime,
        )
        .is_none()
        {
            self.remaining = 0;
            return ready(None);
        }
        self.remaining -= 1;
        ready(Some(TableSlot {
            table: self.table.clone(),
            resumable: self.resumable.clone(),
        }))
    }
}

/// One ticket of a [`ZeroRttOnceTicketTable`], stored when it is sealed.
pub struct TableSlot<T, R, K, Y: Synchronization, S> {
    table: ZeroRttOnceTicketTable<T, R, K, Y, S>,
    resumable: Resumable<T>,
}

impl<T, R: Random, K: Clock, Y: Synchronization, S: BuildHasher> TicketSlot
    for TableSlot<T, R, K, Y, S>
{
    type Error = SealTicketError;
    type Sealing = Ready<Result<Ticket, SealTicketError>>;

    fn seal<N: AsRef<[u8]>>(
        self,
        psk: ResumptionPsk,
        _nonce: &TicketNonce<N>,
        ticket_age_add: u32,
    ) -> Self::Sealing {
        ready(self.store(psk, ticket_age_add))
    }
}

impl<T, R: Random, K: Clock, Y: Synchronization, S: BuildHasher> TableSlot<T, R, K, Y, S> {
    fn store(self, psk: ResumptionPsk, ticket_age_add: u32) -> Result<Ticket, SealTicketError> {
        let key: [u8; TICKET_LEN] = self
            .table
            .random
            .random()
            .context(seal_ticket_error::RandomSnafu)?;
        let settings = self.table.settings;
        let now = self.table.clock.now();
        let Some(remaining_secs) = remaining_resumption_seconds(
            self.resumable.authenticated_at,
            now,
            settings.max_resumption_lifetime,
        ) else {
            // If the absolute resumption window elapsed between `next` and
            // `seal`, issue a zero-lifetime ticket without storing it so the
            // peer discards it.
            return Ok(Ticket::new(
                TicketLifetime::new(0).expect("0 fits TicketLifetime"),
                Bytes::copy_from_slice(&key),
                settings.early_data,
            )
            // invariant: the key is 16 bytes, within 1..=65535.
            .expect("a 16-byte ticket"));
        };
        let lifetime = TicketLifetime::new(settings.lifetime.seconds().min(remaining_secs))
            // invariant: `remaining_secs <= TicketLifetime::MAX.seconds()`.
            .expect("clamped lifetime fits TicketLifetime");
        let state = TicketState {
            resumable: self.resumable,
            ticket_age_add,
            issued_at: now,
            lifetime,
            early_data: settings.early_data,
        };
        self.table.entries.with(|entries| {
            if entries.map.len() >= settings.capacity {
                entries
                    .map
                    .retain(|_, entry| !entry.expired(now, settings.max_resumption_lifetime));
            }
            if entries.map.len() >= settings.capacity {
                match settings.full_policy {
                    TableFullPolicy::Skip => return seal_ticket_error::TableFullSnafu.fail(),
                    TableFullPolicy::EvictOldest => {
                        if settings.capacity == 0 {
                            return seal_ticket_error::TableFullSnafu.fail();
                        }
                        while entries.map.len() >= settings.capacity {
                            let Some(oldest_key) = entries
                                .map
                                .iter()
                                .min_by_key(|(_, entry)| entry.sequence)
                                .map(|(existing, _)| *existing)
                            else {
                                return seal_ticket_error::TableFullSnafu.fail();
                            };
                            entries.map.remove(&oldest_key);
                        }
                    }
                }
            }
            let sequence = entries.next_sequence;
            entries.next_sequence += 1;
            entries.map.insert(
                key,
                Entry {
                    sequence,
                    psk: psk.into(),
                    state,
                },
            );
            Ok(())
        })?;
        // invariant: the key is 16 bytes, within 1..=65535.
        Ok(
            Ticket::new(lifetime, Bytes::copy_from_slice(&key), settings.early_data)
                .expect("a 16-byte ticket"),
        )
    }
}

/// A ticket of a [`ZeroRttOnceTicketTable`] could not be stored.
#[derive(Debug, Snafu)]
#[snafu(module(seal_ticket_error), visibility(pub(crate)))]
pub enum SealTicketError {
    /// The ticket could not be generated.
    #[snafu(display("ticket generation failed"))]
    Random {
        /// The failure of the random source.
        source: RandomError,
    },
    /// The table holds as many unexpired tickets as it may.
    #[snafu(display("ticket table full"))]
    TableFull,
}

/// A ticket of a [`ZeroRttOnceTicketTable`] that a ClientHello offered.
pub struct TableOpened<T, Y: Synchronization, S> {
    entries: Y::SharedState<TableEntries<T, S>>,
    key: [u8; TICKET_LEN],
    psk: ResumptionPsk,
    state: TicketState<T>,
}

impl<T, Y: Synchronization, S: BuildHasher> Opened<T> for TableOpened<T, Y, S> {
    type Admitting = Ready<bool>;

    fn psk(&self) -> &ResumptionPsk {
        &self.psk
    }

    fn state(&self) -> &TicketState<T> {
        &self.state
    }

    fn admit_early_data(self, _hello: impl FnOnce() -> ClientHelloKey) -> Ready<bool> {
        let spent = self
            .entries
            .with(|entries| entries.map.remove(&self.key).is_some());
        ready(spent && self.state.early_data)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ClientHelloKey, Issuing, Opened, Resumable, SealTicketError, TableFullPolicy, TicketPolicy,
        TicketSlot, ZeroRttOnceTicketTable,
    };
    use crate::{
        cipher_suite::CipherSuite,
        clock::{Clock as _, ManualClock},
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
}
