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
    resumption::ResumptionScope,
    schedule::ResumptionPsk,
    vector::LengthOutOfRangeError,
    width::Width,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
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
    /// The resumption scope under which tickets for this session are issued
    /// and opened.
    pub scope: ResumptionScope,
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
/// binders, RFC 9846 §8.2).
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

/// A ticket recognized among the PSK identities in one ClientHello.
/// The server still has to check the binder before resuming.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpenedTicket<O> {
    /// Position of the ticket identity in the client's `pre_shared_key` list.
    pub index: PskIndex,
    /// The ticket policy's [`Opened`] value for that identity.
    pub opened: O,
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
    type Opening<'a, B: 'a>: Future<Output = Option<OpenedTicket<Self::Opened>>> + 'a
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
    ///
    /// `remaining` is how long the session may still be resumed. The client is
    /// told no longer lifetime than that, and a shorter one when sealing takes
    /// time, so a policy that keeps the ticket's lifetime caps it with
    /// [`RemainingResumption::cap`].
    ///
    /// The future may be dropped before it answers, when the connection
    /// closes. The ticket is not sent then.
    fn seal<N: AsRef<[u8]>>(
        self,
        psk: ResumptionPsk,
        nonce: &TicketNonce<N>,
        ticket_age_add: u32,
        remaining: RemainingResumption,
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
    /// binders, RFC 9846 §8.2), so policies that do not key on it avoid
    /// hashing.
    ///
    /// The future may be dropped before it answers, when the connection
    /// closes. No 0-RTT is let in then, and the ticket may count as used.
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

/// How long tickets of a session may still be valid: the whole seconds from
/// now until `max_resumption_lifetime` after the client authenticated with a
/// certificate, at least 1 and at most [`TicketLifetime::MAX`]
/// (RFC 9846 §4.7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemainingResumption(TicketLifetime);

impl RemainingResumption {
    /// What remains at `now` for a client that authenticated at
    /// `authenticated_at`, or `None` when less than 1 second does, so no
    /// ticket may be issued. Without a limit, [`TicketLifetime::MAX`].
    pub fn at(
        authenticated_at: UtcDateTime,
        now: UtcDateTime,
        max_resumption_lifetime: Option<Duration>,
    ) -> Option<Self> {
        let Some(limit) = max_resumption_lifetime else {
            return Some(Self(TicketLifetime::MAX));
        };
        let age = elapsed(authenticated_at, now).unwrap_or_default();
        let secs = limit.checked_sub(age)?.as_secs();
        if secs == 0 {
            return None;
        }
        let secs = u32::try_from(secs)
            .unwrap_or(TicketLifetime::MAX.seconds())
            .min(TicketLifetime::MAX.seconds());
        // invariant: `secs <= TicketLifetime::MAX.seconds()`.
        Some(Self(
            TicketLifetime::new(secs).expect("within TicketLifetime::MAX"),
        ))
    }

    /// `lifetime`, or what remains when that is shorter.
    pub fn cap(self, lifetime: TicketLifetime) -> TicketLifetime {
        if lifetime.seconds() > self.0.seconds() {
            self.0
        } else {
            lifetime
        }
    }
}

/// The length of the tickets of a [`ZeroRttOnceTicketTable`].
const TICKET_LEN: usize = 16;

/// Tickets kept in memory, each a random key of its entry, and spent when
/// they admit 0-RTT.
///
/// Each connection gets a fixed number of tickets with a fixed lifetime,
/// capped by what remains of `max_resumption_lifetime` since the session's
/// original full authentication (7 days by default), both the table's own and
/// the handshake's. Opening finds the first offered identity that names an
/// entry that has not expired; it does not spend the ticket, so a ticket
/// resumes without 0-RTT until it expires. Admitting 0-RTT removes the entry,
/// so that a ticket admits 0-RTT once at most; it admits only when the ticket
/// allows 0-RTT. Clones share the table, which holds at most a fixed number of entries: past it, after
/// sweeping expired ones, behavior is governed by [`TableFullPolicy`]
/// (skipping and returning [`SealTicketError::TableFull`] by default).
///
/// `R` generates the tickets and `K` tells the time. The table is shared
/// state of the family `Y`, its tickets hashed by `S`.
///
/// # Reentrancy
///
/// [`TicketPolicy::open`] evaluates each offered identity's `AsRef<[u8]>` and
/// clones `T` outside the table's own borrow, so they may query or mutate the
/// table (for example calling [`len`](Self::len), sealing, or opening another
/// ticket). However, each stored `T` is synchronized by `Y::SharedState<T>` so
/// concurrent openings of the same ticket wait rather than miss while keeping
/// `T: Send` (without requiring `T: Sync`); consequently `T::clone` must not
/// recursively reopen the same ticket that is currently being cloned, and `S`
/// (`BuildHasher`) must not reenter the table.
pub struct ZeroRttOnceTicketTable<T, R, K, Y: Synchronization, S> {
    entries: Y::SharedState<TableEntries<T, Y, S>>,
    random: R,
    clock: K,
    settings: TableSettings,
}

/// The entries of a [`ZeroRttOnceTicketTable`], by ticket, with the orders in
/// which they are evicted and expire, so that neither reads the whole table.
///
/// Entries come and go only through `insert` and `remove`, which keep every
/// index holding exactly the entries of `map`, but for `by_expiry`, which
/// leaves out those without a [`Entry::lifetime_end`].
struct TableEntries<T, Y: Synchronization, S> {
    map: HashMap<[u8; TICKET_LEN], Entry<T, Y>, S>,
    /// The ticket of each entry by insertion sequence, oldest first.
    by_sequence: BTreeMap<u64, [u8; TICKET_LEN]>,
    /// The end of the ticket_lifetime of each entry, with its sequence.
    by_expiry: BTreeSet<(UtcDateTime, u64)>,
    /// When the session of each entry authenticated, with its sequence. The
    /// end of the resumption window depends on the settings of the table that
    /// asks, but follows this order under any of them.
    by_authentication: BTreeSet<(UtcDateTime, u64)>,
    next_sequence: u64,
}

impl<T, Y: Synchronization, S: BuildHasher + Default> Default for TableEntries<T, Y, S> {
    fn default() -> Self {
        Self {
            map: HashMap::default(),
            by_sequence: BTreeMap::new(),
            by_expiry: BTreeSet::new(),
            by_authentication: BTreeSet::new(),
            next_sequence: 0,
        }
    }
}

impl<T, Y: Synchronization, S: BuildHasher> TableEntries<T, Y, S> {
    fn insert(&mut self, key: [u8; TICKET_LEN], entry: Entry<T, Y>) -> Option<Entry<T, Y>> {
        let replaced = self.remove(&key);
        self.by_sequence.insert(entry.sequence, key);
        if let Some(end) = entry.lifetime_end() {
            self.by_expiry.insert((end, entry.sequence));
        }
        self.by_authentication
            .insert((entry.meta.authenticated_at, entry.sequence));
        self.map.insert(key, entry);
        replaced
    }

    fn remove(&mut self, key: &[u8; TICKET_LEN]) -> Option<Entry<T, Y>> {
        let entry = self.map.remove(key)?;
        self.by_sequence.remove(&entry.sequence);
        if let Some(end) = entry.lifetime_end() {
            self.by_expiry.remove(&(end, entry.sequence));
        }
        self.by_authentication
            .remove(&(entry.meta.authenticated_at, entry.sequence));
        Some(entry)
    }

    fn remove_matching(&mut self, key: &[u8; TICKET_LEN], sequence: u64) -> Option<Entry<T, Y>> {
        if self.map.get(key).is_some_and(|e| e.sequence == sequence) {
            self.remove(key)
        } else {
            None
        }
    }

    fn remove_sequence(&mut self, sequence: u64, retired: &mut Vec<Entry<T, Y>>) {
        // invariant: every sequence in an index is in `by_sequence`.
        let key = self.by_sequence[&sequence];
        retired.extend(self.remove(&key));
    }

    /// Removes the oldest inserted entry; `false` when there is none.
    fn evict_oldest(&mut self, retired: &mut Vec<Entry<T, Y>>) -> bool {
        let Some((_, &key)) = self.by_sequence.first_key_value() else {
            return false;
        };
        retired.extend(self.remove(&key));
        true
    }

    /// Removes exactly the entries that are [`Entry::expired`].
    fn sweep(
        &mut self,
        now: UtcDateTime,
        max_resumption_lifetime: Option<Duration>,
        retired: &mut Vec<Entry<T, Y>>,
    ) {
        // A stored lifetime is not zero, so it has passed once `now` reaches
        // its end, and not while the clock reads earlier than the issue.
        while let Some(&(end, sequence)) = self.by_expiry.first()
            && end <= now
        {
            self.remove_sequence(sequence, retired);
        }
        let Some(limit) = max_resumption_lifetime else {
            return;
        };
        // The earlier a session authenticated, the older it is, so the
        // entries past the window come first.
        while let Some(&(authenticated_at, sequence)) = self.by_authentication.first()
            && has_passed(authenticated_at, limit, now)
        {
            self.remove_sequence(sequence, retired);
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

/// All fields of a [`TicketState`] except the caller's target `T`.
///
/// Cloning this metadata executes only internal crate code, so a table borrow
/// can copy it without invoking user `Clone` implementations.
#[derive(Clone)]
struct EntryMeta {
    suite: CipherSuite,
    application_protocol: Option<ProtocolName<Bytes>>,
    transport_parameters: Bytes,
    scope: ResumptionScope,
    authenticated_at: UtcDateTime,
    ticket_age_add: u32,
    issued_at: UtcDateTime,
    lifetime: TicketLifetime,
    early_data: bool,
}

impl EntryMeta {
    fn from_state<T>(state: TicketState<T>) -> (Self, T) {
        let Resumable {
            suite,
            application_protocol,
            target,
            transport_parameters,
            scope,
            authenticated_at,
        } = state.resumable;
        let meta = Self {
            suite,
            application_protocol,
            transport_parameters,
            scope,
            authenticated_at,
            ticket_age_add: state.ticket_age_add,
            issued_at: state.issued_at,
            lifetime: state.lifetime,
            early_data: state.early_data,
        };
        (meta, target)
    }

    fn into_state<T>(self, target: T) -> TicketState<T> {
        TicketState {
            resumable: Resumable {
                suite: self.suite,
                application_protocol: self.application_protocol,
                target,
                transport_parameters: self.transport_parameters,
                scope: self.scope,
                authenticated_at: self.authenticated_at,
            },
            ticket_age_add: self.ticket_age_add,
            issued_at: self.issued_at,
            lifetime: self.lifetime,
            early_data: self.early_data,
        }
    }
}

struct Entry<T, Y: Synchronization> {
    sequence: u64,
    psk: StoredPsk,
    meta: EntryMeta,
    /// Kept in its own synchronized slot so opening can clone `T` outside the
    /// table borrow while preserving `T: Send` (not `T: Sync`) under mutex
    /// synchronization.
    target: Y::SharedState<T>,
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

/// Whether `span` has passed since `since` at `now`. A clock that reads
/// earlier than `since` counts as no time, so a zero span has still passed.
fn has_passed(since: UtcDateTime, span: Duration, now: UtcDateTime) -> bool {
    elapsed(since, now).unwrap_or_default() >= span
}

impl<T, Y: Synchronization> Entry<T, Y> {
    /// When the ticket_lifetime ends, or `None` when that is past the range
    /// of [`UtcDateTime`], which no clock reaches.
    fn lifetime_end(&self) -> Option<UtcDateTime> {
        let seconds = i64::from(self.meta.lifetime.seconds());
        self.meta
            .issued_at
            .checked_add(time::Duration::seconds(seconds))
    }

    fn expired(&self, now: UtcDateTime, max_resumption_lifetime: Option<Duration>) -> bool {
        let lifetime = Duration::from_secs(u64::from(self.meta.lifetime.seconds()));
        has_passed(self.meta.issued_at, lifetime, now)
            || max_resumption_lifetime
                .is_some_and(|limit| has_passed(self.meta.authenticated_at, limit, now))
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
        = Ready<Option<OpenedTicket<Self::Opened>>>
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
        let found = offered
            .identities()
            .iter()
            .enumerate()
            .find_map(|(index, identity)| {
                let key = <[u8; TICKET_LEN]>::try_from(identity.identity().as_ref()).ok()?;
                // Keep displaced entries and target clones outside the table borrow,
                // as both dropping and cloning the target may reenter the table.
                let mut retired = None;
                let entry = self.entries.with(|entries| {
                    let entry = entries.map.get(&key)?;
                    if entry.expired(now, max_resumption_lifetime) {
                        retired = entries.remove(&key);
                        return None;
                    }
                    Some((
                        entry.sequence,
                        entry.psk.copy(),
                        entry.meta.clone(),
                        entry.target.clone(),
                    ))
                });
                drop(retired);
                let (sequence, psk, meta, target) = entry?;
                let target = target.with(|target| target.clone());
                // An identity occupies several bytes of a u16-length vector.
                let index = PskIndex::new(u16::try_from(index).expect("index of an identity"));
                let opened = TableOpened {
                    entries: self.entries.clone(),
                    key,
                    sequence,
                    psk,
                    state: meta.into_state(target),
                };
                Some(OpenedTicket { index, opened })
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
        if self.table.settings.lifetime.seconds() == 0
            || RemainingResumption::at(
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
        remaining: RemainingResumption,
    ) -> Self::Sealing {
        ready(self.store(psk, ticket_age_add, remaining))
    }
}

impl<T, R: Random, K: Clock, Y: Synchronization, S: BuildHasher> TableSlot<T, R, K, Y, S> {
    fn store(
        self,
        psk: ResumptionPsk,
        ticket_age_add: u32,
        remaining: RemainingResumption,
    ) -> Result<Ticket, SealTicketError> {
        let settings = self.table.settings;
        let now = self.table.clock.now();
        let lifetime = RemainingResumption::at(
            self.resumable.authenticated_at,
            now,
            settings.max_resumption_lifetime,
        )
        .map(|of_table| remaining.cap(of_table.cap(settings.lifetime)))
        .filter(|lifetime| lifetime.seconds() != 0);
        let Some(lifetime) = lifetime else {
            // If the configured lifetime is zero or the absolute resumption
            // window elapsed between `next` and `seal`, return a zero-lifetime
            // ticket without touching the table or evicting existing entries.
            return Ok(Ticket::new(
                TicketLifetime::new(0).expect("0 fits TicketLifetime"),
                Bytes::from_static(&[0; TICKET_LEN]),
                settings.early_data,
            )
            // invariant: `TICKET_LEN` is 16 bytes, within 1..=65535.
            .expect("a 16-byte ticket"));
        };
        let key: [u8; TICKET_LEN] = self
            .table
            .random
            .random()
            .context(seal_ticket_error::RandomSnafu)?;
        let mut pending = Some(TicketState {
            resumable: self.resumable,
            ticket_age_add,
            issued_at: now,
            lifetime,
            early_data: settings.early_data,
        });
        // Release displaced targets only after the table borrow ends.
        let mut retired = Vec::new();
        self.table.entries.with(|entries| {
            let sequence = entries.next_sequence;
            let Some(next) = sequence.checked_add(1) else {
                return seal_ticket_error::TableFullSnafu.fail();
            };
            if entries.map.len() >= settings.capacity {
                entries.sweep(now, settings.max_resumption_lifetime, &mut retired);
            }
            if entries.map.len() >= settings.capacity {
                match settings.full_policy {
                    TableFullPolicy::Skip => return seal_ticket_error::TableFullSnafu.fail(),
                    TableFullPolicy::EvictOldest => {
                        if settings.capacity == 0 {
                            return seal_ticket_error::TableFullSnafu.fail();
                        }
                        while entries.map.len() >= settings.capacity {
                            if !entries.evict_oldest(&mut retired) {
                                return seal_ticket_error::TableFullSnafu.fail();
                            }
                        }
                    }
                }
            }
            // Only this successful path takes the target.
            let (meta, target) = EntryMeta::from_state(pending.take().expect("one insertion"));
            retired.extend(entries.insert(
                key,
                Entry {
                    sequence,
                    psk: psk.into(),
                    meta,
                    target: Y::share(target),
                },
            ));
            entries.next_sequence = next;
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
    /// The table has reached its capacity or exhausted its insertion sequence.
    #[snafu(display("ticket table full"))]
    TableFull,
}

/// A ticket of a [`ZeroRttOnceTicketTable`] that a ClientHello offered.
pub struct TableOpened<T, Y: Synchronization, S> {
    entries: Y::SharedState<TableEntries<T, Y, S>>,
    key: [u8; TICKET_LEN],
    sequence: u64,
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
            .with(|entries| entries.remove_matching(&self.key, self.sequence))
            .is_some();
        ready(spent && self.state.early_data)
    }
}

#[cfg(test)]
mod tests;
