use super::{Entry, TICKET_LEN, has_passed};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use core::{hash::BuildHasher, time::Duration};
use hashbrown::HashMap;
use nitori_sync::Synchronization;
use time::UtcDateTime;

/// The entries of a [`super::ZeroRttOnceTicketTable`], by ticket, with the orders in
/// which they are evicted and expire, so that neither reads the whole table.
///
/// Entries come and go only through `insert` and `remove`, which keep every
/// index holding exactly the entries of `map`, but for `by_expiry`, which
/// leaves out those without a [`Entry::lifetime_end`].
pub(super) struct TableEntries<T, Y: Synchronization, S> {
    pub(super) map: HashMap<[u8; TICKET_LEN], Entry<T, Y>, S>,
    /// The ticket of each entry by insertion sequence, oldest first.
    pub(super) by_sequence: BTreeMap<u64, [u8; TICKET_LEN]>,
    /// The end of the ticket_lifetime of each entry, with its sequence.
    pub(super) by_expiry: BTreeSet<(UtcDateTime, u64)>,
    /// When the session of each entry authenticated, with its sequence. The
    /// end of the resumption window depends on the settings of the table that
    /// asks, but follows this order under any of them.
    pub(super) by_authentication: BTreeSet<(UtcDateTime, u64)>,
    pub(super) next_sequence: u64,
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
    pub(super) fn insert(
        &mut self,
        key: [u8; TICKET_LEN],
        entry: Entry<T, Y>,
    ) -> Option<Entry<T, Y>> {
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

    pub(super) fn remove(&mut self, key: &[u8; TICKET_LEN]) -> Option<Entry<T, Y>> {
        let entry = self.map.remove(key)?;
        self.by_sequence.remove(&entry.sequence);
        if let Some(end) = entry.lifetime_end() {
            self.by_expiry.remove(&(end, entry.sequence));
        }
        self.by_authentication
            .remove(&(entry.meta.authenticated_at, entry.sequence));
        Some(entry)
    }

    pub(super) fn remove_matching(
        &mut self,
        key: &[u8; TICKET_LEN],
        sequence: u64,
    ) -> Option<Entry<T, Y>> {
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
    pub(super) fn evict_oldest(&mut self, retired: &mut Vec<Entry<T, Y>>) -> bool {
        let Some((_, &key)) = self.by_sequence.first_key_value() else {
            return false;
        };
        retired.extend(self.remove(&key));
        true
    }

    /// Removes exactly the entries that are [`Entry::expired`].
    pub(super) fn sweep(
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
