use alloc::{collections::BTreeSet, sync::Arc};
use bytes::Bytes;
use core::fmt;
use nitori_crypto::{Hash, HashAlgorithm, RunningHash};
use nitori_sync::{SharedState as _, Synchronization};

/// Public keys refused wherever they appear in a path.
pub trait Distrust {
    /// Whether `spki`, a DER SubjectPublicKeyInfo, is refused.
    fn contains(&self, spki: &[u8]) -> bool;

    /// SHA-256 digests of all refused DER SubjectPublicKeyInfos at one
    /// moment, if available. This lets verifiers retain only digests of
    /// path keys. With the default, verifiers retain SPKIs and call
    /// [`Self::contains`] again before resuming.
    ///
    /// If a previous snapshot was available but the current one is not,
    /// tickets carrying only hashes require a full handshake.
    fn spki_hashes(&self, _backend: &impl Hash) -> Option<SpkiHashes>
    where
        Self: Sized,
    {
        None
    }
}

/// An immutable snapshot of SHA-256 digests of DER SubjectPublicKeyInfos.
#[derive(Clone, Debug)]
pub struct SpkiHashes(Arc<BTreeSet<[u8; 32]>>);

impl FromIterator<[u8; 32]> for SpkiHashes {
    fn from_iter<I: IntoIterator<Item = [u8; 32]>>(iter: I) -> Self {
        Self(Arc::new(iter.into_iter().collect()))
    }
}

impl SpkiHashes {
    /// Whether this snapshot contains the SHA-256 digest of a key.
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        self.0.contains(digest)
    }
}

pub(super) fn sha256(backend: &impl Hash, spki: &[u8]) -> Option<[u8; 32]> {
    let algorithm = backend.hash_algorithm(HashAlgorithm::Sha256)?;
    let mut hash = Hash::start(backend, algorithm);
    hash.update(spki);
    hash.finish().as_bytes().try_into().ok()
}

#[derive(Default)]
struct List {
    keys: Arc<BTreeSet<Bytes>>,
    hashes: Option<SpkiHashes>,
}

impl List {
    fn new<'a>(keys: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            keys: Arc::new(keys.into_iter().map(Bytes::copy_from_slice).collect()),
            hashes: None,
        }
    }
}

/// Public keys refused by their DER SubjectPublicKeyInfo, loaded and
/// updated at run time.
///
/// The list is shared state of the family `Y`.
pub struct SpkiDistrustList<Y: Synchronization> {
    list: Y::SharedState<List>,
}

/// No keys.
impl<Y: Synchronization> Default for SpkiDistrustList<Y> {
    fn default() -> Self {
        Self {
            list: Y::share(List::default()),
        }
    }
}

impl<Y: Synchronization> fmt::Debug for SpkiDistrustList<Y> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys = self.list.with(|list| Arc::clone(&list.keys));
        f.debug_struct("SpkiDistrustList")
            .field("keys", &keys)
            .finish()
    }
}

impl<Y: Synchronization> SpkiDistrustList<Y> {
    /// The list of `keys`, DER SubjectPublicKeyInfos.
    pub fn new<'a>(keys: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            list: Y::share(List::new(keys)),
        }
    }

    /// Adds `key`.
    pub fn insert(&self, key: &[u8]) {
        let key = Bytes::copy_from_slice(key);
        self.list.with(|list| {
            if Arc::make_mut(&mut list.keys).insert(key) {
                list.hashes = None;
            }
        });
    }

    /// Replaces the list with `keys`.
    pub fn replace<'a>(&self, keys: impl IntoIterator<Item = &'a [u8]>) {
        let replacement = List::new(keys);
        self.list.with(|list| *list = replacement);
    }
}

impl<Y: Synchronization> Distrust for SpkiDistrustList<Y> {
    fn contains(&self, spki: &[u8]) -> bool {
        self.list.with(|list| list.keys.contains(spki))
    }

    fn spki_hashes(&self, backend: &impl Hash) -> Option<SpkiHashes> {
        // The backend may reenter the list. Compute outside the lock and
        // cache the result only if it still describes the same snapshot.
        let (keys, cached) = self
            .list
            .with(|list| (Arc::clone(&list.keys), list.hashes.clone()));
        if cached.is_some() {
            return cached;
        }
        let hashes: SpkiHashes = keys
            .iter()
            .map(|key| sha256(backend, key))
            .collect::<Option<_>>()?;
        self.list.with(|list| {
            if !Arc::ptr_eq(&list.keys, &keys) {
                return None;
            }
            list.hashes = Some(hashes.clone());
            Some(hashes)
        })
    }
}

#[cfg(test)]
#[test]
fn formatting_distrust_keys_allows_reentrant_queries() {
    use core::fmt::Write as _;
    use nitori_sync::RefCellSynchronization;

    struct Writer<'a>(&'a SpkiDistrustList<RefCellSynchronization>);
    impl fmt::Write for Writer<'_> {
        fn write_str(&mut self, _: &str) -> fmt::Result {
            assert!(self.0.contains(b"key"));
            Ok(())
        }
    }

    let list = SpkiDistrustList::new([b"key".as_slice()]);
    write!(Writer(&list), "{list:?}").unwrap();
}
