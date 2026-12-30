//! Evidence carried by the authenticated key across ticket renewals.

use super::distrust::sha256;
use super::{Distrust, SubjectPublicKey, der, public_key::InvalidPublicKeyError};
use alloc::{boxed::Box, sync::Arc};
use bytes::Bytes;
use core::fmt;
use nitori_crypto::Hash;
use rustls_pki_types::TrustAnchor;

/// A snapshot identifier for externally managed roots. Clones denote the
/// same generation. Each new default value denotes a distinct generation,
/// even across verifier instances.
///
/// Capture the generation before starting path validation and replace it
/// when the host reports a trust store change.
#[derive(Clone, Debug, Default)]
pub struct TrustGeneration(Arc<()>);

impl TrustGeneration {
    /// Records a verified path for future tickets. Supply the leaf's DER
    /// SubjectPublicKeyInfo and those of its issuers up to and including
    /// the selected trust anchor. This does not verify the path.
    ///
    /// # Errors
    ///
    /// [`InvalidPublicKeyError`] if the leaf key cannot be used.
    pub fn verified_key(
        &self,
        backend: &impl Hash,
        distrust: &impl Distrust,
        leaf: &[u8],
        issuers: &[Bytes],
    ) -> Result<SubjectPublicKey, InvalidPublicKeyError> {
        let mut key = SubjectPublicKey::from_spki(leaf)?;
        let spkis = core::iter::once(leaf).chain(issuers.iter().map(Bytes::as_ref));
        key.path = Some(Arc::new(Path {
            trust: Trust::External(self.clone()),
            keys: Keys::capture(backend, distrust, spkis),
        }));
        Ok(key)
    }

    /// Checks the generation and every key on the recorded path. A key
    /// without a path from this generation cannot resume.
    pub fn allows(
        &self,
        identity: &SubjectPublicKey,
        backend: &impl Hash,
        distrust: &impl Distrust,
    ) -> bool {
        identity.path.as_ref().is_some_and(|path| {
            matches!(&path.trust, Trust::External(old) if Arc::ptr_eq(&self.0, &old.0))
                && path.keys.allowed(backend, distrust)
        })
    }
}

pub(super) struct Path {
    trust: Trust,
    keys: Keys,
}

impl fmt::Debug for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Path").finish_non_exhaustive()
    }
}

enum Trust {
    // Match the subject and name constraints as well as the key. Keeping
    // just the selected anchor avoids pinning an entire retired root set.
    WebPki(TrustAnchor<'static>),
    External(TrustGeneration),
}

impl Path {
    pub(super) fn web_pki(
        backend: &impl Hash,
        distrust: &impl Distrust,
        path: &webpki::VerifiedPath<'_>,
    ) -> Arc<Self> {
        let leaf = path.end_entity().subject_public_key_info();
        let intermediates: alloc::vec::Vec<_> = path
            .intermediate_certificates()
            .map(|cert| cert.subject_public_key_info())
            .collect();
        let root = der::wrap(
            der::SEQUENCE,
            path.anchor().subject_public_key_info.as_ref(),
        );
        let spkis = core::iter::once(leaf.as_ref())
            .chain(intermediates.iter().map(|spki| spki.as_ref()))
            .chain([root.as_slice()]);
        Arc::new(Self {
            trust: Trust::WebPki(path.anchor().to_owned()),
            keys: Keys::capture(backend, distrust, spkis),
        })
    }

    pub(super) fn allows_web_pki(
        &self,
        backend: &impl Hash,
        distrust: &impl Distrust,
        anchors: &[TrustAnchor<'static>],
    ) -> bool {
        matches!(&self.trust, Trust::WebPki(anchor) if anchors.contains(anchor))
            && self.keys.allowed(backend, distrust)
    }
}

enum Keys {
    Sha256(Box<[[u8; 32]]>),
    Der(Box<[Bytes]>),
}

impl Keys {
    fn capture<'a>(
        backend: &impl Hash,
        distrust: &impl Distrust,
        spkis: impl Iterator<Item = &'a [u8]> + Clone,
    ) -> Self {
        if distrust.spki_hashes(backend).is_some()
            && let Some(keys) = spkis.clone().map(|key| sha256(backend, key)).collect()
        {
            return Self::Sha256(keys);
        }
        // A custom policy may only answer queries by DER. A native
        // verifier's signature backend need not support SHA-256 either.
        Self::Der(spkis.map(Bytes::copy_from_slice).collect())
    }

    fn allowed(&self, backend: &impl Hash, distrust: &impl Distrust) -> bool {
        match self {
            Self::Der(keys) => keys.iter().all(|key| !distrust.contains(key)),
            Self::Sha256(keys) => distrust
                .spki_hashes(backend)
                .is_some_and(|list| keys.iter().all(|digest| !list.contains(digest))),
        }
    }
}
