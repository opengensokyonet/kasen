//! Record key derivation (RFC 8446 §§7.2–7.3).

use super::{TrafficSecret, expand_label};
use crate::crypto::TlsCrypto;
use nitori_crypto::{AeadAlgorithm, ExpandLength, HashAlgorithm, Secret, Supported};
use snafu::Snafu;

/// The backend cannot perform the hash of this traffic secret.
#[derive(Debug, Snafu)]
#[snafu(display("traffic secret requires {hash:?}"))]
pub struct UnsupportedHashError {
    /// The required hash.
    pub hash: HashAlgorithm,
}

/// The key and static IV of one direction in one record epoch.
pub struct RecordKeys {
    /// AEAD key material.
    pub key: Secret,
    /// Static IV, XORed with the record sequence number.
    pub iv: [u8; AeadAlgorithm::NONCE_LEN],
}

impl TrafficSecret {
    fn record_hash<C: TlsCrypto>(
        &self,
        backend: &C,
    ) -> Result<Supported<C, HashAlgorithm>, UnsupportedHashError> {
        backend
            .hash_algorithm(self.hash)
            .ok_or(UnsupportedHashError { hash: self.hash })
    }

    /// Derives a TLS record key and IV without changing this secret.
    pub fn record_keys<C: TlsCrypto>(
        &self,
        backend: &C,
        aead: AeadAlgorithm,
    ) -> Result<RecordKeys, UnsupportedHashError> {
        let hash = self.record_hash(backend)?;
        let derive = |label: &[u8], len: usize| {
            // All supported AEAD key and IV lengths are in 12..=32.
            let len = ExpandLength::new(len as u8).expect("AEAD key or IV length");
            expand_label(backend, hash, &self.secret, label, &[], len)
        };
        let mut iv = [0; AeadAlgorithm::NONCE_LEN];
        iv.copy_from_slice(derive(b"iv", AeadAlgorithm::NONCE_LEN).as_bytes());
        Ok(RecordKeys {
            key: derive(b"key", aead.key_len()),
            iv,
        })
    }

    /// Replaces application_traffic_secret_N with generation N+1 and
    /// drops the old secret (RFC 8446 §7.2).
    pub fn update_record_secret<C: TlsCrypto>(
        &mut self,
        backend: &C,
    ) -> Result<(), UnsupportedHashError> {
        let hash = self.record_hash(backend)?;
        self.secret = expand_label(
            backend,
            hash,
            &self.secret,
            b"traffic upd",
            &[],
            ExpandLength::hash_len(self.hash),
        );
        Ok(())
    }
}
