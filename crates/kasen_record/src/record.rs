//! Complete TLS records and per-direction protection (RFC 8446 §5).
use crate::RecordError as Error;
use alloc::vec::Vec;
use bytes::{BufMut, Bytes};
use kasen_handshake::{
    alert::AlertDescription as Alert, crypto::TlsCrypto, schedule::TrafficSecret,
};
use nitori_crypto::{Aead, AeadAlgorithm, AeadKey, Secret};

pub const MAX: usize = 1 << 14;
const TAG: usize = AeadAlgorithm::TAG_LEN;
pub const CCS: u8 = 20;
pub const ALERT: u8 = 21;
pub const HANDSHAKE: u8 = 22;
pub const DATA: u8 = 23;

fn bound(len: usize, limit: usize) -> Result<(), Error> {
    if len > limit {
        Err(Error::Overflow { len, limit })
    } else {
        Ok(())
    }
}

/// Check the advertised length before consuming any payload.
pub fn length(header: &[u8]) -> Result<usize, Error> {
    let kind = header[0];
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    bound(len, if kind == DATA { MAX + 256 } else { MAX })?;
    match kind {
        CCS if len != 1 => Err(Error::ChangeCipherSpecLength { len }),
        CCS | HANDSHAKE | ALERT | DATA => Ok(len),
        _ => Err(Error::ContentType { kind }),
    }
}

// RFC 8446 §5.5. A peer may use the full floor(2^24.5) allowance.
// Our sender leaves room for control records even before its lower cap.
const GCM_SEND_LIMIT: u64 = 1 << 24;
const GCM_RECEIVE_LIMIT: u64 = 23_726_566;
const GCM_REQUEST_AT: u64 = 1 << 23;
const CONTROL_RESERVE: u64 = 8;

pub struct Protection<B: Aead> {
    algorithm: AeadAlgorithm,
    key: B::Key,
    iv: Secret,
    secret: TrafficSecret,
    sequence: u64,
    #[cfg(test)]
    pub send_limit: u64,
    #[cfg(test)]
    pub request_at: u64,
}

impl<B: TlsCrypto + Aead> Protection<B> {
    pub fn new(
        backend: &B,
        algorithm: AeadAlgorithm,
        secret: TrafficSecret,
    ) -> Result<Self, Error> {
        let supported = backend
            .aead_algorithm(algorithm)
            .ok_or(Error::Algorithm { algorithm })?;
        let keys = secret.record_secrets(backend, algorithm)?;
        let key = backend.aead_key(supported, keys.key.as_bytes())?;
        Ok(Self {
            algorithm,
            key,
            iv: keys.iv,
            secret,
            sequence: 0,
            #[cfg(test)]
            send_limit: GCM_SEND_LIMIT,
            #[cfg(test)]
            request_at: GCM_REQUEST_AT,
        })
    }
    pub fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    pub fn update(&mut self, backend: &B) -> Result<(), Error> {
        self.secret.update_record_secret(backend)?;
        let keys = self.secret.record_secrets(backend, self.algorithm)?;
        let supported = backend
            .aead_algorithm(self.algorithm)
            .ok_or(Error::Algorithm {
                algorithm: self.algorithm,
            })?;
        self.key = backend.aead_key(supported, keys.key.as_bytes())?;
        self.iv = keys.iv;
        self.sequence = 0;
        Ok(())
    }
    fn send_limit(&self) -> u64 {
        #[cfg(test)]
        let gcm_limit = self.send_limit;
        #[cfg(not(test))]
        let gcm_limit = GCM_SEND_LIMIT;
        match self.algorithm {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => gcm_limit,
            AeadAlgorithm::ChaCha20Poly1305 => u64::MAX,
        }
    }

    pub fn data_remaining(&self) -> u64 {
        self.send_limit()
            .saturating_sub(CONTROL_RESERVE)
            .saturating_sub(self.sequence)
    }

    pub fn needs_peer_update(&self) -> bool {
        #[cfg(test)]
        let threshold = self.request_at;
        #[cfg(not(test))]
        let threshold = GCM_REQUEST_AT;
        match self.algorithm {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => self.sequence >= threshold,
            AeadAlgorithm::ChaCha20Poly1305 => false,
        }
    }

    fn send_nonce(&mut self, kind: u8) -> Result<[u8; 12], Error> {
        if self.sequence >= self.send_limit() || (kind == DATA && self.data_remaining() == 0) {
            return Err(Error::Exhausted);
        }
        self.nonce()
    }

    fn receive_nonce(&mut self) -> Result<[u8; 12], Error> {
        let limit = match self.algorithm {
            AeadAlgorithm::Aes128Gcm | AeadAlgorithm::Aes256Gcm => GCM_RECEIVE_LIMIT,
            AeadAlgorithm::ChaCha20Poly1305 => u64::MAX,
        };
        if self.sequence >= limit {
            return Err(Error::Exhausted);
        }
        self.nonce()
    }

    fn nonce(&mut self) -> Result<[u8; 12], Error> {
        let mut nonce = [0; AeadAlgorithm::NONCE_LEN];
        nonce.copy_from_slice(self.iv.as_bytes());
        for (byte, seq) in nonce[4..].iter_mut().zip(self.sequence.to_be_bytes()) {
            *byte ^= seq;
        }
        self.sequence = self.sequence.checked_add(1).ok_or(Error::Exhausted)?;
        Ok(nonce)
    }
}

/// The level carried in the TLS Alert header. Only a warning can signal
/// an orderly close or a cancellation hint on this record stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AlertLevel {
    /// A warning. Unknown and error descriptions remain fatal (§6).
    Warning = 1,
    /// A fatal alert regardless of its description.
    Fatal = 2,
}

impl TryFrom<u8> for AlertLevel {
    type Error = Error;
    fn try_from(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::Warning),
            2 => Ok(Self::Fatal),
            _ => Err(Error::InvalidAlertLevel { value }),
        }
    }
}

pub enum Fragment {
    Handshake(Bytes),
    Data(Bytes),
    Alert {
        level: AlertLevel,
        description: Alert,
    },
    ChangeCipherSpec,
}

impl Fragment {
    /// A fatal alert ends processing immediately, even during a fragmented
    /// handshake. Other content may only occur between messages (§§5.1, 6.2).
    pub fn check_interleaving(&self, fragmented: bool) -> Result<(), Error> {
        if fragmented
            && matches!(
                self,
                Self::Data(_)
                    | Self::ChangeCipherSpec
                    | Self::Alert {
                        level: AlertLevel::Warning,
                        description: Alert::CLOSE_NOTIFY | Alert::USER_CANCELED
                    }
            )
        {
            return Err(Error::Boundary);
        }
        Ok(())
    }
}

fn header(out: &mut Vec<u8>, kind: u8, len: usize) {
    out.put_slice(&[kind, 3, 3]);
    out.put_u16(len as u16);
}

/// Append a single complete record. Only a successfully sealed record
/// becomes writable. Sequence numbers are never reused on failure.
pub fn encode<B: TlsCrypto + Aead>(
    out: &mut Vec<u8>,
    keys: Option<&mut Protection<B>>,
    kind: u8,
    body: &[u8],
    padding: usize,
) -> Result<(), Error> {
    bound(body.len(), MAX)?;
    if kind != DATA && body.is_empty() {
        return Err(Error::Empty { kind });
    }
    let Some(keys) = keys else {
        if !matches!(kind, ALERT | HANDSHAKE) {
            return Err(Error::ContentType { kind });
        }
        header(out, kind, body.len());
        out.put_slice(body);
        return Ok(());
    };
    bound(padding, MAX - body.len())?;
    let nonce = keys.send_nonce(kind)?;
    let start = out.len();
    let inner = body.len() + 1 + padding;
    header(out, DATA, inner + TAG);
    out.put_slice(body);
    out.put_u8(kind);
    out.put_bytes(0, padding);
    let (aad, text) = out[start..].split_at_mut(5);
    match keys.key.seal_in_place(&nonce, aad, text) {
        Ok(tag) => out.put_slice(&tag),
        Err(error) => {
            out.truncate(start);
            return Err(error.into());
        }
    }
    Ok(())
}

/// The wire reader has collected exactly one length-checked record.
pub fn decode<B: TlsCrypto + Aead>(
    mut packet: Vec<u8>,
    keys: Option<&mut Protection<B>>,
) -> Result<Fragment, Error> {
    // Ignore legacy_record_version for plaintext. For ciphertext, authenticate
    // the received field in the AAD (RFC 8446 Appendix D).
    let (header, body) = packet.split_at_mut(5);
    let mut kind = header[0];
    if kind == CCS {
        return match body {
            [1] => Ok(Fragment::ChangeCipherSpec),
            [value] => Err(Error::ChangeCipherSpecValue { value: *value }),
            _ => Err(Error::ChangeCipherSpecLength { len: body.len() }),
        };
    }
    let len = if let Some(keys) = keys {
        if kind != DATA {
            return Err(Error::ContentType { kind });
        }
        let Some((text, tag)) = body.split_last_chunk_mut::<TAG>() else {
            return Err(Error::MissingTag);
        };
        // Only an authenticated record belongs to this epoch. A rejected
        // early record must leave the first handshake nonce available.
        let sequence = keys.sequence;
        let nonce = keys.receive_nonce()?;
        if let Err(error) = keys.key.open_in_place(&nonce, header, text, tag) {
            keys.sequence = sequence;
            return Err(error.into());
        }
        bound(text.len(), MAX + 1)?;
        let end = text.iter().rposition(|b| *b != 0).ok_or(Error::Padding)?;
        kind = text[end];
        end
    } else {
        if kind == DATA {
            return Err(Error::ContentType { kind });
        }
        body.len()
    };
    if len == 0 && matches!(kind, HANDSHAKE | ALERT) {
        return Err(Error::Empty { kind });
    }
    packet.truncate(5 + len);
    let fragment = Bytes::from(packet).slice(5..);
    match kind {
        HANDSHAKE => Ok(Fragment::Handshake(fragment)),
        DATA => Ok(Fragment::Data(fragment)),
        ALERT if len == 2 => Ok(Fragment::Alert {
            level: AlertLevel::try_from(fragment[0])?,
            description: Alert::new(fragment[1]),
        }),
        ALERT => Err(Error::AlertLength { len }),
        CCS => Err(Error::ProtectedChangeCipherSpec),
        _ => Err(Error::ContentType { kind }),
    }
}

#[cfg(test)]
mod tests;
