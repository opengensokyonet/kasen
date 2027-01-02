//! P-256 test CA and server certificates made with OpenSSL. Only the DER
//! certificates are kept. The server.test leaf is valid January through
//! March 2027 and references reserved .invalid OCSP and CRL URLs.
use bytes::Bytes;
use kasen_handshake::{client::ServerTarget, clock::Clock, message::certificate::CertificateEntry};
use nitori_crypto::{
    BadSignatureError, Digest, Hash, HashAlgorithm, Issuer, RunningHash, SignatureScheme,
    SignatureVerify, Supported,
};
use time::UtcDateTime;

/// The test root certificate in DER.
pub const CA: &[u8] = include_bytes!("../data/ca.der");
/// The DER certificate issued for `server.test`.
pub const LEAF: &[u8] = include_bytes!("../data/leaf.der");

/// The peer certificate list, leaf first and root last.
pub fn entries() -> [CertificateEntry<Bytes>; 2] {
    [LEAF, CA].map(|der| CertificateEntry::new(Bytes::from_static(der), vec![]).unwrap())
}

/// The server name covered by the leaf certificate.
pub fn target() -> ServerTarget {
    ServerTarget::from_host_name("server.test").unwrap()
}

/// A clock fixed at the given Unix timestamp in seconds.
pub struct FixedTime(pub i64);
impl Clock for FixedTime {
    fn now(&self) -> UtcDateTime {
        UtcDateTime::from_unix_timestamp(self.0).unwrap()
    }
}

/// Advertise signature schemes but leave certificate verification to the OS.
pub struct Schemes;
/// The issuer token for the schemes advertised by this backend.
pub struct Token(());
impl Issuer for Schemes {
    type Token = Token;
}
impl SignatureVerify for Schemes {
    fn signature_schemes(&self) -> &[SignatureScheme] {
        &[
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::ED25519,
        ]
    }
    fn signature_scheme(
        &self,
        scheme: SignatureScheme,
    ) -> Option<Supported<Self, SignatureScheme>> {
        self.signature_schemes()
            .contains(&scheme)
            .then(|| Supported::new(Token(()), scheme))
    }
    fn verify(
        &self,
        _: Supported<Self, SignatureScheme>,
        _: &[u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), BadSignatureError> {
        panic!("native path validation must use the OS")
    }
}

/// Uninhabited because only the native engine hashes certificates.
#[derive(Clone)]
pub enum NoHash {}
impl RunningHash for NoHash {
    fn update(&mut self, _: &[u8]) {
        match *self {}
    }
    fn finish(self) -> Digest {
        match self {}
    }
}
impl Hash for Schemes {
    type Running = NoHash;
    fn hash_algorithm(&self, _: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        None
    }
    fn start(&self, _: Supported<Self, HashAlgorithm>) -> NoHash {
        unreachable!("no hash algorithm advertised")
    }
}
