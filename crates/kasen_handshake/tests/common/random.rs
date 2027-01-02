//! aws-lc-rs with random bytes a test can look at and withhold.

use nitori_crypto::{
    BadSignatureError, CompleteError, Digest, ExpandLength, Hash, HashAlgorithm, Hkdf, Hmac,
    Issuer, KeyExchange, KeyGenerationFailedError, KeyShare, NamedGroup, Random, RandomError,
    Secret, ServerShareError, SignatureScheme, SignatureVerify, StartedExchange, Supported,
    TagMismatchError,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use std::sync::{Arc, Mutex};

/// The random numbers of four bytes a [`WatchedRandomBackend`] gave, each a
/// ticket_age_add.
#[derive(Default)]
pub struct AgeAdds {
    /// The numbers given.
    pub given: Vec<u32>,
    /// How many of the next requests fail.
    pub withheld: usize,
}

/// A backend with a shared ticket age log and an optional key share length override.
#[derive(Clone, Default)]
pub struct WatchedRandomBackend(pub Arc<Mutex<AgeAdds>>, pub Option<usize>);

/// Override the public share length to exercise the message size checks.
pub struct Exchange {
    inner: <AwsLcBackend as KeyExchange>::Started,
    share: Option<KeyShare>,
}

impl StartedExchange for Exchange {
    fn group(&self) -> NamedGroup {
        self.inner.group()
    }

    fn share(&self) -> &KeyShare {
        self.share.as_ref().unwrap_or_else(|| self.inner.share())
    }

    fn complete(self, peer: &[u8]) -> Result<Secret, CompleteError> {
        self.inner.complete(peer)
    }
}

mod token {
    /// The issuer token for algorithms supported by the watched backend.
    pub struct Token(());

    impl Token {
        pub(super) fn new() -> Self {
            Self(())
        }
    }
}

impl Issuer for WatchedRandomBackend {
    type Token = token::Token;
}

fn hash_of(
    hash: Supported<WatchedRandomBackend, HashAlgorithm>,
) -> Supported<AwsLcBackend, HashAlgorithm> {
    AwsLcBackend.hash_algorithm(hash.algorithm()).unwrap()
}

fn group_of(
    group: Supported<WatchedRandomBackend, NamedGroup>,
) -> Supported<AwsLcBackend, NamedGroup> {
    AwsLcBackend.named_group(group.algorithm()).unwrap()
}

impl Random for WatchedRandomBackend {
    fn random<const N: usize>(&self) -> Result<[u8; N], RandomError> {
        let bytes = AwsLcBackend.random::<N>()?;
        if let Ok(number) = <[u8; 4]>::try_from(bytes.as_slice()) {
            let mut age_adds = self.0.lock().unwrap();
            if let Some(withheld) = age_adds.withheld.checked_sub(1) {
                age_adds.withheld = withheld;
                return Err(RandomError);
            }
            age_adds.given.push(u32::from_be_bytes(number));
        }
        Ok(bytes)
    }
}

impl Hash for WatchedRandomBackend {
    type Running = <AwsLcBackend as Hash>::Running;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        AwsLcBackend
            .hash_algorithm(algorithm)
            .map(|_| Supported::new(token::Token::new(), algorithm))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        Hash::start(&AwsLcBackend, hash_of(algorithm))
    }
}

impl Hmac for WatchedRandomBackend {
    fn sign(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        key: &[u8],
        message: &[u8],
    ) -> Digest {
        Hmac::sign(&AwsLcBackend, hash_of(algorithm), key, message)
    }

    fn verify(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        key: &[u8],
        message: &[u8],
        tag: &[u8],
    ) -> Result<(), TagMismatchError> {
        Hmac::verify(&AwsLcBackend, hash_of(algorithm), key, message, tag)
    }
}

impl Hkdf for WatchedRandomBackend {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        AwsLcBackend.extract(hash_of(algorithm), salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        AwsLcBackend.expand(hash_of(algorithm), prk, info, len)
    }
}

impl KeyExchange for WatchedRandomBackend {
    type Started = Exchange;

    fn named_groups(&self) -> &[NamedGroup] {
        AwsLcBackend.named_groups()
    }

    fn named_group(&self, group: NamedGroup) -> Option<Supported<Self, NamedGroup>> {
        AwsLcBackend
            .named_group(group)
            .map(|_| Supported::new(token::Token::new(), group))
    }

    fn server_share(
        &self,
        group: Supported<Self, NamedGroup>,
        client_share: &[u8],
    ) -> Result<(KeyShare, Secret), ServerShareError> {
        let (share, secret) = AwsLcBackend.server_share(group_of(group), client_share)?;
        let share = self
            .1
            .map_or(share, |len| KeyShare::from_slice(&vec![0; len]));
        Ok((share, secret))
    }

    fn start(
        &self,
        group: Supported<Self, NamedGroup>,
    ) -> Result<Self::Started, KeyGenerationFailedError> {
        Ok(Exchange {
            inner: KeyExchange::start(&AwsLcBackend, group_of(group))?,
            share: self.1.map(|len| KeyShare::from_slice(&vec![0; len])),
        })
    }
}

impl SignatureVerify for WatchedRandomBackend {
    fn signature_schemes(&self) -> &[SignatureScheme] {
        AwsLcBackend.signature_schemes()
    }

    fn signature_scheme(
        &self,
        scheme: SignatureScheme,
    ) -> Option<Supported<Self, SignatureScheme>> {
        AwsLcBackend
            .signature_scheme(scheme)
            .map(|_| Supported::new(token::Token::new(), scheme))
    }

    fn verify(
        &self,
        scheme: Supported<Self, SignatureScheme>,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), BadSignatureError> {
        let scheme = AwsLcBackend.signature_scheme(scheme.algorithm()).unwrap();
        SignatureVerify::verify(&AwsLcBackend, scheme, public_key, message, signature)
    }
}
