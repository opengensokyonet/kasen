//! The paths a verifier takes through chains with intermediates, and what it
//! reports of them.

mod common;

use bytes::Bytes;
use common::{
    now,
    pki::{authority, certificate, client_only, key, server, spki},
};
use kasen_handshake::{
    client::ServerTarget,
    clock::ManualClock,
    message::certificate::CertificateEntry,
    verify::{
        AnchorStore, NoRevocationCheck, NoTransparencyCheck, PathPosition, SpkiDistrustList,
        SubjectPublicKey, Transparency, VerifyCertificateChainError, WebPkiVerifier,
    },
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use std::sync::Mutex;
use time::UtcDateTime;

/// A CA by its name and the seed of its key.
#[derive(Clone, Copy)]
struct Authority(&'static str, u8);

const ROOT_A: Authority = Authority("Root A", 11);
const ROOT_B: Authority = Authority("Root B", 12);
/// Issued by [`ROOT_A`].
const UPPER: Authority = Authority("Upper", 13);
/// Issued by [`UPPER`], and in one test also by [`ROOT_B`].
const LOWER: Authority = Authority("Lower", 14);

impl Authority {
    fn spki(self) -> Vec<u8> {
        spki(key(self.1).public_key())
    }

    /// Its certificate, issued by `issuer`.
    fn issued_by(self, issuer: Self) -> Vec<u8> {
        let public_key = key(self.1);
        certificate(
            self.1,
            issuer.0,
            self.0,
            public_key.public_key(),
            &authority(),
            &key(issuer.1),
        )
    }
}

/// The certificate of example.com, issued by [`LOWER`].
fn leaf() -> Vec<u8> {
    certificate(
        2,
        LOWER.0,
        "example.com",
        key(2).public_key(),
        &server(),
        &key(LOWER.1),
    )
}

type Verifier<T> = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<MutexSynchronization>,
    SpkiDistrustList<MutexSynchronization>,
    NoRevocationCheck,
    T,
    ManualClock<MutexSynchronization>,
>;

/// A verifier that trusts [`ROOT_A`] and [`ROOT_B`].
fn verifier<T>(transparency: T) -> Verifier<T> {
    let roots = [ROOT_A, ROOT_B].map(|root| root.issued_by(root));
    WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::from_certificates(roots.iter().map(Vec::as_slice)).unwrap(),
        SpkiDistrustList::default(),
        NoRevocationCheck,
        transparency,
        ManualClock::new(now()),
    )
}

/// Verifies `chain` for example.com with the keys of `distrusted` refused.
fn verify<T: Transparency<AwsLcBackend>>(
    verifier: &Verifier<T>,
    chain: &[Vec<u8>],
    distrusted: &[Authority],
) -> Result<SubjectPublicKey, VerifyCertificateChainError<!, T::Error>> {
    let distrusted: Vec<_> = distrusted
        .iter()
        .map(|authority| authority.spki())
        .collect();
    verifier
        .distrust()
        .replace(distrusted.iter().map(Vec::as_slice));
    let entries: Vec<_> = chain
        .iter()
        .map(|der| CertificateEntry::new(Bytes::copy_from_slice(der), Vec::new()).unwrap())
        .collect();
    let target = ServerTarget::from_host_name("example.com").unwrap();
    verifier.verify_now(&target, &entries)
}

/// A CT policy that accepts every certificate and records its issuer's key.
#[derive(Default)]
struct RecordIssuer(Mutex<Vec<Vec<u8>>>);

impl<C> Transparency<C> for RecordIssuer {
    type Error = !;

    fn check(&self, _: &C, _: &[u8], issuer_spki: &[u8], _: UtcDateTime) -> Result<(), !> {
        self.0.lock().unwrap().push(issuer_spki.to_vec());
        Ok(())
    }
}

/// RFC 9846 §4.5.1: a client should take the certificates after the first one
/// in any order. The issuer and the depth are those of the path, not of the message.
#[test]
fn intermediates_out_of_order_make_a_path() {
    let chain = [leaf(), UPPER.issued_by(ROOT_A), LOWER.issued_by(UPPER)];
    let verifier = verifier(RecordIssuer::default());
    assert!(verify(&verifier, &chain, &[]).is_ok());
    assert_eq!(*verifier.transparency().0.lock().unwrap(), [LOWER.spki()]);
    for (distrusted, depth) in [(LOWER, 1), (UPPER, 2)] {
        let error = verify(&verifier, &chain, &[distrusted]).unwrap_err();
        let VerifyCertificateChainError::Distrusted { position } = error else {
            panic!("{error:?}")
        };
        assert_eq!(position, PathPosition::Intermediate { depth });
    }
}

#[test]
fn skipping_transparency_still_requires_server_auth() {
    let verifier = verifier(NoTransparencyCheck);
    let issuer = LOWER.issued_by(ROOT_B);
    let chain = [leaf(), issuer.clone()];
    verify(&verifier, &chain, &[]).unwrap();

    let client = certificate(
        3,
        LOWER.0,
        "example.com",
        key(2).public_key(),
        &client_only(),
        &key(LOWER.1),
    );
    let error = verify(&verifier, &[client, issuer], &[]).unwrap_err();
    assert!(
        matches!(&error, VerifyCertificateChainError::Path { source }
        if matches!(source.get(), webpki::Error::RequiredEkuNotFoundContext(_))),
        "{error:?}"
    );
}

/// A path that is refused does not end the search. With either root
/// distrusted the other one is reached, whichever path is tried first.
#[test]
fn a_cross_signed_chain_verifies_while_one_root_is_trusted() {
    let chain = [
        leaf(),
        LOWER.issued_by(UPPER),
        UPPER.issued_by(ROOT_A),
        LOWER.issued_by(ROOT_B),
    ];
    let verifier = verifier(NoTransparencyCheck);
    for distrusted in [ROOT_A, ROOT_B] {
        assert!(verify(&verifier, &chain, &[distrusted]).is_ok());
    }
    let error = verify(&verifier, &chain, &[ROOT_A, ROOT_B]).unwrap_err();
    let VerifyCertificateChainError::Distrusted { position } = error else {
        panic!("{error:?}")
    };
    assert_eq!(position, PathPosition::Anchor);
}
