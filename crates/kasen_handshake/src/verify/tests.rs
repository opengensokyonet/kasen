//! Trust anchors, private CA verification, and a real chain with embedded SCTs.
//!
//! The fixed data in `testdata/docsrs`, all from public sources, fetched on
//! 2026-11-04:
//!
//! - `docsrs-com.der`: the certificate of docsrs.com, www.docs.rs and
//!   www.docsrs.com, valid from 2026-09-29T00:00:00Z to
//!   2027-04-14T23:59:59Z, with three embedded SCTs, from crt.sh
//!   (<https://crt.sh/?d=29628207099>).
//! - `amazon-rsa-2048-m04.der`: its issuer, Amazon RSA 2048 M04, from the
//!   leaf's CA Issuers address (<http://crt.r2m04.amazontrust.com/r2m04.cer>),
//!   SHA-256 138bdf6e23ac971eb4e626b279dd6a26f057510f1de394293a5eea2860de019b.
//! - `amazon-root-ca-1.der`: Amazon Root CA 1, from Amazon Trust Services'
//!   repository (<https://www.amazontrust.com/repository/AmazonRootCA1.cer>),
//!   SHA-256 8ecde6884f3d87b1125ba31ac3fcb13d7016de7f57cc904fe1cb97c6ae98196e.
//! - `*.spki.der`: the keys of the three logs that signed the SCTs, from
//!   Google's list of all logs
//!   (<https://www.gstatic.com/ct/log_list/v3/all_logs_list.json>, version
//!   96.0, published 2026-11-03T13:38:43Z): Google Xenon2027h1, Cloudflare
//!   Nimbus2027 and Let's Encrypt Sycamore2027h1, each Usable.

use super::{
    AnchorStore, CertificateVerifier, NoRevocationCheck, NoTransparencyCheck, PathPosition,
    RootsFromPemError, SpkiDistrustList, TrustAnchors, VerifyCertificateChainError, WebPkiVerifier,
    der::{self, Reader},
    public_key::PublicKeyAlgorithm,
    transparency::{
        CtLog, EmbeddedSctPolicy, InvalidLogKeyError, LogList, LogState, Sha256UnsupportedError,
        StaleLogListAction, TransparencyError,
    },
};
use crate::{
    alert::AlertDescription, client::ServerTarget, clock::ManualClock,
    message::certificate::CertificateEntry,
};
use bytes::Bytes;
use core::error::Error as _;
use core::time::Duration;
use nitori_crypto::{Hash, HashAlgorithm, SignatureScheme};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::RefCellSynchronization;
use rustls_pki_types::{
    CertificateDer,
    pem::{self, PemObject},
};
use time::UtcDateTime;

const LEAF: &[u8] = include_bytes!("../../testdata/docsrs/docsrs-com.der");
const INTERMEDIATE: &[u8] = include_bytes!("../../testdata/docsrs/amazon-rsa-2048-m04.der");
const ROOT: &[u8] = include_bytes!("../../testdata/docsrs/amazon-root-ca-1.der");
const XENON: &[u8] = include_bytes!("../../testdata/docsrs/google-xenon2027h1.spki.der");
const NIMBUS: &[u8] = include_bytes!("../../testdata/docsrs/cloudflare-nimbus2027.spki.der");
const SYCAMORE: &[u8] = include_bytes!("../../testdata/docsrs/letsencrypt-sycamore2027h1.spki.der");

/// 2026-09-29T00:00:00Z, the first second of the leaf's validity.
const NOT_BEFORE: u64 = 1_790_640_000;
/// 2026-11-03T13:38:43Z, when the log list was published.
const PUBLISHED: u64 = 1_793_713_123;
/// 2026-11-04T00:00:00Z.
const NOW: u64 = 1_793_750_400;
/// 2027-04-14T23:59:59Z, the last second of the leaf's validity.
const NOT_AFTER: u64 = 1_807_747_199;

fn at(seconds: u64) -> UtcDateTime {
    UtcDateTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

fn log(key: &[u8], operator: &str, state: LogState) -> CtLog {
    CtLog::new(&AwsLcBackend, key, operator, state).unwrap()
}

fn logs() -> Vec<CtLog> {
    vec![
        log(XENON, "Google", LogState::Usable),
        log(NIMBUS, "Cloudflare", LogState::Usable),
        log(SYCAMORE, "Let's Encrypt", LogState::Usable),
    ]
}

fn chain() -> Vec<CertificateEntry<Bytes>> {
    [LEAF, INTERMEDIATE]
        .into_iter()
        .map(|der| CertificateEntry::new(Bytes::from_static(der), Vec::new()).unwrap())
        .collect()
}

/// The DER SubjectPublicKeyInfo of a certificate.
fn spki(certificate: &[u8]) -> &[u8] {
    let mut parts = Reader::new(Reader::single(certificate, der::SEQUENCE).unwrap());
    let mut fields = Reader::new(parts.expect(der::SEQUENCE).unwrap().contents);
    fields.optional(0xa0).unwrap();
    for _ in 0..5 {
        fields.read().unwrap();
    }
    fields.expect(der::SEQUENCE).unwrap().encoded
}

type Policy = EmbeddedSctPolicy<RefCellSynchronization>;

type Verifier = WebPkiVerifier<
    AwsLcBackend,
    AnchorStore<RefCellSynchronization>,
    SpkiDistrustList<RefCellSynchronization>,
    NoRevocationCheck,
    Policy,
    ManualClock<RefCellSynchronization>,
>;

fn verifier(policy: Policy, now: UtcDateTime) -> Verifier {
    WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::from_certificates([ROOT]).unwrap(),
        SpkiDistrustList::default(),
        NoRevocationCheck,
        policy,
        ManualClock::new(now),
    )
}

fn policy() -> Policy {
    Policy::new(LogList::new(logs(), at(PUBLISHED)))
}

fn target(name: &str) -> ServerTarget {
    ServerTarget::from_host_name(name).unwrap()
}

type Store = AnchorStore<RefCellSynchronization>;
const INTEROP_CHAIN: &str = include_str!("../../testdata/interop-runner/cert.pem");
const DOCSRS_CHAIN: &str = include_str!("../../testdata/docsrs/docsrs-com-chain.pem");
const PRIVATE_KEY: &[u8] = b"-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";

/// Each fixture holds a leaf and its issuer. Trust only the issuer.
fn issuer_pem(chain: &str) -> &[u8] {
    chain
        .split_once("-----END CERTIFICATE-----")
        .unwrap()
        .1
        .as_bytes()
}

#[test]
fn a_pem_anchor_matches_the_same_der_anchor() {
    let store = Store::from_pem(issuer_pem(DOCSRS_CHAIN)).unwrap();
    let der = Store::from_certificates([INTERMEDIATE]).unwrap();
    assert_eq!(store.snapshot().as_ref(), der.snapshot().as_ref());
}

#[test]
fn pem_anchors_keep_their_order_and_skip_other_sections() {
    let pem = [
        b"# trusted issuers\n\n".as_slice(),
        issuer_pem(INTEROP_CHAIN),
        PRIVATE_KEY,
        b"\n# second CA\n",
        issuer_pem(DOCSRS_CHAIN),
    ]
    .concat();
    let store = Store::from_pem(&pem).unwrap();
    let issuer = CertificateDer::from_pem_slice(issuer_pem(INTEROP_CHAIN)).unwrap();
    let der = Store::from_certificates([issuer.as_ref(), INTERMEDIATE]).unwrap();
    assert_eq!(store.snapshot().as_ref(), der.snapshot().as_ref());
}

#[test]
fn pem_without_certificates_cannot_supply_roots() {
    for pem in [b"".as_slice(), b" \n# comment\n", PRIVATE_KEY] {
        let error = Store::from_pem(pem).unwrap_err();
        assert!(matches!(error, RootsFromPemError::Empty));
        assert_eq!(error.to_string(), "no certificate in PEM");
        assert!(error.source().is_none());
    }
}

#[test]
fn malformed_pem_preserves_the_reader_failure_even_after_a_valid_root() {
    let broken = b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n";
    let pem = [issuer_pem(INTEROP_CHAIN), broken].concat();
    let error = Store::from_pem(&pem).unwrap_err();
    assert_eq!(error.to_string(), "malformed PEM");
    let RootsFromPemError::Malformed { source } = &error else {
        panic!("{error:?}");
    };
    assert!(matches!(source.get(), pem::Error::Base64Decode(_)));
    assert_eq!(
        error.source().unwrap().to_string(),
        source.get().to_string()
    );

    let error = Store::from_pem(b"-----BEGIN CERTIFICATE-----\nMIIF\n").unwrap_err();
    assert!(matches!(error, RootsFromPemError::Malformed { source }
        if matches!(source.get(), pem::Error::MissingSectionEnd { .. })));
}

#[test]
fn an_invalid_root_reports_its_certificate_index_and_der_error() {
    let invalid = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let pem = [issuer_pem(INTEROP_CHAIN), PRIVATE_KEY, invalid].concat();
    let error = Store::from_pem(&pem).unwrap_err();
    assert_eq!(error.to_string(), "root certificate invalid");
    let RootsFromPemError::InvalidRoot { source } = &error else {
        panic!("{error:?}");
    };
    assert_eq!(source.index(), 1);
    assert_eq!(
        error.source().unwrap().to_string(),
        "trust anchor 1 invalid"
    );
    let cause = source
        .source()
        .unwrap()
        .downcast_ref::<super::WebPkiError>()
        .unwrap();
    assert_eq!(
        cause.get(),
        &webpki::Error::TrailingData(webpki::DerTypeId::SignedData)
    );
}

#[test]
fn a_private_ca_without_scts_can_skip_only_transparency() {
    // The interop runner leaf is valid from November 14 to 24, 2026.
    let valid_at = at(NOW + 12 * 86_400);
    let clock = ManualClock::<RefCellSynchronization>::new(valid_at);
    let roots = || Store::from_pem(issuer_pem(INTEROP_CHAIN)).unwrap();
    let verifier = WebPkiVerifier::new(
        AwsLcBackend,
        roots(),
        SpkiDistrustList::<RefCellSynchronization>::default(),
        NoRevocationCheck,
        NoTransparencyCheck,
        &clock,
    );
    let leaf = CertificateDer::from_pem_slice(INTEROP_CHAIN.as_bytes()).unwrap();
    let entry = |der| CertificateEntry::new(Bytes::from(der), Vec::new()).unwrap();
    let chain = [entry(leaf.to_vec())];
    let server = target("server");
    let strict = WebPkiVerifier::new(
        AwsLcBackend,
        roots(),
        SpkiDistrustList::<RefCellSynchronization>::default(),
        NoRevocationCheck,
        policy(),
        &clock,
    );
    assert!(matches!(
        strict.verify_now(&server, &chain),
        Err(VerifyCertificateChainError::Transparency {
            source: TransparencyError::NotEnoughTimestamps { valid: 0, .. }
        })
    ));
    let key = verifier.verify_now(&server, &chain).unwrap();
    assert_eq!(
        key,
        super::SubjectPublicKey::from_spki(spki(&leaf)).unwrap()
    );

    let mut bad_signature = leaf.to_vec();
    *bad_signature.last_mut().unwrap() ^= 1;
    assert!(
        matches!(verifier.verify_now(&server, &[entry(bad_signature)]),
        Err(VerifyCertificateChainError::Path { source })
            if source.get() == &webpki::Error::InvalidSignatureForPublicKey)
    );
    assert!(
        matches!(verifier.verify_now(&target("wrong.example"), &chain),
        Err(VerifyCertificateChainError::Name { source })
            if matches!(source.get(), webpki::Error::CertNotValidForName(_)))
    );
    clock.set(at(NOW));
    assert!(matches!(verifier.verify_now(&server, &chain),
        Err(VerifyCertificateChainError::Path { source })
            if matches!(source.get(), webpki::Error::CertNotValidYet { .. })));
    clock.set(at(NOW + 22 * 86_400));
    assert!(matches!(verifier.verify_now(&server, &chain),
        Err(VerifyCertificateChainError::Path { source })
            if matches!(source.get(), webpki::Error::CertExpired { .. })));
    clock.set(valid_at);
    verifier.distrust().insert(spki(&leaf));
    assert!(matches!(
        verifier.verify_now(&server, &chain),
        Err(VerifyCertificateChainError::Distrusted {
            position: PathPosition::EndEntity
        })
    ));
}

type Error = VerifyCertificateChainError<!, TransparencyError>;

fn verify(verifier: &Verifier, name: &str) -> Result<super::SubjectPublicKey, Error> {
    verifier.verify_now(&target(name), &chain())
}

#[test]
fn the_chain_verifies_with_its_embedded_scts() {
    let verifier = verifier(policy(), at(NOW));
    let key = verify(&verifier, "docsrs.com").unwrap();
    assert_eq!(key.algorithm(), PublicKeyAlgorithm::Rsa);
    assert!(verify(&verifier, "www.docs.rs").is_ok());
    assert!(
        key.check_certificate_verify_scheme(SignatureScheme::RSA_PSS_RSAE_SHA256)
            .is_ok()
    );
}

#[test]
fn the_verifier_as_a_capability() {
    let verifier = verifier(policy(), at(NOW));
    let support = verifier.support();
    assert_eq!(
        support.signature_schemes()[0],
        SignatureScheme::ECDSA_SECP256R1_SHA256
    );
    assert!(
        support
            .signature_schemes()
            .contains(&SignatureScheme::RSA_PKCS1_SHA256)
    );
    assert!(!support.signed_certificate_timestamps());
    let target = target("docsrs.com");
    let chain = chain();
    let mut verifying = core::pin::pin!(verifier.verify(&target, &chain));
    let poll = verifying
        .as_mut()
        .poll(&mut core::task::Context::from_waker(
            core::task::Waker::noop(),
        ));
    assert!(matches!(poll, core::task::Poll::Ready(Ok(_))));
}

#[test]
fn another_name_fails() {
    let error = verify(&verifier(policy(), at(NOW)), "docs.rs").unwrap_err();
    assert!(
        matches!(error, VerifyCertificateChainError::Name { .. }),
        "{error:?}"
    );
    assert_eq!(error.alert(), AlertDescription::BAD_CERTIFICATE);
}

#[test]
fn an_expired_certificate_fails() {
    let error = verify(&verifier(policy(), at(NOT_AFTER + 1)), "docsrs.com").unwrap_err();
    assert!(
        matches!(
            &error,
            VerifyCertificateChainError::Path { source }
                if matches!(source.get(), webpki::Error::CertExpired { .. })
        ),
        "{error:?}"
    );
    assert_eq!(error.alert(), AlertDescription::CERTIFICATE_EXPIRED);
}

/// RFC 9846 §6.2: certificate_expired is also for a certificate that is not
/// valid yet.
#[test]
fn a_certificate_that_is_not_valid_yet_fails() {
    let error = verify(&verifier(policy(), at(NOT_BEFORE - 1)), "docsrs.com").unwrap_err();
    assert!(
        matches!(
            &error,
            VerifyCertificateChainError::Path { source }
                if matches!(source.get(), webpki::Error::CertNotValidYet { .. })
        ),
        "{error:?}"
    );
    assert_eq!(error.alert(), AlertDescription::CERTIFICATE_EXPIRED);
}

#[test]
fn a_distrusted_key_fails_wherever_it_is() {
    let verifier = verifier(policy(), at(NOW));
    verifier.distrust().insert(spki(INTERMEDIATE));
    let error = verify(&verifier, "docsrs.com").unwrap_err();
    assert!(
        matches!(
            error,
            VerifyCertificateChainError::Distrusted {
                position: PathPosition::Intermediate { depth: 1 }
            }
        ),
        "{error:?}"
    );
    verifier.distrust().replace([spki(ROOT)]);
    let error = verify(&verifier, "docsrs.com").unwrap_err();
    assert!(
        matches!(
            error,
            VerifyCertificateChainError::Distrusted {
                position: PathPosition::Anchor
            }
        ),
        "{error:?}"
    );
    verifier.distrust().replace([spki(LEAF)]);
    let error = verify(&verifier, "docsrs.com").unwrap_err();
    assert!(matches!(
        error,
        VerifyCertificateChainError::Distrusted {
            position: PathPosition::EndEntity
        }
    ));
    assert_eq!(error.alert(), AlertDescription::BAD_CERTIFICATE);
    verifier.distrust().replace([]);
    assert!(verify(&verifier, "docsrs.com").is_ok());
}

#[test]
fn an_unknown_root_fails() {
    let verifier = verifier(policy(), at(NOW));
    verifier.anchors().replace([]).unwrap();
    let error = verify(&verifier, "docsrs.com").unwrap_err();
    assert!(
        matches!(
            &error,
            VerifyCertificateChainError::Path { source }
                if matches!(source.get(), webpki::Error::UnknownIssuer)
        ),
        "{error:?}"
    );
    assert_eq!(error.alert(), AlertDescription::UNKNOWN_CA);
    let error = verifier.verify_now(&target("docsrs.com"), &[]).unwrap_err();
    assert!(matches!(error, VerifyCertificateChainError::NoCertificate));
    assert_eq!(error.alert(), AlertDescription::DECODE_ERROR);
}

fn transparency_error(policy: Policy, now: UtcDateTime) -> TransparencyError {
    match verify(&verifier(policy, now), "docsrs.com").unwrap_err() {
        VerifyCertificateChainError::Transparency { source } => source,
        error => panic!("{error:?}"),
    }
}

#[test]
fn a_long_validity_needs_three_scts() {
    // The leaf is valid for 198 days, above 180, so it needs 3 SCTs.
    let mut two = logs();
    two.pop();
    let error = transparency_error(Policy::new(LogList::new(two, at(PUBLISHED))), at(NOW));
    assert!(
        matches!(
            error,
            TransparencyError::NotEnoughTimestamps {
                valid: 2,
                required: 3
            }
        ),
        "{error:?}"
    );
}

#[test]
fn an_sct_from_a_log_retired_before_it_does_not_count() {
    let mut logs = logs();
    // The SCTs were issued on 2026-09-29.
    logs[0] = log(
        XENON,
        "Google",
        LogState::Retired {
            at: at(1_790_640_000),
        },
    );
    let error = transparency_error(
        Policy::new(LogList::new(logs.clone(), at(PUBLISHED))),
        at(NOW),
    );
    assert!(matches!(
        error,
        TransparencyError::NotEnoughTimestamps { valid: 2, .. }
    ));
    logs[0] = log(XENON, "Google", LogState::Retired { at: at(NOW) });
    assert!(
        verify(
            &verifier(Policy::new(LogList::new(logs, at(PUBLISHED))), at(NOW)),
            "docsrs.com"
        )
        .is_ok()
    );
}

#[test]
fn the_scts_come_from_two_operators_at_least() {
    let one_operator = vec![
        log(XENON, "Google", LogState::Usable),
        log(NIMBUS, "Google", LogState::Usable),
        log(SYCAMORE, "Google", LogState::Usable),
    ];
    let error = transparency_error(
        Policy::new(LogList::new(one_operator, at(PUBLISHED))),
        at(NOW),
    );
    assert!(
        matches!(error, TransparencyError::TooFewOperators),
        "{error:?}"
    );
}

#[test]
fn a_stale_log_list_fails_closed_by_default() {
    let late = at(PUBLISHED) + Policy::CHROME_MAX_LIST_AGE + Duration::from_secs(1);
    let error = transparency_error(policy(), late);
    assert!(
        matches!(error, TransparencyError::StaleLogList { .. }),
        "{error:?}"
    );
    let open = Policy::with_list_age(
        LogList::new(Vec::new(), at(PUBLISHED)),
        Policy::CHROME_MAX_LIST_AGE,
        StaleLogListAction::SkipCheck,
    );
    assert!(verify(&verifier(open, late), "docsrs.com").is_ok());
    // A fresh list replaces the stale one.
    let verifier = verifier(policy(), late);
    assert!(verify(&verifier, "docsrs.com").is_err());
    verifier
        .transparency()
        .replace_list(LogList::new(logs(), late));
    assert!(verify(&verifier, "docsrs.com").is_ok());
}

#[test]
fn a_log_key_must_be_p256_or_rsa() {
    let mut ed25519 = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    ed25519.extend_from_slice(&[7; 32]);
    assert!(matches!(
        CtLog::new(&AwsLcBackend, &ed25519, "x", LogState::Usable),
        Err(InvalidLogKeyError::Algorithm {
            algorithm: PublicKeyAlgorithm::Ed25519,
        })
    ));
}

#[test]
fn log_creation_requires_sha256_support() {
    struct NoSha256Backend;

    impl nitori_crypto::Issuer for NoSha256Backend {
        type Token = ();
    }

    impl Hash for NoSha256Backend {
        type Running = <AwsLcBackend as Hash>::Running;

        fn hash_algorithm(
            &self,
            _algorithm: HashAlgorithm,
        ) -> Option<nitori_crypto::Supported<Self, HashAlgorithm>> {
            None
        }

        fn start(
            &self,
            _algorithm: nitori_crypto::Supported<Self, HashAlgorithm>,
        ) -> Self::Running {
            unreachable!("no hash algorithm is supported")
        }
    }

    assert_eq!(
        CtLog::new(&NoSha256Backend, XENON, "Google", LogState::Usable),
        Err(InvalidLogKeyError::Sha256Unsupported {
            source: Sha256UnsupportedError,
        })
    );
}

#[test]
fn the_ids_of_the_logs_are_those_of_the_list() {
    // From the `log_id` fields of the list, derived by CtLog::new from the key.
    assert_eq!(
        log(XENON, "Google", LogState::Usable).id().0[..4],
        [0x44, 0xc2, 0xbd, 0x0c],
        "Xenon2027h1"
    );
    assert_eq!(
        log(NIMBUS, "Cloudflare", LogState::Usable).id().0[..4],
        [0x4c, 0x63, 0xdc, 0x98],
        "Nimbus2027"
    );
    assert_eq!(
        log(SYCAMORE, "Let's Encrypt", LogState::Usable).id().0[..4],
        [0x8e, 0xca, 0x47, 0x0b],
        "Sycamore2027h1"
    );
}

#[test]
fn the_embedded_sct_list_must_fill_its_octet_string() {
    use super::Transparency as _;
    use crate::{
        alert::CallsForAlert as _,
        extension::signed_certificate_timestamp::codec::ReadSignedCertificateTimestampListError,
        vector::ReadBoundedVectorError,
    };
    let policy = policy();
    let issuer = spki(INTERMEDIATE);
    policy.check(&AwsLcBackend, LEAF, issuer, at(NOW)).unwrap();

    // In this leaf the list starts at byte 857. End it after two complete
    // SCTs, leaving the third inside the OCTET STRING but outside the list.
    let mut leaf = LEAF.to_vec();
    assert_eq!(leaf[857..859], 367u16.to_be_bytes());
    leaf[857..859].copy_from_slice(&240u16.to_be_bytes());
    let error = policy
        .check(&AwsLcBackend, &leaf, issuer, at(NOW))
        .unwrap_err();
    assert_eq!(error.alert(), AlertDescription::BAD_CERTIFICATE);
    let TransparencyError::MalformedTimestampList {
        source:
            ReadSignedCertificateTimestampListError::List {
                source: ReadBoundedVectorError::Range { source },
            },
    } = error
    else {
        panic!("{error:?}");
    };
    assert_eq!(
        (source.length(), source.min(), source.max()),
        (240, 367, 367)
    );
}

#[test]
fn an_unknown_sct_version_skips_only_that_timestamp() {
    use super::Transparency as _;
    let mut leaf = LEAF.to_vec();
    // The first SCT follows the list length and its own length.
    assert_eq!(leaf[861], 0);
    leaf[861] = 0xff;
    let error = policy()
        .check(&AwsLcBackend, &leaf, spki(INTERMEDIATE), at(NOW))
        .unwrap_err();
    assert!(matches!(
        error,
        TransparencyError::NotEnoughTimestamps {
            valid: 2,
            required: 3
        }
    ));
}

#[test]
fn an_sct_counts_only_with_its_signature() {
    use super::Transparency as _;
    let policy = policy();
    let issuer = spki(INTERMEDIATE);
    assert!(policy.check(&AwsLcBackend, LEAF, issuer, at(NOW)).is_ok());
    // The start of Nimbus2027's signature in the leaf.
    let signature = [0x30, 0x45, 0x02, 0x21, 0x00, 0x95, 0xb1, 0x6c];
    let position = LEAF
        .windows(signature.len())
        .position(|window| window == signature)
        .unwrap();
    let mut tampered = LEAF.to_vec();
    tampered[position + 6] ^= 1;
    let error = policy
        .check(&AwsLcBackend, &tampered, issuer, at(NOW))
        .unwrap_err();
    assert!(matches!(
        error,
        TransparencyError::NotEnoughTimestamps { valid: 2, .. }
    ));
    // Signed for another issuer, no SCT counts.
    let error = policy
        .check(&AwsLcBackend, LEAF, spki(ROOT), at(NOW))
        .unwrap_err();
    assert!(matches!(
        error,
        TransparencyError::NotEnoughTimestamps { valid: 0, .. }
    ));
    // An SCT from the future does not count.
    let error = policy
        .check(&AwsLcBackend, LEAF, issuer, at(1_790_640_000))
        .unwrap_err();
    assert!(matches!(
        error,
        TransparencyError::NotEnoughTimestamps { valid: 0, .. }
    ));
    let error = policy
        .check(&AwsLcBackend, &LEAF[..LEAF.len() - 1], issuer, at(NOW))
        .unwrap_err();
    assert!(matches!(
        error,
        TransparencyError::MalformedCertificate { .. }
    ));
}

#[test]
fn local_transparency_failures_call_for_internal_error_and_peer_failures_for_bad_certificate() {
    use super::{Revocation, Transparency};
    use crate::alert::CallsForAlert;
    use nitori_crypto::SignatureVerify;
    use webpki::VerifiedPath;

    let late = at(PUBLISHED) + Policy::CHROME_MAX_LIST_AGE + Duration::from_secs(1);
    let stale_err = verify(&verifier(policy(), late), "docsrs.com").unwrap_err();
    assert!(matches!(
        stale_err,
        VerifyCertificateChainError::Transparency {
            source: TransparencyError::StaleLogList { .. }
        }
    ));
    assert_eq!(stale_err.alert(), AlertDescription::INTERNAL_ERROR);

    let sha256_err = VerifyCertificateChainError::<!, TransparencyError>::Transparency {
        source: TransparencyError::Sha256Unsupported {
            source: Sha256UnsupportedError,
        },
    };
    assert_eq!(sha256_err.alert(), AlertDescription::INTERNAL_ERROR);

    // Also verify through WebPkiVerifier::verify_now with a backend lacking SHA-256.
    struct NoSha256VerifyBackend;

    impl nitori_crypto::Issuer for NoSha256VerifyBackend {
        type Token = ();
    }

    impl Hash for NoSha256VerifyBackend {
        type Running = <AwsLcBackend as Hash>::Running;

        fn hash_algorithm(
            &self,
            _algorithm: HashAlgorithm,
        ) -> Option<nitori_crypto::Supported<Self, HashAlgorithm>> {
            None
        }

        fn start(
            &self,
            _algorithm: nitori_crypto::Supported<Self, HashAlgorithm>,
        ) -> Self::Running {
            unreachable!("no hash algorithm is supported")
        }
    }

    impl SignatureVerify for NoSha256VerifyBackend {
        fn signature_schemes(&self) -> &[SignatureScheme] {
            AwsLcBackend.signature_schemes()
        }

        fn signature_scheme(
            &self,
            scheme: SignatureScheme,
        ) -> Option<nitori_crypto::Supported<Self, SignatureScheme>> {
            AwsLcBackend
                .signature_scheme(scheme)
                .map(|_| nitori_crypto::Supported::new((), scheme))
        }

        fn verify(
            &self,
            scheme: nitori_crypto::Supported<Self, SignatureScheme>,
            public_key: &[u8],
            message: &[u8],
            signature: &[u8],
        ) -> Result<(), nitori_crypto::BadSignatureError> {
            let aws_scheme = AwsLcBackend.signature_scheme(scheme.algorithm()).unwrap();
            SignatureVerify::verify(&AwsLcBackend, aws_scheme, public_key, message, signature)
        }
    }

    let verifier_no_sha256 = WebPkiVerifier::new(
        NoSha256VerifyBackend,
        AnchorStore::<RefCellSynchronization>::from_certificates([ROOT]).unwrap(),
        SpkiDistrustList::<RefCellSynchronization>::default(),
        NoRevocationCheck,
        policy(),
        ManualClock::<RefCellSynchronization>::new(at(NOW)),
    );
    let err = verifier_no_sha256
        .verify_now(&target("docsrs.com"), &chain())
        .unwrap_err();
    assert!(matches!(
        err,
        VerifyCertificateChainError::Transparency {
            source: TransparencyError::Sha256Unsupported { .. }
        }
    ));
    assert_eq!(err.alert(), AlertDescription::INTERNAL_ERROR);

    // Peer SCT / certificate failures map to BAD_CERTIFICATE.
    let mut two = logs();
    two.pop();
    let err = verify(
        &verifier(Policy::new(LogList::new(two, at(PUBLISHED))), at(NOW)),
        "docsrs.com",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        VerifyCertificateChainError::Transparency {
            source: TransparencyError::NotEnoughTimestamps { .. }
        }
    ));
    assert_eq!(err.alert(), AlertDescription::BAD_CERTIFICATE);

    let one_operator = vec![
        log(XENON, "Google", LogState::Usable),
        log(NIMBUS, "Google", LogState::Usable),
        log(SYCAMORE, "Google", LogState::Usable),
    ];
    let err = verify(
        &verifier(
            Policy::new(LogList::new(one_operator, at(PUBLISHED))),
            at(NOW),
        ),
        "docsrs.com",
    )
    .unwrap_err();
    assert_eq!(err.alert(), AlertDescription::BAD_CERTIFICATE);

    let retired = vec![
        log(XENON, "Google", LogState::Retired { at: at(NOW) }),
        log(NIMBUS, "Cloudflare", LogState::Retired { at: at(NOW) }),
        log(SYCAMORE, "Let's Encrypt", LogState::Retired { at: at(NOW) }),
    ];
    let err = verify(
        &verifier(Policy::new(LogList::new(retired, at(PUBLISHED))), at(NOW)),
        "docsrs.com",
    )
    .unwrap_err();
    assert!(matches!(
        err,
        VerifyCertificateChainError::Transparency {
            source: TransparencyError::NoCurrentLog
        }
    ));
    assert_eq!(err.alert(), AlertDescription::BAD_CERTIFICATE);

    // Custom Revocation and Transparency errors pass through their alert.
    #[derive(Debug)]
    struct CustomAlertError(AlertDescription);

    impl core::fmt::Display for CustomAlertError {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "custom alert {:?}", self.0)
        }
    }

    impl core::error::Error for CustomAlertError {}

    impl CallsForAlert for CustomAlertError {
        fn alert(&self) -> AlertDescription {
            self.0
        }
    }

    struct FailingRevocation(AlertDescription);

    impl Revocation for FailingRevocation {
        type Error = CustomAlertError;

        fn check(&self, _path: &VerifiedPath<'_>) -> Result<(), Self::Error> {
            Err(CustomAlertError(self.0))
        }
    }

    struct FailingTransparency(AlertDescription);

    impl<C> Transparency<C> for FailingTransparency {
        type Error = CustomAlertError;

        fn check(
            &self,
            _backend: &C,
            _leaf: &[u8],
            _issuer_spki: &[u8],
            _now: UtcDateTime,
        ) -> Result<(), Self::Error> {
            Err(CustomAlertError(self.0))
        }
    }

    let rev_verifier = WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::<RefCellSynchronization>::from_certificates([ROOT]).unwrap(),
        SpkiDistrustList::<RefCellSynchronization>::default(),
        FailingRevocation(AlertDescription::CERTIFICATE_REVOKED),
        NoTransparencyCheck,
        ManualClock::<RefCellSynchronization>::new(at(NOW)),
    );
    let err = rev_verifier
        .verify_now(&target("docsrs.com"), &chain())
        .unwrap_err();
    assert_eq!(err.alert(), AlertDescription::CERTIFICATE_REVOKED);

    let rev_internal_verifier = WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::<RefCellSynchronization>::from_certificates([ROOT]).unwrap(),
        SpkiDistrustList::<RefCellSynchronization>::default(),
        FailingRevocation(AlertDescription::INTERNAL_ERROR),
        NoTransparencyCheck,
        ManualClock::<RefCellSynchronization>::new(at(NOW)),
    );
    let err = rev_internal_verifier
        .verify_now(&target("docsrs.com"), &chain())
        .unwrap_err();
    assert_eq!(err.alert(), AlertDescription::INTERNAL_ERROR);

    let ct_verifier = WebPkiVerifier::new(
        AwsLcBackend,
        AnchorStore::<RefCellSynchronization>::from_certificates([ROOT]).unwrap(),
        SpkiDistrustList::<RefCellSynchronization>::default(),
        NoRevocationCheck,
        FailingTransparency(AlertDescription::CERTIFICATE_UNKNOWN),
        ManualClock::<RefCellSynchronization>::new(at(NOW)),
    );
    let err = ct_verifier
        .verify_now(&target("docsrs.com"), &chain())
        .unwrap_err();
    assert_eq!(err.alert(), AlertDescription::CERTIFICATE_UNKNOWN);
}
