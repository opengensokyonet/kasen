use super::*;
use alloc::string::ToString;

type Store = AnchorStore<RefCellSynchronization>;
const INTEROP_CHAIN: &str = include_str!("../../../testdata/interop-runner/cert.pem");
const DOCSRS_CHAIN: &str = include_str!("../../../testdata/docsrs/docsrs-com-chain.pem");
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
        .downcast_ref::<crate::verify::WebPkiError>()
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
        crate::verify::SubjectPublicKey::from_spki(spki(&leaf)).unwrap()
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
