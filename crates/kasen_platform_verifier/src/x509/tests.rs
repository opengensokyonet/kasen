use super::*;
use kasen_handshake::verify::{SubjectPublicKey, public_key::PublicKeyAlgorithm};
use rustls_pki_types::alg_id;

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..=127 => out.push(n as u8),
        n @ 128..=255 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(content);
    out
}

fn certificate(key: &[u8], version: &[u8], suffix: &[u8]) -> Vec<u8> {
    let sig = tlv(SEQUENCE, alg_id::ED25519.as_ref());
    let name = tlv(SEQUENCE, &[]);
    let validity = tlv(SEQUENCE, b"\x17\x0d250101000000Z\x17\x0d491231235959Z");
    let tbs = tlv(
        SEQUENCE,
        &[
            version,
            &[2, 1, 1],
            &sig,
            &name,
            &validity,
            &name,
            key,
            suffix,
        ]
        .concat(),
    );
    tlv(SEQUENCE, &[tbs, sig, tlv(3, &[0; 65])].concat())
}

#[test]
fn exact_encoding_in_v1_and_v3() {
    use PublicKeyAlgorithm as Key;
    for (id, len, expected) in [
        (alg_id::RSA_ENCRYPTION, 270, Key::Rsa),
        (alg_id::ECDSA_P256, 65, Key::EcdsaP256),
        (alg_id::ECDSA_P384, 97, Key::EcdsaP384),
        (alg_id::ED25519, 32, Key::Ed25519),
    ] {
        // The extractor treats the subjectPublicKey bits as opaque.
        let key = tlv(
            SEQUENCE,
            &[tlv(SEQUENCE, id.as_ref()), tlv(3, &vec![0; len + 1])].concat(),
        );
        let v3 = [0xa0, 3, 2, 1, 2];
        let extensions = [0xa3, 13, 0x30, 11, 0x30, 9, 6, 3, 85, 29, 19, 4, 2, 0x30, 0];
        for cert in [
            certificate(&key, &[], &[]),
            certificate(&key, &v3, &extensions),
        ] {
            let found = spki(&cert).unwrap();
            assert_eq!(found, key);
            assert_eq!(
                SubjectPublicKey::from_spki(found).unwrap().algorithm(),
                expected
            );
        }
        assert!(spki(&certificate(&key, &[], &extensions)).is_none());
        assert!(spki(&certificate(&key, &v3, &[0xa3, 3, 0x30, 0, 0])).is_none());
    }
}

#[test]
fn reject_truncation_trailing_data_and_bad_lengths() {
    let cert = include_bytes!("../../../kasen_handshake/testdata/docsrs/amazon-root-ca-1.der");
    assert!(spki(cert).is_some());
    for end in 0..cert.len() {
        assert_eq!(spki(&cert[..end]), None);
    }
    let mut trailing = cert.to_vec();
    trailing.push(0);
    assert_eq!(spki(&trailing), None);
    for bad in [
        &[0x30, 0x80][..],
        &[0x30, 0x81, 1, 0],
        &[0x30, 0x82, 0, 128],
        &[0x30, 0x84, 1, 0, 0, 0],
        &[0x31, 0],
    ] {
        assert!(Reader(bad).take(SEQUENCE).is_none());
    }
    for bad_algorithm in [&[][..], &[6, 0], &[6, 1, 0x80], &[6, 1, 42, 5, 0, 5, 0]] {
        let key = tlv(
            SEQUENCE,
            &[tlv(SEQUENCE, bad_algorithm), tlv(3, &[0, 1])].concat(),
        );
        assert!(spki(&certificate(&key, &[], &[])).is_none());
    }
}

#[test]
fn rsa_strength_counts_significant_modulus_bits() {
    let wrap = |id: &[u8], bits: &[u8]| {
        let payload = [&[0][..], bits].concat();
        tlv(SEQUENCE, &[tlv(SEQUENCE, id), tlv(3, &payload)].concat())
    };
    for (prefix, expected) in [(&[0, 0x80][..], 2048), (&[0x7f][..], 2047)] {
        let modulus = [prefix, &[0xff; 255]].concat();
        let rsa = tlv(SEQUENCE, &[tlv(2, &modulus), tlv(2, &[1, 0, 1])].concat());
        let spki = wrap(alg_id::RSA_ENCRYPTION.as_ref(), &rsa);
        assert_eq!(
            key(&spki),
            Some(Key::Rsa {
                modulus_bits: expected
            })
        );
        assert_eq!(
            crate::native::cryptoapi::check_key(&spki, 1).is_ok(),
            expected >= 2048
        );
    }
    let ed = |len| wrap(alg_id::ED25519.as_ref(), &vec![1; len]);
    assert_eq!(key(&ed(32)), Some(Key::Ed25519));
    assert_eq!(key(&ed(31)), None);
    assert_eq!(key(&ed(33)), None);
}
