use super::*;
use alloc::vec;
use nitori_crypto::HashAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;

type Keys = Protection<AwsLcBackend>;

fn keys(algorithm: AeadAlgorithm) -> Keys {
    let hash = if algorithm == AeadAlgorithm::Aes256Gcm {
        HashAlgorithm::Sha384
    } else {
        HashAlgorithm::Sha256
    };
    Protection::new(&AwsLcBackend, algorithm, TrafficSecret::zeroed(hash)).unwrap()
}

#[test]
fn rfc8448_client_application_and_close_notify() {
    // RFC 8448 §3, client application traffic secret, then records 0 and 1.
    let secret = TrafficSecret::new(
        HashAlgorithm::Sha256,
        &[
            0x9e, 0x40, 0x64, 0x6c, 0xe7, 0x9a, 0x7f, 0x9d, 0xc0, 0x5a, 0xf8, 0x88, 0x9b, 0xce,
            0x65, 0x52, 0x87, 0x5a, 0xfa, 0x0b, 0x06, 0xdf, 0x00, 0x87, 0xf7, 0x92, 0xeb, 0xb7,
            0xc1, 0x75, 0x04, 0xa5,
        ],
    )
    .unwrap();
    let mut client = Protection::new(&AwsLcBackend, AeadAlgorithm::Aes128Gcm, secret).unwrap();
    let mut wire = Vec::new();
    encode(
        &mut wire,
        Some(&mut client),
        DATA,
        &core::array::from_fn::<_, 50, _>(|i| i as u8),
        0,
    )
    .unwrap();
    encode(&mut wire, Some(&mut client), ALERT, &[1, 0], 0).unwrap();
    assert_eq!(
        wire,
        [
            0x17, 0x03, 0x03, 0x00, 0x43, 0xa2, 0x3f, 0x70, 0x54, 0xb6, 0x2c, 0x94, 0xd0, 0xaf,
            0xfa, 0xfe, 0x82, 0x28, 0xba, 0x55, 0xcb, 0xef, 0xac, 0xea, 0x42, 0xf9, 0x14, 0xaa,
            0x66, 0xbc, 0xab, 0x3f, 0x2b, 0x98, 0x19, 0xa8, 0xa5, 0xb4, 0x6b, 0x39, 0x5b, 0xd5,
            0x4a, 0x9a, 0x20, 0x44, 0x1e, 0x2b, 0x62, 0x97, 0x4e, 0x1f, 0x5a, 0x62, 0x92, 0xa2,
            0x97, 0x70, 0x14, 0xbd, 0x1e, 0x3d, 0xea, 0xe6, 0x3a, 0xee, 0xbb, 0x21, 0x69, 0x49,
            0x15, 0xe4, 0x17, 0x03, 0x03, 0x00, 0x13, 0xc9, 0x87, 0x27, 0x60, 0x65, 0x56, 0x66,
            0xb7, 0x4d, 0x7f, 0xf1, 0x15, 0x3e, 0xfd, 0x6d, 0xb6, 0xd0, 0xb0, 0xe3
        ]
    );
}
#[test]
fn padding_bound_and_key_change_for_every_suite() {
    for algorithm in [
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::ChaCha20Poly1305,
    ] {
        let mut send = keys(algorithm);
        let mut receive = keys(algorithm);
        let mut old = Vec::new();
        for generation in 0..2 {
            let mut encoded = Vec::new();
            assert!(matches!(
                encode(&mut encoded, Some(&mut send), DATA, b"a", MAX),
                Err(Error::Overflow { .. })
            ));
            assert_eq!(send.sequence, 0);
            for body in [b"a\0\0".as_slice(), b"", &[5; MAX]] {
                encoded.clear();
                encode(&mut encoded, Some(&mut send), DATA, body, MAX - body.len()).unwrap();
                assert_eq!(encoded.len(), 5 + MAX + 1 + TAG);
                let Fragment::Data(content) = decode(encoded.clone(), Some(&mut receive)).unwrap()
                else {
                    panic!("application data")
                };
                assert_eq!(content, body);
            }
            if generation == 1 {
                assert_ne!(old, encoded);
            }
            old = encoded;
            send.update(&AwsLcBackend).unwrap();
            receive.update(&AwsLcBackend).unwrap();
        }
    }
}

#[test]
fn sequence_exhaustion_never_reuses_a_nonce() {
    for (algorithm, limit) in [
        (AeadAlgorithm::Aes128Gcm, 1 << 24),
        (AeadAlgorithm::ChaCha20Poly1305, u64::MAX),
    ] {
        let mut tx = keys(algorithm);
        tx.sequence = limit - 1;
        let last = tx.nonce().unwrap();
        let mut expected = tx.iv;
        for (byte, n) in expected[4..].iter_mut().zip((limit - 1).to_be_bytes()) {
            *byte ^= n;
        }
        assert_eq!(last, expected);
        for _ in 0..2 {
            assert!(matches!(tx.nonce(), Err(Error::Exhausted)));
            assert_eq!(tx.sequence, limit);
        }
    }
}

fn open_inner(inner: &[u8]) -> Error {
    let cipher = AeadAlgorithm::Aes128Gcm;
    let mut tx = keys(cipher);
    let mut record = Vec::new();
    header(&mut record, DATA, inner.len() + TAG);
    let mut text = inner.to_vec();
    let nonce = tx.nonce().unwrap();
    let tag = tx.key.seal_in_place(&nonce, &record, &mut text).unwrap();
    record.extend(text);
    record.extend(tag);
    decode(record, Some(&mut keys(cipher)))
        .err()
        .expect("invalid inner plaintext")
}

#[test]
fn malformed_authenticated_plaintext() {
    for inner in [
        &[0, 0][..],
        &[HANDSHAKE, 0],
        &[ALERT],
        &[CCS],
        &[1, CCS],
        &[1, 99],
    ] {
        let error = open_inner(inner);
        assert_eq!(error.alert(), Alert::UNEXPECTED_MESSAGE);
        match inner {
            [0, 0] => assert!(matches!(error, Error::Padding)),
            [CCS] | [1, CCS] => assert!(matches!(error, Error::ProtectedChangeCipherSpec)),
            [1, 99] => assert!(matches!(error, Error::ContentType { kind: 99 })),
            _ => assert!(matches!(error,Error::Empty{kind} if kind==inner[0])),
        }
    }
    let mut padded = vec![0; MAX + 2];
    padded[0] = DATA;
    let overflow = open_inner(&padded);
    assert_eq!(overflow.alert(), Alert::RECORD_OVERFLOW);
    assert!(matches!(
        overflow,
        Error::Overflow {
            len: 16386,
            limit: 16385
        }
    ));
}

#[test]
fn plaintext_fragment_rules_and_ccs_window() {
    for kind in [HANDSHAKE, ALERT] {
        assert!(
            matches!(decode::<AwsLcBackend>(vec![kind,3,3,0,0],None),Err(Error::Empty{kind:k}) if k==kind)
        );
        assert!(
            matches!(encode::<AwsLcBackend>(&mut Vec::new(),None,kind,&[],0),Err(Error::Empty{kind:k}) if k==kind)
        );
    }
    for value in [0, 2] {
        assert!(matches!(
            decode::<AwsLcBackend>(vec![20, 3, 3, 0, 1, value], None),
            Err(Error::ChangeCipherSpecValue{value:found}) if found==value
        ));
    }
    assert!(matches!(
        length(&[20, 3, 3, 0, 2]),
        Err(Error::ChangeCipherSpecLength { len: 2 })
    ));
    assert!(matches!(length(&[23, 3, 3, 0x41, 0]), Ok(16640)));
}

#[test]
fn fatal_alerts_take_precedence_over_fragment_order() {
    for (level, description) in [
        (AlertLevel::Warning, Alert::BAD_RECORD_MAC),
        (AlertLevel::Warning, Alert::new(254)),
        (AlertLevel::Fatal, Alert::USER_CANCELED),
        (AlertLevel::Fatal, Alert::CLOSE_NOTIFY),
    ] {
        let alert = decode::<AwsLcBackend>(
            vec![ALERT, 3, 3, 0, 2, level as u8, description.get()],
            None,
        )
        .unwrap();
        assert!(
            matches!(alert,Fragment::Alert{level:seen,description:code} if seen==level && code==description)
        );
        assert!(alert.check_interleaving(true).is_ok());
    }
    for other in [
        Fragment::Data(Bytes::new()),
        Fragment::ChangeCipherSpec,
        Fragment::Alert {
            level: AlertLevel::Warning,
            description: Alert::CLOSE_NOTIFY,
        },
        Fragment::Alert {
            level: AlertLevel::Warning,
            description: Alert::USER_CANCELED,
        },
    ] {
        assert!(other.check_interleaving(false).is_ok());
        assert!(matches!(
            other.check_interleaving(true),
            Err(Error::Boundary)
        ));
    }
}

#[test]
fn failed_trials_do_not_advance_the_handshake_sequence() {
    for algorithm in [
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::ChaCha20Poly1305,
    ] {
        let mut send = keys(algorithm);
        let mut receive = keys(algorithm);
        let mut packet = Vec::new();
        encode(&mut packet, Some(&mut send), HANDSHAKE, b"handshake", 0).unwrap();
        let mut invalid = packet.clone();
        invalid[5] ^= 1;
        for _ in 0..2 {
            assert!(matches!(
                decode(invalid.clone(), Some(&mut receive)),
                Err(Error::Open { .. })
            ));
            assert_eq!(receive.sequence, 0);
        }
        assert!(
            matches!(decode(packet,Some(&mut receive)),Ok(Fragment::Handshake(data)) if data == b"handshake"[..])
        );
        assert_eq!(receive.sequence, 1);
    }
}
