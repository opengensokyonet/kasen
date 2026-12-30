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
        let last = tx.send_nonce(ALERT).unwrap();
        let mut expected = [0; 12];
        expected.copy_from_slice(tx.iv.as_bytes());
        for (byte, n) in expected[4..].iter_mut().zip((limit - 1).to_be_bytes()) {
            *byte ^= n;
        }
        assert_eq!(last, expected);
        for _ in 0..2 {
            assert!(matches!(tx.send_nonce(ALERT), Err(Error::Exhausted)));
            assert_eq!(tx.sequence, limit);
        }
    }
}

#[test]
fn control_reserve_cannot_be_used_for_data() {
    for algorithm in [
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::ChaCha20Poly1305,
    ] {
        let mut tx = keys(algorithm);
        tx.sequence = tx.send_limit() - 8;
        let mut out = Vec::new();
        assert!(matches!(
            encode(&mut out, Some(&mut tx), DATA, b"x", 0),
            Err(Error::Exhausted)
        ));
        assert!(out.is_empty());
        for _ in 0..8 {
            encode(&mut out, Some(&mut tx), ALERT, &[1, 90], 0).unwrap();
        }
        assert!(matches!(
            encode(&mut out, Some(&mut tx), ALERT, &[1, 0], 0),
            Err(Error::Exhausted)
        ));
    }
}

#[test]
fn send_limit_below_reserve_leaves_only_control_capacity() {
    let mut tx = keys(AeadAlgorithm::Aes128Gcm);
    tx.send_limit = 1;
    assert_eq!(tx.data_remaining(), 0);
    assert!(matches!(tx.send_nonce(DATA), Err(Error::Exhausted)));
    tx.send_nonce(ALERT).unwrap();
    assert_eq!(tx.data_remaining(), 0);
    assert!(matches!(tx.send_nonce(ALERT), Err(Error::Exhausted)));
}

#[test]
fn receive_limits_are_independent_and_never_wrap() {
    for algorithm in [
        AeadAlgorithm::Aes128Gcm,
        AeadAlgorithm::Aes256Gcm,
        AeadAlgorithm::ChaCha20Poly1305,
    ] {
        let mut rx = keys(algorithm);
        rx.sequence = (1 << 23) - 1;
        assert!(!rx.needs_peer_update());
        rx.receive_nonce().unwrap();
        assert_eq!(
            rx.needs_peer_update(),
            algorithm != AeadAlgorithm::ChaCha20Poly1305
        );
        let limit = if algorithm == AeadAlgorithm::ChaCha20Poly1305 {
            u64::MAX
        } else {
            23_726_566
        };
        rx.sequence = limit - 1;
        rx.receive_nonce().unwrap();
        for _ in 0..2 {
            assert!(matches!(rx.receive_nonce(), Err(Error::Exhausted)));
            assert_eq!(rx.sequence, limit);
        }
    }
}

fn open_inner(inner: &[u8]) -> Error {
    let cipher = AeadAlgorithm::Aes128Gcm;
    let mut tx = keys(cipher);
    let mut record = Vec::new();
    header(&mut record, DATA, inner.len() + TAG);
    let mut text = inner.to_vec();
    let nonce = tx.send_nonce(DATA).unwrap();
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

#[test]
fn peer_data_and_update_beyond_the_local_gcm_send_limit() {
    for algorithm in [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::Aes256Gcm] {
        let mut peer = keys(algorithm);
        let mut rx = keys(algorithm);
        // Start at the former receive cutoff with a peer using §5.5's allowance.
        peer.send_limit = GCM_RECEIVE_LIMIT;
        peer.sequence = 1 << 24;
        rx.sequence = peer.sequence;
        let mut packet = Vec::new();
        encode(&mut packet, Some(&mut peer), DATA, b"late", 0).unwrap();
        assert!(
            matches!(decode(packet, Some(&mut rx)), Ok(Fragment::Data(data)) if data == b"late"[..])
        );
        let mut update = Vec::new();
        encode(
            &mut update,
            Some(&mut peer),
            HANDSHAKE,
            &[24, 0, 0, 1, 0],
            0,
        )
        .unwrap();
        assert!(matches!(
            decode(update, Some(&mut rx)),
            Ok(Fragment::Handshake(_))
        ));
        rx.update(&AwsLcBackend).unwrap();
        assert_eq!(rx.sequence, 0);
        assert!(!rx.needs_peer_update());
    }
}

#[test]
fn secret_iv_matches_the_public_array_for_every_suite() {
    use kasen_handshake::schedule::record::RecordKeys;

    for (algorithm, hash) in [
        (AeadAlgorithm::Aes128Gcm, HashAlgorithm::Sha256),
        (AeadAlgorithm::Aes256Gcm, HashAlgorithm::Sha384),
        (AeadAlgorithm::ChaCha20Poly1305, HashAlgorithm::Sha256),
    ] {
        let secret = TrafficSecret::zeroed(hash);
        // Keep moving the owned key out of the public record material valid.
        let RecordKeys { key, iv } = secret.record_keys(&AwsLcBackend, algorithm).unwrap();
        let protected = secret.record_secrets(&AwsLcBackend, algorithm).unwrap();
        assert_eq!(key.as_bytes(), protected.key.as_bytes());
        assert_eq!(iv, protected.iv.as_bytes());
    }
}
