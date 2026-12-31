use crate::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        checks::new_session_ticket::{TicketOrigin, check_post_handshake_message},
        ticket::{ClientTicketStore, TakeOnceTicketMap},
    },
    clock::ManualClock,
    extension::{
        OpaqueData, alpn::ProtocolName, early_data::MaxEarlyDataSize, key_share::KeyShareEntry,
        pre_shared_key::PskIndex,
    },
    message::{
        HandshakeMessage, HelloRandom, LegacySessionId, encode,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension,
            codec::{read_encrypted_extensions, write_encrypted_extensions},
        },
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension, TicketLifetime, TicketNonce,
            codec::{read_new_session_ticket, write_new_session_ticket},
        },
        server_hello::{ServerHello, ServerHelloExtension, codec::write_server_hello},
    },
    resumption::ResumptionScope,
    role::{Client, Server},
    schedule::{Authentication, HandshakeSecret, ResumptionPsk, ResumptionSecret, Transcript},
    verify::SubjectPublicKey,
    version::ProtocolVersion,
};
use alloc::vec;
use bytes::Bytes;
use core::time::Duration;
use nitori_crypto::{Hash as _, HashAlgorithm, KeyExchange, NamedGroup, Secret, StartedExchange};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::RefCellSynchronization;
use std::hash::RandomState;
use time::UtcDateTime;

fn ranges_disjoint(a: &[u8], b: &[u8]) -> bool {
    let a_start = a.as_ptr().addr();
    let a_end = a_start + a.len();
    let b_start = b.as_ptr().addr();
    let b_end = b_start + b.len();
    a_end <= b_start || b_end <= a_start
}

fn resumption_secret(backend: &AwsLcBackend) -> ResumptionSecret<Client, AwsLcBackend> {
    let hash = backend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
    let psk = ResumptionPsk::new(Secret::new(&[0x55; 32]).unwrap());
    let ch = encode(4, |dst| dst.extend_from_slice(&[1, 0, 0, 0]));
    let group = backend.named_group(NamedGroup::X25519).unwrap();
    let client_kex = KeyExchange::start(backend, group).unwrap();
    let server_kex = KeyExchange::start(backend, group).unwrap();
    let server_share = KeyShareEntry::new(
        NamedGroup::X25519,
        Bytes::copy_from_slice(server_kex.share().as_bytes()),
    )
    .unwrap();
    let sh = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom([0x22; 32]),
        LegacySessionId::EMPTY,
        CipherSuite::TLS_AES_128_GCM_SHA256,
        vec![
            ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
            ServerHelloExtension::KeyShare(server_share),
            ServerHelloExtension::PreSharedKey(PskIndex::new(0)),
        ],
    )
    .unwrap();
    let sh_bytes = encode(sh.encoded_len(), |dst| write_server_hello(dst, &sh));
    let client_share_bytes = client_kex.share().as_bytes().to_vec();
    let client_shared = client_kex.complete(server_kex.share().as_bytes()).unwrap();
    let server_shared = server_kex.complete(&client_share_bytes).unwrap();
    let (client_hs, _): (HandshakeSecret<Client, _>, _) =
        Transcript::<Client, _>::new(backend, hash)
            .add(&ch)
            .early_secret_with_psk(ResumptionPsk::new(Secret::new(&[0x55; 32]).unwrap()))
            .server_hello(client_shared, &sh_bytes, Some(PskIndex::new(0)))
            .unwrap();
    let (server_hs, _): (HandshakeSecret<Server, _>, _) =
        Transcript::<Server, _>::new(backend, hash)
            .add(&ch)
            .early_secret_with_psk(psk)
            .server_hello(server_shared, &sh_bytes);
    let Authentication::Resumed(client_auth) = client_hs.authentication() else {
        unreachable!("resumed with PSK");
    };
    let server_finished = server_hs.server_finished().finished;
    let client_main = client_auth.server_finished(&server_finished).unwrap().main;
    client_main.client_finished().resumption
}

#[test]
fn stored_ticket_copies_bytes_out_of_received_message_buffers() {
    let backend = AwsLcBackend;
    let resumption = resumption_secret(&backend);
    let now = UtcDateTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let clock = ManualClock::<RefCellSynchronization>::new(now);
    let store = TakeOnceTicketMap::<_, RefCellSynchronization, RandomState>::new(
        &clock,
        Duration::from_secs(3600),
        4,
    );
    let target = ServerTarget::from_host_name("example.com").unwrap();

    let alpn = ProtocolName::new(Bytes::from_static(b"h3")).unwrap();
    let tp = OpaqueData::new(Bytes::from_static(b"server-transport-params")).unwrap();
    let ee = EncryptedExtensions::new(vec![
        EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(alpn.clone()),
        EncryptedExtensionsExtension::QuicTransportParameters(tp.clone()),
    ])
    .unwrap();
    let ee_buf = encode(ee.encoded_len(), |dst| write_encrypted_extensions(dst, &ee));
    let parsed_ee = read_encrypted_extensions(&mut ee_buf.clone()).unwrap();
    let peer_parameters = parsed_ee.quic_transport_parameters().unwrap().clone();
    let selected_protocol = parsed_ee
        .extensions()
        .iter()
        .find_map(|ext| match ext {
            EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(p) => Some(p.clone()),
            _ => None,
        })
        .unwrap();

    let ticket_bytes = Bytes::from_static(b"opaque-ticket-payload-for-isolation-test");
    let nst = NewSessionTicket::new(
        TicketLifetime::new(600).unwrap(),
        0x1234_5678,
        TicketNonce::new(Bytes::from_static(b"nonce-01")).unwrap(),
        ticket_bytes.clone(),
        vec![NewSessionTicketExtension::EarlyData(MaxEarlyDataSize::QUIC)],
    )
    .unwrap();
    let nst_buf = encode(nst.encoded_len(), |dst| write_new_session_ticket(dst, &nst));
    let parsed_nst = read_new_session_ticket(&mut nst_buf.clone()).unwrap();

    // Sanity check: the parsed slices indeed point into the source message buffers.
    assert!(!ranges_disjoint(&peer_parameters, &ee_buf));
    assert!(!ranges_disjoint(selected_protocol.name(), &ee_buf));
    assert!(!ranges_disjoint(parsed_nst.ticket(), &nst_buf));

    // ED25519 SPKI.
    let spki = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 1, 2, 3, 4, 5, 6,
        7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
        30, 31, 32,
    ];
    let identity = SubjectPublicKey::from_spki(&spki).unwrap();
    let scope = ResumptionScope::empty();
    store.store(
        &target,
        &scope,
        check_post_handshake_message(&HandshakeMessage::from_encoded(nst_buf.clone()))
            .unwrap()
            .unwrap()
            .stored_ticket(
                &resumption,
                &TicketOrigin {
                    suite: CipherSuite::TLS_AES_128_GCM_SHA256,
                    application_protocol: Some(selected_protocol.clone()),
                    transport_parameters: peer_parameters.clone(),
                    identity: identity.clone(),
                    authenticated_at: now,
                },
                now,
            ),
    );

    let stored = store.take(&target, &scope).unwrap();
    assert_eq!(stored.ticket.as_ref(), ticket_bytes.as_ref());
    assert_eq!(stored.transport_parameters.as_ref(), tp.data().as_ref());
    assert_eq!(
        stored
            .application_protocol
            .as_ref()
            .map(|p| p.name().as_ref()),
        Some(alpn.name().as_ref())
    );

    assert!(ranges_disjoint(&stored.ticket, &nst_buf));
    assert!(ranges_disjoint(&stored.ticket, &ee_buf));
    assert!(ranges_disjoint(&stored.transport_parameters, &ee_buf));
    assert!(ranges_disjoint(&stored.transport_parameters, &nst_buf));
    let stored_alpn = stored.application_protocol.as_ref().unwrap().name();
    assert!(ranges_disjoint(stored_alpn, &ee_buf));
    assert!(ranges_disjoint(stored_alpn, &nst_buf));
}

#[test]
fn record_uses_positive_byte_limits_and_quic_requires_the_sentinel() {
    use super::{CheckPostHandshakeMessageError, check_record_ticket};
    use crate::handshake::ProtocolViolationError;
    for size in [
        MaxEarlyDataSize::new(0),
        MaxEarlyDataSize::new(16_384),
        MaxEarlyDataSize::QUIC,
    ] {
        let ticket = NewSessionTicket::new(
            TicketLifetime::new(600).unwrap(),
            0,
            TicketNonce::new(Bytes::new()).unwrap(),
            Bytes::from_static(b"ticket"),
            vec![NewSessionTicketExtension::EarlyData(size)],
        )
        .unwrap();
        let message = HandshakeMessage::from_encoded(encode(ticket.encoded_len(), |dst| {
            write_new_session_ticket(dst, &ticket)
        }));
        let checked = check_record_ticket(&message).unwrap().unwrap();
        assert_eq!(
            checked.early_data,
            (size.get() != 0).then_some(super::Allowance::Record(size))
        );
        let quic = check_post_handshake_message(&message);
        if size == MaxEarlyDataSize::QUIC {
            assert_eq!(
                quic.unwrap().unwrap().early_data,
                Some(super::Allowance::Quic)
            );
        } else {
            assert!(
                matches!(quic, Err(CheckPostHandshakeMessageError::Violation { source: ProtocolViolationError::MaxEarlyDataSize { source } }) if source.size() == size)
            );
        }
    }
}
