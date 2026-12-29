use crate::{
    alert::AlertDescription,
    cipher_suite::{CipherSuite, SupportedSuite},
    client::{
        ServerTarget,
        checks::{
            client_hello::{ClientHelloInput, ClientHelloToSend, client_hello_for},
            encrypted_extensions::CheckEncryptedExtensionsError,
            server_hello::{
                CheckReplyError, CheckRetriedServerHelloError, HelloFieldError, RetryRequestError,
                ServerHelloError, ServerReply,
            },
        },
        offering::Offer,
        ticket::StoredTicket,
    },
    clock::ManualClock,
    extension::{
        ExtensionType, OpaqueData,
        alpn::{ProtocolName, ProtocolNameList},
        cookie::Cookie,
        key_share::KeyShareEntry,
    },
    message::{
        HandshakeMessage, HelloRandom, LegacySessionId,
        client_hello::codec::read_client_hello,
        encode,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        new_session_ticket::TicketLifetime,
        server_hello::{
            HelloRetryRequest, HelloRetryRequestExtension, ServerHello, ServerHelloExtension,
            codec::{write_hello_retry_request, write_server_hello},
        },
    },
    profile::RecordProfile,
    schedule::ResumptionPsk,
    verify::SubjectPublicKey,
    version::ProtocolVersion,
};
use alloc::vec;
use bytes::Bytes;
use nitori_crypto::{
    KeyExchange, NamedGroup, Secret, SignatureScheme, SignatureVerify, StartedExchange,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::RefCellSynchronization;
use time::UtcDateTime;

const SUITE: CipherSuite = CipherSuite::TLS_AES_128_GCM_SHA256;
const NOW: UtcDateTime = UtcDateTime::UNIX_EPOCH;

fn sent(id: LegacySessionId) -> ClientHelloToSend<AwsLcBackend, RecordProfile> {
    let backend = AwsLcBackend;
    let group = backend.named_group(NamedGroup::X25519).unwrap();
    let offer = Offer::new(
        vec![SupportedSuite::new(&backend, SUITE).unwrap()],
        vec![group],
        vec![group],
        vec![backend.signature_scheme(SignatureScheme::ED25519).unwrap()],
        false,
    )
    .unwrap();
    let protocol = ProtocolName::new(Bytes::from_static(b"h2")).unwrap();
    let mut spki = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    spki.extend(1..=32);
    let ticket = StoredTicket {
        ticket: Bytes::from_static(b"ticket"),
        psk: ResumptionPsk::new(Secret::new(&[7; 32]).unwrap()),
        suite: SUITE,
        ticket_age_add: 0,
        lifetime: TicketLifetime::new(600).unwrap(),
        received_at: NOW,
        early_data: true,
        application_protocol: Some(protocol.clone()),
        transport_parameters: Bytes::new(),
        identity: SubjectPublicKey::from_spki(&spki).unwrap(),
        authenticated_at: NOW,
    };
    client_hello_for(
        RecordProfile,
        backend,
        ClientHelloInput {
            target: ServerTarget::from_host_name("example.com").unwrap(),
            offer,
            transport_parameters: OpaqueData::new(Bytes::from_static(b"quic")).unwrap(),
            application_protocols: Some(ProtocolNameList::new(vec![protocol]).unwrap()),
            ticket: Some(ticket),
            early_data: true,
        },
        &ManualClock::<RefCellSynchronization>::new(NOW),
        id,
    )
    .unwrap()
}

fn retry(id: LegacySessionId) -> HandshakeMessage {
    use HelloRetryRequestExtension as X;
    let retry = HelloRetryRequest::new(
        ProtocolVersion::TLS_1_2,
        id,
        SUITE,
        vec![
            X::SupportedVersions(ProtocolVersion::TLS_1_3),
            X::Cookie(Cookie::new(Bytes::from_static(b"cookie")).unwrap()),
        ],
    )
    .unwrap();
    HandshakeMessage::from_encoded(encode(retry.encoded_len(), |dst| {
        write_hello_retry_request(dst, &retry)
    }))
}

fn reply(id: LegacySessionId) -> HandshakeMessage {
    use ServerHelloExtension as X;
    let group = AwsLcBackend.named_group(NamedGroup::X25519).unwrap();
    let exchange = KeyExchange::start(&AwsLcBackend, group).unwrap();
    let share = KeyShareEntry::new(
        group.algorithm(),
        Bytes::copy_from_slice(exchange.share().as_bytes()),
    )
    .unwrap();
    let hello = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom([3; 32]),
        id,
        SUITE,
        vec![
            X::SupportedVersions(ProtocolVersion::TLS_1_3),
            X::KeyShare(share),
        ],
    )
    .unwrap();
    HandshakeMessage::from_encoded(encode(hello.encoded_len(), |dst| {
        write_server_hello(dst, &hello)
    }))
}

#[test]
fn record_hellos_preserve_the_id_and_psk_without_quic_or_early_data() {
    let id = LegacySessionId::new(&[1; 32]).unwrap();
    let first = sent(id);
    assert!(first.early_data.is_none());
    let ServerReply::HelloRetryRequest(request) = first.sent.check_reply(&retry(id)).unwrap()
    else {
        panic!("expected HelloRetryRequest")
    };
    let second = request
        .client_hello(&ManualClock::<RefCellSynchronization>::new(NOW))
        .unwrap();
    for mut encoded in [first.encoded, second.encoded] {
        let parsed = read_client_hello(&mut encoded).unwrap();
        assert_eq!(*parsed.legacy_session_id(), id);
        assert!(parsed.pre_shared_key().is_some());
        assert!(!parsed.extensions().iter().any(|x| matches!(
            x.extension_type(),
            ExtensionType::QUIC_TRANSPORT_PARAMETERS | ExtensionType::EARLY_DATA
        )));
    }
    let checked = second.sent.check_server_hello(&reply(id)).unwrap().checked;
    let ee = EncryptedExtensions::<Bytes>::new(vec![]).unwrap();
    let message = HandshakeMessage::from_encoded(encode(ee.encoded_len(), |dst| {
        write_encrypted_extensions(dst, &ee)
    }));
    let parts = checked
        .check_encrypted_extensions(&message)
        .unwrap()
        .into_parts();
    assert!(parts.peer_transport_parameters.is_empty());
    assert!(parts.application_protocol.is_none());
}

#[test]
fn record_rejects_an_incorrect_echo_in_each_server_reply() {
    let id = LegacySessionId::new(&[1; 32]).unwrap();
    let other = LegacySessionId::new(&[2; 32]).unwrap();
    let Err(error) = sent(id).sent.check_reply(&retry(other)) else {
        panic!("wrong echo")
    };
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    assert!(matches!(
        error,
        CheckReplyError::HelloRetryRequest {
            source: RetryRequestError::Field {
                source: HelloFieldError::SessionIdEcho
            }
        }
    ));
    let Err(error) = sent(id).sent.check_reply(&reply(other)) else {
        panic!("wrong echo")
    };
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    assert!(matches!(
        error,
        CheckReplyError::ServerHello {
            source: ServerHelloError::Field {
                source: HelloFieldError::SessionIdEcho
            }
        }
    ));
    let ServerReply::HelloRetryRequest(request) = sent(id).sent.check_reply(&retry(id)).unwrap()
    else {
        panic!("expected HelloRetryRequest")
    };
    let second = request
        .client_hello(&ManualClock::<RefCellSynchronization>::new(NOW))
        .unwrap();
    let Err(error) = second.sent.check_server_hello(&reply(other)) else {
        panic!("wrong echo")
    };
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    assert!(matches!(
        error,
        CheckRetriedServerHelloError::ServerHello {
            source: ServerHelloError::Field {
                source: HelloFieldError::SessionIdEcho
            }
        }
    ));
}

#[test]
fn record_rejects_unsolicited_quic_and_early_data() {
    use EncryptedExtensionsExtension as X;
    let id = LegacySessionId::EMPTY;
    for (extension, kind) in [
        (
            X::QuicTransportParameters(OpaqueData::new(Bytes::new()).unwrap()),
            ExtensionType::QUIC_TRANSPORT_PARAMETERS,
        ),
        (X::EarlyData, ExtensionType::EARLY_DATA),
    ] {
        let ServerReply::ServerHello(server) = sent(id).sent.check_reply(&reply(id)).unwrap()
        else {
            panic!("expected ServerHello")
        };
        let ee = EncryptedExtensions::new(vec![extension]).unwrap();
        let message = HandshakeMessage::from_encoded(encode(ee.encoded_len(), |dst| {
            write_encrypted_extensions(dst, &ee)
        }));
        let Err(error) = server.checked.check_encrypted_extensions(&message) else {
            panic!("unsolicited extension")
        };
        assert_eq!(error.alert(), AlertDescription::UNSUPPORTED_EXTENSION);
        assert!(
            matches!(error, CheckEncryptedExtensionsError::Unsolicited { source } if source.extension() == kind)
        );
    }
}
