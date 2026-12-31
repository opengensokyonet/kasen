//! A TLS 1.3 exchange over in-memory handshake messages, using both
//! endpoints' public checks and key schedules through both Finished messages.
#![cfg(target_os = "linux")]
mod common;

use bytes::Bytes;
use common::{isolated, pki, ready, verifier};
use kasen_handshake::{
    cipher_suite::{CipherSuite, SupportedSuite},
    client::{
        ServerTarget,
        checks::{
            client_hello::{ClientHelloInput, client_hello},
            encrypted_extensions::ServerAuthentication,
            server_hello::ServerReply,
        },
        offering::Offer,
    },
    extension::{OpaqueData, key_share::KeyShareEntry},
    message::{
        HandshakeMessage, HelloRandom, MessageLimits,
        certificate::{Certificate, CertificateEntry, CertificateList, codec::write_certificate},
        certificate_verify::{CertificateVerify, codec::write_certificate_verify},
        codec::ReadHandshakeMessageHostExt,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        server_hello::{ServerHello, ServerHelloExtension, codec::write_server_hello},
    },
    server::{
        choice::{GroupPreference, PreferenceTable},
        hello::CheckedClientHello,
        identity::{CertificateSelection, CertifiedKey},
        layers::AcceptedHello,
        selection::{Selection, SelectionOutcome},
        targets::SelectedTarget,
    },
    verify::CertificateVerifier,
    version::ProtocolVersion,
};
use nitori_crypto::{KeyExchange, NamedGroup, SignatureScheme, SignatureVerify};
use nitori_crypto_aws_lc::AwsLcBackend;

fn message(mut bytes: &[u8]) -> HandshakeMessage {
    let msg = bytes
        .sync_read_handshake_message_unpin(MessageLimits::default(), None)
        .unwrap();
    assert!(bytes.is_empty());
    msg
}

#[test]
fn full_handshake() {
    isolated("full_handshake", |_| exchange());
}

fn exchange() {
    let (verifier, clock) = verifier();
    let backend = AwsLcBackend;
    let suite = CipherSuite::TLS_AES_128_GCM_SHA256;
    let group = NamedGroup::X25519;
    let supported = backend.named_group(group).unwrap();
    let scheme = SignatureScheme::ED25519;
    let support = verifier.support();
    assert!(support.signature_schemes().contains(&scheme));
    assert!(!support.signed_certificate_timestamps());
    let offer = Offer::new(
        vec![SupportedSuite::new(&backend, suite).unwrap()],
        vec![supported],
        vec![supported],
        vec![backend.signature_scheme(scheme).unwrap()],
        support.signed_certificate_timestamps(),
    )
    .unwrap();
    let parameters = OpaqueData::new(Bytes::new()).unwrap();
    let client = client_hello(
        backend,
        ClientHelloInput {
            target: ServerTarget::from_host_name("example.com").unwrap(),
            offer,
            transport_parameters: parameters.clone(),
            application_protocols: None,
            ticket: None,
            early_data: false,
        },
        &clock,
    )
    .unwrap();

    let hello =
        CheckedClientHello::check(AcceptedHello::decode(message(&client.encoded), ()).unwrap())
            .unwrap();
    let target = SelectedTarget {
        target: (),
        application_protocol: None,
    };
    let choice = PreferenceTable::new(vec![suite], vec![group], GroupPreference::TableOrder);
    let SelectionOutcome::Selected(selection) =
        Selection::check(&backend, hello, target, &choice).unwrap()
    else {
        panic!("unexpected retry")
    };
    let early = selection.without_psk();
    let agreement = early.agree_key(&backend).unwrap();
    let hello = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom([7; 32]),
        *early.selection().hello().client_hello().legacy_session_id(),
        suite,
        vec![
            ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
            ServerHelloExtension::KeyShare(
                KeyShareEntry::new(
                    group,
                    Bytes::copy_from_slice(agreement.server_share().as_bytes()),
                )
                .unwrap(),
            ),
        ],
    )
    .unwrap();
    let mut bytes = Vec::new();
    write_server_hello(&mut bytes, &hello);
    let server = early.server_hello(agreement, &bytes);
    let ServerReply::ServerHello(client) = client.sent.check_reply(&message(&bytes)).unwrap()
    else {
        panic!("expected ServerHello")
    };

    bytes.clear();
    let ee = EncryptedExtensions::new(vec![EncryptedExtensionsExtension::QuicTransportParameters(
        parameters,
    )])
    .unwrap();
    write_encrypted_extensions(&mut bytes, &ee);
    let handshake = server.handshake.add(&bytes);
    let checked = client
        .checked
        .check_encrypted_extensions(&message(&bytes))
        .unwrap()
        .into_parts();
    let ServerAuthentication::Certificate(client) = checked.authentication else {
        panic!("unexpected resumption")
    };

    let identity = CertifiedKey::new(vec![pki::leaf().into()], pki::key(2)).unwrap();
    let presented = identity
        .select(&server.selected, &[scheme], &[scheme])
        .unwrap();
    let entries = presented
        .certificates()
        .iter()
        .map(|cert| CertificateEntry::new(cert.clone(), vec![]).unwrap())
        .collect();
    let certificate = Certificate::new(Bytes::new(), CertificateList::X509(entries)).unwrap();
    bytes.clear();
    write_certificate(&mut bytes, &certificate);
    let handshake = handshake.add(&bytes);
    let client = ready(client.certificate(&verifier, &message(&bytes))).unwrap();

    let content = handshake.certificate_verify_content();
    let signature = ready(presented.sign(content.as_bytes())).unwrap();
    let verify =
        CertificateVerify::new(scheme, Bytes::copy_from_slice(signature.as_bytes())).unwrap();
    bytes.clear();
    write_certificate_verify(&mut bytes, &verify);
    let handshake = handshake.add(&bytes);
    let client = client.certificate_verify(&message(&bytes)).unwrap();
    assert_eq!(client.identity, pki::leaf_key());

    let server = handshake.server_finished();
    let client = client.handshake.server_finished(&server.finished).unwrap();
    let done = server
        .main
        .client_finished(&client.main.client_finished().finished)
        .unwrap();
    assert_eq!(
        server.one_rtt_send.0.as_bytes(),
        client.one_rtt.receive.as_bytes()
    );
    assert_eq!(
        done.completed.one_rtt_receive.0.as_bytes(),
        client.one_rtt.send.as_bytes()
    );
}
