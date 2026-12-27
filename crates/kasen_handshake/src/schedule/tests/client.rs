//! The client's chain against the values of RFC 8448 §3, §4 and §5.

use super::*;
use crate::{
    extension::pre_shared_key::PskIndex,
    role::Client,
    schedule::{
        Authentication, AwaitingCertificateAuthentication, CertificateVerifyError,
        ClientFinishedToSend, VerifiedServerFinished,
    },
};
use backend::Expected;
use nitori_crypto::{KeyExchange, StartedExchange as _};

/// The signature of a CertificateVerify message.
fn signature(certificate_verify: &str) -> Vec<u8> {
    hex(certificate_verify)[8..].to_vec()
}

const PUBLIC_KEY: &[u8] = b"the leaf key";

fn s3_client_backend(content: Vec<u8>) -> TraceBackend {
    TraceBackend::new(
        key(s3::CLIENT_PRIVATE),
        Some(Expected {
            public_key: PUBLIC_KEY.to_vec(),
            content,
            signature: signature(s3::CERTIFICATE_VERIFY),
        }),
    )
}

fn s3_content() -> Vec<u8> {
    certificate_verify_content(&[
        &hex(s3::CLIENT_HELLO),
        &hex(s3::SERVER_HELLO),
        &hex(s3::ENCRYPTED_EXTENSIONS),
        &hex(s3::CERTIFICATE),
    ])
}

#[test]
fn s3_client() {
    let backend = s3_client_backend(s3_content());
    let group = backend.named_group(NamedGroup::X25519).unwrap();
    let exchange = KeyExchange::start(&backend, group).unwrap();
    assert_eq!(exchange.share().as_bytes(), hex(s3::CLIENT_PUBLIC));
    let shared = exchange.complete(&hex(s3::SERVER_PUBLIC)).unwrap();

    let (handshake, keys) = Transcript::<Client, _>::new(&backend, backend.sha256())
        .add(&hex(s3::CLIENT_HELLO))
        .early_secret()
        .server_hello(shared, &hex(s3::SERVER_HELLO), None)
        .unwrap();
    assert_secret(&keys.send, s3::CLIENT_HANDSHAKE_TRAFFIC);
    assert_secret(&keys.receive, s3::SERVER_HANDSHAKE_TRAFFIC);
    let Authentication::Certificate(certificate) = handshake
        .add(&hex(s3::ENCRYPTED_EXTENSIONS))
        .authentication()
    else {
        panic!()
    };
    let authenticated = certificate
        .add(&hex(s3::CERTIFICATE))
        .verify_certificate_verify(&message(s3::CERTIFICATE_VERIFY), PUBLIC_KEY)
        .unwrap();
    let VerifiedServerFinished {
        main: master,
        one_rtt: keys,
    } = authenticated
        .server_finished(&message(s3::SERVER_FINISHED))
        .unwrap();
    assert_secret(&keys.send, s3::CLIENT_APPLICATION_TRAFFIC);
    assert_secret(&keys.receive, s3::SERVER_APPLICATION_TRAFFIC);
    assert_exporter(&master.exporter(), s3::EXPORTER_MASTER);
    let ClientFinishedToSend {
        resumption,
        finished,
    } = master.client_finished();
    assert_eq!(finished.encoded().as_ref(), hex(s3::CLIENT_FINISHED));
    let psk = resumption.ticket_psk(&nonce());
    assert_eq!(psk.secret().as_bytes(), hex(s3::TICKET_PSK));
}

/// The client's certificate branch of §3, after EncryptedExtensions.
fn s3_certificate_branch(content: Vec<u8>) -> AwaitingCertificateAuthentication<TraceBackend> {
    let backend = s3_client_backend(content);
    let (handshake, _) = Transcript::<Client, _>::new(&backend, backend.sha256())
        .add(&hex(s3::CLIENT_HELLO))
        .early_secret()
        .server_hello(secret(s3::SHARED_SECRET), &hex(s3::SERVER_HELLO), None)
        .unwrap();
    let Authentication::Certificate(certificate) = handshake
        .add(&hex(s3::ENCRYPTED_EXTENSIONS))
        .authentication()
    else {
        panic!()
    };
    certificate
}

#[test]
fn s3_client_checks_the_signature() {
    // Without the Certificate in the transcript, the signature covers other
    // content.
    let Err(error) = s3_certificate_branch(s3_content())
        .verify_certificate_verify(&message(s3::CERTIFICATE_VERIFY), PUBLIC_KEY)
    else {
        panic!()
    };
    assert!(matches!(error, CertificateVerifyError::Signature { .. }));
    assert_eq!(error.alert(), AlertDescription::DECRYPT_ERROR);
    let Err(error) = s3_certificate_branch(s3_content())
        .add(&hex(s3::CERTIFICATE))
        .verify_certificate_verify(&message(s3::CERTIFICATE_VERIFY), b"another key")
    else {
        panic!()
    };
    assert!(matches!(error, CertificateVerifyError::Signature { .. }));
    // A scheme the backend does not verify.
    let mut ed25519 = hex(s3::CERTIFICATE_VERIFY);
    ed25519[4..6].copy_from_slice(&[0x08, 0x07]);
    let ed25519 = ed25519
        .as_slice()
        .sync_read_handshake_message_unpin(MessageLimits::default(), None)
        .unwrap();
    let Err(error) = s3_certificate_branch(s3_content())
        .add(&hex(s3::CERTIFICATE))
        .verify_certificate_verify(&ed25519, PUBLIC_KEY)
    else {
        panic!()
    };
    assert!(matches!(
        error,
        CertificateVerifyError::UnsupportedScheme { .. }
    ));
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn s4_client() {
    let backend = TraceBackend::new(key(s4::CLIENT_PRIVATE), None);
    let early = Transcript::<Client, _>::new(&backend, backend.sha256())
        .add(&hex(s4::CLIENT_HELLO_PREFIX))
        .early_secret_with_psk(s4_psk());
    assert_eq!(early.binder().as_bytes(), hex(s4::BINDER));
    let early = early.add(&s4_binders());
    assert_secret(&early.early_send().0, s4::CLIENT_EARLY_TRAFFIC);

    let group = backend.named_group(NamedGroup::X25519).unwrap();
    let exchange = KeyExchange::start(&backend, group).unwrap();
    assert_eq!(exchange.share().as_bytes(), hex(s4::CLIENT_PUBLIC));
    let shared = exchange.complete(&hex(s4::SERVER_PUBLIC)).unwrap();
    let (handshake, keys) = early
        .server_hello(shared, &hex(s4::SERVER_HELLO), Some(PskIndex::new(0)))
        .unwrap();
    assert_secret(&keys.send, s4::CLIENT_HANDSHAKE_TRAFFIC);
    let Authentication::Resumed(authenticated) = handshake
        .add(&hex(s4::ENCRYPTED_EXTENSIONS))
        .authentication()
    else {
        panic!()
    };
    let VerifiedServerFinished {
        main: master,
        one_rtt: keys,
    } = authenticated
        .server_finished(&message(s4::SERVER_FINISHED))
        .unwrap();
    assert_secret(&keys.send, s4::CLIENT_APPLICATION_TRAFFIC);
    assert_secret(&keys.receive, s4::SERVER_APPLICATION_TRAFFIC);
    let ClientFinishedToSend {
        resumption,
        finished,
    } = master.add(&hex(s4::END_OF_EARLY_DATA)).client_finished();
    assert_eq!(finished.encoded().as_ref(), hex(s4::CLIENT_FINISHED));
    let psk = resumption.ticket_psk(&nonce());
    assert_eq!(psk.secret().as_bytes(), ticket_psk(s4::RESUMPTION_MASTER));
}

#[test]
fn a_client_accepts_only_the_psk_it_offered() {
    let backend = TraceBackend::new(key(s4::CLIENT_PRIVATE), None);
    let transcript =
        Transcript::<Client, _>::new(&backend, backend.sha256()).add(&hex(s4::CLIENT_HELLO));
    let Err(error) = transcript
        .clone()
        .early_secret_with_psk(s4_psk())
        .server_hello(
            secret(s4::SHARED_SECRET),
            &hex(s4::SERVER_HELLO),
            Some(PskIndex::new(1)),
        )
    else {
        panic!()
    };
    assert_eq!(error.index(), PskIndex::new(1));
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    let Err(error) = transcript.early_secret().server_hello(
        secret(s4::SHARED_SECRET),
        &hex(s4::SERVER_HELLO),
        Some(PskIndex::new(0)),
    ) else {
        panic!()
    };
    assert_eq!(error.index(), PskIndex::new(0));
}

#[test]
fn a_declined_psk_leaves_the_early_secret_without_it() {
    // A client that offered the PSK of §4 to the server of §3, which
    // declines it, derives the Handshake Secret as §3 does.
    let backend = TraceBackend::new(key(s3::CLIENT_PRIVATE), None);
    let (handshake, keys) = Transcript::<Client, _>::new(&backend, backend.sha256())
        .add(&hex(s3::CLIENT_HELLO))
        .early_secret_with_psk(s4_psk())
        .server_hello(secret(s3::SHARED_SECRET), &hex(s3::SERVER_HELLO), None)
        .unwrap();
    assert!(!handshake.resumed());
    assert_secret(&keys.send, s3::CLIENT_HANDSHAKE_TRAFFIC);
}

#[test]
fn s5_client() {
    let content = certificate_verify_content(&[
        &s5_message_hash(),
        &hex(s5::HELLO_RETRY_REQUEST),
        &hex(s5::CLIENT_HELLO_2),
        &hex(s5::SERVER_HELLO),
        &hex(s5::ENCRYPTED_EXTENSIONS),
        &hex(s5::CERTIFICATE),
    ]);
    let backend = TraceBackend::new(
        [0; 32],
        Some(Expected {
            public_key: PUBLIC_KEY.to_vec(),
            content,
            signature: signature(s5::CERTIFICATE_VERIFY),
        }),
    );
    let (handshake, keys) = Transcript::<Client, _>::new(&backend, backend.sha256())
        .add(&hex(s5::CLIENT_HELLO_1))
        .retry(&hex(s5::HELLO_RETRY_REQUEST))
        .add(&hex(s5::CLIENT_HELLO_2))
        .early_secret()
        .server_hello(secret(s5::SHARED_SECRET), &hex(s5::SERVER_HELLO), None)
        .unwrap();
    assert_secret(&keys.send, s5::CLIENT_HANDSHAKE_TRAFFIC);
    let Authentication::Certificate(certificate) = handshake
        .add(&hex(s5::ENCRYPTED_EXTENSIONS))
        .authentication()
    else {
        panic!()
    };
    let VerifiedServerFinished {
        main: master,
        one_rtt: keys,
    } = certificate
        .add(&hex(s5::CERTIFICATE))
        .verify_certificate_verify(&message(s5::CERTIFICATE_VERIFY), PUBLIC_KEY)
        .unwrap()
        .server_finished(&message(s5::SERVER_FINISHED))
        .unwrap();
    assert_secret(&keys.send, s5::CLIENT_APPLICATION_TRAFFIC);
    assert_secret(&keys.receive, s5::SERVER_APPLICATION_TRAFFIC);
    assert_exporter(&master.exporter(), s5::EXPORTER_MASTER);
    let finished = master.client_finished().finished;
    assert_eq!(finished.encoded().as_ref(), hex(s5::CLIENT_FINISHED));
}
