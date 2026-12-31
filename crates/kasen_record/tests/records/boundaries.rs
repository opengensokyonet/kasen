//! RFC 8446 §5.1 requires the last message before a key change to end
//! at a record boundary, even when only one byte of the next message follows.

use super::{
    Endpoints, H2, pki,
    test_cipher::{Shape, provider},
    wire::{Io, cancel, pair, ready, run},
};
use kasen_handshake::{
    alert::AlertDescription,
    handshake::HandshakeError,
    message::{HandshakeType, server_hello::HELLO_RETRY_REQUEST_RANDOM},
    server::{
        handshake::{ServerAlertError, ServerHandshakeConfiguration},
        identity::{CertifiedKey, NoCommonSchemeError},
    },
};
use kasen_record::{AlertLevel, RecordError, StreamError, TlsError, accept, connect};
use nitori_crypto::{NamedGroup, Signature, SignatureScheme, SigningKey};
use nitori_io::prelude::*;
use rustls::{
    ClientConfig, ClientConnection, Connection, RootCertStore, ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use std::{
    fmt::Debug,
    future::{self, Ready},
    pin::{Pin, pin},
    sync::Arc,
};

#[track_caller]
fn assert_boundary<T, F: Debug>(result: Result<T, HandshakeError<F, StreamError<Io>>>) {
    let Err(error) = result else {
        panic!("accepted trailing handshake byte")
    };
    let Some(TlsError::Record { source }) = error.transport() else {
        panic!("{error:?}")
    };
    assert!(matches!(source, RecordError::Boundary), "{error:?}");
    assert_eq!(source.alert(), AlertDescription::UNEXPECTED_MESSAGE);
}

#[test]
fn server_hello_and_retry_must_end_the_record() {
    for (group, retry) in [(NamedGroup::X25519, false), (NamedGroup::SECP256R1, true)] {
        let endpoints = Endpoints::new();
        let (a, b) = pair(usize::MAX);
        let sent = a.output.clone();
        let reply = b.output.clone();
        let mut client = pin!(connect(a, endpoints.client(), Default::default()));
        cancel(client.as_mut());
        let before = sent.len();
        cancel(accept(b, endpoints.server(H2, group), Default::default()));
        reply.edit(|bytes| {
            assert_eq!(bytes[0], 22);
            assert_eq!(bytes[5], HandshakeType::SERVER_HELLO.get());
            let random = 5 + 4 + 2;
            assert_eq!(
                bytes[random..random + 32] == HELLO_RETRY_REQUEST_RANDOM.0,
                retry
            );
            let len = u16::from_be_bytes([bytes[3], bytes[4]]);
            bytes.insert(
                5 + usize::from(len),
                HandshakeType::ENCRYPTED_EXTENSIONS.get(),
            );
            bytes[3..5].copy_from_slice(&(len + 1).to_be_bytes());
        });
        assert_boundary(ready(client));
        assert_eq!(sent.records(before), [vec![21, 3, 3, 0, 2, 2, 10]]);
    }
}

pub(super) async fn expect_alert(
    mut io: Io,
    tls: impl Into<Connection>,
    expected: AlertDescription,
) {
    let mut tls = tls.into();
    loop {
        let mut bytes = Vec::new();
        while tls.wants_write() {
            assert_ne!(tls.write_tls(&mut bytes).unwrap(), 0);
        }
        if !bytes.is_empty() {
            Pin::new(&mut io)
                .write_all(bytes.as_slice(), ())
                .await
                .unwrap();
            bytes.clear();
        }
        Pin::new(&mut io).read(&mut bytes).await.unwrap().unwrap();
        let mut input = bytes.as_slice();
        while !input.is_empty() {
            assert_ne!(tls.read_tls(&mut input).unwrap(), 0);
            if let Err(error) = tls.process_new_packets() {
                assert_eq!(error, rustls::Error::AlertReceived(expected.get().into()));
                return;
            }
        }
    }
}

#[test]
fn server_finished_must_end_the_record() {
    let mut config = ServerConfig::builder_with_provider(provider(Shape::FinishedSuffix))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(pki::leaf())],
            PrivateKeyDer::Pkcs8(pki::pkcs8(2).into()),
        )
        .unwrap();
    config.alpn_protocols = vec![H2.to_vec()];
    let peer = ServerConnection::new(Arc::new(config)).unwrap();
    let (a, b) = pair(usize::MAX);
    let (result, ()) = run(
        connect(a, Endpoints::new().client(), Default::default()),
        expect_alert(b, peer, AlertDescription::UNEXPECTED_MESSAGE),
    );
    assert_boundary(result);
}

#[test]
fn client_finished_must_end_the_record() {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(pki::root())).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider(Shape::FinishedSuffix))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![H2.to_vec()];
    let peer = ClientConnection::new(
        Arc::new(config),
        ServerName::try_from("example.com").unwrap(),
    )
    .unwrap();
    let (a, b) = pair(usize::MAX);
    let (result, ()) = run(
        accept(
            a,
            Endpoints::new().server(H2, NamedGroup::X25519),
            Default::default(),
        ),
        expect_alert(b, peer, AlertDescription::UNEXPECTED_MESSAGE),
    );
    assert_boundary(result);
}

#[derive(Clone, Copy, Debug)]
enum FailingKey {
    NoScheme,
    Sign,
}

#[derive(Debug, snafu::Snafu)]
struct SigningError;

impl SigningKey for FailingKey {
    type Error = SigningError;
    type Signing<'a> = Ready<Result<Signature, SigningError>>;

    fn schemes(&self) -> &[SignatureScheme] {
        match self {
            Self::NoScheme => &[],
            Self::Sign => &[SignatureScheme::ED25519],
        }
    }

    fn sign<'a>(&'a self, scheme: SignatureScheme, _: &'a [u8]) -> Self::Signing<'a> {
        assert!(matches!(self, Self::Sign));
        assert_eq!(scheme, SignatureScheme::ED25519);
        future::ready(Err(SigningError))
    }
}

#[test]
fn certificate_failures_deliver_alerts_after_queued_handshake_records() {
    for (failure, expected) in [
        (FailingKey::NoScheme, AlertDescription::HANDSHAKE_FAILURE),
        (FailingKey::Sign, AlertDescription::INTERNAL_ERROR),
    ] {
        let endpoints = Endpoints::new();
        let server = endpoints.server(H2, NamedGroup::X25519);
        let config = ServerHandshakeConfiguration {
            identity: CertifiedKey::new(server.identity.certificates().to_vec(), failure).unwrap(),
            backend: server.backend,
            choice: server.choice,
            tickets: server.tickets,
            layers: server.layers,
            targets: server.targets,
            clock: server.clock,
            key_log: server.key_log,
            ticket_issue_failures: server.ticket_issue_failures,
            protocol_configuration: server.protocol_configuration,
            settings: server.settings,
        };
        let (a, b) = pair(1);
        let reply = b.output.clone();
        let mut client = pin!(connect(a, endpoints.client(), Default::default()));
        cancel(client.as_mut());
        let Err(error) = ready(accept(b, config, Default::default())) else {
            panic!("server authenticated with {failure:?} failure")
        };
        assert_eq!(error.alert(), Some(expected));
        match (failure, error.failure()) {
            (
                FailingKey::NoScheme,
                Some(ServerAlertError::NoCommonScheme {
                    source: NoCommonSchemeError,
                }),
            )
            | (
                FailingKey::Sign,
                Some(ServerAlertError::Signing {
                    source: SigningError,
                }),
            ) => {}
            _ => panic!("{failure:?}: {error:?}"),
        }
        let Err(error) = ready(client) else {
            panic!("client accepted {failure:?} failure")
        };
        let Some(TlsError::PeerAlert { description, level }) = error.transport() else {
            panic!("{failure:?}: {error:?}")
        };
        assert_eq!(*description, expected, "{failure:?}");
        assert_eq!(*level, AlertLevel::Fatal);
        // ServerHello, EncryptedExtensions, optional Certificate, and alert.
        let kinds: Vec<_> = reply.records(0).iter().map(|record| record[0]).collect();
        match failure {
            FailingKey::NoScheme => assert_eq!(kinds, [22, 23, 23]),
            FailingKey::Sign => assert_eq!(kinds, [22, 23, 23, 23]),
        }
    }
}

#[test]
fn invalid_second_hello_reaches_the_client_as_illegal_parameter() {
    use kasen_handshake::{
        message::{
            LegacySessionId,
            client_hello::{
                ClientHello, ClientHelloExtension,
                codec::{read_client_hello, write_client_hello},
            },
        },
        server::selection::RetryError,
    };
    for expected in [RetryError::SessionId, RetryError::EarlyData] {
        let endpoints = Endpoints::new();
        let (a, b) = pair(1);
        let sent = a.output.clone();
        let mut client = pin!(connect(a, endpoints.client(), Default::default()));
        let mut server = pin!(accept(
            b,
            endpoints.server(H2, NamedGroup::SECP256R1),
            Default::default()
        ));
        cancel(client.as_mut());
        cancel(server.as_mut());
        cancel(client.as_mut());
        sent.edit(|bytes| {
            assert_eq!(bytes[0], 22);
            let mut payload = &bytes[5..];
            let hello = read_client_hello(&mut payload).unwrap();
            assert!(payload.is_empty());
            let mut extensions = hello.extensions().to_vec();
            let mut id = *hello.legacy_session_id();
            if expected == RetryError::SessionId {
                id = LegacySessionId::new(b"changed").unwrap();
            } else {
                extensions.push(ClientHelloExtension::EarlyData);
            }
            let second = ClientHello::new(
                hello.legacy_version(),
                *hello.random(),
                id,
                hello.cipher_suites().clone(),
                extensions,
            )
            .unwrap();
            let mut record = vec![22, 3, 3];
            record.extend(u16::try_from(second.encoded_len()).unwrap().to_be_bytes());
            write_client_hello(&mut record, &second);
            *bytes = record;
        });
        let Err(server_error) = ready(server) else {
            panic!("accepted invalid second ClientHello")
        };
        assert!(
            matches!(server_error.failure(),Some(ServerAlertError::Retry{source}) if *source==expected)
        );
        assert_eq!(
            server_error.alert(),
            Some(AlertDescription::ILLEGAL_PARAMETER)
        );
        let Err(client_error) = ready(client) else {
            panic!("missing alert")
        };
        assert!(matches!(
            client_error.transport(),
            Some(TlsError::PeerAlert {
                level: AlertLevel::Fatal,
                description: AlertDescription::ILLEGAL_PARAMETER
            })
        ));
    }
}
