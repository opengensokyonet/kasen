//! Handshake-time client authentication. The server explicitly pins its
//! test client's leaf, independently of the client's trust in the root.
use super::{
    Endpoints, H2, compatibility,
    interop::{Peer, exchange, provider},
    pki, receive, send,
    wire::{pair, ready, run},
};
use bytes::Bytes;
use kasen_handshake::{
    alert::AlertDescription as Alert,
    client_auth::{ClientIdentity, ServerClientAuth},
    server::identity::CertifiedKey,
    verify::SubjectPublicKey,
};
use kasen_record::{
    AlertLevel, ServerRecordOptions, TlsError, accept_with_client_auth, connect,
    connect_with_client_identity,
};
use nitori_crypto::NamedGroup;
use nitori_io::prelude::*;
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, RootCertStore, ServerConfig, ServerConnection,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use std::{pin::Pin, sync::Arc};

pub(super) fn client_leaf() -> Vec<u8> {
    pki::certificate(
        3,
        "Test Root",
        "Test Client",
        pki::key(3).public_key(),
        &pki::client_only(),
        &pki::key(1),
    )
}

fn signing_identity(seed: u8) -> ClientIdentity {
    ClientIdentity::new(
        CertifiedKey::new(vec![Bytes::from(client_leaf())], pki::key(seed)).unwrap(),
    )
}

pub(super) fn identity() -> ClientIdentity {
    signing_identity(3)
}

fn verify_client(chain: &[Bytes]) -> Result<SubjectPublicKey, Alert> {
    if chain != [Bytes::from(client_leaf())] {
        return Err(Alert::BAD_CERTIFICATE);
    }
    Ok(SubjectPublicKey::from_spki(&pki::spki(pki::key(3).public_key())).unwrap())
}

pub(super) fn required() -> ServerClientAuth {
    ServerClientAuth::required(verify_client)
}

#[test]
fn client_authentication_cannot_be_bypassed_by_a_previous_session() {
    let endpoints = Endpoints::new();
    let mut session = endpoints.open(1);
    send(&mut session.server, b"tickets");
    receive(&mut session.client, b"tickets");

    for auth in [required(), ServerClientAuth::optional(verify_client)] {
        let (a, b) = pair(1);
        let (client, server) = run(
            connect_with_client_identity(
                a,
                endpoints.client(),
                compatibility().with_client_identity(identity()),
            ),
            accept_with_client_auth(
                b,
                endpoints.server(H2, NamedGroup::X25519),
                ServerRecordOptions::new().with_client_auth(auth),
            ),
        );
        let mut client = client.unwrap();
        let mut server = server.unwrap();
        assert!(!client.resumed() && !server.resumed());
        assert_eq!(server.peer_certificates(), [Bytes::from(client_leaf())]);
        assert_eq!(client.peer_certificates(), [Bytes::from(pki::leaf())]);
        send(&mut client, b"request");
        receive(&mut server, b"request");
        send(&mut server, b"reply");
        receive(&mut client, b"reply");
    }
}

#[test]
fn optional_auth_accepts_an_empty_chain() {
    let endpoints = Endpoints::new();
    let (a, b) = pair(1);
    let (client, server) = run(
        connect(a, endpoints.client(), compatibility()),
        accept_with_client_auth(
            b,
            endpoints.server(H2, NamedGroup::X25519),
            ServerRecordOptions::new().with_client_auth(ServerClientAuth::optional(verify_client)),
        ),
    );
    let mut client = client.unwrap();
    let mut server = server.unwrap();
    assert!(server.peer_certificates().is_empty());
    send(&mut client, b"request");
    receive(&mut server, b"request");
}

#[test]
fn missing_untrusted_and_mismatched_certificates_are_fatal() {
    for (credential, auth, alert) in [
        (None, required(), Alert::CERTIFICATE_REQUIRED),
        (Some(signing_identity(4)), required(), Alert::DECRYPT_ERROR),
        (
            Some(identity()),
            ServerClientAuth::optional(|_| Err(Alert::BAD_CERTIFICATE)),
            Alert::BAD_CERTIFICATE,
        ),
    ] {
        let endpoints = Endpoints::new();
        let (a, b) = pair(1);
        let (mut stream, server) = run(
            async {
                match credential {
                    Some(key) => connect_with_client_identity(
                        a,
                        endpoints.client(),
                        compatibility().with_client_identity(key),
                    )
                    .await
                    .unwrap(),
                    None => connect(a, endpoints.client(), compatibility())
                        .await
                        .unwrap(),
                }
            },
            accept_with_client_auth(
                b,
                endpoints.server(H2, NamedGroup::X25519),
                ServerRecordOptions::new().with_client_auth(auth),
            ),
        );
        let Err(error) = server else {
            panic!("client authentication succeeded")
        };
        assert_eq!(
            error.alert().or_else(|| error.transport()?.alert()),
            Some(alert),
            "{error:?}"
        );
        let mut out = Vec::new();
        let error = ready(Pin::new(&mut stream).read(&mut out)).unwrap_err();
        assert!(
            matches!(error,TlsError::PeerAlert { level: AlertLevel::Fatal, description } if description == alert),
            "{error:?}"
        );
        assert!(out.is_empty());
    }
}

fn roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(pki::root())).unwrap();
    roots
}

#[test]
fn rustls_authenticates_kasen_client() {
    let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots()), provider())
        .build()
        .unwrap();
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(
            vec![CertificateDer::from(pki::leaf())],
            PrivateKeyDer::Pkcs8(pki::pkcs8(2).into()),
        )
        .unwrap();
    config.alpn_protocols = vec![H2.to_vec()];
    let (a, b) = pair(usize::MAX);
    let sent = a.output.clone();
    let (stream, peer) = run(
        connect_with_client_identity(
            a,
            Endpoints::new().client(),
            compatibility().with_client_identity(identity()),
        ),
        Peer::handshake(b, ServerConnection::new(Arc::new(config)).unwrap()),
    );
    assert_eq!(
        peer.tls.peer_certificates().unwrap(),
        &[CertificateDer::from(client_leaf())]
    );
    exchange(stream.unwrap(), peer, &sent, H2, HandshakeKind::Full);
}

#[test]
fn kasen_authenticates_rustls_client() {
    let mut config = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots())
        .with_client_auth_cert(
            vec![CertificateDer::from(client_leaf())],
            PrivateKeyDer::Pkcs8(pki::pkcs8(3).into()),
        )
        .unwrap();
    config.alpn_protocols = vec![H2.to_vec()];
    let (a, b) = pair(usize::MAX);
    let sent = a.output.clone();
    let name = ServerName::try_from("example.com").unwrap();
    let (stream, peer) = run(
        accept_with_client_auth(
            a,
            Endpoints::new().server(H2, NamedGroup::X25519),
            ServerRecordOptions::new().with_client_auth(required()),
        ),
        Peer::handshake(b, ClientConnection::new(Arc::new(config), name).unwrap()),
    );
    let stream = stream.unwrap();
    assert_eq!(stream.peer_certificates(), &[Bytes::from(client_leaf())]);
    exchange(stream, peer, &sent, H2, HandshakeKind::Full);
}
