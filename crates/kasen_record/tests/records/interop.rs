//! Drive rustls's ordinary TLS connections on the other end of the wire.

use super::{
    Endpoints, H1, H2, Stream, compatibility, expect_eof, pki, receive, send,
    wire::{Io, pair, ready, run},
};
use kasen_handshake::schedule::ExporterLabel;
use kasen_record::{ServerRecordOptions, accept, connect};
use nitori_crypto::{ExpandLength, NamedGroup};
use nitori_io::prelude::*;
use rustls::{
    ClientConfig, ClientConnection, Connection, HandshakeKind, RootCertStore, ServerConfig,
    ServerConnection,
    crypto::{
        CryptoProvider,
        aws_lc_rs::{default_provider, kx_group},
    },
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
};
use std::{
    io::{Read as _, Write as _},
    pin::Pin,
    sync::Arc,
};

pub(super) fn provider() -> Arc<CryptoProvider> {
    let mut provider = default_provider();
    provider.kx_groups = vec![kx_group::X25519, kx_group::SECP256R1];
    Arc::new(provider)
}

fn client() -> Arc<ClientConfig> {
    Arc::new(client_config(provider()))
}

pub(super) fn client_config(provider: Arc<CryptoProvider>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(pki::root())).unwrap();
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![H2.to_vec(), H1.to_vec()];
    config
}

pub(super) fn server(provider: Arc<CryptoProvider>) -> ServerConfig {
    let mut config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(pki::leaf())],
            PrivateKeyDer::Pkcs8(pki::pkcs8(2).into()),
        )
        .unwrap();
    config.alpn_protocols = vec![H2.to_vec()];
    config
}

pub(super) struct Peer {
    pub(super) tls: Connection,
    io: Io,
}

impl Peer {
    pub(super) async fn handshake(io: Io, tls: impl Into<Connection>) -> Self {
        let mut peer = Self {
            io,
            tls: tls.into(),
        };
        peer.flush();
        while peer.tls.is_handshaking() {
            peer.receive().await.unwrap();
            peer.flush();
        }
        peer
    }

    fn flush(&mut self) {
        let mut records = Vec::new();
        while self.tls.wants_write() {
            assert_ne!(self.tls.write_tls(&mut records).unwrap(), 0);
        }
        ready(Pin::new(&mut self.io).write_all(records.as_slice(), ())).unwrap();
    }

    pub(super) async fn receive(&mut self) -> Result<(), rustls::Error> {
        let mut records = Vec::new();
        Pin::new(&mut self.io)
            .read(&mut records)
            .await
            .unwrap()
            .unwrap();
        let mut rest = records.as_slice();
        while !rest.is_empty() {
            assert_ne!(self.tls.read_tls(&mut rest).unwrap(), 0);
            self.tls.process_new_packets()?;
        }
        Ok(())
    }

    pub(super) fn update(&mut self) {
        self.tls.refresh_traffic_keys().unwrap();
        self.flush();
    }

    pub(super) fn send(&mut self, data: &[u8]) {
        self.tls.writer().write_all(data).unwrap();
        self.flush();
    }
}

pub(super) fn exchange(
    mut stream: Stream<impl kasen_record::ReceiveTicket>,
    mut peer: Peer,
    sent: &super::wire::Trace,
    alpn: &[u8],
    kind: HandshakeKind,
) {
    assert_eq!(peer.tls.handshake_kind(), Some(kind));
    assert_eq!(stream.resumed(), kind == HandshakeKind::Resumed);
    assert_eq!(stream.alpn(), Some(alpn));
    assert_eq!(peer.tls.alpn_protocol(), Some(alpn));
    let suite = peer.tls.negotiated_cipher_suite().unwrap().suite();
    assert_eq!(stream.cipher_suite().get(), u16::from(suite));

    let label = &b"EXPORTER-test"[..];
    for context in [&b""[..], &b"with context"[..]] {
        let expected = peer
            .tls
            .export_keying_material([0; 32], label, Some(context))
            .unwrap();
        let actual = stream
            .export_keying_material(
                &ExporterLabel::new(label).unwrap(),
                context,
                ExpandLength::new(32).unwrap(),
            )
            .unwrap();
        assert_eq!(actual.as_bytes(), expected);
    }

    // The first application read also drains the server's tickets on
    // whichever side is the client.
    let offset = sent.len();
    peer.update();
    peer.send(b"one");
    receive(&mut stream, b"one");
    send(&mut stream, b"two");
    assert_eq!(sent.records(offset).len(), 2);
    ready(peer.receive()).unwrap();
    let mut reply = [0; 3];
    peer.tls.reader().read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"two");

    ready(stream.key_update(true)).unwrap();
    send(&mut stream, b"abc");
    ready(peer.receive()).unwrap();
    peer.tls.reader().read_exact(&mut reply).unwrap();
    assert_eq!(&reply, b"abc");

    peer.send(b"xyz");
    peer.tls.send_close_notify();
    peer.flush();
    receive(&mut stream, b"xyz");
    expect_eof(&mut stream);
    ready(stream.shutdown()).unwrap();
    ready(peer.receive()).unwrap();
    assert_eq!(peer.tls.reader().read(&mut reply).unwrap(), 0);
}

#[test]
fn rustls_server_full_then_resumed() {
    let endpoints = Endpoints::new();
    let server = Arc::new(server(provider()));
    for kind in [HandshakeKind::Full, HandshakeKind::Resumed] {
        let (a, b) = pair(usize::MAX);
        let sent = a.output.clone();
        let (stream, peer) = run(
            connect(a, endpoints.client(), compatibility()),
            Peer::handshake(b, ServerConnection::new(server.clone()).unwrap()),
        );
        exchange(stream.unwrap(), peer, &sent, H2, kind);
    }
}

#[test]
fn rustls_client_retry_then_resumed() {
    let endpoints = Endpoints::new();
    let client = client();
    for kind in [
        HandshakeKind::FullWithHelloRetryRequest,
        HandshakeKind::Resumed,
    ] {
        let (a, b) = pair(usize::MAX);
        let sent = a.output.clone();
        let name = ServerName::try_from("example.com").unwrap();
        let (stream, peer) = run(
            accept(
                a,
                endpoints.server(H1, NamedGroup::SECP256R1),
                ServerRecordOptions::new().with_send_ccs(true),
            ),
            Peer::handshake(b, ClientConnection::new(client.clone(), name).unwrap()),
        );
        exchange(stream.unwrap(), peer, &sent, H1, kind);
    }
}
