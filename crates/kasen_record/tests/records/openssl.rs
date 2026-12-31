//! OpenSSL over memory BIOs. The pipes carry length-prefixed
//! flights, without needing a listening socket or a network namespace.
use super::{
    Endpoints, H2, compatibility, mtls, pki,
    wire::{Io, pair, run},
};
use bytes::Bytes;
use kasen_handshake::{
    alert::AlertDescription, client_auth::ServerClientAuth,
    extension::early_data::MaxEarlyDataSize, verify::SubjectPublicKey,
};
use kasen_record::{
    ReceiveTicket, ServerRecordOptions, accept, accept_with_client_auth, connect,
    connect_with_client_identity, connect_with_early_data,
};
use nitori_crypto::NamedGroup;
use nitori_io::prelude::*;
use std::{
    io::{Read as _, Write as _},
    pin::Pin,
    process::{Command, Stdio},
};

async fn peer<const N: usize>(connections: [Io; N], role: &str, mode: &str) {
    let mut child = Command::new("python3")
        .args([
            "-I",
            concat!(env!("CARGO_MANIFEST_DIR"), "/tests/records/openssl.py"),
            role,
            mode,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let mut send = |data: &[u8]| {
        input
            .write_all(&u32::try_from(data.len()).unwrap().to_be_bytes())
            .unwrap();
        input.write_all(data).unwrap();
        input.flush().unwrap();
    };
    send(&pki::root());
    if role == "client" && mode == "mutual" {
        send(&mtls::client_leaf());
        send(&pki::pkcs8(3));
        send(&pki::leaf());
    } else {
        send(&pki::leaf());
        send(&pki::pkcs8(2));
        if mode == "mutual" {
            send(&mtls::client_leaf());
        }
    }
    for mut io in connections {
        loop {
            let mut header = [0; 4];
            output.read_exact(&mut header).unwrap();
            let size = u32::from_be_bytes(header);
            let last = size & (1 << 31) != 0;
            let size = size & 0x7fff_ffff;
            assert!(size <= 65536, "oversized OpenSSL test flight");
            let mut flight = vec![0; size as usize];
            output.read_exact(&mut flight).unwrap();
            if !flight.is_empty() {
                Pin::new(&mut io).write_all(&flight[..], ()).await.unwrap();
            }
            if last {
                break;
            }
            let mut incoming = Vec::new();
            Pin::new(&mut io)
                .read(&mut incoming)
                .await
                .unwrap()
                .unwrap();
            send(&incoming);
        }
    }
    assert!(child.wait().unwrap().success());
}

async fn exchange(mut stream: super::Stream<impl ReceiveTicket>) {
    assert_eq!(stream.alpn(), Some(H2));
    let mut received = Vec::new();
    Pin::new(&mut stream)
        .read_exact(&mut received, 4)
        .await
        .unwrap();
    assert_eq!(received, b"ping");
    stream.key_update(true).await.unwrap();
    Pin::new(&mut stream)
        .write_all(&b"pong"[..], ())
        .await
        .unwrap();
    stream.shutdown().await.unwrap();
    assert!(
        Pin::new(&mut stream)
            .read(&mut received)
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
#[ignore = "requires Python 3 with OpenSSL and TLS 1.3"]
fn openssl_server() {
    let (a, b) = pair(usize::MAX);
    run(
        async {
            exchange(
                connect(a, Endpoints::new().client(), compatibility())
                    .await
                    .unwrap(),
            )
            .await
        },
        peer([b], "server", "ordinary"),
    );
}

#[test]
#[ignore = "requires Python 3 with OpenSSL and TLS 1.3"]
fn openssl_client() {
    let (a, b) = pair(usize::MAX);
    run(
        async {
            exchange(
                accept(
                    a,
                    Endpoints::new().server(H2, NamedGroup::X25519),
                    ServerRecordOptions::default(),
                )
                .await
                .unwrap(),
            )
            .await
        },
        peer([b], "client", "ordinary"),
    );
}

// OpenSSL may complete the sent chain from the trust store. Pin the
// exact leaf, and allow only the known test root as an optional suffix.
fn matches_chain(chain: &[Bytes], leaf: Vec<u8>) -> bool {
    let [first, rest @ ..] = chain else {
        return false;
    };
    first.as_ref() == leaf && (rest.is_empty() || rest == [Bytes::from(pki::root())])
}

#[test]
#[ignore = "requires Python 3 with OpenSSL and TLS 1.3"]
fn openssl_server_requires_client_certificate() {
    let (a, b) = pair(usize::MAX);
    run(
        async {
            let stream = connect_with_client_identity(
                a,
                Endpoints::new().client(),
                compatibility().with_client_identity(mtls::identity()),
            )
            .await
            .unwrap();
            assert!(matches_chain(stream.peer_certificates(), pki::leaf()));
            exchange(stream).await;
        },
        peer([b], "server", "mutual"),
    );
}

#[test]
#[ignore = "requires Python 3 with OpenSSL and TLS 1.3"]
fn openssl_client_presents_certificate() {
    let (a, b) = pair(usize::MAX);
    run(
        async {
            let stream = accept_with_client_auth(
                a,
                Endpoints::new().server(H2, NamedGroup::X25519),
                ServerRecordOptions::new().with_client_auth(ServerClientAuth::required(|chain| {
                    if !matches_chain(chain, mtls::client_leaf()) {
                        return Err(AlertDescription::BAD_CERTIFICATE);
                    }
                    Ok(SubjectPublicKey::from_spki(&pki::spki(pki::key(3).public_key())).unwrap())
                })),
            )
            .await
            .unwrap();
            assert!(matches_chain(
                stream.peer_certificates(),
                mtls::client_leaf()
            ));
            exchange(stream).await;
        },
        peer([b], "client", "mutual"),
    );
}

// Keep the OpenSSL context alive across the initial connection and two
// resumptions. Both peers check each early-data decision independently.
fn early(role: &str) {
    let endpoints = Endpoints::with_early_data();
    let [(a, x), (b, y), (c, z)] = std::array::from_fn(|_| pair(usize::MAX));
    run(
        async {
            for (io, resumed, accepted) in [(a, false, false), (b, true, true), (c, true, false)] {
                if role == "server" {
                    let stream = connect_with_early_data(
                        io,
                        endpoints.client_with_early_data(),
                        compatibility().with_early_data(true),
                        Bytes::from_static(b"early"),
                    )
                    .await
                    .unwrap();
                    assert_eq!(stream.resumed(), resumed);
                    assert_eq!(stream.early_data_accepted(), accepted);
                    exchange(stream).await;
                } else {
                    let stream = accept(
                        io,
                        endpoints.server(H2, NamedGroup::X25519),
                        ServerRecordOptions::new()
                            .with_max_early_data_size(MaxEarlyDataSize::new(5))
                            .with_early_data(!resumed || accepted),
                    )
                    .await
                    .unwrap();
                    assert_eq!(stream.resumed(), resumed);
                    assert_eq!(stream.early_data_accepted(), accepted);
                    assert_eq!(
                        stream.early_data(),
                        if accepted { &b"early"[..] } else { &[] }
                    );
                    exchange(stream).await;
                }
            }
        },
        peer([x, y, z], role, "early"),
    );
}

#[test]
#[ignore = "requires Python 3, cc and OpenSSL development files with TLS 1.3"]
fn openssl_server_accepts_then_rejects_early_data() {
    early("server");
}

#[test]
#[ignore = "requires Python 3, cc and OpenSSL development files with TLS 1.3"]
fn openssl_client_sends_early_data_on_both_resumptions() {
    early("client");
}
