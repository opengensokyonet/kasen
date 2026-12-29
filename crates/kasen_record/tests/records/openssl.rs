//! OpenSSL through Python's MemoryBIO. The pipes carry length-prefixed
//! flights, without needing a listening socket or a network namespace.
use super::{
    Endpoints, H2, compatibility, pki,
    wire::{Io, pair, run},
};
use kasen_record::{ReceiveTicket, ServerRecordOptions, accept, connect};
use nitori_crypto::NamedGroup;
use nitori_io::prelude::*;
use std::{
    io::{Read as _, Write as _},
    pin::Pin,
    process::{Command, Stdio},
};

async fn peer(mut io: Io, role: &str) {
    let mut child = Command::new("python3")
        .args(["-I", "-c", include_str!("openssl.py"), role])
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
    for bytes in [pki::root(), pki::leaf(), pki::pkcs8(2)] {
        send(&bytes);
    }
    loop {
        let mut header = [0; 4];
        output.read_exact(&mut header).unwrap();
        let size = u32::from_be_bytes(header);
        let last = size & (1 << 31) != 0;
        let size = size & 0x7fff_ffff;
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
        peer(b, "server"),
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
        peer(b, "client"),
    );
}
