# kasen_record

TLS 1.3 record framing, encryption, PSK resumption, opt-in byte-limited 0-RTT early data, opt-in handshake-time client authentication (mTLS), key updates, and orderly half-close over `nitori_io`.

> **Early preview (`0.1.0-alpha.2`):** Experimental preview release. Public APIs may change before stability. Builds in `no_std` environments with `alloc` and forbids `unsafe` code. Nightly Rust (`nightly-2026-12-22`) is required through `kasen_handshake`. Also re-exported as `kasen::record` from [`kasen`](https://docs.rs/kasen).

## Installation

Direct dependencies for the client integration excerpt below:

```toml
[dependencies]
bytes = "1"
kasen_handshake = "0.1.0-alpha.2"
kasen_record = "0.1.0-alpha.2"
nitori_call = "0.1.0-alpha.3"
nitori_crypto = "0.1.0-alpha.3"
nitori_crypto_aws_lc = "0.1.0-alpha.3"
nitori_io = "0.1.0-alpha.3"
nitori_sync = "0.1.0-alpha.3"
```

For `no_std + alloc`, disable default features on `kasen_handshake` (`default-features = false`) and supply a custom `Clock` and `RefCellSynchronization` instead of `SystemClock` and `MutexSynchronization`.

## Transport requirements

The transport must implement `Read<Metadata = ()> + Write<(), Report = ()> + Flush` on its receiver family. TLS splits and combines byte segments and interleaves control records, so transport metadata and reports cannot be matched to individual plaintext reads and writes.

## Quick start

**Integration excerpt** — caller supplies a `nitori_io` duplex transport `io` and a `CertificateVerifier` `verifier` (such as `kasen_platform_verifier::PlatformVerifier` or `kasen_handshake::verify::WebPkiVerifier`). This negotiates an explicit custom ALPN (`example/echo`), exchanges a fixed 4-byte `ping`/`pong` message using `read_exact` (a single `read` returns only one available segment rather than a whole message), and confirms mutual `close_notify` EOF:

```rust
use std::{hash::RandomState, pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use kasen_handshake::{
    alert::CallsForAlert,
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::ClientHandshakeConfiguration,
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
    verify::CertificateVerifier,
};
use kasen_record::{ClientRecordOptions, connect};
use nitori_call::Receiver;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::{
    Flush, FlushHostExt as _, Read, ReadHostExt as _, Write,
    calls::{ReadExactHostExt as _, WriteAllHostExt as _},
};
use nitori_sync::MutexSynchronization;

async fn connect_echo<I, V>(io: I, verifier: V) -> Result<Vec<u8>, Box<dyn std::error::Error>>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
    <I::Family as Read>::Error: std::error::Error + 'static,
    <I::Family as Write<()>>::Error: std::error::Error + 'static,
    <I::Family as Flush>::Error: std::error::Error + 'static,
    V: CertificateVerifier,
    V::Error: CallsForAlert + std::error::Error + 'static,
{
    let config = ClientHandshakeConfiguration {
        backend: AwsLcBackend,
        offering: PreferenceOffering::<MutexSynchronization, RandomState>::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )?,
        tickets: Arc::new(
            TakeOnceTicketMap::<SystemClock, MutexSynchronization, RandomState>::new(
                SystemClock,
                Duration::from_secs(86_400),
                4,
            ),
        ),
        verifier,
        clock: SystemClock,
        key_log: (),
        protocol_configuration: (),
        target: ServerTarget::from_host_name("example.com")?,
        application_protocols: Some(ProtocolNameList::new(vec![ProtocolName::new(
            Bytes::from_static(b"example/echo"),
        )?])?),
        settings: Default::default(),
    };

    let mut stream = connect(io, config, ClientRecordOptions::default()).await?;
    assert_eq!(stream.alpn(), Some(&b"example/echo"[..]));

    Pin::new(&mut stream)
        .write_all(b"ping".as_slice(), ())
        .await?;
    Pin::new(&mut stream).flush().await?;

    let mut reply = Vec::new();
    Pin::new(&mut stream).read_exact(&mut reply, 4).await?;
    assert_eq!(reply, b"pong");

    stream.shutdown().await?;
    let mut eof = Vec::new();
    assert!(Pin::new(&mut stream).read(&mut eof).await?.is_none());
    Ok(reply)
}
```

### HTTPS/1.1 and HTTPS/2

`TlsStream` provides an authenticated byte stream; it does not frame HTTP itself. For HTTPS/1.1, negotiate `http/1.1` and pass the `TlsStream` to [`kyouko`](https://github.com/opengensokyonet/kyouko). For HTTPS/2, negotiate `h2` and pass the `TlsStream` to [`kosuzu`](https://github.com/opengensokyonet/kosuzu). See the [Open Gensokyo Network documentation](https://opengensokyo.net/docs/) for protocol guides.

Client 0-RTT is disabled by default. For replay-safe requests, set `config.settings.early_data = true` and pass `options.with_early_data(true)` to `connect_with_early_data`. Ordinary `connect` never sends early data.

On the server side, use `kasen_record::accept` with `ServerHandshakeConfiguration`, `SniTargets`, and `CertifiedKey`. Complete runnable client/server, PSK resumption, 0-RTT early data, mTLS, and `rustls` interop tests live in `crates/kasen_record/tests/records/endpoints.rs` and `crates/kasen_record/tests/records/interop.rs`.

See [docs.rs/kasen_record](https://docs.rs/kasen_record) for API documentation.
