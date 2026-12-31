# kasen

TLS 1.3 handshake, record streams, and OS-native certificate verification for [Open Gensokyo Network](https://github.com/opengensokyonet), administratively supported by Starspun Works.

`kasen` is a thin umbrella crate re-exporting the modular `kasen_*` subcrates behind Cargo features.

> **Early preview (`0.1.0-alpha.1`):** Experimental preview release. Public APIs may change before stability. Nightly Rust (`nightly-2026-12-22`) is required.

## Feature flags

| Feature | Default | Re-exported module | Underlying crate | Notes |
| --- | --- | --- | --- | --- |
| `std` | yes | — | — | Enables `kasen_handshake/std` (`SystemClock` and `std` support in handshake dependencies). |
| `handshake` | yes | `kasen::handshake` | [`kasen_handshake`](https://docs.rs/kasen_handshake) | TLS 1.3 messages, extensions, key schedule, and QUIC/record handshakes (`no_std + alloc`). |
| `record` | yes | `kasen::record` | [`kasen_record`](https://docs.rs/kasen_record) | TLS 1.3 record framing, encryption, PSK resumption, opt-in 0-RTT, opt-in mTLS, key updates, and half-close (`no_std + alloc`). Implies `handshake`. |
| `platform-verifier` | no | `kasen::platform_verifier` | [`kasen_platform_verifier`](https://docs.rs/kasen_platform_verifier) | OS-native server certificate verification on Linux, Windows, and macOS only. Implies `std` and `handshake`. |

## Installation

Default features (`std`, `handshake`, `record`):

```toml
[dependencies]
kasen = "0.1.0-alpha.1"
```

With OS-native server certificate verification (Linux, Windows, macOS):

```toml
[dependencies]
kasen = { version = "0.1.0-alpha.1", features = ["platform-verifier"] }
```

For `no_std + alloc` without `std`:

```toml
[dependencies]
kasen = { version = "0.1.0-alpha.1", default-features = false, features = ["record"] }
```

## Choosing `kasen` vs subcrates

Use `kasen` when you want a single dependency with feature flags. Depend directly on `kasen_handshake`, `kasen_record`, or `kasen_platform_verifier` if you only need one layer (for example, `kasen_handshake` inside a QUIC implementation).

## Quick start

### TLS 1.3 client over a record stream (Integration excerpt)

**Integration excerpt** (not a standalone runnable binary: the caller supplies the external `nitori_io` duplex transport `io` and `nitori_runtime::SpawnBlocking` pool `blocking_pool`). Direct dependencies for a TLS 1.3 client using `kasen::record`, OS-native certificate verification (`platform-verifier`), and the AWS-LC cryptographic backend:

```toml
[dependencies]
bytes = "1"
kasen = { version = "0.1.0-alpha.1", features = ["platform-verifier"] }
nitori_call = "0.1.0-alpha.2"
nitori_crypto = "0.1.0-alpha.2"
nitori_crypto_aws_lc = "0.1.0-alpha.2"
nitori_io = "0.1.0-alpha.2"
nitori_runtime = "0.1.0-alpha.2"
nitori_sync = "0.1.0-alpha.2"
```

This negotiates a custom ALPN (`example/echo`), exchanges a fixed 4-byte `ping`/`pong` message using `read_exact` (a single `read` returns only one available segment rather than a whole message), and confirms mutual `close_notify` EOF:

```rust
use std::{hash::RandomState, pin::Pin, sync::Arc, time::Duration};

use bytes::Bytes;
use kasen::handshake::{
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::ClientHandshakeConfiguration,
        offering::PreferenceOffering,
        ticket::TakeOnceTicketMap,
    },
    clock::SystemClock,
    extension::alpn::{ProtocolName, ProtocolNameList},
};
use kasen::platform_verifier::{PlatformVerifier, RevocationUnknownPolicy};
use kasen::record::{ClientRecordOptions, connect};
use nitori_call::Receiver;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::{
    Flush, FlushHostExt as _, Read, ReadHostExt as _, Write,
    calls::{ReadExactHostExt as _, WriteAllHostExt as _},
};
use nitori_runtime::SpawnBlocking;
use nitori_sync::MutexSynchronization;

async fn connect_echo<I, B>(io: I, blocking_pool: B) -> Result<Vec<u8>, Box<dyn std::error::Error>>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
    <I::Family as Read>::Error: std::error::Error + 'static,
    <I::Family as Write<()>>::Error: std::error::Error + 'static,
    <I::Family as Flush>::Error: std::error::Error + 'static,
    B: SpawnBlocking,
{
    let verifier = PlatformVerifier::new(AwsLcBackend, blocking_pool)?
        .with_network_fetch_allowed(false)
        .with_revocation_unknown_policy(RevocationUnknownPolicy::Allow);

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

For server acceptance (`kasen::record::accept`), PSK resumption, 0-RTT early data, and mTLS, see the [repository README](https://github.com/opengensokyonet/kasen#readme) and `crates/kasen_record/tests/records/endpoints.rs`. For HTTPS/1.1 or HTTPS/2 over `TlsStream`, negotiate `http/1.1` with [`kyouko`](https://github.com/opengensokyonet/kyouko) or `h2` with [`kosuzu`](https://github.com/opengensokyonet/kosuzu) (see the [Open Gensokyo Network documentation](https://opengensokyo.net/docs/)).

## Links

- Documentation: [docs.rs/kasen](https://docs.rs/kasen)
- Protocol guides: [opengensokyo.net/docs](https://opengensokyo.net/docs/)
- Repository: [opengensokyonet/kasen](https://github.com/opengensokyonet/kasen)

## License

Licensed under either [Apache-2.0](https://github.com/opengensokyonet/kasen/blob/main/LICENSE-APACHE) or [MIT](https://github.com/opengensokyonet/kasen/blob/main/LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](https://github.com/opengensokyonet/kasen/blob/main/LICENSE-CC-BY).
