# kasen

TLS 1.3 for [Open Gensokyo Network](https://github.com/opengensokyonet), administratively supported by Starspun Works.

`kasen` provides TLS 1.3 handshake messages, extensions, a type-state key schedule, client and server handshakes for both QUIC and record transports, an authenticated TLS 1.3 record stream over `nitori_io`, and OS-native server certificate verification. In the Open Gensokyo Network stack, it supplies the TLS 1.3 layer shared by QUIC, HTTP/1.1, and HTTP/2.

> **Early preview (`0.1.0-alpha.1`):** All crates in this repository are experimental preview releases. Public APIs and feature sets may change before stability. Nightly Rust is required (see [Development](#development)).

Source: [opengensokyonet/kasen](https://github.com/opengensokyonet/kasen).

## Crates

| Crate | Purpose | `no_std` |
| --- | --- | --- |
| [`kasen`](crates/kasen/README.md) | Thin umbrella crate re-exporting the subcrates behind Cargo features (`handshake`, `record`, `platform-verifier`, `std`). | yes (with `--no-default-features`) |
| [`kasen_handshake`](crates/kasen_handshake/README.md) | TLS 1.3 handshake messages, extensions, key schedule, and client/server handshakes for QUIC (`QuicProfile`) and record streams (`RecordProfile`). | yes (`alloc`, `--no-default-features`) |
| [`kasen_record`](crates/kasen_record/README.md) | TLS 1.3 record framing, encryption, PSK resumption, opt-in 0-RTT early data, opt-in handshake-time mTLS, key updates, and half-close over `nitori_io`. | yes (`alloc`) |
| [`kasen_platform_verifier`](crates/kasen_platform_verifier/README.md) | TLS server certificate verification using system trust stores on Linux, Windows, and macOS. | no (`std` only) |

### Choosing between `kasen` and individual crates

- **Use `kasen`** when you want a single dependency entry point for TLS 1.3 across handshake, record streams, and optional platform certificate verification.
- **Use fine-grained subcrates directly** when you want minimal dependency edges—for example, `kasen_handshake` alone inside a QUIC stack without record framing, or `kasen_record` in a `no_std + alloc` build.

## Installation

Add the umbrella crate with default features (`std`, `handshake`, `record`):

```toml
[dependencies]
kasen = "0.1.0-alpha.1"
```

To enable OS-native server certificate verification on Linux, Windows, or macOS:

```toml
[dependencies]
kasen = { version = "0.1.0-alpha.1", features = ["platform-verifier"] }
```

For `no_std + alloc` environments (handshake and record layer without `std`):

```toml
[dependencies]
kasen = { version = "0.1.0-alpha.1", default-features = false, features = ["record"] }
```

Or depend on an individual crate directly:

```toml
[dependencies]
kasen_handshake = { version = "0.1.0-alpha.1", default-features = false }
```

## Quick start

The snippets below are **integration excerpts**: each function compiles against the direct dependencies listed first, while your application supplies the underlying `nitori_io` duplex transport, blocking pool, and server credentials. They use an explicit custom application protocol (`example/echo`) so the negotiated ALPN matches the bytes sent on the stream.

For HTTPS over `TlsStream`, negotiate `http/1.1` and hand the stream to [`kyouko`](https://github.com/opengensokyonet/kyouko), or negotiate `h2` and hand the stream to [`kosuzu`](https://github.com/opengensokyonet/kosuzu); see the [Open Gensokyo Network documentation](https://opengensokyo.net/docs/) for protocol integration guides.

The transport must implement `Read<Metadata = ()> + Write<(), Report = ()> + Flush` on its receiver family. TLS splits and combines byte segments and interleaves control records, so transport metadata and reports cannot be matched to individual plaintext reads and writes.

When building against a checkout, use the same Git source and revision for direct `nitori_*` dependencies as in the [workspace manifest](Cargo.toml). Cargo treats traits from different sources as distinct types.

Direct Cargo dependencies for the client and server excerpts below:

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

(`platform-verifier` and `nitori_runtime` are required only for `PlatformVerifier` on the client side; server-only code needs only default `kasen` features.)

### TLS 1.3 client over a record stream (`kasen::record` + `kasen::platform_verifier`)

**Integration excerpt** — caller provides a `nitori_io` duplex transport `io` and a `nitori_runtime::SpawnBlocking` pool `blocking_pool`. This negotiates `example/echo`, exchanges a fixed 4-byte `ping`/`pong` message using `read_exact` (a single `read` only returns one available segment and does not frame a message), and verifies mutual `close_notify` EOF:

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

    let tickets = Arc::new(
        TakeOnceTicketMap::<SystemClock, MutexSynchronization, RandomState>::new(
            SystemClock,
            Duration::from_secs(86_400),
            4,
        ),
    );
    let alpn = ProtocolNameList::new(vec![ProtocolName::new(Bytes::from_static(b"example/echo"))?])?;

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
        tickets,
        verifier,
        clock: SystemClock,
        key_log: (),
        protocol_configuration: (),
        target: ServerTarget::from_host_name("example.com")?,
        application_protocols: Some(alpn),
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

### TLS 1.3 server with SNI, ALPN selection, and resumption tickets (`kasen::record`)

**Integration excerpt** — caller provides an accepted `nitori_io` duplex transport `io`, a DER-encoded leaf certificate `leaf_der`, and its `Ed25519SigningKey`. This routes `example.com` with ALPN `example/echo`, verifies the negotiated ALPN, exchanges the fixed 4-byte `ping`/`pong` message with `read_exact`, and shuts down cleanly:

```rust
use std::{hash::RandomState, pin::Pin};

use bytes::Bytes;
use kasen::handshake::{
    cipher_suite::CipherSuite,
    clock::SystemClock,
    extension::alpn::ProtocolName,
    message::new_session_ticket::TicketLifetime,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::ServerHandshakeConfiguration,
        identity::CertifiedKey,
        layers::PassThroughLayers,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
};
use kasen::record::{ServerRecordOptions, accept};
use nitori_call::Receiver;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::{AwsLcBackend, Ed25519SigningKey};
use nitori_io::{
    Flush, FlushHostExt as _, Read, ReadHostExt as _, Write,
    calls::{ReadExactHostExt as _, WriteAllHostExt as _},
};
use nitori_sync::MutexSynchronization;

async fn accept_echo<I>(
    io: I,
    leaf_der: Bytes,
    signing_key: Ed25519SigningKey,
) -> Result<(), Box<dyn std::error::Error>>
where
    I: Receiver + Unpin,
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
    <I::Family as Read>::Error: std::error::Error + 'static,
    <I::Family as Write<()>>::Error: std::error::Error + 'static,
    <I::Family as Flush>::Error: std::error::Error + 'static,
{
    let mut targets = SniTargets::new();
    targets.insert(
        "example.com",
        "echo",
        vec![ProtocolName::new(Bytes::from_static(b"example/echo"))?],
    );

    let tickets = ZeroRttOnceTicketTable::<
        &'static str,
        AwsLcBackend,
        SystemClock,
        MutexSynchronization,
        RandomState,
    >::new(
        AwsLcBackend,
        SystemClock,
        2,
        TicketLifetime::new(3600)?,
        false,
        16,
    );

    let config = ServerHandshakeConfiguration {
        backend: AwsLcBackend,
        choice: PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519],
            GroupPreference::TableOrder,
        ),
        tickets,
        layers: PassThroughLayers,
        targets,
        identity: CertifiedKey::new(vec![leaf_der], signing_key)?,
        clock: SystemClock,
        key_log: (),
        ticket_issue_failures: (),
        protocol_configuration: (),
        settings: Default::default(),
    };

    let mut stream = accept(io, config, ServerRecordOptions::default()).await?;
    assert_eq!(stream.alpn(), Some(&b"example/echo"[..]));

    let mut req = Vec::new();
    Pin::new(&mut stream).read_exact(&mut req, 4).await?;
    assert_eq!(req, b"ping");

    Pin::new(&mut stream)
        .write_all(b"pong".as_slice(), ())
        .await?;
    Pin::new(&mut stream).flush().await?;

    stream.shutdown().await?;
    let mut eof = Vec::new();
    assert!(Pin::new(&mut stream).read(&mut eof).await?.is_none());
    Ok(())
}
```

### Key schedule state transitions (`kasen::handshake::schedule`)

This example uses the source tree API. The published `kasen_handshake 0.1.0-alpha.1` returns a tuple from the server's `server_finished()`. In this checkout, use the `main`, `finished`, and `one_rtt_send` fields of `schedule::ServerFinishedToSend`.

**Conceptual example** — this illustrates only the compile-time transition order enforced by `kasen::handshake::schedule`, not a complete handshake. Each step consumes the previous secret and carries the running transcript hash: in a real handshake, the caller feeds every sent or received handshake message verbatim into the transcript (`server_hello_bytes` is the exact encoded `ServerHello` message, and intermediate messages such as `EncryptedExtensions`, `Certificate`, and `CertificateVerify` are added via `add` before calling `server_finished` / `client_finished`; see [`crates/kasen_handshake/src/schedule.rs`](crates/kasen_handshake/src/schedule.rs)):

```rust
use kasen::handshake::{
    crypto::TlsCrypto,
    message::HandshakeMessage,
    schedule::Authenticated,
    server::selection::{ServerEarlySecret, ServerKeyAgreement},
};

fn drive_server_keys<C: TlsCrypto + Clone>(
    early: ServerEarlySecret<C, ()>,
    agreement: ServerKeyAgreement,
    server_hello_bytes: &[u8],
    encrypted_extensions_bytes: &[u8],
    client_finished: &HandshakeMessage,
) {
    let handshake = early
        .server_hello(agreement, server_hello_bytes)
        .handshake
        .add(encrypted_extensions_bytes);
    // In a full (non-PSK) handshake, Certificate and CertificateVerify are also added before server_finished().
    let server = handshake.server_finished();
    // Send server.finished at the Handshake level before using server.one_rtt_send.
    let _ = server.main.client_finished(client_finished);
}

fn drive_client_keys<C: TlsCrypto + Clone>(
    authenticated: Authenticated<C>,
    server_finished: &HandshakeMessage,
) {
    if let Ok(verified) = authenticated.server_finished(server_finished) {
        let _ = verified.main.client_finished();
    }
}
```

See the full runnable integration suites in [`crates/kasen_record/tests/records/endpoints.rs`](crates/kasen_record/tests/records/endpoints.rs), [`crates/kasen_record/tests/records/interop.rs`](crates/kasen_record/tests/records/interop.rs), and [`crates/kasen_handshake/tests/handshake_functions.rs`](crates/kasen_handshake/tests/handshake_functions.rs) for end-to-end PSK resumption, 0-RTT early data, mTLS, and `rustls` interoperability setups.

## Specifications

| Specification | Status | Crates | Notes |
| --- | --- | --- | --- |
| [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066) TLS Extensions: Extension Definitions | Implemented | `kasen_handshake` | `server_name` extension (Section 3) only. |
| [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) Certificate Transparency | Implemented | `kasen_handshake` | `signed_certificate_timestamp` extension and verification of embedded SCTs; no log client. |
| [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250) Raw Public Keys in TLS | Implemented | `kasen_handshake` | |
| [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301) TLS Application-Layer Protocol Negotiation Extension | Implemented | `kasen_handshake` | |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) TLS 1.3 Records | In progress | `kasen_record`, `kasen_handshake` | Full and resumed handshakes, byte-limited 0-RTT, optional or required handshake-time client certificates, key updates, and half-close. Post-handshake authentication is not implemented. |
| [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) Using TLS to Secure QUIC | Implemented | `kasen_handshake` | TLS side: handshake messages in CRYPTO streams and traffic secrets handed to packet protection; QUIC packet protection itself lives outside this repository. |
| [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) The Transport Layer Security (TLS) Protocol Version 1.3 | In progress | `kasen_handshake` | Handshake messages, key schedule, PSK resumption and 0-RTT, and client/server handshakes. Client certificate authentication is available over records. |
| [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849) TLS Encrypted Client Hello | In progress | `kasen_handshake` | `encrypted_client_hello` extension, `ech_required` alert, and a server interface for layers opened outside the handshake; the built-in handshakes do not open encrypted ClientHello layers themselves. |

## Development

Install [rustup](https://rustup.rs/) and Python 3. `rust-toolchain.toml` pins `nightly-2026-12-22` with `rustfmt`, `clippy`, and the `x86_64-unknown-none` target. Run commands from the repository root so `rustup` selects the pinned toolchain. Nightly language features (`impl_trait_in_assoc_type`) are required by `kasen_handshake` and by `kasen_platform_verifier` on Windows and macOS. The `nitori_crypto_aws_lc` dev-dependency also requires a C compiler and CMake.

Build local API documentation:

```sh
cargo doc --workspace --all-features --no-deps --open
```

Run the full repository verification script from the repository root:

```sh
scripts/check.sh
```

`scripts/check.sh` verifies dependency pins against `Cargo.toml` and `Cargo.lock`, runs `cargo fmt --all --check`, Clippy on the workspace with default and all features, Clippy on `x86_64-unknown-none --no-default-features` for every `no_std` crate (plus `kasen --features record`), documentation generation with `-D warnings`, and workspace unit, integration, and documentation tests with default and all features. Cargo honors standard environment variables such as `CARGO_NET_OFFLINE`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS`, and `CARGO_TARGET_DIR`.

The `kasen_record` integration tests exercise both client and server roles in memory against `rustls`. Optional ignored OpenSSL interoperability tests live in `crates/kasen_record/tests/records/openssl.rs` and fall into two prerequisite tiers:

- **Ordinary and mutual-TLS OpenSSL tests** (`openssl_server`, `openssl_client`, `openssl_server_requires_client_certificate`, `openssl_client_presents_certificate`): require Python 3 with an OpenSSL build supporting TLS 1.3.
- **OpenSSL 0-RTT early-data tests** (`openssl_server_accepts_then_rejects_early_data`, `openssl_client_sends_early_data_on_both_resumptions`): additionally require a C compiler (`cc`), OpenSSL development headers, and the `ssl`/`crypto` libraries.

Run all ignored OpenSSL tests (when both tiers' prerequisites are installed), or filter out early-data tests when only Python 3 + OpenSSL are available:

```sh
# All ignored OpenSSL tests (requires Python 3, cc, and OpenSSL dev libraries):
cargo test -p kasen_record --test records openssl -- --ignored

# Ordinary and mTLS tests only (requires Python 3 with TLS 1.3 OpenSSL):
cargo test -p kasen_record --test records openssl -- --ignored --skip early_data
```

## Fuzzing

The separate [`verification/kasen-fuzz`](verification/kasen-fuzz) workspace exercises `kasen_handshake` with `cargo-fuzz` and libFuzzer across five targets (`handshake_message`, `messages`, `certificate_verification`, `handshake`, and `hostile_peer`). With `cargo-fuzz` installed, run from the repository root using a writable corpus directory before the checked-in seeds:

```sh
fuzz_dir=verification/kasen-fuzz
for target in handshake_message messages certificate_verification handshake hostile_peer; do
    mkdir -p "$fuzz_dir/corpus/$target"
    cargo fuzz run --fuzz-dir "$fuzz_dir" "$target" "$fuzz_dir/corpus/$target" "$fuzz_dir/seeds/$target" -- -max_total_time=60
done
```

To replay a single seed input:

```sh
cargo fuzz run --fuzz-dir verification/kasen-fuzz messages verification/kasen-fuzz/seeds/messages/ch-rfc8448
```

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
