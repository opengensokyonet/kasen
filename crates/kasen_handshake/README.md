# kasen_handshake

TLS 1.3 handshake messages, extensions, type-state key schedule, certificate verification, and client/server handshakes shared by QUIC and TLS record transports.

> **Early preview (`0.1.0-alpha.1`):** Experimental preview release. Public APIs may change before stability. Requires nightly Rust (`impl_trait_in_assoc_type`). Also re-exported as `kasen::handshake` from [`kasen`](https://docs.rs/kasen).

## Role in the TLS stack

`kasen_handshake` is the transport-independent core of `kasen`. It owns TLS 1.3 ([RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html)) message codecs, extensions, transcript and key-schedule derivation, server certificate verification, and both client and server handshake state machines, without embedding TLS record framing or QUIC packet protection.

## Two transport profiles

A single handshake implementation serves two transport profiles selected statically via `profile::TransportProfile`:

| Profile | Consumer | Handshake transport | Secrets & post-handshake handling |
| --- | --- | --- | --- |
| `profile::QuicProfile` | QUIC stacks (such as `sakuya`) calling `client::handshake` and `server::handshake` directly | Handshake messages carried in QUIC CRYPTO frames ([RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)), with no TLS record layer and empty legacy session IDs | Installs 0-RTT, Handshake, and 1-RTT traffic secrets into the QUIC connection through `ClientConnection` / `ServerConnection` (`nitori_call::LentAccess`) |
| `profile::RecordProfile` | TLS record streams via [`kasen_record`](https://docs.rs/kasen_record) (`connect` / `accept`) | Handshake messages framed inside TLS 1.3 records ([RFC 8446](https://www.rfc-editor.org/rfc/rfc8446.html)) | Hands 1-RTT secrets and a `TicketReception` handler to `kasen_record::TlsStream`, which handles alerts, `KeyUpdate`, and post-handshake `NewSessionTicket` records on its read path |

The two transports require distinct `resumption::ResumptionScope` values so tickets issued over one transport cannot be replayed across the other.

## Installation

Default features (`std`, enabling `clock::SystemClock` and `std` support in `bytes`, `nitori_call`, `nitori_io`, `nitori_sync`, `rustls-pki-types`, `rustls-webpki`, `snafu`, and `time`):

```toml
[dependencies]
kasen_handshake = "0.1.0-alpha.1"
```

For `no_std + alloc` targets (checked in CI on `x86_64-unknown-none`, which provides 64-bit atomics):

```toml
[dependencies]
kasen_handshake = { version = "0.1.0-alpha.1", default-features = false }
```

## Configuration and certificate verification entry points

- **Client configuration** (`client::handshake::ClientHandshakeConfiguration`):
  - Cryptographic backend implementing `crypto::TlsCrypto` (for example `nitori_crypto_aws_lc::AwsLcBackend`).
  - Cipher suite and key-share offering (`client::offering::PreferenceOffering`).
  - Session ticket store (`client::ticket::TakeOnceTicketMap`).
  - Both profiles disable 0-RTT by default. Set `ClientHandshakeSettings { early_data: true, ..Default::default() }` only for replay-safe data. PSK resumption works with 0-RTT disabled.
  - Server target (`client::ServerTarget`) and optional ALPN list (`extension::alpn::ProtocolNameList`).
  - Wall-clock capability (`clock::SystemClock` with `std`, or `clock::ManualClock` / custom `clock::Clock`).
  - Certificate verifier implementing `verify::CertificateVerifier`: use `verify::WebPkiVerifier` (with optional RFC 6962 Certificate Transparency policy) for host-managed trust anchors, or [`kasen_platform_verifier::PlatformVerifier`](https://docs.rs/kasen_platform_verifier) for OS-native trust stores on Linux, Windows, and macOS.
- **Server configuration** (`server::handshake::ServerHandshakeConfiguration`):
  - Cipher suite and group selection (`server::choice::PreferenceTable`).
  - Ticket issuance and optional 0-RTT replay policy (`server::ticket::ZeroRttOnceTicketTable`).
  - SNI and ALPN routing (`server::targets::SniTargets`).
  - Certificate chain and signing key (`server::identity::CertifiedKey`).
  - ClientHello layer hook (`server::layers::PassThroughLayers` when not unwrapping outer ECH layers).
- **Shared state and concurrency**:
  - Built-in shared stores (`PreferenceOffering`, `TakeOnceTicketMap`, `ZeroRttOnceTicketTable`, `ManualClock`, trust/distrust lists) are parameterized over `nitori_sync::Synchronization`—choose `RefCellSynchronization` for single-threaded / `no_std` hosts or `MutexSynchronization` with `std`.

## Key lifecycle and design boundaries

### Client QUIC handshake task lifetime

`client::handshake(io, config)` **does not return as soon as the 1-RTT handshake completes**. After completing the handshake and installing 1-RTT keys, it continues reading the 1-RTT CRYPTO stream to store post-handshake `NewSessionTicket` messages until the connection closes (`Ok(())` means the handshake completed **and** the connection has since closed).

- **Do not** `.await` `client::handshake(...)` as a connection-established barrier—doing so deadlocks any application waiting for the connection to become usable.
- Run `client::handshake(...)` concurrently with the QUIC connection driver and application tasks, and wait on the transport's own established signal to begin application traffic.
- By contrast, `server::handshake(io, config)` completes once the server finishes the handshake and emits its configured session tickets.

### Configuration checks vs connection closure

Before reading or writing any bytes, both `client::handshake` and `server::handshake` validate host configuration (receive window capacity, offered parameters, and initial message state). Invalid configuration returns `RunHandshakeError::Configuration` carrying both `io` and `config` back to the caller; any later protocol or transport failure closes the connection and returns `RunHandshakeError::Handshake`.

### Client authentication and resumption

Handshake-time client certificate authentication is available over record transports (`client::handshake::record_handshake_with_auth` and `server::handshake::record_handshake_with_auth`, wrapped by `kasen_record`). Configuring a client identity or server client-auth policy disables PSK resumption on that side because session tickets do not bind client identities.

### Type-state key schedule

This example uses the source tree API. The published `kasen_handshake 0.1.0-alpha.1` returns a tuple from the server's `server_finished()`. In this checkout, use the `main`, `finished`, and `one_rtt_send` fields of `schedule::ServerFinishedToSend`.

**Conceptual example** — `schedule` enforces TLS 1.3 key derivation order at compile time: each transition consumes the prior secret and carries the running transcript hash. In a real handshake, every sent or received message must be added verbatim (`server_hello_bytes` is the exact encoded `ServerHello`, and subsequent handshake messages are fed via `add` before `server_finished` / `client_finished`):

```rust
use kasen_handshake::{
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

For full runnable handshake tests using only the public API, see `crates/kasen_handshake/tests/handshake_functions.rs` and `crates/kasen_handshake/tests/external_handshake.rs` in the repository.

See [docs.rs/kasen_handshake](https://docs.rs/kasen_handshake) for full module and API documentation.
