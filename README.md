# kasen

TLS 1.3 for Open Gensokyo Network, administratively supported by Starspun Works. It currently provides TLS 1.3 handshake messages and extensions, a key schedule, client and server handshakes, and authenticated byte streams. The current APIs are experimental and are not stable production APIs, and the packages are not published.

Source: [opengensokyonet/kasen](https://github.com/opengensokyonet/kasen).

## Layout

Each package documents itself in its crate documentation; `cargo doc --workspace --no-deps --open` builds it.

| Package | What it is | `no_std` |
| --- | --- | --- |
| [`crates/kasen_handshake`](crates/kasen_handshake/README.md) | The TLS 1.3 handshake for QUIC and record streams. | yes |
| [`crates/kasen_record`](crates/kasen_record/src/lib.rs) | TLS 1.3 records over `nitori_io`, with PSK resumption, opt-in 0-RTT and mTLS, key updates and half-close. | yes |
| [`crates/kasen_platform_verifier`](crates/kasen_platform_verifier/src/lib.rs) | TLS server certificate verification with system trust on Linux, Windows and macOS. | no |

## Specifications

| Specification | Status | Packages | Notes |
| --- | --- | --- | --- |
| [RFC 6066](https://www.rfc-editor.org/rfc/rfc6066) TLS Extensions: Extension Definitions | Implemented | `kasen_handshake` | Only the `server_name` extension (section 3). |
| [RFC 6962](https://www.rfc-editor.org/rfc/rfc6962) Certificate Transparency | Implemented | `kasen_handshake` | The `signed_certificate_timestamp` extension and the checking of embedded SCTs; no log client. |
| [RFC 7250](https://www.rfc-editor.org/rfc/rfc7250) Raw Public Keys in TLS | Implemented | `kasen_handshake` | |
| [RFC 7301](https://www.rfc-editor.org/rfc/rfc7301) TLS Application-Layer Protocol Negotiation Extension | Implemented | `kasen_handshake` | |
| [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) TLS 1.3 records | In progress | `kasen_record`, `kasen_handshake` | Full and resumed handshakes, byte-limited 0-RTT, optional or required handshake-time client certificates. |
| [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) Using TLS to Secure QUIC | Implemented | `kasen_handshake` | The TLS side: handshake messages in CRYPTO streams and the secrets handed to packet protection; packet protection itself is not in this repository. |
| [RFC 9846](https://www.rfc-editor.org/rfc/rfc9846) The Transport Layer Security (TLS) Protocol Version 1.3 | In progress | `kasen_handshake` | Handshake messages, key schedule, PSK resumption and 0-RTT, and the server and client handshakes. Client certificate authentication is available over records. |
| [RFC 9849](https://www.rfc-editor.org/rfc/rfc9849) TLS Encrypted Client Hello | In progress | `kasen_handshake` | The `encrypted_client_hello` extension, the `ech_required` alert and a server interface for layers opened outside the handshake; the handshakes do not open encrypted ClientHello layers themselves. |

## Development

Install [rustup](https://rustup.rs/). The repository pins `nightly-2026-12-22` with rustfmt, Clippy and the `x86_64-unknown-none` target in `rust-toolchain.toml`. Run commands from the repository root so rustup selects this toolchain. Nightly language features are required. Packages remain unpublished (`publish = false`). `nitori_crypto_aws_lc`, a development dependency, also needs a C compiler and CMake. The `no_std` packages are checked on `x86_64-unknown-none`.

SNAFU is pinned to commit `03cb8d2e52a3b0b33a39cc3d4ce8a7075fa4ab58` in the public [Open Gensokyo Network fork](https://github.com/opengensokyonet/snafu), pending [upstream PR #565](https://github.com/shepmaster/snafu/pull/565). Cargo fetches this source automatically; no sibling checkout is needed. The nitori packages are Git dependencies pinned to a commit.

From the repository root:

```sh
scripts/check.sh
```

It checks that the Git dependencies are locked at the sources `Cargo.toml` declares, formatting, Clippy on the workspace with default and all features, Clippy on `x86_64-unknown-none` without default features for every package whose `lib.rs` declares `no_std`, and the tests and doctests of the workspace with default and all features. It runs every item even after a failure and exits 1 at the end if any failed. Cargo reads the usual environment variables, for example `CARGO_NET_OFFLINE=true`, `CARGO_BUILD_JOBS`, `RUST_TEST_THREADS` and `CARGO_TARGET_DIR`.

For local development, an ignored `.cargo/config.toml` may patch `snafu`, `snafu-derive` and the nitori packages to local checkouts under `[patch."https://github.com/opengensokyonet/snafu"]` and `[patch."https://github.com/opengensokyonet/nitori"]`. Keep that configuration and the resulting path-source lockfile changes out of commits; the committed lockfile records the public Git sources.

The record tests exercise both roles against rustls in memory. The OpenSSL early data tests also require `cc`, OpenSSL headers and the `ssl` and `crypto` libraries. With Python 3 and an OpenSSL build supporting TLS 1.3, run the optional in-memory OpenSSL tests with `cargo test -p kasen_record --test records openssl -- --ignored`.

## Fuzzing

The separate [verification/kasen-fuzz](verification/kasen-fuzz) workspace exercises the public APIs of `kasen_handshake` with cargo-fuzz and libFuzzer. The `handshake_message` target collects handshake messages from a stream that arrives in pieces and compares each message or failure, and the octets taken, with an independent decoding of the four-octet header under the message limits; it also bounds the allocations by what has arrived. The `messages` target reads arbitrary content as each handshake message and checks that the readers accept exactly what an independent check of the RFC 9846 encoding rules accepts, reject the rest with the alert of a rule they break, and that what is accepted writes back to the same octets, but for a ticket_lifetime above seven days, which is written as seven days, and server names of unknown types, which are left out, and is accepted by the message's constructor. The `certificate_verification` target compares SubjectPublicKeyInfo and log key reading with a reference DER reading, and edits a real certificate chain with embedded SCTs: an edited certificate does not verify, the CT policy accepts only the precertificate the logs signed, followed by its signature algorithm and a signature alone, and names and times outside the certificate and the log list are refused. The `handshake` target runs the client's and the server's handshake functions against each other, with HelloRetryRequest, resumption and 0-RTT, while the input changes, truncates, deletes, repeats, reorders and inserts messages; no side completes unless the handshake octets it depends on arrived unchanged, and an untouched handshake completes with the same secrets on both sides. The `hostile_peer` target drives either the client or the server handshake function against a hostile peer—either interfering with an honest counterpart across multi-connection resumption and 0-RTT replay (with ticket-table pressure exercising the server's bounded ticket table), or running autonomously with malformed flights and a keyless server impersonator—checking monotonic CRYPTO level progression and key-before-level ordering, termination and silence after failure or close, authentication against the expected leaf certificate and exact consumed transcripts, 0-RTT anti-replay, bounded ticket storage, unauthenticated HelloRetryRequest isolation, per-step single and cumulative allocation bounds anchored to the 64 KiB message limit and arrived message bytes, clean completion with matching 0-RTT/Handshake/1-RTT secrets, and independent bidirectional classification between TLS alerts and RFC 9001 QUIC protocol violations. The `handshake`, `hostile_peer` and certificate targets use the helpers and test data of the crate's tests.

Cargo generates the verification workspace's lockfile locally. With cargo-fuzz installed, run from the repository root. Use a writable corpus directory first so the checked-in seeds remain available for repeat runs.

```sh
fuzz_dir=verification/kasen-fuzz
for target in handshake_message messages certificate_verification handshake hostile_peer; do
    mkdir -p "$fuzz_dir/corpus/$target"
    cargo fuzz run --fuzz-dir "$fuzz_dir" "$target" "$fuzz_dir/corpus/$target" "$fuzz_dir/seeds/$target" -- -max_total_time=60
done
```

To replay a saved input, pass its file path after the target, for example `cargo fuzz run --fuzz-dir verification/kasen-fuzz messages verification/kasen-fuzz/seeds/messages/ch-rfc8448`. The handshakes draw fresh random values on each run, so an input of `handshake` or `hostile_peer` that depends on the value of a changed octet may not replay exactly.

## License

Software and code examples are licensed under either [Apache-2.0](LICENSE-APACHE) or [MIT](LICENSE-MIT), at your option. Explanatory documentation is licensed under [CC BY 4.0](LICENSE-CC-BY). Contributors retain copyright in their contributions. Project names and logos are not licensed as trademarks by these licenses.
