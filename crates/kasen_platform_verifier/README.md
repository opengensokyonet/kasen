# kasen_platform_verifier

OS-native TLS server certificate chain verification for `kasen_handshake` using system trust policies on Linux, Windows, and macOS.

> **Early preview (`0.1.0-alpha.1`):** Experimental preview release. Public APIs may change before stability. Requires `std`, supports Linux, Windows, and macOS only (other targets fail to compile), and requires nightly Rust (`nightly-2026-12-22`, `impl_trait_in_assoc_type`) on Windows and macOS (and transitively through `kasen_handshake`). Also re-exported as `kasen::platform_verifier` from [`kasen`](https://docs.rs/kasen) when the `platform-verifier` feature is enabled.

## Platform behavior

- **Linux** (`#![forbid(unsafe_code)]`): snapshots system CA bundles/directories at construction (honoring `SSL_CERT_FILE` and `SSL_CERT_DIR` overrides) and verifies chains in memory with `rustls-webpki`'s built-in distrust. Certificate Transparency and revocation checking are off by default; hosts can inject a custom `Revocation` implementation.
- **Windows** (Windows 10 version 2004+): verifies chains via CryptoAPI and the Microsoft root store, checking revocation except at the root. Blocking OS calls are offloaded to the caller's `nitori_runtime::SpawnBlocking` pool.
- **macOS** (macOS 15+): verifies chains via `Security.framework`, including Apple's public Certificate Transparency policy and its exemptions for administrator/MDM roots. Blocking OS calls are offloaded to `nitori_runtime::SpawnBlocking`.

For a host-managed root store with uniform Certificate Transparency enforcement across platforms, use `kasen_handshake::verify::WebPkiVerifier` instead.

## Installation

Direct dependencies for the builder excerpt below:

```toml
[dependencies]
kasen_platform_verifier = "0.1.0-alpha.1"
nitori_crypto = "0.1.0-alpha.2"
nitori_runtime = "0.1.0-alpha.2"
```

When constructing a verifier with the AWS-LC cryptographic backend, also add `nitori_crypto_aws_lc = "0.1.0-alpha.2"` and pass `nitori_crypto_aws_lc::AwsLcBackend`.

## Quick start

**Integration excerpt** — construct a `PlatformVerifier` with a cryptographic backend and a `nitori_runtime::SpawnBlocking` pool, configure revocation and network-retrieval policy, and pass the result as the `verifier` field of `ClientHandshakeConfiguration`:

```rust
use std::num::NonZeroU32;

use kasen_platform_verifier::{LoadRootsError, PlatformVerifier, RevocationUnknownPolicy};
use nitori_crypto::{Hash, SignatureVerify};
use nitori_runtime::SpawnBlocking;

fn build_verifier<C: Hash + SignatureVerify + Sync, B: SpawnBlocking>(
    backend: C,
    blocking_pool: B,
) -> Result<PlatformVerifier<C, B>, LoadRootsError> {
    let verifier = PlatformVerifier::new(backend, blocking_pool)?
        .with_network_fetch_allowed(false)
        .with_revocation_unknown_policy(RevocationUnknownPolicy::Allow)
        .with_url_retrieval_timeout_ms(const { NonZeroU32::new(5_000).unwrap() });

    // Call `reload()` after OS trust-store changes to refresh Linux root
    // snapshots and invalidate cached resumption tickets across clones.
    verifier.reload()?;
    Ok(verifier)
}
```

See `crates/kasen_platform_verifier/tests/handshake.rs` in the repository for an end-to-end TLS 1.3 handshake using `PlatformVerifier`, and see [docs.rs/kasen_platform_verifier](https://docs.rs/kasen_platform_verifier) for API documentation.
