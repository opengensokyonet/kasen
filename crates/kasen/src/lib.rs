//! TLS 1.3 handshake, record streams, and OS-native server certificate
//! verification for Open Gensokyo Network.
//!
//! This crate is a thin umbrella over the `kasen_*` packages. Depend on
//! `kasen` for a single entry point with Cargo feature selection, or depend
//! on the individual crates (`kasen_handshake`, `kasen_record`,
//! `kasen_platform_verifier`) directly to minimize dependency edges.
//!
//! **Early preview (`0.1.0-alpha.1`):** APIs are experimental and may change
//! before stability. Nightly Rust (`nightly-2026-12-22`) is required for crates
//! that use `impl_trait_in_assoc_type`.
//!
//! # Feature flags
//!
//! - `handshake` *(enabled by default)*: re-exports `kasen_handshake` as
//!   `kasen::handshake`, providing TLS 1.3 handshake messages, extensions,
//!   type-state key schedule, and client/server handshakes for both QUIC
//!   (`QuicProfile`) and record transports (`RecordProfile`).
//! - `record` *(enabled by default; implies `handshake`)*: re-exports
//!   `kasen_record` as `kasen::record`, providing TLS 1.3 record framing,
//!   encryption, PSK resumption, opt-in 0-RTT early data, opt-in
//!   handshake-time client authentication, key updates, and half-close over
//!   `nitori_io`.
//! - `std` *(enabled by default)*: enables `kasen_handshake/std`, adding
//!   `SystemClock` and standard library support in handshake dependencies.
//!   Disable default features for `no_std + alloc` builds.
//! - `platform-verifier` *(opt-in; implies `std`, `handshake`)*: re-exports
//!   `kasen_platform_verifier` as `kasen::platform_verifier`, verifying TLS
//!   server certificates against system trust stores on Linux, Windows, and
//!   macOS. Unsupported operating systems fail to compile when this feature
//!   is enabled.
//!
//! # Module overview
//!
//! - `handshake` (`feature = "handshake"`): handshake wire messages,
//!   extensions, key schedule, certificate verification (`WebPkiVerifier` and
//!   Certificate Transparency), and `client`/`server` handshake functions.
//! - `record` (`feature = "record"`): `connect`, `accept`, early-data and
//!   client-auth entry points, `TlsStream`, and record/stream error types.
//! - `platform_verifier` (`feature = "platform-verifier"`):
//!   `PlatformVerifier`, `RevocationUnknownPolicy`, `LoadRootsError`, and
//!   `VerifyError`.
//!
//! # Example
//!
//! **Integration excerpt** (not a standalone runnable binary: the caller
//! supplies the external `nitori_io` duplex transport `io` and a
//! `nitori_runtime::SpawnBlocking` pool `blocking_pool`) — establishing a
//! TLS 1.3 client record stream with custom ALPN (`example/echo`) and
//! OS-native certificate verification, exchanging a fixed 4-byte
//! `ping`/`pong` message with `read_exact`, and confirming mutual
//! `close_notify` EOF. Requires the `record` and `platform-verifier` features
//! plus `bytes` (`1`), `nitori_call`, `nitori_crypto`,
//! `nitori_crypto_aws_lc`, `nitori_io`, `nitori_runtime`, and `nitori_sync`
//! (`0.1.0-alpha.2`).
//!
//! ```rust,ignore
//! use std::{hash::RandomState, pin::Pin, sync::Arc, time::Duration};
//!
//! use bytes::Bytes;
//! use kasen::handshake::{
//!     cipher_suite::CipherSuite,
//!     client::{
//!         ServerTarget,
//!         handshake::ClientHandshakeConfiguration,
//!         offering::PreferenceOffering,
//!         ticket::TakeOnceTicketMap,
//!     },
//!     clock::SystemClock,
//!     extension::alpn::{ProtocolName, ProtocolNameList},
//! };
//! use kasen::platform_verifier::{PlatformVerifier, RevocationUnknownPolicy};
//! use kasen::record::{ClientRecordOptions, connect};
//! use nitori_call::Receiver;
//! use nitori_crypto::NamedGroup;
//! use nitori_crypto_aws_lc::AwsLcBackend;
//! use nitori_io::{
//!     Flush, FlushHostExt as _, Read, ReadHostExt as _, Write,
//!     calls::{ReadExactHostExt as _, WriteAllHostExt as _},
//! };
//! use nitori_runtime::SpawnBlocking;
//! use nitori_sync::MutexSynchronization;
//!
//! async fn connect_echo<I, B>(
//!     io: I,
//!     blocking_pool: B,
//! ) -> Result<Vec<u8>, Box<dyn std::error::Error>>
//! where
//!     I: Receiver + Unpin,
//!     I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
//!     <I::Family as Read>::Error: std::error::Error + 'static,
//!     <I::Family as Write<()>>::Error: std::error::Error + 'static,
//!     <I::Family as Flush>::Error: std::error::Error + 'static,
//!     B: SpawnBlocking,
//! {
//!     let verifier = PlatformVerifier::new(AwsLcBackend, blocking_pool)?
//!         .with_network_fetch_allowed(false)
//!         .with_revocation_unknown_policy(RevocationUnknownPolicy::Allow);
//!
//!     let config = ClientHandshakeConfiguration {
//!         backend: AwsLcBackend,
//!         offering: PreferenceOffering::<MutexSynchronization, RandomState>::new(
//!             vec![
//!                 CipherSuite::TLS_AES_128_GCM_SHA256,
//!                 CipherSuite::TLS_AES_256_GCM_SHA384,
//!             ],
//!             vec![NamedGroup::X25519, NamedGroup::SECP256R1],
//!             vec![NamedGroup::X25519],
//!         )?,
//!         tickets: Arc::new(
//!             TakeOnceTicketMap::<SystemClock, MutexSynchronization, RandomState>::new(
//!                 SystemClock,
//!                 Duration::from_secs(86_400),
//!                 4,
//!             ),
//!         ),
//!         verifier,
//!         clock: SystemClock,
//!         key_log: (),
//!         protocol_configuration: (),
//!         target: ServerTarget::from_host_name("example.com")?,
//!         application_protocols: Some(ProtocolNameList::new(vec![ProtocolName::new(
//!             Bytes::from_static(b"example/echo"),
//!         )?])?),
//!         settings: Default::default(),
//!     };
//!
//!     let mut stream = connect(io, config, ClientRecordOptions::default()).await?;
//!     assert_eq!(stream.alpn(), Some(&b"example/echo"[..]));
//!
//!     Pin::new(&mut stream)
//!         .write_all(b"ping".as_slice(), ())
//!         .await?;
//!     Pin::new(&mut stream).flush().await?;
//!
//!     let mut reply = Vec::new();
//!     Pin::new(&mut stream).read_exact(&mut reply, 4).await?;
//!     assert_eq!(reply, b"pong");
//!
//!     stream.shutdown().await?;
//!     let mut eof = Vec::new();
//!     assert!(Pin::new(&mut stream).read(&mut eof).await?.is_none());
//!     Ok(reply)
//! }
//! ```
//!
//! For server acceptance (`kasen::record::accept`), PSK resumption, 0-RTT
//! early data, and mTLS, see `crates/kasen_record/tests/records/endpoints.rs`
//! in the repository. For HTTPS/1.1 or HTTPS/2 over `TlsStream`, negotiate
//! `http/1.1` with `kyouko` or `h2` with `kosuzu` (see
//! <https://opengensokyo.net/docs/>).
//!
//! # `no_std` support
//!
//! `kasen` builds in `no_std` environments with `alloc` when default features
//! are disabled and only `handshake` or `record` is enabled:
//!
//! ```toml
//! [dependencies]
//! kasen = { version = "0.1.0-alpha.1", default-features = false, features = ["record"] }
//! ```

#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

#[cfg(feature = "handshake")]
pub use kasen_handshake as handshake;

#[cfg(feature = "record")]
pub use kasen_record as record;

#[cfg(feature = "platform-verifier")]
pub use kasen_platform_verifier as platform_verifier;
