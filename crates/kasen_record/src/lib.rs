#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! TLS 1.3 record framing, encryption, and authenticated byte streams over
//! `nitori_io`.
//!
//! **Early preview (`0.1.0-alpha.1`):** Experimental API that may change
//! before stability. Also re-exported as `kasen::record` from the
//! [`kasen`](https://docs.rs/kasen) umbrella crate.
//!
//! This crate builds in `no_std` environments with `alloc` and forbids
//! `unsafe` code.
//!
//! # Entry points
//!
//! - Standard 1-RTT handshakes (including PSK resumption): [`connect`] and
//!   [`accept`].
//! - Opt-in byte-limited 0-RTT early data: [`connect_with_early_data`],
//!   [`ClientRecordOptions`], and [`ServerRecordOptions`].
//! - Opt-in handshake-time client authentication (mTLS):
//!   [`connect_with_client_identity`], [`ClientIdentityOptions`],
//!   [`accept_with_client_auth`], and [`ClientAuthOptions`].
//! - Authenticated stream and errors: [`TlsStream`], [`ReceiveTicket`],
//!   [`AlertLevel`], [`TlsError`], [`RecordError`], [`StreamError`], and
//!   [`HandshakeIoError`].
//!
//! Use [`nitori_io::Flush`] to drain accepted writes and
//! [`TlsStream::shutdown`] for orderly closure. Dropping a stream or a
//! handshake never performs I/O.
//!
//! # Example
//!
//! **Integration excerpt** — running a 1-RTT client handshake with a custom
//! ALPN (`example/echo`) over a `nitori_io` transport, exchanging a fixed
//! 4-byte `ping`/`pong` message with `read_exact` (a single `read` only
//! returns one available segment), and confirming mutual `close_notify` EOF.
//! The caller supplies `io` and a `CertificateVerifier` `verifier` (for
//! example `PlatformVerifier` or `WebPkiVerifier`); see
//! `crates/kasen_record/tests/records/endpoints.rs` for full runnable
//! client/server, resumption, early-data, and mTLS harnesses. For HTTPS/1.1
//! or HTTPS/2, negotiate `http/1.1` with `kyouko` or `h2` with `kosuzu`
//! rather than writing raw HTTP bytes onto an `h2` stream.
//!
//! ```no_run
//! use std::{hash::RandomState, pin::Pin, sync::Arc, time::Duration};
//!
//! use bytes::Bytes;
//! use kasen_handshake::{
//!     alert::CallsForAlert,
//!     cipher_suite::CipherSuite,
//!     client::{
//!         ServerTarget,
//!         handshake::ClientHandshakeConfiguration,
//!         offering::PreferenceOffering,
//!         ticket::TakeOnceTicketMap,
//!     },
//!     clock::SystemClock,
//!     extension::alpn::{ProtocolName, ProtocolNameList},
//!     verify::CertificateVerifier,
//! };
//! use kasen_record::{ClientRecordOptions, connect};
//! use nitori_call::Receiver;
//! use nitori_crypto::NamedGroup;
//! use nitori_crypto_aws_lc::AwsLcBackend;
//! use nitori_io::{
//!     Flush, FlushHostExt as _, Read, ReadHostExt as _, Write,
//!     calls::{ReadExactHostExt as _, WriteAllHostExt as _},
//! };
//! use nitori_sync::MutexSynchronization;
//!
//! async fn connect_echo<I, V>(
//!     io: I,
//!     verifier: V,
//! ) -> Result<Vec<u8>, Box<dyn std::error::Error>>
//! where
//!     I: Receiver + Unpin,
//!     I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
//!     <I::Family as Read>::Error: std::error::Error + 'static,
//!     <I::Family as Write<()>>::Error: std::error::Error + 'static,
//!     <I::Family as Flush>::Error: std::error::Error + 'static,
//!     V: CertificateVerifier,
//!     V::Error: CallsForAlert + std::error::Error + 'static,
//! {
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
//! Pass the authentication, negotiation, and resumption policies in a
//! [`ClientHandshakeConfiguration`](kasen_handshake::client::handshake::ClientHandshakeConfiguration)
//! or [`ServerHandshakeConfiguration`](kasen_handshake::server::handshake::ServerHandshakeConfiguration)
//! with `protocol_configuration: ()`. The cryptographic backend also
//! implements [`nitori_crypto::Aead`].
//!
//! # Transport requirements
//!
//! All entry points take a [`nitori_call::Receiver`] whose family implements
//! `Read<Metadata = ()> + Write<(), Report = ()> + Flush`. A handshake or
//! application write can be accepted before the encrypted record is sent.
//! One record can span many transport reads or writes, and alerts, tickets,
//! and key updates can consume whole records without delivering plaintext.
//! Transport metadata and reports therefore have no one-to-one mapping to
//! plaintext segments. Handle any such values below the TLS layer.
//!
//! # Early data
//!
//! For replay-safe requests, set `config.settings.early_data = true`
//! (disabled by default) and pass `options.with_early_data(true)` to
//! [`connect_with_early_data`]. Retain a copy if a retry is needed. The
//! library never retries. Inspect [`TlsStream::early_data_accepted`]. On
//! servers, set [`ServerRecordOptions::with_max_early_data_size`] and supply
//! a ticket policy providing replay protection, such as
//! [`ZeroRttOnceTicketTable`](kasen_handshake::server::ticket::ZeroRttOnceTicketTable).
//! Even with single-use tickets, the application must handle replay across
//! deployments. Accepted bytes are buffered separately until `Finished` and
//! retrieved through [`TlsStream::take_early_data`].
//!
//! An early offer opens a bounded rejection window of at most 256 records
//! and the configured byte allowance (16 KiB if unspecified), further
//! limited by the verified ticket when available. Padding counts against
//! this budget. A retry closes the window at the next plaintext handshake;
//! otherwise the first authenticated record closes it. Accepted early data
//! permits at most 32 empty application records.
//!
//! # Client certificates
//!
//! [`connect_with_client_identity`] and [`accept_with_client_auth`] opt in to
//! handshake-time authentication. The server's verifier checks client trust
//! and returns the verified leaf key. Each configured side disables tickets
//! because tickets do not bind an authenticated client identity. Check
//! [`TlsStream::peer_certificates`] for the chain after the handshake.
//! Post-handshake authentication is unsupported.
//!
//! # Limits
//!
//! Application writes automatically rotate the sending key with eight
//! records left before the per-key limit (`2^24` for AES-GCM, sequence
//! exhaustion for ChaCha20). See [`TlsStream::send_records_remaining`] and
//! [`TlsStream::key_update`] for observation and manual rotation.
//!
//! At `2^23` received AES-GCM records the stream requests one peer update
//! per receiving key. Reads attempt to flush this request and continue
//! under write backpressure; further reads, writes, or a flush retry it.
//! The receive limit is 23,726,566 records for AES-GCM (RFC 8446 §5.5).
//! Neither direction permits a sequence number to wrap.
//!
//! To bound work without progress, the whole handshake (including a retry)
//! permits one plaintext `ChangeCipherSpec` and two `user_canceled`
//! warnings. After `Finished`, between deliveries of nonempty application
//! data, the receiver accepts up to 32 records without application bytes,
//! including empty data, cancellation warnings, and post-handshake
//! fragments. At most eight `KeyUpdate`s are allowed in that interval.
//! Exceeding any of these limits causes `unexpected_message`. Only
//! warning-level closure alerts are treated as graceful; invalid alert
//! levels cause `illegal_parameter`.

extern crate alloc;
#[cfg(test)]
extern crate self as kasen_record;
#[cfg(test)]
extern crate std;

mod error;
mod handshake;
mod record;
mod stream;
mod wire;

pub use error::{HandshakeIoError, RecordError, StreamError, TlsError};
pub use handshake::{
    ClientAuthOptions, ClientIdentityOptions, ClientRecordOptions, ServerRecordOptions, accept,
    accept_with_client_auth, connect, connect_with_client_identity, connect_with_early_data,
};
pub use record::AlertLevel;
pub use stream::{ReceiveTicket, TlsStream};
