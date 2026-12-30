#![cfg_attr(not(test), no_std)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
//! TLS 1.3 over an ordered byte stream. [`connect`] and [`accept`] perform
//! 1-RTT handshakes, including PSK resumption. Use [`nitori_io::Flush`] to
//! drain accepted writes and [`TlsStream::shutdown`] for orderly closure.
//! Dropping a stream or a handshake never performs I/O.
//!
//! Pass the authentication, negotiation and resumption policies in a
//! [`ClientHandshakeConfiguration`](kasen_handshake::client::handshake::ClientHandshakeConfiguration)
//! or [`ServerHandshakeConfiguration`](kasen_handshake::server::handshake::ServerHandshakeConfiguration)
//! with `protocol_configuration: ()`. The backend also implements
//! [`nitori_crypto::Aead`]. The transport is a [`nitori_call::Receiver`]
//! whose family implements [`nitori_io::Read`], [`nitori_io::Write`] with
//! unit options and [`nitori_io::Flush`]. Plaintext never crosses that
//! transport after the handshake.
//!
//! # Early data
//!
//! Use [`connect_with_early_data`] and [`ClientRecordOptions::with_early_data`]
//! only for requests safe to replay. Retain a copy if a retry is needed.
//! The library never retries. Inspect [`TlsStream::early_data_accepted`].
//! On servers set [`ServerRecordOptions::with_max_early_data_size`] and
//! supply a ticket policy providing replay protection, for example
//! [`ZeroRttOnceTicketTable`](kasen_handshake::server::ticket::ZeroRttOnceTicketTable).
//! Even with single-use tickets the application must handle replay across
//! deployments. Accepted bytes are buffered separately until Finished and
//! available through [`TlsStream::take_early_data`].
//!
//! An early offer opens a bounded rejection window of at most 256 records
//! and the configured byte allowance (16 KiB if unspecified), further
//! limited by the verified ticket when available. Padding counts against
//! this budget. A retry closes the window at the next plaintext handshake.
//! Otherwise the first authenticated record closes it. Accepted early data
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
//! records left before the per-key limit (2^24 for AES-GCM, sequence
//! exhaustion for ChaCha20). See [`TlsStream::send_records_remaining`]
//! and [`TlsStream::key_update`] for observation and manual rotation.
//!
//! At 2^23 received AES-GCM records the stream requests one peer update
//! per receiving key. Reads attempt to flush this request and continue
//! under write backpressure. Further reads, writes or a flush retry it.
//! The receive limit is 23,726,566 records for AES-GCM (RFC 8446 §5.5).
//! Neither direction permits a sequence number to wrap.
//!
//! To bound work without progress, the whole handshake (including a retry)
//! permits one plaintext ChangeCipherSpec and two user_canceled warnings.
//! After Finished, between deliveries of nonempty application data, the
//! receiver accepts up to 32 records without application bytes, including
//! empty data, cancellation warnings and post-handshake fragments. At most
//! eight KeyUpdates are allowed in that interval. Exceeding any of these
//! limits causes unexpected_message. Only warning-level closure alerts are
//! treated as graceful. Invalid alert levels cause illegal_parameter.

extern crate alloc;
#[cfg(test)]
extern crate self as kasen_record;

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
