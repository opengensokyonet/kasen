#![no_std]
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
//! No client certificate or early application data is sent. The server
//! does not accept or skip 0-RTT records. Tickets advertising early data
//! can still be used for 1-RTT. Call [`TlsStream::key_update`] before the
//! per-key limit (2^24 AES-GCM records or sequence exhaustion for ChaCha20).
//! The stream fails closed on exhaustion.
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

mod error;
mod handshake;
mod record;
mod stream;
mod wire;

pub use error::{RecordError, StreamError, TlsError};
pub use handshake::{ClientRecordOptions, ServerRecordOptions, accept, connect};
pub use record::AlertLevel;
pub use stream::{ReceiveTicket, TlsStream};
