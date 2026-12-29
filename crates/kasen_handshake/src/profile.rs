//! Static transport rules for the shared TLS 1.3 handshake.

use crate::message::LegacySessionId;

mod sealed {
    pub trait Sealed {}
}

/// The transport carrying handshake messages. The QUIC entry points always
/// select [`QuicProfile`]. Record handshakes select [`RecordProfile`].
pub trait TransportProfile: sealed::Sealed {
    /// Whether RFC 9001's transport extensions and restrictions apply.
    const QUIC: bool;
    /// Session state kept across a possible HelloRetryRequest. QUIC needs
    /// no storage because its session ID is always empty.
    type SessionId: Copy;
    /// The legacy session ID to encode and check in both replies.
    fn session_id(id: Self::SessionId) -> LegacySessionId;
}

/// Handshake messages carried in QUIC CRYPTO frames (RFC 9001).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct QuicProfile;

/// Handshake messages carried in TLS records (RFC 8446).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RecordProfile;

impl sealed::Sealed for QuicProfile {}
impl sealed::Sealed for RecordProfile {}
impl TransportProfile for QuicProfile {
    const QUIC: bool = true;
    type SessionId = ();
    fn session_id(_: ()) -> LegacySessionId {
        LegacySessionId::EMPTY
    }
}
impl TransportProfile for RecordProfile {
    const QUIC: bool = false;
    type SessionId = LegacySessionId;
    fn session_id(id: LegacySessionId) -> LegacySessionId {
        id
    }
}

impl RecordProfile {
    /// Transport state bound to a record ticket. This is local metadata,
    /// never a TLS extension in either hello. Empty means 1-RTT only.
    pub fn ticket_parameters(
        limit: Option<crate::extension::early_data::MaxEarlyDataSize>,
    ) -> bytes::Bytes {
        limit
            .filter(|n| n.get() != 0)
            .map_or_else(bytes::Bytes::new, |n| {
                bytes::Bytes::copy_from_slice(&n.get().to_be_bytes())
            })
    }

    /// Read a nonzero byte allowance from a record ticket's transport
    /// state. Absent, zero and malformed values never authorize 0-RTT.
    pub fn ticket_limit(
        parameters: &[u8],
    ) -> Option<crate::extension::early_data::MaxEarlyDataSize> {
        let size = u32::from_be_bytes(parameters.try_into().ok()?);
        (size != 0).then_some(crate::extension::early_data::MaxEarlyDataSize::new(size))
    }
}
