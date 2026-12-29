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
