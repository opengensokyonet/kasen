//! KeyUpdate and the record transport's post-handshake messages (RFC 8446 §4.6).

use super::{HandshakeMessage, HandshakeType, MessageLimit, ReadHeaderError, read_body};
use crate::alert::AlertDescription;
use alloc::vec::Vec;
use bytes::{Buf, BufMut, Bytes};
use nitori_bytes::SplitTo;
use snafu::Snafu;

/// Whether the peer must also change its sending key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyUpdateRequest {
    /// Update only the sender.
    UpdateNotRequested = 0,
    /// Request a reciprocal update before the next application record.
    UpdateRequested = 1,
}

impl KeyUpdateRequest {
    /// Writes a complete KeyUpdate, including its handshake header.
    pub fn write(self, out: &mut (impl BufMut + ?Sized)) {
        out.put_slice(&[HandshakeType::KEY_UPDATE.get(), 0, 0, 1, self as u8]);
    }

    /// Reads one KeyUpdate, including its handshake header.
    pub fn read<S: Buf + SplitTo>(src: &mut S) -> Result<Self, PostHandshakeError> {
        let mut body = read_body(src, HandshakeType::KEY_UPDATE)?;
        if body.remaining() != 1 {
            return Err(PostHandshakeError::Length {
                len: body.remaining(),
            });
        }
        match body.get_u8() {
            0 => Ok(Self::UpdateNotRequested),
            1 => Ok(Self::UpdateRequested),
            value => Err(PostHandshakeError::Request { value }),
        }
    }
}

/// Failure to collect a post-handshake message on a TLS record stream.
#[derive(Debug, Snafu)]
pub enum PostHandshakeError {
    /// A malformed handshake header.
    #[snafu(transparent)]
    Header {
        /// Header failure.
        source: ReadHeaderError,
    },
    /// An unexpected message after Finished.
    #[snafu(display("unexpected post-handshake message {kind:?}"))]
    Unexpected {
        /// The received handshake type.
        kind: HandshakeType,
    },
    /// A KeyUpdate body must consist of exactly one byte.
    #[snafu(display("KeyUpdate length {len}"))]
    Length {
        /// Declared body length.
        len: usize,
    },
    /// An undefined KeyUpdateRequest.
    #[snafu(display("invalid KeyUpdate request {value}"))]
    Request {
        /// Received value.
        value: u8,
    },
    /// A NewSessionTicket exceeded the configured limit.
    #[snafu(display("ticket message of {len} bytes exceeds {limit}"))]
    TicketLimit {
        /// Body length.
        len: usize,
        /// Configured maximum.
        limit: usize,
    },
    /// The record continues after a key change.
    #[snafu(display("KeyUpdate did not end its record"))]
    Misaligned,
}

impl PostHandshakeError {
    /// The fatal alert to return.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Header { source } => source.alert(),
            Self::Unexpected { .. } | Self::Misaligned => AlertDescription::UNEXPECTED_MESSAGE,
            Self::Request { .. } | Self::TicketLimit { .. } => AlertDescription::ILLEGAL_PARAMETER,
            Self::Length { .. } => AlertDescription::DECODE_ERROR,
        }
    }
}

/// A complete message on an established record stream.
pub enum PostHandshake {
    /// A NewSessionTicket for the client's ticket policy to check.
    Ticket(HandshakeMessage),
    /// A KeyUpdate ending the current record.
    KeyUpdate(KeyUpdateRequest),
}

/// Reassembles at most one message, limited to a header and the configured
/// ticket limit or a single KeyUpdate byte. Drop on any failure.
#[derive(Default)]
pub struct PostHandshakeReader {
    partial: Vec<u8>,
}

impl PostHandshakeReader {
    /// A different content type cannot interrupt a fragmented message.
    pub fn is_fragmented(&self) -> bool {
        !self.partial.is_empty()
    }

    /// Consumes through the next message or the end of this record.
    /// Pass the entire unconsumed handshake fragment from one record.
    /// Servers pass no ticket limit because only clients receive tickets.
    pub fn read(
        &mut self,
        record: &mut Bytes,
        tickets: Option<MessageLimit>,
    ) -> Result<Option<PostHandshake>, PostHandshakeError> {
        let buf = &mut self.partial;
        if buf.len() < 4 {
            buf.extend_from_slice(&record.split_to(record.len().min(4 - buf.len())));
            if buf.len() < 4 {
                return Ok(None);
            }
        }
        let len = u32::from_be_bytes([0, buf[1], buf[2], buf[3]]) as usize;
        let kind = HandshakeType::new(buf[0]);
        match (kind, tickets) {
            (HandshakeType::NEW_SESSION_TICKET, Some(limit)) => {
                let limit = limit.get() as usize;
                if len > limit {
                    return Err(PostHandshakeError::TicketLimit { len, limit });
                }
            }
            (HandshakeType::KEY_UPDATE, _) => {
                if len != 1 {
                    return Err(PostHandshakeError::Length { len });
                }
            }
            _ => return Err(PostHandshakeError::Unexpected { kind }),
        }
        let total = len + 4;
        buf.extend_from_slice(&record.split_to(record.len().min(total - buf.len())));
        if buf.len() < total {
            return Ok(None);
        }
        let mut message = Bytes::from(core::mem::take(buf));
        if kind == HandshakeType::KEY_UPDATE {
            if !record.is_empty() {
                return Err(PostHandshakeError::Misaligned);
            }
            return Ok(Some(PostHandshake::KeyUpdate(KeyUpdateRequest::read(
                &mut message,
            )?)));
        }
        Ok(Some(PostHandshake::Ticket(HandshakeMessage::from_encoded(
            message,
        ))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::message::MessageLimits;

    #[test]
    fn fragmented_ticket_then_update() {
        let limit = Some(MessageLimits::default().new_session_ticket);
        let mut reader = PostHandshakeReader::default();
        for b in [4, 0, 0, 2, 42] {
            assert!(
                reader
                    .read(&mut Bytes::copy_from_slice(&[b]), limit)
                    .unwrap()
                    .is_none()
            );
            assert!(reader.is_fragmented());
        }
        let mut rest = Bytes::from_static(&[43, 24, 0, 0, 1, 1]);
        let Some(PostHandshake::Ticket(ticket)) = reader.read(&mut rest, limit).unwrap() else {
            panic!("ticket")
        };
        assert_eq!(ticket.encoded().as_ref(), &[4, 0, 0, 2, 42, 43]);
        assert!(matches!(
            reader.read(&mut rest, limit),
            Ok(Some(PostHandshake::KeyUpdate(
                KeyUpdateRequest::UpdateRequested
            )))
        ));
        assert!(rest.is_empty() && !reader.is_fragmented());
    }

    #[test]
    fn every_update_split() {
        for request in [
            KeyUpdateRequest::UpdateNotRequested,
            KeyUpdateRequest::UpdateRequested,
        ] {
            let mut message = Vec::new();
            request.write(&mut message);
            for cut in 1..message.len() {
                let mut reader = PostHandshakeReader::default();
                let mut rest = Bytes::copy_from_slice(&message);
                assert!(
                    reader
                        .read(&mut rest.split_to(cut), None)
                        .unwrap()
                        .is_none()
                );
                assert!(
                    matches!(reader.read(&mut rest,None),Ok(Some(PostHandshake::KeyUpdate(got))) if got==request)
                );
                assert!(!reader.is_fragmented());
            }
        }
    }

    #[test]
    fn invalid_post_handshake_messages() {
        let invalid = |msg: &'static [u8], limit| {
            PostHandshakeReader::default()
                .read(&mut Bytes::from_static(msg), limit)
                .err()
                .expect("invalid message")
        };
        let error = invalid(&[24, 0, 0, 1, 2], None);
        assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
        assert!(matches!(error, PostHandshakeError::Request { value: 2 }));
        let error = invalid(&[24, 0, 0, 0], None);
        assert_eq!(error.alert(), AlertDescription::DECODE_ERROR);
        assert!(matches!(error, PostHandshakeError::Length { len: 0 }));
        let error = invalid(&[24, 0, 0, 1, 0, 4], None);
        assert_eq!(error.alert(), AlertDescription::UNEXPECTED_MESSAGE);
        assert!(matches!(error, PostHandshakeError::Misaligned));
        let error = invalid(&[4, 0, 0, 0], None);
        assert_eq!(error.alert(), AlertDescription::UNEXPECTED_MESSAGE);
        assert!(matches!(
            error,
            PostHandshakeError::Unexpected {
                kind: HandshakeType::NEW_SESSION_TICKET
            }
        ));
        let error = invalid(&[4, 0, 0, 2], Some(MessageLimit::new(1).unwrap()));
        assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
        assert!(matches!(
            error,
            PostHandshakeError::TicketLimit { len: 2, limit: 1 }
        ));
    }
}
