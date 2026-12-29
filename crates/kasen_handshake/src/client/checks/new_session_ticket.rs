//! The messages after the handshake: a NewSessionTicket, and the
//! CertificateRequest QUIC forbids.

use crate::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    client::ticket::StoredTicket,
    crypto::TlsCrypto,
    extension::{alpn::ProtocolName, early_data::MaxEarlyDataSize},
    handshake::{MaxEarlyDataSizeError, ProtocolViolationError},
    message::{
        HandshakeMessage, HandshakeType,
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension,
            codec::{ReadNewSessionTicketError, read_new_session_ticket},
        },
    },
    role::Client,
    schedule::ResumptionSecret,
    verify::SubjectPublicKey,
};
use bytes::Bytes;
use snafu::{ResultExt, Snafu};
use time::UtcDateTime;

use super::client_hello::owned_protocol;

/// A message after the handshake ends the connection.
#[derive(Debug, Snafu)]
#[snafu(module(post_handshake_error), visibility(pub(crate)))]
pub enum CheckPostHandshakeMessageError {
    /// The message is not a NewSessionTicket.
    #[snafu(display("NewSessionTicket read failed"))]
    Read {
        /// The failure.
        source: ReadNewSessionTicketError,
    },
    /// The server broke a rule of QUIC for TLS, which is a
    /// PROTOCOL_VIOLATION and no TLS alert: a CertificateRequest, which asks
    /// for post-handshake client authentication (RFC 9001 §4.4), or a ticket
    /// that allows 0-RTT with another max_early_data_size than 0xffffffff
    /// (RFC 9001 §4.6.1).
    #[snafu(display("QUIC rule for TLS broken after the handshake"))]
    Violation {
        /// The rule.
        source: ProtocolViolationError,
    },
}

impl CheckPostHandshakeMessageError {
    /// The alert the failure calls for, `None` for a violation of QUIC's
    /// rules for TLS.
    pub fn alert(&self) -> Option<AlertDescription> {
        match self {
            Self::Read { source } => Some(source.alert()),
            Self::Violation { .. } => None,
        }
    }
}

/// A NewSessionTicket a client may keep.
pub struct CheckedNewSessionTicket {
    ticket: NewSessionTicket<Bytes>,
    early_data: Option<Allowance>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Allowance {
    Quic,
    Record(MaxEarlyDataSize),
}

fn advertised(ticket: &NewSessionTicket<Bytes>) -> Option<MaxEarlyDataSize> {
    ticket
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            NewSessionTicketExtension::EarlyData(size) => Some(*size),
            NewSessionTicketExtension::Unknown(_) => None,
        })
}

/// What a stored ticket keeps of the connection it came from.
pub struct TicketOrigin {
    /// The cipher suite of the connection.
    pub suite: CipherSuite,
    /// The application protocol of the connection.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// The server's transport parameters.
    pub transport_parameters: Bytes,
    /// The key the server authenticated with.
    pub identity: SubjectPublicKey,
    /// When the server last authenticated with a certificate.
    pub authenticated_at: UtcDateTime,
}

/// The longest ticket kept from a NewSessionTicket, in bytes.
///
/// The next connection sends the ticket in the extension block of its
/// ClientHello, which holds at most 65535 bytes (RFC 9846 §4.2.2). A longer
/// ticket than this one is discarded, as one that leaves the other extensions
/// no room would make that connection fail instead of doing a full
/// handshake. The other half of the block is for those extensions, the
/// cookie of a HelloRetryRequest among them; a cookie that fills nearly all
/// of it still leaves no room, which takes a host that raises the limit on
/// that message as well.
const MAX_TICKET_LEN: usize = 32 * 1024;

/// Checks a message the server sends after the handshake. `Ok(None)` is a
/// ticket that is discarded at once: its ticket_lifetime is zero
/// (RFC 9846 §4.7.1), or it is longer than 32 KiB and could leave the next
/// ClientHello no room for its other extensions.
///
/// # Errors
///
/// [`CheckPostHandshakeMessageError`].
pub fn check_post_handshake_message(
    message: &HandshakeMessage,
) -> Result<Option<CheckedNewSessionTicket>, CheckPostHandshakeMessageError> {
    use post_handshake_error::*;
    if message.handshake_type() == HandshakeType::CERTIFICATE_REQUEST {
        return Err(ProtocolViolationError::PostHandshakeCertificateRequest)
            .context(ViolationSnafu);
    }
    let ticket = read_new_session_ticket(&mut message.encoded().clone()).context(ReadSnafu)?;
    let early_data = match advertised(&ticket) {
        Some(size) => {
            MaxEarlyDataSizeError::check(size)
                .map_err(ProtocolViolationError::from)
                .context(ViolationSnafu)?;
            Some(Allowance::Quic)
        }
        None => None,
    };
    Ok(keep_ticket(ticket, early_data))
}

/// Checks a NewSessionTicket received over the TLS record layer. Any byte
/// limit in `early_data` is valid (RFC 8446 §4.6.1). Zero permits
/// only 1-RTT resumption.
/// The discard rules are the same as for [`check_post_handshake_message`].
///
/// # Errors
///
/// [`ReadNewSessionTicketError`] for a malformed ticket or another message.
pub fn check_record_ticket(
    message: &HandshakeMessage,
) -> Result<Option<CheckedNewSessionTicket>, ReadNewSessionTicketError> {
    let ticket = read_new_session_ticket(&mut message.encoded().clone())?;
    let early_data = advertised(&ticket)
        .filter(|n| n.get() != 0)
        .map(Allowance::Record);
    Ok(keep_ticket(ticket, early_data))
}

fn keep_ticket(
    ticket: NewSessionTicket<Bytes>,
    early_data: Option<Allowance>,
) -> Option<CheckedNewSessionTicket> {
    if ticket.ticket_lifetime().seconds() == 0 || ticket.ticket().len() > MAX_TICKET_LEN {
        return None;
    }
    Some(CheckedNewSessionTicket { ticket, early_data })
}

impl CheckedNewSessionTicket {
    /// The ticket to store, received at `received_at`, with its PSK from
    /// `resumption`; its byte strings are copied out of the message.
    pub fn stored_ticket<C: TlsCrypto>(
        &self,
        resumption: &ResumptionSecret<Client, C>,
        origin: &TicketOrigin,
        received_at: UtcDateTime,
    ) -> StoredTicket {
        let received = &self.ticket;
        StoredTicket {
            ticket: Bytes::copy_from_slice(received.ticket()),
            psk: resumption.ticket_psk(received.ticket_nonce()),
            suite: origin.suite,
            ticket_age_add: received.ticket_age_add(),
            lifetime: received.ticket_lifetime(),
            received_at,
            early_data: self.early_data.is_some(),
            application_protocol: origin
                .application_protocol
                .as_ref()
                .map(|protocol| owned_protocol(protocol.name())),
            transport_parameters: match self.early_data {
                Some(Allowance::Record(limit)) => {
                    crate::profile::RecordProfile::ticket_parameters(Some(limit))
                }
                Some(Allowance::Quic) | None => {
                    Bytes::copy_from_slice(&origin.transport_parameters)
                }
            },
            identity: origin.identity.clone(),
            authenticated_at: origin.authenticated_at,
        }
    }
}

#[cfg(test)]
mod tests;
