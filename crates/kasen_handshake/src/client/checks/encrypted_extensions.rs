//! EncryptedExtensions, and what follows from it: the application protocol,
//! the outcome of 0-RTT, the server's transport parameters, and the branch
//! by how the server authenticates.

use super::{
    UnsolicitedExtensionError,
    certificate::AwaitingServerCertificate,
    check_extensions,
    client_hello::{Offered, owned_protocol},
    server_hello::{CheckedServerHello, EarlyOffer, Resumption},
};
use crate::{
    alert::AlertDescription,
    cipher_suite::{CipherSuite, SupportedSuite},
    crypto::TlsCrypto,
    extension::{BlockEntry, ExtensionType, alpn::ProtocolName},
    message::{
        HandshakeMessage,
        encrypted_extensions::{
            EncryptedExtensionsExtension,
            codec::{ReadEncryptedExtensionsError, read_encrypted_extensions},
        },
    },
    profile::TransportProfile,
    role::Client,
    schedule::{Authenticated, Authentication, HandshakeSecret},
    verify::SubjectPublicKey,
};
use bytes::Bytes;
use snafu::{ResultExt, Snafu};
use time::UtcDateTime;

/// What became of the 0-RTT a client offered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EarlyDataOutcome {
    /// The client did not offer 0-RTT.
    NotOffered,
    /// The server accepted it.
    Accepted,
    /// The server rejected it: the connection resets what it sent in 0-RTT
    /// (RFC 9001 §4.6.2).
    Rejected,
}

/// EncryptedExtensions may not be used.
#[derive(Debug, Snafu)]
#[snafu(module(encrypted_extensions_error), visibility(pub(crate)))]
pub enum CheckEncryptedExtensionsError {
    /// The message is not EncryptedExtensions.
    #[snafu(display("EncryptedExtensions read failed"))]
    Read {
        /// The failure.
        source: ReadEncryptedExtensionsError,
    },
    /// An extension the ClientHello did not offer.
    #[snafu(transparent)]
    Unsolicited {
        /// The extension.
        source: UnsolicitedExtensionError,
    },
    /// No `quic_transport_parameters` (RFC 9001 §8.2).
    #[snafu(display("EncryptedExtensions lacks transport parameters"))]
    MissingTransportParameters,
    /// The client offered application protocols and the server selected
    /// none (RFC 9001 §8.1).
    #[snafu(display("no application protocol selected"))]
    NoApplicationProtocol,
    /// The server selected a protocol the client did not offer
    /// (RFC 7301 §3.2).
    #[snafu(display("server selected an unoffered application protocol"))]
    UnofferedProtocol,
    /// 0-RTT accepted without the first PSK (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted without the PSK"))]
    EarlyDataWithoutPsk,
    /// 0-RTT accepted with another cipher suite than the ticket's
    /// (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted with {suite:?}, which differs from the ticket's"))]
    EarlyDataCipherSuite {
        /// The suite selected in ServerHello.
        suite: CipherSuite,
    },
    /// 0-RTT accepted with another application protocol than the ticket's
    /// (RFC 9846 §4.3.10).
    #[snafu(display("0-RTT accepted with an application protocol differing from the ticket's"))]
    EarlyDataApplicationProtocol,
}

impl CheckEncryptedExtensionsError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Read { source } => source.alert(),
            Self::Unsolicited { source } => source.alert(),
            Self::MissingTransportParameters => AlertDescription::MISSING_EXTENSION,
            Self::NoApplicationProtocol => AlertDescription::NO_APPLICATION_PROTOCOL,
            Self::UnofferedProtocol
            | Self::EarlyDataWithoutPsk
            | Self::EarlyDataCipherSuite { .. }
            | Self::EarlyDataApplicationProtocol => AlertDescription::ILLEGAL_PARAMETER,
        }
    }
}

/// A checked EncryptedExtensions, which is now in the transcript. Only
/// [`into_parts`](Self::into_parts) leads on.
pub struct CheckedEncryptedExtensions<C: TlsCrypto> {
    offered: Offered,
    suite: SupportedSuite<C>,
    application_protocol: Option<ProtocolName<Bytes>>,
    early_data: EarlyDataOutcome,
    peer_transport_parameters: Bytes,
    resumption: Option<Resumption>,
    handshake: HandshakeSecret<Client, C>,
}

/// Everything a checked EncryptedExtensions leaves to do, in one value, so
/// that a handshake function that takes it apart without `..` names each.
pub struct EncryptedExtensionsParts<C: TlsCrypto> {
    /// How the server authenticates: what leads to its Finished.
    pub authentication: ServerAuthentication<C>,
    /// The application protocol the server selected.
    pub application_protocol: Option<ProtocolName<Bytes>>,
    /// What became of 0-RTT: a client still sending it stops when it is
    /// rejected.
    pub early_data: EarlyDataOutcome,
    /// The server's `quic_transport_parameters`, for the connection to check
    /// (RFC 9000 §7.3). Empty for TLS over a record layer.
    pub peer_transport_parameters: Bytes,
}

/// How the server authenticates, after a checked EncryptedExtensions.
pub enum ServerAuthentication<C: TlsCrypto> {
    /// With a certificate, whose messages the state checks.
    Certificate(AwaitingServerCertificate<C>),
    /// With the PSK of the ticket.
    Resumed {
        /// The key schedule, which takes the server's Finished.
        handshake: Authenticated<C>,
        /// The key the server authenticated with when the ticket's
        /// connection verified its certificate.
        identity: SubjectPublicKey,
        /// When that was.
        authenticated_at: UtcDateTime,
    },
}

impl<C: TlsCrypto> CheckedEncryptedExtensions<C> {
    /// What the hello the server answered offered.
    pub fn offered(&self) -> &Offered {
        &self.offered
    }

    /// The cipher suite of the connection.
    pub fn suite(&self) -> &SupportedSuite<C> {
        &self.suite
    }
}

impl<C: TlsCrypto + Clone> CheckedEncryptedExtensions<C> {
    /// What the server chose, and the branch by how it authenticates.
    pub fn into_parts(self) -> EncryptedExtensionsParts<C> {
        let authentication = match self.handshake.authentication() {
            Authentication::Certificate(handshake) => ServerAuthentication::Certificate(
                AwaitingServerCertificate::new(handshake, self.offered),
            ),
            Authentication::Resumed(handshake) => {
                // invariant: the schedule is in the PSK mode exactly when the
                // server selected the offered one, which left `resumption`.
                let Resumption {
                    identity,
                    authenticated_at,
                } = self.resumption.expect("the ticket of the selected PSK");
                ServerAuthentication::Resumed {
                    handshake,
                    identity,
                    authenticated_at,
                }
            }
        };
        EncryptedExtensionsParts {
            authentication,
            application_protocol: self.application_protocol,
            early_data: self.early_data,
            peer_transport_parameters: self.peer_transport_parameters,
        }
    }
}

impl<C: TlsCrypto + Clone, P: TransportProfile> CheckedServerHello<C, P> {
    /// Checks EncryptedExtensions and adds it to the transcript.
    ///
    /// Only offered extensions, an application protocol selected from those
    /// offered (mandatory for QUIC when offered), QUIC transport parameters
    /// present for QUIC only, and
    /// 0-RTT accepted only when the hello the server answered offers it, the
    /// server selected the first PSK, and the suite and the protocol are the
    /// ticket's.
    ///
    /// # Errors
    ///
    /// [`CheckEncryptedExtensionsError`].
    pub fn check_encrypted_extensions(
        self,
        message: &HandshakeMessage,
    ) -> Result<CheckedEncryptedExtensions<C>, CheckEncryptedExtensionsError> {
        use encrypted_extensions_error::*;
        let Self {
            profile: _,
            offered,
            suite,
            resumption,
            early,
            handshake,
        } = self;
        let extensions =
            read_encrypted_extensions(&mut message.encoded().clone()).context(ReadSnafu)?;
        check_extensions(
            extensions
                .extensions()
                .iter()
                .map(BlockEntry::extension_type),
            offered.extensions(),
            None,
        )?;
        // Both ClientHellos carry this extension exactly for QUIC. An
        // unsolicited response was already rejected by check_extensions.
        let peer_transport_parameters = if P::QUIC {
            Bytes::copy_from_slice(
                extensions
                    .quic_transport_parameters()
                    .ok_or(CheckEncryptedExtensionsError::MissingTransportParameters)?,
            )
        } else {
            Bytes::new()
        };
        let selected = extensions
            .extensions()
            .iter()
            .find_map(|extension| match extension {
                EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(protocol) => {
                    Some(owned_protocol(protocol.name()))
                }
                _ => None,
            });
        match (offered.application_protocols(), &selected) {
            // ALPN is optional in TLS (RFC 7301 §3.1). QUIC requires an
            // answer to an offer (RFC 9001 §8.1).
            (Some(_), None) if P::QUIC => return NoApplicationProtocolSnafu.fail(),
            (_, None) => {}
            // `check_extensions` already rejects ALPN when unoffered; keep this
            // arm explicit alongside the protocol match.
            (None, Some(_)) => {
                return Err(UnsolicitedExtensionError {
                    extension: ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION,
                }
                .into());
            }
            (Some(protocols), Some(selected)) => {
                if !protocols
                    .names()
                    .iter()
                    .any(|name| name.name().as_ref() == selected.name().as_ref())
                {
                    return UnofferedProtocolSnafu.fail();
                }
            }
        }
        let accepted = extensions
            .extensions()
            .iter()
            .any(|extension| matches!(extension, EncryptedExtensionsExtension::EarlyData));
        let early_data = match (early, accepted) {
            (EarlyOffer::NotOffered, false) => EarlyDataOutcome::NotOffered,
            // `check_extensions` already rejects `early_data` when unoffered
            // (including after HRR withdrawal); keep this arm explicit in the
            // early-data state match.
            (EarlyOffer::NotOffered | EarlyOffer::Withdrawn, true) => {
                return Err(UnsolicitedExtensionError {
                    extension: ExtensionType::EARLY_DATA,
                }
                .into());
            }
            (EarlyOffer::Offered(_), true) if resumption.is_none() => {
                return EarlyDataWithoutPskSnafu.fail();
            }
            (EarlyOffer::Offered(ticket), true) => {
                if suite.suite() != ticket.suite {
                    return EarlyDataCipherSuiteSnafu {
                        suite: suite.suite(),
                    }
                    .fail();
                }
                if selected != ticket.application_protocol {
                    return EarlyDataApplicationProtocolSnafu.fail();
                }
                EarlyDataOutcome::Accepted
            }
            (EarlyOffer::Offered(_) | EarlyOffer::Withdrawn, false) => EarlyDataOutcome::Rejected,
        };
        Ok(CheckedEncryptedExtensions {
            offered,
            suite,
            application_protocol: selected,
            early_data,
            peer_transport_parameters,
            resumption,
            handshake: handshake.add(message.encoded()),
        })
    }
}
