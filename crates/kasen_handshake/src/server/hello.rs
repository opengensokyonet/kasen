//! The ClientHello a server may continue with.
//!
//! [`CheckedClientHello::check`] and [`CheckedClientHello::check_for`] check a
//! single message without performing I/O. A server's
//! [`Selection`](crate::server::selection::Selection) and all its handshake
//! keys are derived from the checked ClientHello.
//!
//! [`read_first_client_hello`] reads the first ClientHello of a connection
//! from the CRYPTO bytes.

use crate::{
    alert::AlertDescription,
    extension::{pre_shared_key::OfferedPsks, psk_key_exchange_modes::PskKeyExchangeMode},
    handshake::LegacySessionIdError,
    message::{
        HandshakeMessage,
        client_hello::{ClientHello, ClientHelloExtension},
    },
    profile::{QuicProfile, TransportProfile},
    server::{choice::ClientOffer, layers::AcceptedHello},
    version::ProtocolVersion,
};
use bytes::Bytes;
use core::marker::PhantomData;
use nitori_crypto::SignatureScheme;
use snafu::Snafu;

mod first;
#[cfg(test)]
mod tests;

pub use first::*;

/// A ClientHello offering TLS 1.3, `supported_groups`, `key_share` and
/// either `pre_shared_key` with `psk_key_exchange_modes` or
/// `signature_algorithms` (RFC 9846 §9.2, §4.3.9).
///
/// `S` is the state of the layers that opened it. The transport profile
/// `R` defaults to QUIC, which additionally requires an empty
/// legacy_session_id and `quic_transport_parameters` (RFC 9001 §8.2, §8.4).
#[derive(Clone, Debug)]
pub struct CheckedClientHello<S = (), R = QuicProfile> {
    profile: PhantomData<R>,
    accepted: AcceptedHello<S>,
    transport_parameters: Bytes,
}

impl<S> CheckedClientHello<S> {
    /// Checks the ClientHello the layers handed over.
    ///
    /// # Errors
    ///
    /// [`ClientHelloError`], which converts into the
    /// [`HandshakeError`](crate::handshake::HandshakeError) of a server.
    pub fn check(accepted: AcceptedHello<S>) -> Result<Self, ClientHelloError> {
        Self::check_for(accepted)
    }
}

impl<S, R: TransportProfile> CheckedClientHello<S, R> {
    /// Checks the opened ClientHello according to the transport profile.
    ///
    /// # Errors
    ///
    /// [`ClientHelloError`] if a TLS or transport requirement is not met.
    pub fn check_for(accepted: AcceptedHello<S>) -> Result<Self, ClientHelloError> {
        let hello = accepted.client_hello();
        if !offers_tls13(hello) {
            return Err(ClientHelloRequirementError::UnsupportedVersion.into());
        }
        if R::QUIC {
            LegacySessionIdError::check(*hello.legacy_session_id())?;
        }
        let psk_dhe = match (hello.pre_shared_key(), psk_modes(hello)) {
            (Some(_), None) => {
                return Err(ClientHelloRequirementError::MissingPskKeyExchangeModes.into());
            }
            (Some(_), Some(modes)) => modes.contains(&PskKeyExchangeMode::PSK_DHE_KE),
            (None, _) => {
                if hello.signature_algorithms().is_none() {
                    return Err(
                        ClientHelloRequirementError::from(MissingSignatureAlgorithmsError).into(),
                    );
                }
                true
            }
        };
        match (hello.supported_groups(), hello.key_share()) {
            (Some(_), Some(_)) => {}
            // The hello follows RFC 9846 §9.2, but offers only PSKs without
            // (EC)DHE.
            (None, None) if !psk_dhe => {
                return Err(ClientHelloRequirementError::OnlyPskKeyExchange.into());
            }
            (None, _) => return Err(ClientHelloRequirementError::MissingSupportedGroups.into()),
            (Some(_), None) => return Err(ClientHelloRequirementError::MissingKeyShare.into()),
        }
        let transport_parameters = if R::QUIC {
            hello
                .extensions()
                .iter()
                .find_map(|extension| match extension {
                    ClientHelloExtension::QuicTransportParameters(data) => {
                        Some(data.data().clone())
                    }
                    _ => None,
                })
                .ok_or(ClientHelloRequirementError::MissingQuicTransportParameters)?
        } else {
            Bytes::new()
        };
        Ok(Self {
            profile: PhantomData,
            accepted,
            transport_parameters,
        })
    }

    /// What the layers handed over, which opens a second ClientHello.
    pub fn accepted(&self) -> &AcceptedHello<S> {
        &self.accepted
    }

    /// The decoded ClientHello.
    pub fn client_hello(&self) -> &ClientHello<Bytes> {
        self.accepted.client_hello()
    }

    /// The message as it goes into the transcript.
    pub fn encoded(&self) -> &HandshakeMessage {
        self.accepted.encoded()
    }

    /// The cipher suites, groups and key shares the client offers.
    pub fn offer(&self) -> ClientOffer<'_> {
        ClientOffer::from_client_hello(self.client_hello())
    }

    /// The client's `quic_transport_parameters`, empty for TLS records.
    pub fn transport_parameters(&self) -> &Bytes {
        &self.transport_parameters
    }

    /// Whether the client offered early data.
    pub fn offers_early_data(&self) -> bool {
        self.client_hello()
            .extensions()
            .iter()
            .any(|extension| matches!(extension, ClientHelloExtension::EarlyData))
    }

    /// Whether the client names psk_dhe_ke, the one PSK mode a server
    /// takes. Without it the server neither resumes nor issues tickets
    /// (RFC 9846 §4.3.9).
    pub fn psk_dhe(&self) -> bool {
        psk_modes(self.client_hello())
            .is_some_and(|modes| modes.contains(&PskKeyExchangeMode::PSK_DHE_KE))
    }

    /// The PSKs to open tickets for: those of `pre_shared_key`, when
    /// [`psk_dhe`](Self::psk_dhe).
    pub fn offered_psks(&self) -> Option<&OfferedPsks<Bytes>> {
        self.client_hello()
            .pre_shared_key()
            .filter(|_| self.psk_dhe())
    }

    /// The signature schemes, which a server that authenticates with a
    /// certificate requires (RFC 9846 §9.2). A ClientHello with
    /// `pre_shared_key` may lack them.
    ///
    /// # Errors
    ///
    /// [`MissingSignatureAlgorithmsError`] without `signature_algorithms`.
    pub fn signature_algorithms(
        &self,
    ) -> Result<&[SignatureScheme], MissingSignatureAlgorithmsError> {
        self.client_hello()
            .signature_algorithms()
            .map(|schemes| schemes.as_slice())
            .ok_or(MissingSignatureAlgorithmsError)
    }
}

/// Whether a ClientHello offers TLS 1.3.
fn offers_tls13(hello: &ClientHello<Bytes>) -> bool {
    hello.extensions().iter().any(|extension| {
        matches!(extension, ClientHelloExtension::SupportedVersions(versions)
            if versions.as_slice().contains(&ProtocolVersion::TLS_1_3))
    })
}

/// The `psk_key_exchange_modes` of a ClientHello.
fn psk_modes(hello: &ClientHello<Bytes>) -> Option<&[PskKeyExchangeMode]> {
    hello
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            ClientHelloExtension::PskKeyExchangeModes(modes) => Some(modes.as_slice()),
            _ => None,
        })
}

/// A ClientHello lacks `signature_algorithms`, which it needs without
/// `pre_shared_key`, and whenever the server presents a certificate
/// (RFC 9846 §9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("ClientHello lacks signature_algorithms"))]
pub struct MissingSignatureAlgorithmsError;

impl MissingSignatureAlgorithmsError {
    /// The alert the failure calls for.
    pub const fn alert(self) -> AlertDescription {
        AlertDescription::MISSING_EXTENSION
    }
}

/// Failures of [`CheckedClientHello::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum ClientHelloError {
    /// The legacy_session_id is not empty, a PROTOCOL_VIOLATION of QUIC and
    /// no TLS alert.
    #[snafu(transparent)]
    LegacySessionId {
        /// The session ID.
        source: LegacySessionIdError,
    },
    /// The ClientHello does not offer what the server requires.
    #[snafu(transparent)]
    Requirement {
        /// What it lacks.
        source: ClientHelloRequirementError,
    },
}

impl ClientHelloError {
    /// The alert the failure calls for, `None` for a violation of QUIC's
    /// rules for TLS.
    pub const fn alert(self) -> Option<AlertDescription> {
        match self {
            Self::LegacySessionId { .. } => None,
            Self::Requirement { source } => Some(source.alert()),
        }
    }
}

/// A ClientHello does not offer what a server of TLS 1.3 with (EC)DHE in
/// the selected transport profile requires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum ClientHelloRequirementError {
    /// TLS 1.3 is not in `supported_versions`.
    #[snafu(display("ClientHello does not offer TLS 1.3"))]
    UnsupportedVersion,
    /// There is no `supported_groups`.
    #[snafu(display("ClientHello lacks supported_groups"))]
    MissingSupportedGroups,
    /// There is no `key_share`.
    #[snafu(display("ClientHello lacks key_share"))]
    MissingKeyShare,
    /// There is `pre_shared_key` without psk_dhe_ke, and neither
    /// `supported_groups` nor `key_share`: the ClientHello is valid, and
    /// has no key exchange in common with the server.
    #[snafu(display("ClientHello offers only PSKs without (EC)DHE"))]
    OnlyPskKeyExchange,
    /// There is neither `pre_shared_key` nor `signature_algorithms`.
    #[snafu(transparent)]
    MissingSignatureAlgorithms {
        /// The failure.
        source: MissingSignatureAlgorithmsError,
    },
    /// There is `pre_shared_key` without `psk_key_exchange_modes`.
    #[snafu(display("ClientHello lacks psk_key_exchange_modes"))]
    MissingPskKeyExchangeModes,
    /// There is no `quic_transport_parameters`.
    #[snafu(display("ClientHello lacks quic_transport_parameters"))]
    MissingQuicTransportParameters,
}

impl ClientHelloRequirementError {
    /// The alert the failure calls for: protocol_version without TLS 1.3
    /// (RFC 9846 §4.3.1), handshake_failure without a common key exchange
    /// (§4.2.1), and missing_extension for a required extension (§9.2,
    /// §4.3.9, RFC 9001 §8.2).
    pub const fn alert(self) -> AlertDescription {
        match self {
            Self::UnsupportedVersion => AlertDescription::PROTOCOL_VERSION,
            Self::OnlyPskKeyExchange => AlertDescription::HANDSHAKE_FAILURE,
            Self::MissingSignatureAlgorithms { source } => source.alert(),
            Self::MissingSupportedGroups
            | Self::MissingKeyShare
            | Self::MissingPskKeyExchangeModes
            | Self::MissingQuicTransportParameters => AlertDescription::MISSING_EXTENSION,
        }
    }
}
