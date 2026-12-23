//! ClientHello (RFC 9846 §4.2.2).
//!
//! A ClientHello is read whole: the transcript hashes its exact bytes, a PSK
//! binder covers the bytes before the binders, and the extension block is
//! checked as a whole, so that no type appears twice and `pre_shared_key`
//! is the last extension (RFC 9846 §4.3, §4.3.11).

use crate::extension::{OpaqueData, extension_subset};
use crate::{
    cipher_suite::CipherSuite,
    code_point::{ByteCodePointList, CodePointList},
    extension::{
        BlockEntry, ExtensionType, InvalidExtensionBlockError, UnknownExtension,
        alpn::ProtocolNameList, certificate_type::CertificateType, check_block, cookie::Cookie,
        key_share::ClientShares, pre_shared_key::OfferedPsks,
        psk_key_exchange_modes::PskKeyExchangeMode, server_name::ServerName,
    },
    message::{HelloRandom, LegacySessionId},
    version::ProtocolVersion,
    width::Width,
};
use alloc::vec::Vec;
use nitori_crypto::{NamedGroup, SignatureScheme};
use snafu::{ResultExt, Snafu};

/// A ClientHello.
///
/// `legacy_compression_methods` is always the single null method, so the
/// value does not hold it. The extensions keep their order on the wire.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ClientHello<C> {
    legacy_version: ProtocolVersion,
    random: HelloRandom,
    legacy_session_id: LegacySessionId,
    cipher_suites: CodePointList<CipherSuite>,
    extensions: Vec<ClientHelloExtension<C>>,
}

/// An extension of a ClientHello. Every recognized extension may appear in
/// a ClientHello.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ClientHelloExtension<C> {
    /// `server_name`.
    ServerName(ServerName<C>),
    /// `supported_groups`.
    SupportedGroups(CodePointList<NamedGroup>),
    /// `signature_algorithms`.
    SignatureAlgorithms(CodePointList<SignatureScheme>),
    /// `application_layer_protocol_negotiation`.
    ApplicationLayerProtocolNegotiation(ProtocolNameList<C>),
    /// `signed_certificate_timestamp`, a request with empty data.
    SignedCertificateTimestamp,
    /// `client_certificate_type`.
    ClientCertificateType(ByteCodePointList<CertificateType>),
    /// `server_certificate_type`.
    ServerCertificateType(ByteCodePointList<CertificateType>),
    /// `pre_shared_key`.
    PreSharedKey(OfferedPsks<C>),
    /// `early_data`, with empty data.
    EarlyData,
    /// `supported_versions`.
    SupportedVersions(CodePointList<ProtocolVersion>),
    /// `cookie`.
    Cookie(Cookie<C>),
    /// `psk_key_exchange_modes`.
    PskKeyExchangeModes(ByteCodePointList<PskKeyExchangeMode>),
    /// `signature_algorithms_cert`.
    SignatureAlgorithmsCert(CodePointList<SignatureScheme>),
    /// `key_share`.
    KeyShare(ClientShares<C>),
    /// `quic_transport_parameters`, as opaque bytes.
    QuicTransportParameters(OpaqueData<C>),
    /// `encrypted_client_hello`, as opaque bytes.
    EncryptedClientHello(OpaqueData<C>),
    /// An extension the readers do not recognize.
    Unknown(UnknownExtension<C>),
}

impl<C> ClientHelloExtension<C> {
    /// The extension type.
    pub fn extension_type(&self) -> ExtensionType {
        match self {
            Self::ServerName(_) => ExtensionType::SERVER_NAME,
            Self::SupportedGroups(_) => ExtensionType::SUPPORTED_GROUPS,
            Self::SignatureAlgorithms(_) => ExtensionType::SIGNATURE_ALGORITHMS,
            Self::ApplicationLayerProtocolNegotiation(_) => {
                ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION
            }
            Self::SignedCertificateTimestamp => ExtensionType::SIGNED_CERTIFICATE_TIMESTAMP,
            Self::ClientCertificateType(_) => ExtensionType::CLIENT_CERTIFICATE_TYPE,
            Self::ServerCertificateType(_) => ExtensionType::SERVER_CERTIFICATE_TYPE,
            Self::PreSharedKey(_) => ExtensionType::PRE_SHARED_KEY,
            Self::EarlyData => ExtensionType::EARLY_DATA,
            Self::SupportedVersions(_) => ExtensionType::SUPPORTED_VERSIONS,
            Self::Cookie(_) => ExtensionType::COOKIE,
            Self::PskKeyExchangeModes(_) => ExtensionType::PSK_KEY_EXCHANGE_MODES,
            Self::SignatureAlgorithmsCert(_) => ExtensionType::SIGNATURE_ALGORITHMS_CERT,
            Self::KeyShare(_) => ExtensionType::KEY_SHARE,
            Self::QuicTransportParameters(_) => ExtensionType::QUIC_TRANSPORT_PARAMETERS,
            Self::EncryptedClientHello(_) => ExtensionType::ENCRYPTED_CLIENT_HELLO,
            Self::Unknown(extension) => extension.extension_type(),
        }
    }
}

impl<C: AsRef<[u8]>> BlockEntry for ClientHelloExtension<C> {
    fn extension_type(&self) -> ExtensionType {
        ClientHelloExtension::extension_type(self)
    }

    fn data_len(&self) -> usize {
        match self {
            Self::ServerName(name) => name.encoded_len(),
            Self::SupportedGroups(list) => list.encoded_len(),
            Self::SignatureAlgorithms(list) | Self::SignatureAlgorithmsCert(list) => {
                list.encoded_len()
            }
            Self::ApplicationLayerProtocolNegotiation(list) => list.encoded_len(),
            Self::SignedCertificateTimestamp | Self::EarlyData => 0,
            Self::ClientCertificateType(list) | Self::ServerCertificateType(list) => {
                list.encoded_len()
            }
            Self::PreSharedKey(offered) => offered.encoded_len(),
            Self::SupportedVersions(list) => list.encoded_len(),
            Self::Cookie(cookie) => cookie.encoded_len(),
            Self::PskKeyExchangeModes(list) => list.encoded_len(),
            Self::KeyShare(shares) => shares.encoded_len(),
            Self::QuicTransportParameters(data) | Self::EncryptedClientHello(data) => {
                data.data().as_ref().len()
            }
            Self::Unknown(extension) => extension.data().as_ref().len(),
        }
    }
}

/// The lengths an extension block of a ClientHello may have.
const BLOCK: core::ops::RangeInclusive<usize> = 7..=Width::U16.max();

impl<C: AsRef<[u8]>> ClientHello<C> {
    /// The ClientHello with these fields.
    ///
    /// A `legacy_version` other than TLS 1.2 is kept, though the reader of
    /// this message rejects it (RFC 9846 §4.2.2, §4.2.3).
    ///
    /// # Errors
    ///
    /// [`InvalidClientHelloError::Extensions`] for an extension type that appears
    /// twice or a block outside 7 to 65535
    /// bytes, and [`InvalidClientHelloError::PreSharedKeyNotLast`] if
    /// `pre_shared_key` is not the last extension.
    pub fn new(
        legacy_version: ProtocolVersion,
        random: HelloRandom,
        legacy_session_id: LegacySessionId,
        cipher_suites: CodePointList<CipherSuite>,
        extensions: Vec<ClientHelloExtension<C>>,
    ) -> Result<Self, InvalidClientHelloError> {
        check_block(&extensions, BLOCK).context(invalid_client_hello::ExtensionsSnafu)?;
        if let Some(position) = extensions
            .iter()
            .position(|extension| matches!(extension, ClientHelloExtension::PreSharedKey(_)))
            && position + 1 != extensions.len()
        {
            return invalid_client_hello::PreSharedKeyNotLastSnafu.fail();
        }
        Ok(Self {
            legacy_version,
            random,
            legacy_session_id,
            cipher_suites,
            extensions,
        })
    }

    fn block_len(&self) -> usize {
        self.extensions
            .iter()
            .map(|extension| 4 + extension.data_len())
            .sum()
    }

    fn body_len(&self) -> usize {
        2 + 32
            + self.legacy_session_id.encoded_len()
            + self.cipher_suites.encoded_len()
            + 2
            + 2
            + self.block_len()
    }

    /// The number of bytes [`codec::write_client_hello`] writes, the
    /// message header included.
    pub fn encoded_len(&self) -> usize {
        4 + self.body_len()
    }

    /// The number of bytes the binders of `pre_shared_key` take at the end
    /// of the encoding, or `None` without that extension.
    ///
    /// A binder covers the encoding without these bytes
    /// (RFC 9846 §4.3.11.2).
    pub fn binders_len(&self) -> Option<usize> {
        self.pre_shared_key().map(OfferedPsks::binders_len)
    }
}

impl<C> ClientHello<C> {
    /// The legacy_version field.
    pub fn legacy_version(&self) -> ProtocolVersion {
        self.legacy_version
    }

    /// The random field.
    pub fn random(&self) -> &HelloRandom {
        &self.random
    }

    /// The legacy_session_id field.
    pub fn legacy_session_id(&self) -> &LegacySessionId {
        &self.legacy_session_id
    }

    /// The cipher suites, in the client's preference order.
    pub fn cipher_suites(&self) -> &CodePointList<CipherSuite> {
        &self.cipher_suites
    }

    /// The extensions, in the order of the wire.
    pub fn extensions(&self) -> &[ClientHelloExtension<C>] {
        &self.extensions
    }

    /// The data of `key_share`, if present.
    pub fn key_share(&self) -> Option<&ClientShares<C>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ClientHelloExtension::KeyShare(shares) => Some(shares),
                _ => None,
            })
    }

    /// The data of `server_name`, if present. The reader takes one without a
    /// host_name as absent.
    pub fn server_name(&self) -> Option<&ServerName<C>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ClientHelloExtension::ServerName(name) => Some(name),
                _ => None,
            })
    }

    /// The data of `supported_groups`, if present.
    pub fn supported_groups(&self) -> Option<&CodePointList<NamedGroup>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ClientHelloExtension::SupportedGroups(groups) => Some(groups),
                _ => None,
            })
    }

    /// The data of `signature_algorithms`, if present.
    pub fn signature_algorithms(&self) -> Option<&CodePointList<SignatureScheme>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ClientHelloExtension::SignatureAlgorithms(schemes) => Some(schemes),
                _ => None,
            })
    }

    /// The data of `application_layer_protocol_negotiation`, if present.
    pub fn application_layer_protocol_negotiation(&self) -> Option<&ProtocolNameList<C>> {
        self.extensions
            .iter()
            .find_map(|extension| match extension {
                ClientHelloExtension::ApplicationLayerProtocolNegotiation(names) => Some(names),
                _ => None,
            })
    }

    /// The data of `pre_shared_key`, if present.
    pub fn pre_shared_key(&self) -> Option<&OfferedPsks<C>> {
        match self.extensions.last() {
            Some(ClientHelloExtension::PreSharedKey(offered)) => Some(offered),
            _ => None,
        }
    }
}

/// Failures of [`ClientHello::new`].
#[derive(Debug, Snafu)]
#[snafu(module(invalid_client_hello), visibility(pub(crate)))]
pub enum InvalidClientHelloError {
    /// The extension block is invalid.
    #[snafu(display("ClientHello extensions invalid"))]
    Extensions {
        /// Why.
        source: InvalidExtensionBlockError,
    },
    /// `pre_shared_key` is not the last extension.
    #[snafu(display("pre_shared_key is not the last ClientHello extension"))]
    PreSharedKeyNotLast,
}

extension_subset! {
    /// An extension a ClientHello may carry whose data has a structure, so that bytes can follow
    /// it: every recognized extension but `quic_transport_parameters` and `encrypted_client_hello`,
    /// whose data is kept whole.
    ClientHelloStructuredExtension {
        ServerName,
        SupportedGroups,
        SignatureAlgorithms,
        ApplicationLayerProtocolNegotiation,
        SignedCertificateTimestamp,
        ClientCertificateType,
        ServerCertificateType,
        PreSharedKey,
        EarlyData,
        SupportedVersions,
        Cookie,
        PskKeyExchangeModes,
        SignatureAlgorithmsCert,
        KeyShare,
    }
}

pub mod codec;

#[cfg(test)]
mod tests;
