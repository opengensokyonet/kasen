//! Reading and writing ClientHello messages.

use super::{ClientHello, ClientHelloExtension, ClientHelloStructuredExtension};
use crate::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    code_point::codec::{
        ReadByteCodePointListError, ReadCodePointListError, read_code_point_list,
        write_byte_code_point_list, write_code_point_list,
    },
    extension::{
        BlockEntry as _, BlockReader, ReadExtensionBlockError, RestrictedExtension,
        UnknownExtension, alpn::codec::ReadProtocolNameListError, excess,
        key_share::codec::ReadClientSharesError, pre_shared_key::codec::ReadOfferedPsksError,
        read_extension_block, server_name::codec::ReadServerNameError,
    },
    message::{HandshakeType, ReadHeaderError, read_body, read_session_id},
    source::{read_array, read_u16, take_rest},
    vector::{
        ExcessBytesError, ReadBoundedVectorError, read_bounded_vector, write_header, write_length,
        write_vector,
    },
    version::ProtocolVersion,
    width::Width,
};
use alloc::vec::Vec;
use bytes::{Buf, BufMut};
use nitori_bytes::SplitTo;
use nitori_io::error::IncompleteError;
use snafu::{ResultExt, Snafu};

/// Reads a ClientHello message, header included.
///
/// # Errors
///
/// [`ReadClientHelloError`].
pub fn read_client_hello<S: Buf + SplitTo>(
    src: &mut S,
) -> Result<ClientHello<S>, ReadClientHelloError> {
    let mut body = read_body(src, HandshakeType::CLIENT_HELLO)?;
    let hello = read_client_hello_body(&mut body)?;
    ExcessBytesError::check(body.remaining()).context(read_client_hello_error::ExcessSnafu)?;
    Ok(hello)
}

fn read_client_hello_body<S: Buf + SplitTo>(
    src: &mut S,
) -> Result<ClientHello<S>, ReadClientHelloError> {
    use read_client_hello_error::*;
    let legacy_version = ProtocolVersion::new(read_u16(src).context(LegacyVersionSnafu)?);
    if legacy_version != ProtocolVersion::TLS_1_2 {
        return LegacyVersionNotTls12Snafu {
            version: legacy_version,
        }
        .fail();
    }
    let random = super::HelloRandom(read_array(src).context(RandomSnafu)?);
    let legacy_session_id = read_session_id(src).context(SessionIdSnafu)?;
    let cipher_suites = read_code_point_list::<CipherSuite, _>(src).context(CipherSuitesSnafu)?;
    let mut compression = read_bounded_vector(src, Width::U8, 1..=Width::U8.max())
        .context(CompressionMethodsSnafu)?;
    // The version is settled before the rules of TLS 1.3 apply (RFC 9846
    // §4.2.2, Appendix E.2). A ClientHello of an earlier version may end
    // here, have a block too short to hold supported_versions, or offer other
    // compression methods.
    if !src.has_remaining() {
        return SupportedVersionsAbsentSnafu.fail();
    }
    let block = read_extension_block(src).context(ExtensionsSnafu)?;
    let mut block = BlockReader::new(block);
    let mut extensions = Vec::new();
    while let Some((extension_type, mut data)) = block.next().context(ExtensionsSnafu)? {
        if matches!(
            extensions.last(),
            Some(ClientHelloExtension::PreSharedKey(_))
        ) {
            return PreSharedKeyNotLastSnafu.fail();
        }
        let Some(restricted) = extension_type.restricted() else {
            extensions.push(ClientHelloExtension::Unknown(UnknownExtension::read(
                extension_type,
                data,
            )));
            continue;
        };
        let extension = read_extension(restricted, &mut data)?;
        if let Some((extension, source)) = excess(
            restricted,
            data.remaining(),
            ClientHelloStructuredExtension::of,
        ) {
            return Err(ReadClientHelloError::ExtensionExcess { extension, source });
        }
        extensions.extend(extension);
    }
    if !extensions
        .iter()
        .any(|extension| matches!(extension, ClientHelloExtension::SupportedVersions(_)))
    {
        return SupportedVersionsAbsentSnafu.fail();
    }
    // A block with supported_versions has the 7 bytes a ClientHello's needs at
    // least (RFC 9846 §4.2.2), so its length is not checked.
    if compression.remaining() != 1 || compression.get_u8() != 0 {
        return CompressionMethodsNotNullSnafu.fail();
    }
    Ok(ClientHello {
        legacy_version,
        random,
        legacy_session_id,
        cipher_suites,
        extensions,
    })
}

/// Reads the data of the recognized extension `extension` from `data`.
/// `None` is a `server_name` without a host_name, which counts as absent.
fn read_extension<B>(
    extension: RestrictedExtension,
    data: &mut B,
) -> Result<Option<ClientHelloExtension<B>>, ReadClientHelloError>
where
    B: Buf + SplitTo,
{
    use crate::{
        code_point::codec::{read_byte_code_point_list, read_code_point_list},
        extension::{
            alpn::codec::read_protocol_name_list, cookie::codec::read_cookie,
            key_share::codec::read_client_shares, pre_shared_key::codec::read_offered_psks,
            server_name::codec::read_server_name,
        },
    };
    use ClientHelloExtension as X;
    use RestrictedExtension as R;
    use read_client_hello_error::*;
    Ok(Some(match extension {
        R::ServerName => {
            let name = read_server_name(data).context(ServerNameSnafu)?;
            return Ok(name.map(X::ServerName));
        }
        R::SupportedGroups => {
            X::SupportedGroups(read_code_point_list(data).context(SupportedGroupsSnafu)?)
        }
        R::SignatureAlgorithms => {
            X::SignatureAlgorithms(read_code_point_list(data).context(SignatureAlgorithmsSnafu)?)
        }
        R::ApplicationLayerProtocolNegotiation => X::ApplicationLayerProtocolNegotiation(
            read_protocol_name_list(data).context(ApplicationLayerProtocolNegotiationSnafu)?,
        ),
        R::SignedCertificateTimestamp => X::SignedCertificateTimestamp,
        R::ClientCertificateType => X::ClientCertificateType(
            read_byte_code_point_list(data).context(ClientCertificateTypeSnafu)?,
        ),
        R::ServerCertificateType => X::ServerCertificateType(
            read_byte_code_point_list(data).context(ServerCertificateTypeSnafu)?,
        ),
        R::PreSharedKey => X::PreSharedKey(read_offered_psks(data).context(PreSharedKeySnafu)?),
        R::EarlyData => X::EarlyData,
        R::SupportedVersions => {
            X::SupportedVersions(read_code_point_list(data).context(SupportedVersionsSnafu)?)
        }
        R::Cookie => X::Cookie(read_cookie(data).context(CookieSnafu)?),
        R::PskKeyExchangeModes => X::PskKeyExchangeModes(
            read_byte_code_point_list(data).context(PskKeyExchangeModesSnafu)?,
        ),
        R::SignatureAlgorithmsCert => X::SignatureAlgorithmsCert(
            read_code_point_list(data).context(SignatureAlgorithmsCertSnafu)?,
        ),
        R::KeyShare => X::KeyShare(read_client_shares(data).context(KeyShareSnafu)?),
        R::QuicTransportParameters => {
            X::QuicTransportParameters(crate::extension::OpaqueData::read(take_rest(data)))
        }
        R::EncryptedClientHello => {
            X::EncryptedClientHello(crate::extension::OpaqueData::read(take_rest(data)))
        }
    }))
}

/// Failures that [`read_client_hello`] can produce.
#[derive(Debug, Snafu)]
#[snafu(module(read_client_hello_error), visibility(pub(crate)))]
pub enum ReadClientHelloError {
    /// The header could not be read, or the message is of another type.
    #[snafu(transparent)]
    Header {
        /// The failure.
        source: ReadHeaderError,
    },
    /// The body is longer than its fields.
    #[snafu(display("ClientHello body has excess bytes"))]
    Excess {
        /// The excess.
        source: ExcessBytesError,
    },
    /// legacy_version could not be read.
    #[snafu(display("ClientHello legacy_version read failed"))]
    LegacyVersion {
        /// The shortfall.
        source: IncompleteError,
    },
    /// legacy_version is not TLS 1.2 (RFC 9846 §4.2.2).
    #[snafu(display("ClientHello legacy_version is {version:?}, not TLS 1.2"))]
    LegacyVersionNotTls12 {
        /// The version.
        version: ProtocolVersion,
    },
    /// random could not be read.
    #[snafu(display("ClientHello random read failed"))]
    Random {
        /// The shortfall.
        source: IncompleteError,
    },
    /// legacy_session_id could not be read or is longer than 32 bytes.
    #[snafu(display("ClientHello legacy_session_id read failed"))]
    SessionId {
        /// The failure of reading the field.
        source: ReadBoundedVectorError,
    },
    /// cipher_suites could not be read.
    #[snafu(display("ClientHello cipher_suites read failed"))]
    CipherSuites {
        /// The failure of reading the list.
        source: ReadCodePointListError,
    },
    /// legacy_compression_methods could not be read.
    #[snafu(display("ClientHello legacy_compression_methods read failed"))]
    CompressionMethods {
        /// The failure of reading the field.
        source: ReadBoundedVectorError,
    },
    /// legacy_compression_methods is not the single null method
    /// (RFC 9846 §4.2.2).
    #[snafu(display("ClientHello legacy_compression_methods is not the null method"))]
    CompressionMethodsNotNull,
    /// There is no `supported_versions`, or no extension block at all: the
    /// ClientHello is of TLS 1.2 or earlier (RFC 9846 §4.2.2, Appendix E.2).
    #[snafu(display("ClientHello has no supported_versions"))]
    SupportedVersionsAbsent,
    /// The extension block could not be read, or a type appears twice.
    #[snafu(display("ClientHello extensions read failed"))]
    Extensions {
        /// The failure.
        source: ReadExtensionBlockError,
    },
    /// `pre_shared_key` is not the last extension (RFC 9846 §4.3.11).
    #[snafu(display("pre_shared_key is not the last ClientHello extension"))]
    PreSharedKeyNotLast,
    /// The data of a recognized extension is longer than its fields.
    #[snafu(display("{extension:?} data has excess bytes"))]
    ExtensionExcess {
        /// The extension.
        extension: ClientHelloStructuredExtension,
        /// The excess.
        source: ExcessBytesError,
    },
    /// `server_name` could not be read.
    #[snafu(display("server_name read failed"))]
    ServerName {
        /// The failure.
        source: ReadServerNameError,
    },
    /// `supported_groups` could not be read.
    #[snafu(display("supported_groups read failed"))]
    SupportedGroups {
        /// The failure.
        source: ReadCodePointListError,
    },
    /// `signature_algorithms` could not be read.
    #[snafu(display("signature_algorithms read failed"))]
    SignatureAlgorithms {
        /// The failure.
        source: ReadCodePointListError,
    },
    /// `application_layer_protocol_negotiation` could not be read.
    #[snafu(display("application_layer_protocol_negotiation read failed"))]
    ApplicationLayerProtocolNegotiation {
        /// The failure.
        source: ReadProtocolNameListError,
    },
    /// `client_certificate_type` could not be read.
    #[snafu(display("client_certificate_type read failed"))]
    ClientCertificateType {
        /// The failure.
        source: ReadByteCodePointListError,
    },
    /// `server_certificate_type` could not be read.
    #[snafu(display("server_certificate_type read failed"))]
    ServerCertificateType {
        /// The failure.
        source: ReadByteCodePointListError,
    },
    /// `pre_shared_key` could not be read.
    #[snafu(display("pre_shared_key read failed"))]
    PreSharedKey {
        /// The failure.
        source: ReadOfferedPsksError,
    },
    /// `supported_versions` could not be read.
    #[snafu(display("supported_versions read failed"))]
    SupportedVersions {
        /// The failure.
        source: ReadCodePointListError,
    },
    /// `cookie` could not be read.
    #[snafu(display("cookie read failed"))]
    Cookie {
        /// The failure.
        source: ReadBoundedVectorError,
    },
    /// `psk_key_exchange_modes` could not be read.
    #[snafu(display("psk_key_exchange_modes read failed"))]
    PskKeyExchangeModes {
        /// The failure.
        source: ReadByteCodePointListError,
    },
    /// `signature_algorithms_cert` could not be read.
    #[snafu(display("signature_algorithms_cert read failed"))]
    SignatureAlgorithmsCert {
        /// The failure.
        source: ReadCodePointListError,
    },
    /// `key_share` could not be read.
    #[snafu(display("key_share read failed"))]
    KeyShare {
        /// The failure.
        source: ReadClientSharesError,
    },
}

impl ReadClientHelloError {
    /// The alert the failure calls for.
    ///
    /// protocol_version for a legacy_version other than TLS 1.2 and
    /// without `supported_versions` (RFC 9846 §4.2.2, Appendix E.2);
    /// illegal_parameter for compression methods other than the null
    /// method and for `pre_shared_key` before another extension
    /// (§4.2.2, §4.3.11), for a type that appears twice and for the rules
    /// within an extension that name it; decode_error for every failure
    /// to decode.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Header { source } => source.alert(),
            Self::LegacyVersionNotTls12 { .. } | Self::SupportedVersionsAbsent => {
                AlertDescription::PROTOCOL_VERSION
            }
            Self::CompressionMethodsNotNull | Self::PreSharedKeyNotLast => {
                AlertDescription::ILLEGAL_PARAMETER
            }
            Self::Extensions { source } => source.alert(),
            Self::ServerName { source } => source.alert(),
            Self::PreSharedKey { source } => source.alert(),
            Self::KeyShare { source } => source.alert(),
            Self::Excess { .. }
            | Self::LegacyVersion { .. }
            | Self::Random { .. }
            | Self::SessionId { .. }
            | Self::CipherSuites { .. }
            | Self::CompressionMethods { .. }
            | Self::ExtensionExcess { .. }
            | Self::SupportedGroups { .. }
            | Self::SignatureAlgorithms { .. }
            | Self::ApplicationLayerProtocolNegotiation { .. }
            | Self::ClientCertificateType { .. }
            | Self::ServerCertificateType { .. }
            | Self::SupportedVersions { .. }
            | Self::Cookie { .. }
            | Self::PskKeyExchangeModes { .. }
            | Self::SignatureAlgorithmsCert { .. } => AlertDescription::DECODE_ERROR,
        }
    }
}

/// Writes `hello`, header included.
///
/// # Panics
///
/// If `dst` has no room for what it writes, as [`BufMut`] does.
pub fn write_client_hello<C: AsRef<[u8]>>(dst: &mut impl BufMut, hello: &ClientHello<C>) {
    write_header(dst, HandshakeType::CLIENT_HELLO, hello.body_len());
    dst.put_u16(hello.legacy_version.get());
    dst.put_slice(&hello.random.0[..]);
    write_vector(dst, Width::U8, hello.legacy_session_id.as_bytes());
    write_code_point_list(dst, &hello.cipher_suites);
    dst.put_slice(&[1, 0][..]);
    write_length(dst, Width::U16, hello.block_len());
    for extension in &hello.extensions {
        dst.put_u16(extension.extension_type().get());
        write_length(dst, Width::U16, extension.data_len());
        write_extension(dst, extension);
    }
}

/// Writes the data of `extension`.
fn write_extension<C: AsRef<[u8]>>(dst: &mut impl BufMut, extension: &ClientHelloExtension<C>) {
    use ClientHelloExtension as X;
    match extension {
        X::ServerName(name) => name.encode(dst),
        X::SupportedGroups(list) => write_code_point_list(dst, list),
        X::SignatureAlgorithms(list) | X::SignatureAlgorithmsCert(list) => {
            write_code_point_list(dst, list)
        }
        X::ApplicationLayerProtocolNegotiation(list) => list.encode(dst),
        X::SignedCertificateTimestamp | X::EarlyData => {}
        X::ClientCertificateType(list) | X::ServerCertificateType(list) => {
            write_byte_code_point_list(dst, list)
        }
        X::PreSharedKey(offered) => offered.encode(dst),
        X::SupportedVersions(list) => write_code_point_list(dst, list),
        X::Cookie(cookie) => cookie.encode(dst),
        X::PskKeyExchangeModes(list) => write_byte_code_point_list(dst, list),
        X::KeyShare(shares) => shares.encode(dst),
        X::QuicTransportParameters(data) | X::EncryptedClientHello(data) => {
            dst.put_slice(data.data().as_ref())
        }
        X::Unknown(extension) => dst.put_slice(extension.data().as_ref()),
    }
}
