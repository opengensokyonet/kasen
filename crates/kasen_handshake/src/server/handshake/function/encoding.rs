//! ServerHello (including HelloRetryRequest) and EncryptedExtensions.
use crate::{
    crypto::TlsCrypto,
    extension::{
        InvalidExtensionBlockError, OpaqueData, alpn::ProtocolName, key_share::KeyShareEntry,
    },
    handshake_io::encode,
    message::{
        HelloRandom,
        client_hello::ClientHello,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        server_hello::{
            HelloRetryRequest, HelloRetryRequestExtension, ServerHello, ServerHelloExtension,
            codec::{write_hello_retry_request, write_server_hello},
        },
    },
    profile::TransportProfile,
    server::selection::{RetryRequest, ServerEarlySecret},
    version::ProtocolVersion,
};
use alloc::{vec, vec::Vec};
use bytes::Bytes;
use nitori_crypto::KeyShare;

pub(super) fn encode_hello_retry_request<C: TlsCrypto + Clone, T, S, R: TransportProfile>(
    request: &RetryRequest<C, T, S, R>,
) -> Bytes {
    let retry = HelloRetryRequest::new(
        ProtocolVersion::TLS_1_2,
        *request.hello().client_hello().legacy_session_id(),
        request.suite().suite(),
        vec![
            HelloRetryRequestExtension::<Bytes>::SupportedVersions(ProtocolVersion::TLS_1_3),
            HelloRetryRequestExtension::KeyShare(request.group().algorithm()),
        ],
    )
    // invariant: two short extensions fit the block.
    .expect("a HelloRetryRequest of two extensions");
    encode(retry.encoded_len(), |sink| {
        write_hello_retry_request(sink, &retry);
    })
}

pub(super) fn encode_server_hello<C: TlsCrypto + Clone, T, S, R: TransportProfile>(
    early: &ServerEarlySecret<C, T, S, R>,
    random: HelloRandom,
    share: &KeyShare,
) -> Bytes {
    let mut extensions = vec![
        ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
        ServerHelloExtension::KeyShare(
            KeyShareEntry::new(
                early.selection().group().algorithm(),
                Bytes::copy_from_slice(share.as_bytes()),
            )
            // invariant: a backend's share is the size of its group's share.
            .expect("a key share of the group"),
        ),
    ];
    if let Some(index) = early.psk_index() {
        extensions.push(ServerHelloExtension::PreSharedKey(index));
    }
    let server_hello = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        random,
        *early.selection().hello().client_hello().legacy_session_id(),
        early.selection().suite().suite(),
        extensions,
    )
    // invariant: three short extensions fit the block, and a random equal to
    // that of a HelloRetryRequest is a broken backend.
    .expect("a ServerHello of three extensions");
    encode(server_hello.encoded_len(), |sink| {
        write_server_hello(sink, &server_hello);
    })
}

pub(super) fn encode_encrypted_extensions<R: TransportProfile>(
    hello: &ClientHello<Bytes>,
    resumed: bool,
    application_protocol: Option<&ProtocolName<Bytes>>,
    early_data: bool,
    local: &OpaqueData<Bytes>,
) -> Result<Bytes, InvalidExtensionBlockError> {
    let mut extensions = Vec::new();
    // RFC 6066 §3: the answer to a name that guided the selection, never in a
    // resumed handshake. The selection does not say whether it used the name.
    if !resumed && hello.server_name().is_some() {
        extensions.push(EncryptedExtensionsExtension::ServerName);
    }
    if let Some(protocol) = application_protocol {
        extensions.push(
            EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(protocol.clone()),
        );
    }
    if early_data {
        extensions.push(EncryptedExtensionsExtension::EarlyData);
    }
    if R::QUIC {
        extensions.push(EncryptedExtensionsExtension::QuicTransportParameters(
            local.clone(),
        ));
    }
    let encrypted = EncryptedExtensions::new(extensions)?;
    Ok(encode(encrypted.encoded_len(), |sink| {
        write_encrypted_extensions(sink, &encrypted);
    }))
}
