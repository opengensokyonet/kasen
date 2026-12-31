//! Unsolicited extensions in HelloRetryRequest, ServerHello,
//! EncryptedExtensions and server Certificate (RFC 8446/9846 §4.2).

use super::*;
use kasen_handshake::{
    extension::{
        ExtensionType, UnknownExtension, cookie::Cookie,
        signed_certificate_timestamp::SignedCertificateTimestampList,
    },
    message::{
        certificate::{
            Certificate, CertificateEntry, CertificateEntryExtension, CertificateList,
            codec::write_certificate,
        },
        certificate_verify::{CertificateVerify, codec::write_certificate_verify},
        client_hello::codec::read_client_hello,
        encrypted_extensions::{
            EncryptedExtensions, EncryptedExtensionsExtension, codec::write_encrypted_extensions,
        },
        server_hello::{
            HELLO_RETRY_REQUEST_RANDOM, HelloRetryRequest, HelloRetryRequestExtension, ServerHello,
            ServerHelloExtension,
            codec::{write_hello_retry_request, write_server_hello},
        },
    },
    role::Server,
    schedule::{MainSecret, ServerFinishedToSend},
    server::{
        hello::CheckedClientHello,
        selection::{RetryRequest, Selection, SelectionOutcome, ServerEarlySecret},
        targets::SelectedTarget,
    },
    verify::CertificateVerifier,
};
use nitori_crypto::SigningKey as _;

/// Appends `extension` to the extension block of a ServerHello or
/// HelloRetryRequest wire message.
fn append_server_hello_extension(message: &mut Vec<u8>, extension: &[u8]) {
    let session_id_len = message[4 + 2 + 32] as usize;
    let ext_len_offset = 4 + 2 + 32 + 1 + session_id_len + 2 + 1;
    message.extend_from_slice(extension);
    let msg_len =
        u32::from_be_bytes([0, message[1], message[2], message[3]]) + extension.len() as u32;
    message[1..4].copy_from_slice(&msg_len.to_be_bytes()[1..]);
    let ext_len = u16::from_be_bytes([message[ext_len_offset], message[ext_len_offset + 1]])
        + extension.len() as u16;
    message[ext_len_offset..ext_len_offset + 2].copy_from_slice(&ext_len.to_be_bytes());
}

/// Appends `extension` to the extension block of EncryptedExtensions.
fn append_encrypted_extensions(message: &mut Vec<u8>, extension: &[u8]) {
    message.extend_from_slice(extension);
    let msg_len =
        u32::from_be_bytes([0, message[1], message[2], message[3]]) + extension.len() as u32;
    message[1..4].copy_from_slice(&msg_len.to_be_bytes()[1..]);
    let ext_len = u16::from_be_bytes([message[4], message[5]]) + extension.len() as u16;
    message[4..6].copy_from_slice(&ext_len.to_be_bytes());
}

/// Appends `extension` to the first CertificateEntry's extensions in a
/// Certificate message.
fn append_first_certificate_entry_extension(message: &mut Vec<u8>, extension: &[u8]) {
    let ctx_len = message[4] as usize;
    let list_len_offset = 4 + 1 + ctx_len;
    let cert_len_offset = list_len_offset + 3;
    let cert_len = u32::from_be_bytes([
        0,
        message[cert_len_offset],
        message[cert_len_offset + 1],
        message[cert_len_offset + 2],
    ]) as usize;
    let entry_ext_len_offset = cert_len_offset + 3 + cert_len;
    let entry_ext_len = u16::from_be_bytes([
        message[entry_ext_len_offset],
        message[entry_ext_len_offset + 1],
    ]) as usize;
    let insert_at = entry_ext_len_offset + 2 + entry_ext_len;
    message.splice(insert_at..insert_at, extension.iter().copied());

    let new_entry_ext_len = (entry_ext_len + extension.len()) as u16;
    message[entry_ext_len_offset..entry_ext_len_offset + 2]
        .copy_from_slice(&new_entry_ext_len.to_be_bytes());

    let list_len = u32::from_be_bytes([
        0,
        message[list_len_offset],
        message[list_len_offset + 1],
        message[list_len_offset + 2],
    ]) + extension.len() as u32;
    message[list_len_offset..list_len_offset + 3].copy_from_slice(&list_len.to_be_bytes()[1..]);

    let msg_len =
        u32::from_be_bytes([0, message[1], message[2], message[3]]) + extension.len() as u32;
    message[1..4].copy_from_slice(&msg_len.to_be_bytes()[1..]);
}

/// Applies `patch` to the first message of `target_type` in `bytes`.
fn patch_message(
    bytes: &mut Vec<u8>,
    target_type: HandshakeType,
    patch: impl FnOnce(&mut Vec<u8>),
) {
    let mut out = Vec::new();
    let mut patch = Some(patch);
    for (found, range) in messages(bytes) {
        let mut msg = bytes[range].to_vec();
        if found == target_type
            && let Some(apply) = patch.take()
        {
            apply(&mut msg);
        }
        out.extend(msg);
    }
    *bytes = out;
}

#[test]
fn server_hello_with_unsolicited_unknown_extension_fails_with_unsupported_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Initial {
            patch_message(bytes, HandshakeType::SERVER_HELLO, |msg| {
                append_server_hello_extension(msg, &[0x77, 0x77, 0x00, 0x00]);
            });
        }
    });
    let end = connection.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::new(0x7777)),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

#[test]
fn server_hello_with_pre_shared_key_after_retry_hash_switch_fails_with_unsupported_extension() {
    let mut endpoints = Endpoints::new();
    // Issue a SHA-256 ticket first.
    connect!(&endpoints, Wire::new(), "example.com", unchanged);

    // Server now prefers SHA-384 and requires SECP256R1 (triggers HRR and
    // drops the SHA-256 PSK from the second ClientHello).
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;
    let server = ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            vec![CipherSuite::TLS_AES_256_GCM_SHA384],
            endpoints.server_groups.clone(),
            endpoints.group_preference,
        ),
        endpoints.server_tickets.clone(),
        PassThroughLayers,
        sni_targets(&endpoints),
        CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
        Arc::clone(&endpoints.clock),
        (),
        ServerHandshakeSettings::default(),
    );
    let client = client_handshake!(&endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
    let mut wire = Wire::new();
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        |from, level, bytes| {
            if from == Sender::Server && level == CryptoLevel::Initial {
                patch_message(bytes, HandshakeType::SERVER_HELLO, |msg| {
                    // Only patch the real ServerHello, not HelloRetryRequest.
                    if msg[6..38] != HELLO_RETRY_REQUEST_RANDOM.0 {
                        // pre_shared_key(0x0029), len 2, selected_identity = 0.
                        append_server_hello_extension(msg, &[0x00, 0x29, 0x00, 0x02, 0x00, 0x00]);
                    }
                });
            }
        },
    );
    let end = run.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::PRE_SHARED_KEY),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

#[test]
fn hello_retry_request_with_unsolicited_unknown_extension_fails_with_unsupported_extension() {
    let mut endpoints = Endpoints::new();
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Initial {
            patch_message(bytes, HandshakeType::SERVER_HELLO, |msg| {
                if msg[6..38] == HELLO_RETRY_REQUEST_RANDOM.0 {
                    append_server_hello_extension(msg, &[0x77, 0x77, 0x00, 0x00]);
                }
            });
        }
    });
    let end = connection.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::new(0x7777)),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

/// The ClientHello `message` holds, through the check a server's handshake
/// makes first.
fn checked(message: &[u8]) -> CheckedClientHello {
    let message = message
        .to_vec()
        .as_slice()
        .sync_read_handshake_message_unpin(MessageLimits::default(), None)
        .unwrap();
    CheckedClientHello::check(AcceptedHello::decode(message, ()).unwrap()).unwrap()
}

/// What a server that takes `group_id` selects for `client_hello`.
fn select(client_hello: &[u8], group_id: NamedGroup) -> SelectionOutcome<AwsLcBackend, ()> {
    let choice = PreferenceTable::new(
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![group_id],
        GroupPreference::KeyShareFirst,
    );
    let selected = SelectedTarget {
        target: (),
        application_protocol: Some(h3()),
    };
    Selection::check(&AwsLcBackend, checked(client_hello), selected, &choice).unwrap()
}

/// Writes `ServerHello`, `EncryptedExtensions`, `Certificate` (`entries`),
/// `CertificateVerify`, and `Finished` for the handshake of `early`,
/// returning the `MainSecret` needed to verify the client's `Finished`.
fn send_server_flight(
    wire: &mut Wire,
    early: ServerEarlySecret<AwsLcBackend, ()>,
    cert_entries: Vec<CertificateEntry<Bytes>>,
) -> MainSecret<Server, AwsLcBackend> {
    let agreement = early.agree_key(&AwsLcBackend).unwrap();
    let group_id = early.selection().group().algorithm();
    let sh = ServerHello::new(
        ProtocolVersion::TLS_1_2,
        HelloRandom([0x33; 32]),
        LegacySessionId::EMPTY,
        CipherSuite::TLS_AES_128_GCM_SHA256,
        vec![
            ServerHelloExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
            ServerHelloExtension::KeyShare(
                KeyShareEntry::new(
                    group_id,
                    Bytes::copy_from_slice(agreement.server_share().as_bytes()),
                )
                .unwrap(),
            ),
        ],
    )
    .unwrap();
    let mut sh_bytes = Vec::new();
    write_server_hello(&mut sh_bytes, &sh);
    wire.server.output.levels[index(CryptoLevel::Initial)].extend_from_slice(&sh_bytes);

    let hs = early.server_hello(agreement, &sh_bytes).handshake;

    let ee = EncryptedExtensions::new(vec![
        EncryptedExtensionsExtension::ApplicationLayerProtocolNegotiation(h3()),
        EncryptedExtensionsExtension::QuicTransportParameters(
            OpaqueData::new(Bytes::from_static(b"server parameters")).unwrap(),
        ),
    ])
    .unwrap();
    let mut ee_bytes = Vec::new();
    write_encrypted_extensions(&mut ee_bytes, &ee);
    wire.server.output.levels[index(CryptoLevel::Handshake)].extend_from_slice(&ee_bytes);

    let cert = Certificate::new(Bytes::new(), CertificateList::X509(cert_entries)).unwrap();
    let mut cert_bytes = Vec::new();
    write_certificate(&mut cert_bytes, &cert);
    wire.server.output.levels[index(CryptoLevel::Handshake)].extend_from_slice(&cert_bytes);

    let hs = hs.add(&ee_bytes).add(&cert_bytes);
    let content = hs.certificate_verify_content();
    let sig = ready(pki::key(2).sign(SignatureScheme::ED25519, content.as_bytes())).unwrap();
    let cv = CertificateVerify::new(
        SignatureScheme::ED25519,
        Bytes::copy_from_slice(sig.as_bytes()),
    )
    .unwrap();
    let mut cv_bytes = Vec::new();
    write_certificate_verify(&mut cv_bytes, &cv);
    wire.server.output.levels[index(CryptoLevel::Handshake)].extend_from_slice(&cv_bytes);

    let ServerFinishedToSend { main, finished, .. } = hs.add(&cv_bytes).server_finished();
    wire.server.output.levels[index(CryptoLevel::Handshake)].extend_from_slice(finished.encoded());
    main
}

/// Scripted server that sends a HelloRetryRequest carrying `cookie` (and
/// `key_share(SECP256R1)`), verifies the second ClientHello echoes `cookie`,
/// and completes the handshake.
enum CookieRetryServer {
    Start,
    /// The HelloRetryRequest is written: the selection that waits for the
    /// second ClientHello, and the bytes of the request.
    SecondHello(Box<RetryRequest<AwsLcBackend, ()>>, Vec<u8>),
    ClientFinished(Box<MainSecret<Server, AwsLcBackend>>),
    Done,
}

impl CookieRetryServer {
    fn poll(&mut self, wire: &mut Wire) -> Poll<ControlFlow<(), ()>> {
        let cookie_bytes = b"retry-cookie";
        match core::mem::replace(self, Self::Done) {
            Self::Start => {
                let Some([ch1]) = take_messages(&mut wire.server.input, CryptoLevel::Initial)
                else {
                    *self = Self::Start;
                    return Poll::Pending;
                };
                let hrr = HelloRetryRequest::new(
                    ProtocolVersion::TLS_1_2,
                    LegacySessionId::EMPTY,
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    vec![
                        HelloRetryRequestExtension::SupportedVersions(ProtocolVersion::TLS_1_3),
                        HelloRetryRequestExtension::KeyShare(NamedGroup::SECP256R1),
                        HelloRetryRequestExtension::Cookie(
                            Cookie::new(Bytes::from_static(cookie_bytes)).unwrap(),
                        ),
                    ],
                )
                .unwrap();
                let mut hrr_bytes = Vec::new();
                write_hello_retry_request(&mut hrr_bytes, &hrr);
                let SelectionOutcome::Retry(request) = select(&ch1, NamedGroup::SECP256R1) else {
                    panic!("a share of secp256r1 in the first ClientHello")
                };
                wire.server.output.levels[index(CryptoLevel::Initial)]
                    .extend_from_slice(&hrr_bytes);
                *self = Self::SecondHello(Box::new(request), hrr_bytes);
                Poll::Ready(ControlFlow::Continue(()))
            }
            Self::SecondHello(request, hrr_bytes) => {
                let Some([ch2]) = take_messages(&mut wire.server.input, CryptoLevel::Initial)
                else {
                    *self = Self::SecondHello(request, hrr_bytes);
                    return Poll::Pending;
                };
                let parsed = read_client_hello(&mut ch2.as_slice()).unwrap();
                let echoed_cookie = parsed.extensions().iter().find_map(|ext| match ext {
                    ClientHelloExtension::Cookie(cookie) => Some(*cookie.cookie()),
                    _ => None,
                });
                assert_eq!(echoed_cookie, Some(&cookie_bytes[..]));
                let selection = request.check_retried(&hrr_bytes, checked(&ch2)).unwrap();
                let main = send_server_flight(
                    wire,
                    selection.without_psk(),
                    vec![CertificateEntry::new(Bytes::from(pki::leaf()), Vec::new()).unwrap()],
                );
                *self = Self::ClientFinished(Box::new(main));
                Poll::Ready(ControlFlow::Continue(()))
            }
            Self::ClientFinished(main) => {
                let Some([finished]) =
                    take_messages(&mut wire.server.input, CryptoLevel::Handshake)
                else {
                    *self = Self::ClientFinished(main);
                    return Poll::Pending;
                };
                main.client_finished(&whole(&finished)).unwrap();
                Poll::Ready(ControlFlow::Break(()))
            }
            Self::Done => Poll::Pending,
        }
    }
}

#[test]
fn hello_retry_request_with_cookie_is_allowed_and_completes() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let mut server = CookieRetryServer::Start;
    let client = client_handshake!(&endpoints, "example.com");
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
    let run = run(
        &mut wire,
        |wire| server.poll(wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        unchanged,
    );
    assert!(matches!(run.server_end, Some(())));
    assert!(run.client_events.iter().any(|event| matches!(
        event,
        ClientEvent::ServerFinishedRead(ServerFinishedRead { .. })
    )));
}

#[test]
fn encrypted_extensions_with_unsolicited_unknown_extension_fails_with_unsupported_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Handshake {
            patch_message(bytes, HandshakeType::ENCRYPTED_EXTENSIONS, |msg| {
                append_encrypted_extensions(msg, &[0x77, 0x77, 0x00, 0x00]);
            });
        }
    });
    let end = connection.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::new(0x7777)),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

#[test]
fn encrypted_extensions_with_unsolicited_alpn_fails_with_unsupported_extension() {
    let mut endpoints = Endpoints::new();
    endpoints.server_protocols = Vec::new();
    let server = server_handshake!(&endpoints);
    let client = ClientHandshake::new(
        AwsLcBackend,
        endpoints.offering.clone(),
        Arc::clone(&endpoints.client_tickets),
        verifier(&endpoints.clock),
        Arc::clone(&endpoints.clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        None,
        ClientHandshakeSettings::default(),
    );
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
    let mut wire = Wire::new();
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        |from, level, bytes| {
            if from == Sender::Server && level == CryptoLevel::Handshake {
                patch_message(bytes, HandshakeType::ENCRYPTED_EXTENSIONS, |msg| {
                    // application_layer_protocol_negotiation(0x0010), len 5, list len 3, "h3".
                    append_encrypted_extensions(
                        msg,
                        &[0x00, 0x10, 0x00, 0x05, 0x00, 0x03, 0x02, b'h', b'3'],
                    );
                });
            }
        },
    );
    let end = run.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::APPLICATION_LAYER_PROTOCOL_NEGOTIATION),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

#[test]
fn server_certificate_with_unsolicited_unknown_extension_fails_with_unsupported_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Handshake {
            patch_message(bytes, HandshakeType::CERTIFICATE, |msg| {
                append_first_certificate_entry_extension(msg, &[0x77, 0x77, 0x00, 0x00]);
            });
        }
    });
    let end = connection.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::new(0x7777)),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

#[test]
fn server_certificate_with_unsolicited_sct_fails_with_unsupported_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Handshake {
            patch_message(bytes, HandshakeType::CERTIFICATE, |msg| {
                // signed_certificate_timestamp(0x0012), len 5, list len 3, sct len 1, [0xaa].
                append_first_certificate_entry_extension(
                    msg,
                    &[0x00, 0x12, 0x00, 0x05, 0x00, 0x03, 0x00, 0x01, 0xaa],
                );
            });
        }
    });
    let end = connection.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::SIGNED_CERTIFICATE_TIMESTAMP),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

#[test]
fn server_intermediate_certificate_with_unsolicited_extension_fails_with_unsupported_extension() {
    let endpoints = Endpoints::new();
    let connection = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                       level,
                                                                       bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Handshake {
            patch_message(bytes, HandshakeType::CERTIFICATE, |msg| {
                let leaf = CertificateEntry::new(Bytes::from(pki::leaf()), Vec::new()).unwrap();
                let intermediate = CertificateEntry::new(
                    Bytes::from(pki::root()),
                    vec![CertificateEntryExtension::Unknown(
                        UnknownExtension::new(ExtensionType::new(0x7777), Bytes::new()).unwrap(),
                    )],
                )
                .unwrap();
                let cert = Certificate::new(
                    Bytes::new(),
                    CertificateList::X509(vec![leaf, intermediate]),
                )
                .unwrap();
                msg.clear();
                write_certificate(msg, &cert);
            });
        }
    });
    let end = connection.client_end;
    assert_eq!(
        end.as_ref()
            .and_then(|end| unsolicited(end.as_ref().err()?.failure()?)),
        Some(ExtensionType::new(0x7777)),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::UNSUPPORTED_EXTENSION);
}

struct SctRequestingVerifier(pki::Verifier);

impl CertificateVerifier for SctRequestingVerifier {
    type Error = <pki::Verifier as CertificateVerifier>::Error;
    type Verifying<'a> = <pki::Verifier as CertificateVerifier>::Verifying<'a>;

    fn support(&self) -> kasen_handshake::client::offering::VerifierSupport {
        let base = self.0.support();
        kasen_handshake::client::offering::VerifierSupport::new(
            base.signature_schemes().to_vec(),
            true,
        )
    }

    fn verify<'a>(
        &'a self,
        target: &'a ServerTarget,
        certificates: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        self.0.verify(target, certificates)
    }
}

enum SctCertificateServer {
    Start,
    ClientFinished(Box<MainSecret<Server, AwsLcBackend>>),
    Done,
}

impl SctCertificateServer {
    fn poll(&mut self, wire: &mut Wire) -> Poll<ControlFlow<(), ()>> {
        match core::mem::replace(self, Self::Done) {
            Self::Start => {
                let Some([ch1]) = take_messages(&mut wire.server.input, CryptoLevel::Initial)
                else {
                    *self = Self::Start;
                    return Poll::Pending;
                };
                let parsed = read_client_hello(&mut ch1.as_slice()).unwrap();
                assert!(
                    parsed
                        .extensions()
                        .iter()
                        .any(|ext| matches!(ext, ClientHelloExtension::SignedCertificateTimestamp))
                );
                let sct_list =
                    SignedCertificateTimestampList::new(vec![Bytes::from_static(&[0xaa, 0xbb])])
                        .unwrap();
                let SelectionOutcome::Selected(selection) = select(&ch1, NamedGroup::X25519) else {
                    panic!("no share of x25519 in the ClientHello")
                };
                let main = send_server_flight(
                    wire,
                    selection.without_psk(),
                    vec![
                        CertificateEntry::new(
                            Bytes::from(pki::leaf()),
                            vec![CertificateEntryExtension::SignedCertificateTimestamp(
                                sct_list,
                            )],
                        )
                        .unwrap(),
                    ],
                );
                *self = Self::ClientFinished(Box::new(main));
                Poll::Ready(ControlFlow::Continue(()))
            }
            Self::ClientFinished(main) => {
                let Some([finished]) =
                    take_messages(&mut wire.server.input, CryptoLevel::Handshake)
                else {
                    *self = Self::ClientFinished(main);
                    return Poll::Pending;
                };
                main.client_finished(&whole(&finished)).unwrap();
                Poll::Ready(ControlFlow::Break(()))
            }
            Self::Done => Poll::Pending,
        }
    }
}

#[test]
fn server_certificate_with_solicited_sct_succeeds() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let mut server = SctCertificateServer::Start;
    let client = ClientHandshake::new(
        AwsLcBackend,
        endpoints.offering.clone(),
        Arc::clone(&endpoints.client_tickets),
        SctRequestingVerifier(verifier(&endpoints.clock)),
        Arc::clone(&endpoints.clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        Some(ProtocolNameList::new(vec![h3()]).unwrap()),
        ClientHandshakeSettings::default(),
    );
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
    let res = run(
        &mut wire,
        |wire| server.poll(wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        unchanged,
    );
    assert!(matches!(res.server_end, Some(())));
    assert!(res.client_events.iter().any(|event| matches!(
        event,
        ClientEvent::ServerFinishedRead(ServerFinishedRead { .. })
    )));
}
