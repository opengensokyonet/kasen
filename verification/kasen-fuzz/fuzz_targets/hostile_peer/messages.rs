//! Malicious TLS 1.3 handshake message factory and mutation helpers.

use crate::common::{pki, ready};
use crate::model::Input;
use kasen_handshake::{
    cipher_suite::CipherSuite, client::ticket::StoredTicket, crypto_stream::CryptoLevel,
    extension::early_data::MaxEarlyDataSize, message::HandshakeType, schedule::ResumptionPsk,
};
use nitori_crypto::{Secret, SignatureScheme, SigningKey};

const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

/// Frames `body` as a TLS handshake message of type `kind`.
pub fn frame_message(kind: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len() as u32;
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(kind);
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(body);
    out
}

/// Updates the 24-bit body length header of a framed message in place.
pub fn reframe(message: &mut [u8]) {
    if message.len() >= 4 {
        let len = (message.len() - 4) as u32;
        message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
    }
}

pub fn ext_block(extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for &(kind, data) in extensions {
        body.extend_from_slice(&kind.to_be_bytes());
        body.extend_from_slice(&(data.len() as u16).to_be_bytes());
        body.extend_from_slice(data);
    }
    let mut out = (body.len() as u16).to_be_bytes().to_vec();
    out.extend_from_slice(&body);
    out
}

pub fn server_hello_raw(
    random: [u8; 32],
    session_id_echo: &[u8],
    suite: u16,
    extensions: &[(u16, &[u8])],
) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend_from_slice(&random);
    body.push(session_id_echo.len() as u8);
    body.extend_from_slice(session_id_echo);
    body.extend_from_slice(&suite.to_be_bytes());
    body.push(0);
    body.extend_from_slice(&ext_block(extensions));
    frame_message(HandshakeType::SERVER_HELLO.get(), &body)
}

/// Builds a synthetic `NewSessionTicket` message directly on the RFC 8446
/// wire format, independent of `kasen_handshake`'s own NST encoder.
pub fn ticket_message(
    lifetime: u32,
    nonce_id: u32,
    ticket_len: usize,
    early_data_size: Option<u32>,
) -> Vec<u8> {
    let nonce = nonce_id.to_be_bytes();
    let age_add = nonce_id.wrapping_mul(0x9e37_79b9);
    let early_bytes = early_data_size.map(u32::to_be_bytes);
    let exts = match &early_bytes {
        Some(bytes) => ext_block(&[(42, bytes.as_slice())]),
        None => vec![0, 0],
    };
    let mut body = Vec::with_capacity(8 + 1 + nonce.len() + 2 + ticket_len + exts.len());
    body.extend_from_slice(&lifetime.to_be_bytes());
    body.extend_from_slice(&age_add.to_be_bytes());
    body.push(nonce.len() as u8);
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&(ticket_len as u16).to_be_bytes());
    body.resize(body.len() + ticket_len, (nonce_id as u8).wrapping_add(0x41));
    body.extend_from_slice(&exts);
    frame_message(HandshakeType::NEW_SESSION_TICKET.get(), &body)
}

/// Clones a `StoredTicket` so a hostile client can replay the exact same
/// 0-RTT ticket across connections.
pub fn clone_ticket(ticket: &StoredTicket) -> StoredTicket {
    StoredTicket {
        ticket: ticket.ticket.clone(),
        psk: ResumptionPsk::new(Secret::new(ticket.psk.secret().as_bytes()).unwrap()),
        suite: ticket.suite,
        ticket_age_add: ticket.ticket_age_add,
        lifetime: ticket.lifetime,
        received_at: ticket.received_at,
        early_data: ticket.early_data,
        application_protocol: ticket.application_protocol.clone(),
        transport_parameters: ticket.transport_parameters.clone(),
        identity: ticket.identity.clone(),
        authenticated_at: ticket.authenticated_at,
    }
}

/// Builds a self-signed Ed25519 certificate issued by an untrusted root key.
pub fn untrusted_leaf_der() -> Vec<u8> {
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..=127 => out.push(len as u8),
            len @ 128..=255 => out.extend([0x81, len as u8]),
            len => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(content);
        out
    }
    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }
    let dn = |cn: &str| {
        let attr = seq(&[&tlv(0x06, &[0x55, 0x04, 0x03]), &tlv(0x0c, cn.as_bytes())]);
        seq(&[&tlv(0x31, &attr)])
    };
    let ed_alg = seq(&[&tlv(0x06, &[0x2b, 0x65, 0x70])]);
    let bits = |b: &[u8]| tlv(0x03, &[&[0], b].concat());
    let key = pki::key(99);
    let san = seq(&[
        &tlv(0x06, &[0x55, 0x1d, 0x11]),
        &tlv(0x04, &seq(&[&tlv(0x82, b"example.com")])),
    ]);
    let eku = seq(&[
        &tlv(0x06, &[0x55, 0x1d, 0x25]),
        &tlv(
            0x04,
            &seq(&[&tlv(
                0x06,
                &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01],
            )]),
        ),
    ]);
    let validity = seq(&[&tlv(0x17, b"250101000000Z"), &tlv(0x17, b"491231235959Z")]);
    let tbs = seq(&[
        &tlv(0xa0, &tlv(0x02, &[2])),
        &tlv(0x02, &[9]),
        &ed_alg,
        &dn("Untrusted CA"),
        &validity,
        &dn("example.com"),
        &pki::spki(key.public_key()),
        &tlv(0xa3, &seq(&[&san, &eku])),
    ]);
    let sig = ready(key.sign(SignatureScheme::ED25519, &tbs)).unwrap();
    seq(&[&tbs, &ed_alg, &bits(sig.as_bytes())])
}

/// Builds a hostile message sent **to a client** (from a malicious server).
/// Returns `(target_level, list_of_messages, is_quic_violation)`.
pub fn hostile_server_message(
    template: u8,
    sub: u8,
    input: &mut Input<'_>,
) -> (CryptoLevel, Vec<Vec<u8>>, bool) {
    match template % 12 {
        // 0: Malicious HelloRetryRequest variants.
        0 => {
            let msg = match sub % 6 {
                // Valid-looking HRR asking for SECP256R1 (triggers 2nd HRR or unauth HRR).
                0 => server_hello_raw(
                    RETRY_RANDOM,
                    &[],
                    0x1301,
                    &[(43, &[3, 4]), (51, &[0, 0x17])],
                ),
                // Unoffered group SECP384R1.
                1 => server_hello_raw(
                    RETRY_RANDOM,
                    &[],
                    0x1301,
                    &[(43, &[3, 4]), (51, &[0, 0x18])],
                ),
                // Already shared group X25519.
                2 => server_hello_raw(
                    RETRY_RANDOM,
                    &[],
                    0x1301,
                    &[(43, &[3, 4]), (51, &[0, 0x1d])],
                ),
                // Missing supported_versions.
                3 => server_hello_raw(RETRY_RANDOM, &[], 0x1301, &[(51, &[0, 0x17])]),
                // Unoffered cipher suite CHACHA20.
                4 => server_hello_raw(
                    RETRY_RANDOM,
                    &[],
                    0x1303,
                    &[(43, &[3, 4]), (51, &[0, 0x17])],
                ),
                // No-op HRR (neither key_share nor cookie).
                _ => server_hello_raw(RETRY_RANDOM, &[], 0x1301, &[(43, &[3, 4])]),
            };
            (CryptoLevel::Initial, vec![msg], false)
        }
        // 1: Malicious ServerHello variants.
        1 => {
            let mut zero_share = vec![0, 0x1d, 0, 32];
            zero_share.resize(36, 0);
            let mut base_share = vec![0, 0x1d, 0, 32, 9];
            base_share.resize(36, 0);
            let msg = match sub % 5 {
                // Missing key_share.
                0 => server_hello_raw([1; 32], &[], 0x1301, &[(43, &[3, 4])]),
                // All-zero X25519 key share.
                1 => server_hello_raw([1; 32], &[], 0x1301, &[(43, &[3, 4]), (51, &zero_share)]),
                // Out-of-range PSK index 1.
                2 => server_hello_raw(
                    [1; 32],
                    &[],
                    0x1301,
                    &[(43, &[3, 4]), (51, &base_share), (41, &[0, 1])],
                ),
                // Non-empty session_id_echo.
                3 => server_hello_raw(
                    [1; 32],
                    &[0xaa],
                    0x1301,
                    &[(43, &[3, 4]), (51, &base_share)],
                ),
                // Unsolicited unknown extension.
                _ => server_hello_raw(
                    [1; 32],
                    &[],
                    0x1301,
                    &[(43, &[3, 4]), (51, &base_share), (0x4a4a, &[1, 2])],
                ),
            };
            (CryptoLevel::Initial, vec![msg], false)
        }
        // 2: Malicious EncryptedExtensions variants.
        2 => {
            let h3 = [0x00, 0x03, 0x02, b'h', b'3'];
            let two_alpn = [0x00, 0x06, 0x02, b'h', b'3', 0x02, b'h', b'2'];
            let exts: Vec<(u16, &[u8])> = match sub % 4 {
                // Unsolicited early_data.
                0 => vec![(57, b"server parameters"), (16, &h3), (42, &[])],
                // Missing quic_transport_parameters.
                1 => vec![(16, &h3)],
                // Two ALPN protocol names.
                2 => vec![(57, b"server parameters"), (16, &two_alpn)],
                // Non-empty server_name answer.
                _ => vec![(57, b"server parameters"), (16, &h3), (0, &[0x00])],
            };
            let msg = frame_message(HandshakeType::ENCRYPTED_EXTENSIONS.get(), &ext_block(&exts));
            (CryptoLevel::Handshake, vec![msg], false)
        }
        // 3: Malicious Certificate variants.
        3 => {
            let body = match sub % 4 {
                // Empty certificate_list (RFC 8446 §4.4.2: decode_error).
                0 => vec![0, 0, 0, 0],
                // Untrusted self-signed certificate.
                1 => {
                    let der = untrusted_leaf_der();
                    let entry_len = (3 + der.len() + 2) as u32;
                    let mut b = vec![0];
                    b.extend_from_slice(&entry_len.to_be_bytes()[1..]);
                    b.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
                    b.extend_from_slice(&der);
                    b.extend_from_slice(&[0, 0]);
                    b
                }
                // Certificate carrying unsolicited unknown extension.
                2 => {
                    let der = pki::leaf();
                    let ext = ext_block(&[(0x4a4a, &[1])]);
                    let entry_len = (3 + der.len() + ext.len()) as u32;
                    let mut b = vec![0];
                    b.extend_from_slice(&entry_len.to_be_bytes()[1..]);
                    b.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
                    b.extend_from_slice(&der);
                    b.extend_from_slice(&ext);
                    b
                }
                // Non-empty request context (forbidden for server Certificate).
                _ => vec![1, 0xaa, 0, 0, 0],
            };
            (
                CryptoLevel::Handshake,
                vec![frame_message(HandshakeType::CERTIFICATE.get(), &body)],
                false,
            )
        }
        // 4: Malicious CertificateVerify variants.
        4 => {
            let scheme = match sub % 3 {
                0 => [0x04, 0x01], // RSA_PKCS1_SHA256
                1 => [0x04, 0x03], // ECDSA_SECP256R1_SHA256 (mismatches Ed25519 key)
                _ => [0x08, 0x07], // ED25519 with bogus signature
            };
            let mut body = vec![scheme[0], scheme[1], 0, 64];
            body.extend_from_slice(&[sub.wrapping_add(1); 64]);
            (
                CryptoLevel::Handshake,
                vec![frame_message(
                    HandshakeType::CERTIFICATE_VERIFY.get(),
                    &body,
                )],
                false,
            )
        }
        // 5: Bogus Finished message.
        5 => {
            let body = vec![sub ^ 0x5a; 32];
            (
                CryptoLevel::Handshake,
                vec![frame_message(HandshakeType::FINISHED.get(), &body)],
                false,
            )
        }
        // 6: NewSessionTicket attacks (1-RTT).
        6 => match sub % 5 {
            // Zero lifetime (discarded, not stored).
            0 => (
                CryptoLevel::OneRtt,
                vec![ticket_message(0, 1, 16, Some(MaxEarlyDataSize::QUIC.get()))],
                false,
            ),
            // Invalid max_early_data_size != 0xffffffff -> QUIC PROTOCOL_VIOLATION.
            1 => (
                CryptoLevel::OneRtt,
                vec![ticket_message(600, 2, 16, Some(1024))],
                true,
            ),
            // Oversized (> 32 KiB) ticket -> must be discarded, not stored.
            2 => (
                CryptoLevel::OneRtt,
                vec![ticket_message(600, 3, 32 * 1024 + 1, None)],
                false,
            ),
            // Flood of 8 valid tickets -> client store must stay bounded by CLIENT_TICKETS_PER_TARGET.
            3 => {
                let flood = (1..=8)
                    .map(|i| ticket_message(600, 100 + i, 24, Some(MaxEarlyDataSize::QUIC.get())))
                    .collect();
                (CryptoLevel::OneRtt, flood, false)
            }
            // Zero-lifetime ticket WITH invalid max_early_data_size -> still PROTOCOL_VIOLATION.
            _ => (
                CryptoLevel::OneRtt,
                vec![ticket_message(0, 4, 16, Some(512))],
                true,
            ),
        },
        // 7: CertificateRequest (post-handshake at 1-RTT is a QUIC PROTOCOL_VIOLATION).
        7 => {
            let body = {
                let mut b = vec![0]; // empty context
                b.extend_from_slice(&ext_block(&[(13, &[0, 2, 0x08, 0x07])]));
                b
            };
            let level = if sub & 1 == 0 {
                CryptoLevel::OneRtt
            } else {
                CryptoLevel::Handshake
            };
            (
                level,
                vec![frame_message(
                    HandshakeType::CERTIFICATE_REQUEST.get(),
                    &body,
                )],
                level == CryptoLevel::OneRtt,
            )
        }
        // 8: Forbidden QUIC messages (KeyUpdate / EndOfEarlyData).
        8 => {
            let level = [
                CryptoLevel::Initial,
                CryptoLevel::Handshake,
                CryptoLevel::OneRtt,
            ][usize::from(sub % 3)];
            let msg = if sub & 4 == 0 {
                frame_message(HandshakeType::KEY_UPDATE.get(), &[0])
            } else {
                frame_message(HandshakeType::END_OF_EARLY_DATA.get(), &[])
            };
            (level, vec![msg], false)
        }
        // 9: Truncated large length headers testing R6 memory bounds:
        //    - (sub / 3) even: 2 MiB header (tests message limit rejection + FM12);
        //    - (sub / 3) odd: within-limit maximum header (64 KiB Certificate/NST
        //      or 8 KiB ServerHello) followed by only 4 body bytes (tests incremental
        //      pre-allocation bound / M3).
        9 => {
            let level = [
                CryptoLevel::Initial,
                CryptoLevel::Handshake,
                CryptoLevel::OneRtt,
            ][usize::from(sub % 3)];
            let kind = match level {
                CryptoLevel::Initial => HandshakeType::SERVER_HELLO.get(),
                CryptoLevel::Handshake => HandshakeType::CERTIFICATE.get(),
                CryptoLevel::OneRtt => HandshakeType::NEW_SESSION_TICKET.get(),
            };
            let declared_len: u32 = if (sub / 3) & 1 == 0 {
                0x20_0000 // 2 MiB
            } else {
                match level {
                    CryptoLevel::Initial => 8 * 1024,
                    CryptoLevel::Handshake | CryptoLevel::OneRtt => 64 * 1024,
                }
            };
            let len_bytes = declared_len.to_be_bytes();
            let msg = vec![kind, len_bytes[1], len_bytes[2], len_bytes[3], 0, 0, 0, 0];
            (level, vec![msg], false)
        }
        // 10: Wrong-level message placement (e.g. NST at Initial/Handshake, SH at Handshake).
        10 => match sub % 3 {
            0 => (
                CryptoLevel::Initial,
                vec![frame_message(
                    HandshakeType::ENCRYPTED_EXTENSIONS.get(),
                    &[0, 0],
                )],
                false,
            ),
            1 => (
                CryptoLevel::Handshake,
                vec![ticket_message(600, 9, 12, None)],
                false,
            ),
            _ => (
                CryptoLevel::Initial,
                vec![ticket_message(600, 10, 12, None)],
                false,
            ),
        },
        // 11: Arbitrary raw octets from fuzz input.
        _ => {
            let level = [
                CryptoLevel::Initial,
                CryptoLevel::Handshake,
                CryptoLevel::OneRtt,
            ][usize::from(sub % 3)];
            let len = usize::from(input.byte() % 48);
            let raw = input.bytes(len).to_vec();
            (level, vec![raw], false)
        }
    }
}

/// Builds a hostile message sent **to a server** (from a malicious client).
/// Returns `(target_level, list_of_messages, is_quic_violation)`.
pub fn hostile_client_message(
    template: u8,
    sub: u8,
    input: &mut Input<'_>,
) -> (CryptoLevel, Vec<Vec<u8>>, bool) {
    let make_ch = |session_id: &[u8], suites: &[u16], exts: &[(u16, &[u8])]| {
        let mut body = vec![3, 3];
        body.extend_from_slice(&[0x33; 32]);
        body.push(session_id.len() as u8);
        body.extend_from_slice(session_id);
        body.extend_from_slice(&((suites.len() * 2) as u16).to_be_bytes());
        for &s in suites {
            body.extend_from_slice(&s.to_be_bytes());
        }
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&ext_block(exts));
        frame_message(HandshakeType::CLIENT_HELLO.get(), &body)
    };
    let sni = [
        0x00, 0x0e, 0x00, 0x00, 0x0b, b'e', b'x', b'a', b'm', b'p', b'l', b'e', b'.', b'c', b'o',
        b'm',
    ];
    let alpn = [0x00, 0x03, 0x02, b'h', b'3'];
    let mut good_share = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20, 9];
    good_share.resize(38, 0);
    let mut zero_share = vec![0x00, 0x24, 0x00, 0x1d, 0x00, 0x20];
    zero_share.resize(38, 0);

    match template % 10 {
        // 0: Non-empty legacy_session_id with TLS 1.3 -> QUIC PROTOCOL_VIOLATION.
        0 => {
            let msg = make_ch(
                &[0x5a],
                &[CipherSuite::TLS_AES_128_GCM_SHA256.get()],
                &[
                    (0, &sni),
                    (43, &[2, 3, 4]),
                    (10, &[0, 2, 0, 0x1d]),
                    (13, &[0, 2, 0x08, 0x07]),
                    (16, &alpn),
                    (51, &good_share),
                    (57, b"client parameters"),
                ],
            );
            (CryptoLevel::Initial, vec![msg], true)
        }
        // 1: All-zero X25519 key share (small-order point) -> ILLEGAL_PARAMETER.
        1 => {
            let msg = make_ch(
                &[],
                &[CipherSuite::TLS_AES_128_GCM_SHA256.get()],
                &[
                    (0, &sni),
                    (43, &[2, 3, 4]),
                    (10, &[0, 2, 0, 0x1d]),
                    (13, &[0, 2, 0x08, 0x07]),
                    (16, &alpn),
                    (51, &zero_share),
                    (57, b"client parameters"),
                ],
            );
            (CryptoLevel::Initial, vec![msg], false)
        }
        // 2: Malformed ClientHello variants (no TLS 1.3, duplicate SNI, empty ALPN, CCM_8 only).
        2 => {
            let msg = match sub % 4 {
                0 => make_ch(&[], &[0x1301], &[(43, &[2, 3, 3])]),
                1 => make_ch(
                    &[],
                    &[0x1301],
                    &[
                        (43, &[2, 3, 4]),
                        (
                            0,
                            &[0x00, 0x08, 0x00, 0x00, 0x01, b'a', 0x00, 0x00, 0x01, b'b'],
                        ),
                    ],
                ),
                2 => make_ch(&[], &[0x1301], &[(43, &[2, 3, 4]), (16, &[0, 1, 0])]),
                _ => make_ch(
                    &[],
                    &[CipherSuite::TLS_AES_128_CCM_8_SHA256.get()],
                    &[
                        (0, &sni),
                        (43, &[2, 3, 4]),
                        (10, &[0, 2, 0, 0x1d]),
                        (13, &[0, 2, 0x08, 0x07]),
                        (16, &alpn),
                        (51, &good_share),
                        (57, b"client parameters"),
                    ],
                ),
            };
            (CryptoLevel::Initial, vec![msg], false)
        }
        // 3: ClientHello with unknown/GREASE values (including an unknown server_name
        //    type skipped per RFC 6066 §3 / RFC 9846 §9.3) + valid X25519 share.
        3 => {
            let sni_with_unknown = [
                0x00, 0x13, 0x01, 0x00, 0x02, b'f', b'o', 0x00, 0x00, 0x0b, b'e', b'x', b'a', b'm',
                b'p', b'l', b'e', b'.', b'c', b'o', b'm',
            ];
            let msg = make_ch(
                &[],
                &[0x0a0a, 0x1305, 0x1301],
                &[
                    (0, &sni_with_unknown),
                    (43, &[4, 0x1a, 0x1a, 3, 4]),
                    (10, &[0, 4, 0x2a, 0x2a, 0, 0x1d]),
                    (13, &[0, 4, 0x3a, 0x3a, 0x08, 0x07]),
                    (16, &alpn),
                    (51, &good_share),
                    (57, b"client parameters"),
                    (0x4a4a, &[1, 2, 3]),
                ],
            );
            (CryptoLevel::Initial, vec![msg], false)
        }
        // 4: Bogus Finished message at Handshake level.
        4 => (
            CryptoLevel::Handshake,
            vec![frame_message(
                HandshakeType::FINISHED.get(),
                &[sub ^ 0xa5; 32],
            )],
            false,
        ),
        // 5: Forbidden QUIC message (KeyUpdate / EndOfEarlyData).
        5 => {
            let level = if sub & 1 == 0 {
                CryptoLevel::Initial
            } else {
                CryptoLevel::Handshake
            };
            let msg = if sub & 2 == 0 {
                frame_message(HandshakeType::KEY_UPDATE.get(), &[0])
            } else {
                frame_message(HandshakeType::END_OF_EARLY_DATA.get(), &[])
            };
            (level, vec![msg], false)
        }
        // 6: Truncated large length headers testing R6 memory bounds:
        //    - (sub / 2) even: 2 MiB header (tests limit rejection);
        //    - (sub / 2) odd: within-limit 16 KiB ClientHello / 8 KiB Finished
        //      header with only 4 body bytes (tests incremental allocation).
        6 => {
            let level = if sub & 1 == 0 {
                CryptoLevel::Initial
            } else {
                CryptoLevel::Handshake
            };
            let kind = if level == CryptoLevel::Initial {
                HandshakeType::CLIENT_HELLO.get()
            } else {
                HandshakeType::FINISHED.get()
            };
            let declared_len: u32 = if (sub / 2) & 1 == 0 {
                0x20_0000 // 2 MiB
            } else if level == CryptoLevel::Initial {
                16 * 1024
            } else {
                8 * 1024
            };
            let len_bytes = declared_len.to_be_bytes();
            (
                level,
                vec![vec![
                    kind,
                    len_bytes[1],
                    len_bytes[2],
                    len_bytes[3],
                    0,
                    0,
                    0,
                    0,
                ]],
                false,
            )
        }
        // 7: Wrong-type handshake messages (ServerHello / Certificate / NST sent by client).
        7 => {
            let level = if sub & 1 == 0 {
                CryptoLevel::Initial
            } else {
                CryptoLevel::Handshake
            };
            let kind = [
                HandshakeType::SERVER_HELLO.get(),
                HandshakeType::ENCRYPTED_EXTENSIONS.get(),
                HandshakeType::CERTIFICATE.get(),
                HandshakeType::NEW_SESSION_TICKET.get(),
            ][usize::from((sub >> 1) % 4)];
            (level, vec![frame_message(kind, &[0, 0, 0, 0])], false)
        }
        // 8: Truncated ClientHello (half header or half body).
        8 => {
            let truncated = match sub % 3 {
                0 => vec![HandshakeType::CLIENT_HELLO.get(), 0x00],
                1 => vec![
                    HandshakeType::CLIENT_HELLO.get(),
                    0x00,
                    0x00,
                    0x40,
                    0x03,
                    0x03,
                ],
                _ => vec![HandshakeType::FINISHED.get(), 0x00, 0x00, 0x20, 0x11, 0x22],
            };
            let level = if sub % 3 == 2 {
                CryptoLevel::Handshake
            } else {
                CryptoLevel::Initial
            };
            (level, vec![truncated], false)
        }
        // 9: Arbitrary raw bytes from fuzz input.
        _ => {
            let level = [
                CryptoLevel::Initial,
                CryptoLevel::Handshake,
                CryptoLevel::OneRtt,
            ][usize::from(sub % 3)];
            let len = usize::from(input.byte() % 48);
            (level, vec![input.bytes(len).to_vec()], false)
        }
    }
}
