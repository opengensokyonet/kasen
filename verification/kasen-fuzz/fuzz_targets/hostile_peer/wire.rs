//! Independent RFC 8446 / RFC 9001 TLS handshake wire parsers.
//!
//! These helpers parse framed handshake byte streams directly from the wire
//! specification without reusing `kasen_handshake`'s own codecs.

use kasen_handshake::message::HandshakeType;

/// Splits a buffer of framed TLS handshake messages into individual messages.
pub fn split_messages(mut bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while bytes.len() >= 4 {
        let len = u32::from_be_bytes([0, bytes[1], bytes[2], bytes[3]]) as usize;
        let end = (4 + len).min(bytes.len());
        out.push(bytes[..end].to_vec());
        bytes = &bytes[end..];
    }
    if !bytes.is_empty() {
        out.push(bytes.to_vec());
    }
    out
}

/// Independent RFC 8446 parser extracting `(named_group, key_exchange)` pairs
/// from the `key_share` (51) extension of a framed `ClientHello`, without
/// calling `kasen_handshake::message::client_hello::codec::read_client_hello`.
pub fn wire_client_hello_key_shares(ch: &[u8]) -> Option<Vec<(u16, Vec<u8>)>> {
    if ch.len() < 4 || ch[0] != HandshakeType::CLIENT_HELLO.get() {
        return None;
    }
    let body_len = u32::from_be_bytes([0, ch[1], ch[2], ch[3]]) as usize;
    let body = ch.get(4..4 + body_len)?;
    // legacy_version (2) + random (32)
    let mut pos = 34;
    let sid_len = usize::from(*body.get(pos)?);
    pos += 1 + sid_len;
    let suites_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos += 2 + suites_len;
    let comp_len = usize::from(*body.get(pos)?);
    pos += 1 + comp_len;
    let exts_len = usize::from(u16::from_be_bytes([*body.get(pos)?, *body.get(pos + 1)?]));
    pos += 2;
    let mut exts = body.get(pos..pos + exts_len)?;
    while exts.len() >= 4 {
        let kind = u16::from_be_bytes([exts[0], exts[1]]);
        let len = usize::from(u16::from_be_bytes([exts[2], exts[3]]));
        let data = exts.get(4..4 + len)?;
        exts = &exts[4 + len..];
        if kind == 51 {
            let list_len = usize::from(u16::from_be_bytes([*data.first()?, *data.get(1)?]));
            let mut entries = data.get(2..2 + list_len)?;
            let mut shares = Vec::new();
            while entries.len() >= 4 {
                let group = u16::from_be_bytes([entries[0], entries[1]]);
                let klen = usize::from(u16::from_be_bytes([entries[2], entries[3]]));
                let key = entries.get(4..4 + klen)?;
                shares.push((group, key.to_vec()));
                entries = &entries[4 + klen..];
            }
            return Some(shares);
        }
    }
    None
}

/// Independent RFC 9001 §8.4 wire check: returns `true` if `initial_stream`
/// delivered to a server contains any `ClientHello` (initial or post-HRR) with
/// a non-empty `legacy_session_id`.
pub fn wire_server_input_has_quic_violation(mut initial_stream: &[u8]) -> bool {
    while initial_stream.len() >= 4 {
        let msg_type = initial_stream[0];
        let body_len =
            u32::from_be_bytes([0, initial_stream[1], initial_stream[2], initial_stream[3]])
                as usize;
        let end = (4 + body_len).min(initial_stream.len());
        let body = &initial_stream[4..end];
        if msg_type == HandshakeType::CLIENT_HELLO.get() && body.len() >= 35 && body[34] > 0 {
            return true;
        }
        initial_stream = &initial_stream[end..];
    }
    false
}

/// Independent RFC 9001 §4.4 / §4.6.1 wire check: returns `true` if
/// `one_rtt_stream` delivered to a client contains a post-handshake
/// `CertificateRequest` (13) or a `NewSessionTicket` (4) carrying an
/// `early_data` (42) extension with `max_early_data_size != 0xffffffff`.
pub fn wire_client_input_has_quic_violation(mut one_rtt_stream: &[u8]) -> bool {
    while one_rtt_stream.len() >= 4 {
        let msg_type = one_rtt_stream[0];
        let body_len =
            u32::from_be_bytes([0, one_rtt_stream[1], one_rtt_stream[2], one_rtt_stream[3]])
                as usize;
        if msg_type == HandshakeType::CERTIFICATE_REQUEST.get() {
            return true;
        }
        let end = (4 + body_len).min(one_rtt_stream.len());
        let body = &one_rtt_stream[4..end];
        if msg_type == HandshakeType::NEW_SESSION_TICKET.get()
            && nst_has_invalid_early_data_size(body)
        {
            return true;
        }
        one_rtt_stream = &one_rtt_stream[end..];
    }
    false
}

fn nst_has_invalid_early_data_size(body: &[u8]) -> bool {
    // ticket_lifetime (4) + ticket_age_add (4)
    let mut pos = 8;
    let Some(&nonce_len) = body.get(pos) else {
        return false;
    };
    pos += 1 + usize::from(nonce_len);
    let Some(&[t0, t1]) = body.get(pos..pos + 2) else {
        return false;
    };
    pos += 2 + usize::from(u16::from_be_bytes([t0, t1]));
    let Some(&[e0, e1]) = body.get(pos..pos + 2) else {
        return false;
    };
    let exts_len = usize::from(u16::from_be_bytes([e0, e1]));
    pos += 2;
    let Some(mut exts) = body.get(pos..pos + exts_len) else {
        return false;
    };
    while exts.len() >= 4 {
        let kind = u16::from_be_bytes([exts[0], exts[1]]);
        let len = usize::from(u16::from_be_bytes([exts[2], exts[3]]));
        let Some(data) = exts.get(4..4 + len) else {
            return false;
        };
        if kind == 42 && len == 4 && data != [0xff, 0xff, 0xff, 0xff] {
            return true;
        }
        exts = &exts[4 + len..];
    }
    false
}
