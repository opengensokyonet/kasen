//! Active keyless TLS 1.3 server impersonator for autonomous fuzzing.
//!
//! Completes an ephemeral key exchange against the client's `ClientHello` and
//! computes a transcript-valid `ServerFinished` without possessing the trusted
//! leaf certificate's private key. Uses an independent RFC 8446 parser and key
//! schedule rather than `kasen_handshake`'s own codecs or schedule. Any client
//! that completes against a flight generated here violates R4.

use crate::common::{pki, ready};
use crate::messages::{ext_block, frame_message, server_hello_raw, untrusted_leaf_der};
use crate::model::Input;
use crate::wire::wire_client_hello_key_shares;
use kasen_handshake::{
    cipher_suite::CipherSuite, crypto_stream::CryptoLevel, message::HandshakeType,
};
use nitori_crypto::{
    ExpandLength, Hash, HashAlgorithm, Hkdf, Hmac, KeyExchange, NamedGroup, RunningHash, Secret,
    SignatureScheme, SigningKey, Supported,
};
use nitori_crypto_aws_lc::AwsLcBackend;

/// Frames a single X.509 certificate entry as a TLS 1.3 `Certificate` message.
fn certificate_message(der: &[u8]) -> Vec<u8> {
    let entry_len = (3 + der.len() + 2) as u32;
    let mut body = vec![0];
    body.extend_from_slice(&entry_len.to_be_bytes()[1..]);
    body.extend_from_slice(&(der.len() as u32).to_be_bytes()[1..]);
    body.extend_from_slice(der);
    body.extend_from_slice(&[0, 0]);
    frame_message(HandshakeType::CERTIFICATE.get(), &body)
}

fn expand_label(
    hash: Supported<AwsLcBackend, HashAlgorithm>,
    secret: &Secret,
    label: &[u8],
    context: &[u8],
    len: ExpandLength,
) -> Secret {
    let length = u16::from(len.get()).to_be_bytes();
    let label_len = [(6 + label.len()) as u8];
    let context_len = [context.len() as u8];
    AwsLcBackend.expand(
        hash,
        secret,
        &[&length, &label_len, b"tls13 ", label, &context_len, context],
        len,
    )
}

/// Synthesizes a TLS 1.3 server flight (`ServerHello`, `EncryptedExtensions`,
/// optional `Certificate` + `CertificateVerify`, and a transcript-valid
/// `ServerFinished`) using an ephemeral key exchange against `client_hello`,
/// without possessing the trusted leaf certificate's private key.
pub fn forged_server_flight(
    client_hello: &[u8],
    variant: u8,
    input: &mut Input<'_>,
) -> Option<Vec<(CryptoLevel, Vec<u8>)>> {
    let shares = wire_client_hello_key_shares(client_hello)?;
    let (group, peer_share) = shares.into_iter().find_map(|(raw_group, bytes)| {
        let supported = AwsLcBackend.named_group(NamedGroup::new(raw_group))?;
        Some((supported, bytes))
    })?;
    let (server_share, shared) =
        KeyExchange::server_share(&AwsLcBackend, group, &peer_share).ok()?;

    let mut key_share_ext = Vec::with_capacity(4 + server_share.as_bytes().len());
    key_share_ext.extend_from_slice(&group.algorithm().get().to_be_bytes());
    key_share_ext.extend_from_slice(&(server_share.as_bytes().len() as u16).to_be_bytes());
    key_share_ext.extend_from_slice(server_share.as_bytes());
    let server_hello = server_hello_raw(
        [0x42; 32],
        &[],
        CipherSuite::TLS_AES_128_GCM_SHA256.get(),
        &[(43, &[3, 4]), (51, &key_share_ext)],
    );

    let sha256 = AwsLcBackend.hash_algorithm(HashAlgorithm::Sha256)?;
    let len32 = ExpandLength::hash_len(HashAlgorithm::Sha256);
    let empty_hash = Hash::start(&AwsLcBackend, sha256).finish();
    let zeros = [0u8; 32];
    let early = AwsLcBackend.extract(sha256, &zeros, &zeros);
    let derived = expand_label(sha256, &early, b"derived", empty_hash.as_bytes(), len32);
    let handshake = AwsLcBackend.extract(sha256, derived.as_bytes(), shared.as_bytes());

    let mut transcript = Hash::start(&AwsLcBackend, sha256);
    transcript.update(client_hello);
    transcript.update(&server_hello);
    let sh_hash = transcript.clone().finish();
    let server_hs_traffic = expand_label(
        sha256,
        &handshake,
        b"s hs traffic",
        sh_hash.as_bytes(),
        len32,
    );
    let finished_key = expand_label(sha256, &server_hs_traffic, b"finished", &[], len32);

    let h3 = [0x00, 0x03, 0x02, b'h', b'3'];
    let mut ee_exts: Vec<(u16, &[u8])> = vec![(57, b"server parameters"), (16, &h3)];
    if variant & 0x08 != 0 {
        ee_exts.push((42, &[]));
    }
    let ee = frame_message(
        HandshakeType::ENCRYPTED_EXTENSIONS.get(),
        &ext_block(&ee_exts),
    );
    transcript.update(&ee);

    let mut flight = vec![
        (CryptoLevel::Initial, server_hello),
        (CryptoLevel::Handshake, ee),
    ];

    let build_cv = |scheme: [u8; 2], sig: &[u8]| {
        let mut body = Vec::with_capacity(4 + sig.len());
        body.extend_from_slice(&scheme);
        body.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        body.extend_from_slice(sig);
        frame_message(HandshakeType::CERTIFICATE_VERIFY.get(), &body)
    };
    let sign_transcript = |hash_bytes: &[u8]| {
        let mut content = Vec::with_capacity(64 + 33 + 1 + hash_bytes.len());
        content.extend_from_slice(&[0x20; 64]);
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        content.push(0);
        content.extend_from_slice(hash_bytes);
        ready(pki::key(99).sign(SignatureScheme::ED25519, &content)).unwrap()
    };

    match variant % 5 {
        // Trusted leaf certificate + bogus Ed25519 signature bytes + valid Finished.
        0 => {
            let cert = certificate_message(&pki::leaf());
            transcript.update(&cert);
            let mut sig = [0x55u8; 64];
            let tweak = input.byte();
            sig[0] ^= tweak;
            let cv = build_cv([0x08, 0x07], &sig);
            transcript.update(&cv);
            flight.push((CryptoLevel::Handshake, cert));
            flight.push((CryptoLevel::Handshake, cv));
        }
        // Trusted leaf certificate + mismatched signature scheme + valid Finished.
        1 => {
            let cert = certificate_message(&pki::leaf());
            transcript.update(&cert);
            let cv = build_cv([0x04, 0x03], &[0x33; 64]);
            transcript.update(&cv);
            flight.push((CryptoLevel::Handshake, cert));
            flight.push((CryptoLevel::Handshake, cv));
        }
        // Untrusted self-signed certificate + valid signature under its own key + valid Finished.
        2 => {
            let cert = certificate_message(&untrusted_leaf_der());
            transcript.update(&cert);
            let digest = transcript.clone().finish();
            let sig = sign_transcript(digest.as_bytes());
            let cv = build_cv([0x08, 0x07], sig.as_bytes());
            transcript.update(&cv);
            flight.push((CryptoLevel::Handshake, cert));
            flight.push((CryptoLevel::Handshake, cv));
        }
        // Omit Certificate and CertificateVerify altogether; send valid Finished directly.
        3 => {}
        // Trusted leaf certificate + syntactically valid Ed25519 signature by wrong key + valid Finished.
        _ => {
            let cert = certificate_message(&pki::leaf());
            transcript.update(&cert);
            let digest = transcript.clone().finish();
            let sig = sign_transcript(digest.as_bytes());
            let cv = build_cv([0x08, 0x07], sig.as_bytes());
            transcript.update(&cv);
            flight.push((CryptoLevel::Handshake, cert));
            flight.push((CryptoLevel::Handshake, cv));
        }
    }

    let verify_data = Hmac::sign(
        &AwsLcBackend,
        sha256,
        finished_key.as_bytes(),
        transcript.finish().as_bytes(),
    );
    let finished = frame_message(HandshakeType::FINISHED.get(), verify_data.as_bytes());
    flight.push((CryptoLevel::Handshake, finished));
    Some(flight)
}
