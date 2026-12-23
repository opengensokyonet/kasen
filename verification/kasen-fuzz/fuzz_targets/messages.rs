//! Read arbitrary content as each TLS handshake message, and compare what is
//! accepted with an independent check of the protocol's encoding rules.
//!
//! Input layout:
//!
//! - octet 0: bits 0-3 the message (see [`Kind`]); bit 4 set takes the rest
//!   as the whole message, header included, and clear takes it as the body
//!   and puts a correct header before it;
//! - the rest: the message or its body.
//!
//! Properties:
//!
//! - a reader accepts exactly the inputs the reference accepts, and fails with
//!   the alert of one of the rules the reference finds broken, so of that rule
//!   when there is one (section numbers are those of RFC 9846, the revision of
//!   RFC 8446, unless another RFC is named);
//! - an accepted message takes exactly its header and body from the source,
//!   is written back to the same octets (but for a ticket_lifetime above
//!   seven days, which reads as seven days, §4.7.1, and server names of
//!   unknown types, which are left out, §9.3), states that length in
//!   `encoded_len`, reads back as the same value, and its fields are accepted
//!   by the constructor of the message.
#![no_main]

#[path = "messages/reference.rs"]
mod reference;

use bytes::Bytes;
use kasen_handshake::alert::AlertDescription;
use kasen_handshake::message::{
    certificate::{Certificate, CertificateFormat, codec as certificate},
    certificate_request::{CertificateRequest, codec as certificate_request},
    certificate_verify::{CertificateVerify, codec as certificate_verify},
    client_hello::{ClientHello, codec as client_hello},
    encrypted_extensions::{EncryptedExtensions, codec as encrypted_extensions},
    finished::codec as finished,
    message_hash::codec as message_hash,
    new_session_ticket::{NewSessionTicket, codec as new_session_ticket},
    server_hello::{HelloRetryRequest, ServerHello, ServerHelloMessage, codec as server_hello},
};
use libfuzzer_sys::fuzz_target;
use nitori_crypto::HashAlgorithm;
use reference::Kind;

/// Reads `message` with `read`, and checks the result against the reference:
/// the alert of a rejection, and the written form of what is accepted against
/// `message`.
fn check<T, E>(
    kind: Kind,
    message: &Bytes,
    read: impl Fn(&mut Bytes) -> Result<T, E>,
    alert: impl Fn(&E) -> AlertDescription,
    write: impl Fn(&mut Vec<u8>, &T),
    encoded_len: impl Fn(&T) -> usize,
    rebuild: impl Fn(&T) -> T,
) where
    T: PartialEq + core::fmt::Debug,
    E: core::fmt::Debug,
{
    let expected = reference::message(kind, message);
    let mut source = message.clone();
    let result = read(&mut source);
    let (value, expected) = match (result, expected) {
        (Ok(value), Ok(expected)) => (value, expected),
        (Err(error), Err(rules)) => {
            let alert = alert(&error).get();
            assert!(
                rules.iter().any(|rule| rule.alert == alert),
                "{error:?} is alert {alert}, the reference {:?}",
                rules
                    .iter()
                    .map(|rule| (rule.alert, rule.text))
                    .collect::<Vec<_>>()
            );
            return;
        }
        (result, expected) => panic!(
            "{kind:?}: the reader gives {result:?}, the reference {:?}",
            expected.map(|expected| expected.len)
        ),
    };
    assert_eq!(message.len() - source.len(), expected.len, "{value:?}");
    let mut written = Vec::new();
    write(&mut written, &value);
    assert_eq!(written, expected.written, "{value:?}");
    assert_eq!(encoded_len(&value), written.len(), "{value:?}");
    let mut again = Bytes::from(written);
    let second = read(&mut again).expect("the written message reads");
    assert_eq!(second, value);
    assert!(again.is_empty());
    assert_eq!(rebuild(&value), value);
}

fuzz_target!(|data: &[u8]| {
    let [selector, rest @ ..] = data else {
        return;
    };
    let kind = Kind::of(selector & 15);
    let message = if selector & 16 != 0 {
        Bytes::copy_from_slice(rest)
    } else {
        if rest.len() > 0xff_ffff {
            return;
        }
        let mut message = vec![kind.handshake_type()];
        message.extend_from_slice(&(rest.len() as u32).to_be_bytes()[1..]);
        message.extend_from_slice(rest);
        Bytes::from(message)
    };

    match kind {
        Kind::ClientHello => check(
            kind,
            &message,
            client_hello::read_client_hello,
            |error| error.alert(),
            client_hello::write_client_hello,
            ClientHello::encoded_len,
            |hello| {
                ClientHello::new(
                    hello.legacy_version(),
                    *hello.random(),
                    *hello.legacy_session_id(),
                    hello.cipher_suites().clone(),
                    hello.extensions().to_vec(),
                )
                .expect("a ClientHello that was read")
            },
        ),
        Kind::ServerHello => check(
            kind,
            &message,
            server_hello::read_server_hello_message,
            |error| error.alert(),
            |dst, message| match message {
                ServerHelloMessage::ServerHello(hello) => {
                    server_hello::write_server_hello(dst, hello);
                }
                ServerHelloMessage::HelloRetryRequest(retry) => {
                    server_hello::write_hello_retry_request(dst, retry);
                }
            },
            |message| match message {
                ServerHelloMessage::ServerHello(hello) => hello.encoded_len(),
                ServerHelloMessage::HelloRetryRequest(retry) => retry.encoded_len(),
            },
            |message| match message {
                ServerHelloMessage::ServerHello(hello) => ServerHelloMessage::ServerHello(
                    ServerHello::new(
                        hello.legacy_version(),
                        *hello.random(),
                        *hello.legacy_session_id_echo(),
                        hello.cipher_suite(),
                        hello.extensions().to_vec(),
                    )
                    .expect("a ServerHello that was read"),
                ),
                ServerHelloMessage::HelloRetryRequest(retry) => {
                    ServerHelloMessage::HelloRetryRequest(
                        HelloRetryRequest::new(
                            retry.legacy_version(),
                            *retry.legacy_session_id_echo(),
                            retry.cipher_suite(),
                            retry.extensions().to_vec(),
                        )
                        .expect("a HelloRetryRequest that was read"),
                    )
                }
            },
        ),
        Kind::EncryptedExtensions => check(
            kind,
            &message,
            encrypted_extensions::read_encrypted_extensions,
            |error| error.alert(),
            encrypted_extensions::write_encrypted_extensions,
            EncryptedExtensions::encoded_len,
            |value| {
                EncryptedExtensions::new(value.extensions().to_vec())
                    .expect("EncryptedExtensions that was read")
            },
        ),
        Kind::CertificateRequest => check(
            kind,
            &message,
            certificate_request::read_certificate_request,
            |error| error.alert(),
            certificate_request::write_certificate_request,
            CertificateRequest::encoded_len,
            |value| {
                CertificateRequest::new(
                    value.certificate_request_context().clone(),
                    value.extensions().to_vec(),
                )
                .expect("a CertificateRequest that was read")
            },
        ),
        Kind::X509Certificate | Kind::RawPublicKeyCertificate => {
            let format = if kind == Kind::X509Certificate {
                CertificateFormat::X509
            } else {
                CertificateFormat::RawPublicKey
            };
            check(
                kind,
                &message,
                |src| certificate::read_certificate(src, format),
                |error| error.alert(),
                certificate::write_certificate,
                Certificate::encoded_len,
                |value| {
                    Certificate::new(
                        value.certificate_request_context().clone(),
                        value.certificates().clone(),
                    )
                    .expect("a Certificate that was read")
                },
            );
        }
        Kind::CertificateVerify => check(
            kind,
            &message,
            certificate_verify::read_certificate_verify,
            |error| error.alert(),
            certificate_verify::write_certificate_verify,
            CertificateVerify::encoded_len,
            |value| {
                CertificateVerify::new(value.algorithm(), value.signature().clone())
                    .expect("a CertificateVerify that was read")
            },
        ),
        Kind::NewSessionTicket => check(
            kind,
            &message,
            new_session_ticket::read_new_session_ticket,
            |error| error.alert(),
            new_session_ticket::write_new_session_ticket,
            NewSessionTicket::encoded_len,
            |value| {
                NewSessionTicket::new(
                    value.ticket_lifetime(),
                    value.ticket_age_add(),
                    value.ticket_nonce().clone(),
                    value.ticket().clone(),
                    value.extensions().to_vec(),
                )
                .expect("a NewSessionTicket that was read")
            },
        ),
        Kind::FinishedSha256 | Kind::FinishedSha384 => {
            let hash = if kind == Kind::FinishedSha256 {
                HashAlgorithm::Sha256
            } else {
                HashAlgorithm::Sha384
            };
            check(
                kind,
                &message,
                |src| finished::read_finished(src, hash),
                |error| error.alert(),
                finished::write_finished,
                |value| value.encoded_len(),
                Clone::clone,
            );
        }
        Kind::MessageHash => check(
            kind,
            &message,
            |src| message_hash::read_message_hash(src, HashAlgorithm::Sha256),
            |error| error.alert(),
            message_hash::write_message_hash,
            |value| value.encoded_len(),
            Clone::clone,
        ),
    }
});
