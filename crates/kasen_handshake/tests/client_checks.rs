//! The client checks on their own, against server messages written by hand:
//! the replies that no server of this crate sends, and what a handshake run
//! does not show (a ticket store that expires tickets hides a kept ticket of
//! lifetime zero).

mod common;

use bytes::Bytes;
use common::{now, pki::leaf_key};
use core::{cell::Cell, time::Duration};
use kasen_handshake::{
    alert::AlertDescription,
    cipher_suite::{CipherSuite, SupportedSuite},
    client::{
        ServerTarget,
        checks::{
            certificate::{
                AwaitingServerCertificate, AwaitingServerCertificateVerify, ServerSignatureError,
                VerifyServerCertificateError,
            },
            client_hello::{ClientHelloInput, ClientHelloToSend, client_hello},
            encrypted_extensions::{
                CheckEncryptedExtensionsError as EeError, ServerAuthentication,
            },
            new_session_ticket::{CheckPostHandshakeMessageError, check_post_handshake_message},
            server_hello::{
                AcceptedServerHello, CheckReplyError, CheckRetriedServerHelloError as RetriedError,
                HelloFieldError, RetryRequestError, SentRetryClientHello, ServerHelloError,
                ServerReply,
            },
        },
        offering::{Offer, VerifierSupport},
        ticket::StoredTicket,
    },
    clock::{Clock, ManualClock},
    extension::{
        ExtensionType, OpaqueData,
        alpn::{ProtocolName, ProtocolNameList},
        early_data::MaxEarlyDataSize,
    },
    handshake::ProtocolViolationError,
    message::{
        HandshakeMessage, MessageLimit, MessageLimits,
        certificate::CertificateEntry,
        client_hello::{ClientHelloExtension, codec::read_client_hello},
        codec::ReadHandshakeMessageHostExt as _,
        new_session_ticket::{
            NewSessionTicket, NewSessionTicketExtension, TicketLifetime, TicketNonce,
            codec::write_new_session_ticket,
        },
    },
    schedule::{CertificateVerifyError, ResumptionPsk},
    verify::{CertificateVerifier, SubjectPublicKey},
};
use nitori_crypto::{
    CompleteError, KeyExchange as _, NamedGroup, Secret, SignatureScheme, SignatureVerify as _,
};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use time::UtcDateTime;

/// Whether the client keeps a ticket of `len` bytes that lives `lifetime`
/// seconds.
fn kept(lifetime: u32, len: usize) -> bool {
    let ticket = NewSessionTicket::new(
        TicketLifetime::new(lifetime).unwrap(),
        0,
        TicketNonce::new(Bytes::from_static(b"nonce")).unwrap(),
        Bytes::from(vec![0; len]),
        Vec::new(),
    )
    .unwrap();
    let mut encoded = Vec::new();
    write_new_session_ticket(&mut encoded, &ticket);
    let limits = MessageLimits {
        new_session_ticket: MessageLimit::MAX,
        ..MessageLimits::default()
    };
    let message = encoded
        .as_slice()
        .sync_read_handshake_message_unpin(limits, None)
        .unwrap();
    check_post_handshake_message(&message).unwrap().is_some()
}

#[test]
fn a_ticket_of_lifetime_zero_is_discarded() {
    assert!(!kept(0, 6));
    assert!(kept(1, 6));
}

/// A host can raise the limit on the message so far that a ticket fits which
/// leaves the next ClientHello no room for its other extensions.
#[test]
fn a_ticket_too_long_for_a_client_hello_is_discarded() {
    assert!(kept(1, 32 * 1024));
    for len in [32 * 1024 + 1, 65_348, 65_535] {
        assert!(!kept(1, len), "{len}");
    }
}

fn protocol(name: &'static [u8]) -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(name)).unwrap()
}

const AES_128: u16 = 0x1301;
const AES_256: u16 = 0x1302;
const CHACHA20: u16 = 0x1303;
const SECP256R1: u16 = 0x0017;
const SECP384R1: u16 = 0x0018;
const X25519: u16 = 0x001d;

const RETRY_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

fn message(kind: u8, body: &[u8]) -> HandshakeMessage {
    let mut encoded = vec![kind];
    encoded.extend(&(body.len() as u32).to_be_bytes()[1..]);
    encoded.extend(body);
    encoded
        .as_slice()
        .sync_read_handshake_message_unpin(MessageLimits::default(), None)
        .unwrap()
}

fn block(extensions: &[(u16, &[u8])]) -> Vec<u8> {
    let mut block = Vec::new();
    for (kind, data) in extensions {
        block.extend(kind.to_be_bytes());
        block.extend((data.len() as u16).to_be_bytes());
        block.extend(*data);
    }
    let mut encoded = (block.len() as u16).to_be_bytes().to_vec();
    encoded.extend(block);
    encoded
}

fn server_hello(
    random: [u8; 32],
    echo: &[u8],
    suite: u16,
    extensions: &[(u16, &[u8])],
) -> HandshakeMessage {
    let mut body = vec![3, 3];
    body.extend(random);
    body.push(echo.len() as u8);
    body.extend(echo);
    body.extend(suite.to_be_bytes());
    body.push(0);
    body.extend(block(extensions));
    message(2, &body)
}

/// A ServerHello with the X25519 base point as its share, selecting the
/// first PSK when `psk`.
fn hello(suite: u16, psk: bool) -> HandshakeMessage {
    let mut share = vec![0, 0x1d, 0, 32, 9];
    share.resize(36, 0);
    let mut extensions: Vec<(u16, &[u8])> = vec![(43, &[3, 4]), (51, &share)];
    if psk {
        extensions.push((41, &[0, 0]));
    }
    server_hello([1; 32], &[], suite, &extensions)
}

/// A HelloRetryRequest asking for `group`, with a cookie when `cookie`.
fn retry(suite: u16, group: Option<u16>, cookie: bool) -> HandshakeMessage {
    let group = group.map(u16::to_be_bytes);
    let mut extensions: Vec<(u16, &[u8])> = vec![(43, &[3, 4])];
    if let Some(group) = &group {
        extensions.push((51, group));
    }
    if cookie {
        extensions.push((44, &[0, 1, 7]));
    }
    server_hello(RETRY_RANDOM, &[], suite, &extensions)
}

fn encrypted_extensions(extensions: &[(u16, &[u8])]) -> HandshakeMessage {
    message(8, &block(extensions))
}

const TRANSPORT_PARAMETERS: (u16, &[u8]) = (57, &[]);
const H3: (u16, &[u8]) = (16, &[0, 3, 2, b'h', b'3']);
const H9: (u16, &[u8]) = (16, &[0, 3, 2, b'h', b'9']);
const EARLY_DATA: (u16, &[u8]) = (42, &[]);

/// A first ClientHello offering three suites, an X25519 share and `offered`,
/// with a 0-RTT ticket of AES-128 and `h3` when `ticket`.
fn sent(ticket: bool, offered: &'static [u8], early_data: bool) -> ClientHelloToSend<AwsLcBackend> {
    sent_after(Duration::ZERO, ticket, offered, early_data)
}

/// [`sent`], `age` after the ticket was received.
fn sent_after(
    age: Duration,
    ticket: bool,
    offered: &'static [u8],
    early_data: bool,
) -> ClientHelloToSend<AwsLcBackend> {
    let suites = [
        CipherSuite::TLS_AES_128_GCM_SHA256,
        CipherSuite::TLS_AES_256_GCM_SHA384,
        CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
    ];
    let clock = ManualClock::<MutexSynchronization>::new(now() + age);
    sent_with(&suites, &clock, ticket, offered, early_data)
}

/// [`sent`], offering `suites` at the time of `clock`.
fn sent_with(
    suites: &[CipherSuite],
    clock: &impl Clock,
    ticket: bool,
    offered: &'static [u8],
    early_data: bool,
) -> ClientHelloToSend<AwsLcBackend> {
    let backend = AwsLcBackend;
    let group = |group| backend.named_group(group).unwrap();
    let offer = Offer::new(
        suites
            .iter()
            .map(|&suite| SupportedSuite::new(&backend, suite).unwrap())
            .collect(),
        vec![group(NamedGroup::X25519), group(NamedGroup::SECP256R1)],
        vec![group(NamedGroup::X25519)],
        vec![backend.signature_scheme(SignatureScheme::ED25519).unwrap()],
        false,
    )
    .unwrap();
    let ticket = ticket.then(|| StoredTicket {
        ticket: Bytes::from_static(b"ticket"),
        psk: ResumptionPsk::new(Secret::new(&[7; 32]).unwrap()),
        suite: CipherSuite::TLS_AES_128_GCM_SHA256,
        ticket_age_add: 0,
        lifetime: TicketLifetime::new(600).unwrap(),
        received_at: now(),
        early_data: true,
        application_protocol: Some(protocol(b"h3")),
        transport_parameters: Bytes::new(),
        identity: leaf_key(),
        authenticated_at: now(),
    });
    client_hello(
        backend,
        ClientHelloInput {
            target: ServerTarget::from_host_name("example.com").unwrap(),
            offer,
            transport_parameters: OpaqueData::new(Bytes::new()).unwrap(),
            application_protocols: Some(ProtocolNameList::new(vec![protocol(offered)]).unwrap()),
            ticket,
            early_data,
        },
        clock,
    )
    .unwrap()
}

/// RFC 9846 §4.3.10: 0-RTT goes with the ticket's application protocol, so
/// the hello must offer it again; and only when the caller asks.
#[test]
fn early_data_needs_the_protocol_of_the_ticket_and_the_caller() {
    assert!(sent(true, b"h3", true).early_data.is_some());
    assert!(sent(true, b"hq", true).early_data.is_none());
    assert!(sent(true, b"h3", false).early_data.is_none());
}

/// RFC 9846 §4.3.11.1: a ticket past its ticket_lifetime, 600 seconds here,
/// is not offered, whatever store it comes from.
#[test]
fn an_expired_ticket_is_not_offered() {
    for (age, offered) in [(599, true), (600, false)] {
        let hello = sent_after(Duration::from_secs(age), true, b"h3", true);
        assert_eq!(hello.sent.ticket().is_some(), offered);
        assert_eq!(hello.early_data.is_some(), offered);
        assert_eq!(
            hello
                .sent
                .offered()
                .has_extension(ExtensionType::PRE_SHARED_KEY),
            offered
        );
    }
}

#[test]
fn ticket_expiry_and_the_age_on_the_wire_use_the_same_time() {
    struct ExpiryClock {
        reads: Cell<usize>,
    }

    impl Clock for ExpiryClock {
        fn now(&self) -> UtcDateTime {
            let reads = self.reads.get();
            self.reads.set(reads + 1);
            now() + Duration::from_millis(if reads == 0 { 599_999 } else { 600_001 })
        }
    }

    let clock = ExpiryClock {
        reads: Cell::new(0),
    };
    let suites = [CipherSuite::TLS_AES_128_GCM_SHA256];
    let mut first = sent_with(&suites, &clock, true, b"h3", true);
    let hello = read_client_hello(&mut first.encoded).unwrap();
    let psk = hello.pre_shared_key().unwrap();
    assert_eq!(psk.identities()[0].obfuscated_ticket_age(), 599_999);
    assert!(
        hello
            .extensions()
            .contains(&ClientHelloExtension::EarlyData)
    );
    assert!(first.early_data.is_some());
    assert_eq!(clock.reads.get(), 1);
}

fn reply_error(ticket: bool, reply: HandshakeMessage) -> CheckReplyError {
    let sent = sent(ticket, b"h3", true).sent;
    sent.check_reply(&reply).err().unwrap()
}

#[test]
fn a_server_hello_that_does_not_fit_the_offer_is_refused() {
    use CheckReplyError::ServerHello;
    use ServerHelloError::Field;
    let version = server_hello([1; 32], &[], AES_128, &[(43, &[3, 3])]);
    assert!(matches!(
        reply_error(false, version),
        ServerHello {
            source: Field {
                source: HelloFieldError::Version { .. }
            }
        }
    ));
    let echo = server_hello([1; 32], &[7], AES_128, &[(43, &[3, 4])]);
    assert!(matches!(
        reply_error(false, echo),
        ServerHello {
            source: Field {
                source: HelloFieldError::SessionIdEcho
            }
        }
    ));
    // The PSK is of SHA-256.
    assert!(matches!(
        reply_error(true, hello(AES_256, true)),
        ServerHello {
            source: ServerHelloError::PskHash
        }
    ));
}

/// RFC 9846 §4.2.4, §9.2: a HelloRetryRequest exists only in TLS 1.3, which
/// requires supported_versions.
#[test]
fn a_retry_request_without_supported_versions_misses_an_extension() {
    let request = server_hello(RETRY_RANDOM, &[], AES_128, &[(51, &[0, 0x17])]);
    let error = reply_error(false, request);
    assert!(matches!(
        error,
        CheckReplyError::HelloRetryRequest {
            source: RetryRequestError::Field {
                source: HelloFieldError::Version { version: None }
            }
        }
    ));
    assert_eq!(error.alert(), AlertDescription::MISSING_EXTENSION);
}

#[test]
fn a_retry_request_that_changes_nothing_it_may_is_refused() {
    use CheckReplyError::HelloRetryRequest;
    for (ticket, early_data) in [(false, true), (true, false)] {
        let first = sent(ticket, b"h3", early_data).sent;
        assert_eq!(first.ticket().is_some(), ticket);
        assert!(!first.offered().has_extension(ExtensionType::EARLY_DATA));
        assert!(matches!(
            first.check_reply(&retry(AES_128, None, false)),
            Err(HelloRetryRequest {
                source: RetryRequestError::RetryWithoutChange
            })
        ));
    }
    assert!(matches!(
        reply_error(false, retry(AES_128, Some(X25519), false)),
        HelloRetryRequest {
            source: RetryRequestError::RetryGroup { .. }
        }
    ));
}

#[test]
fn a_retry_can_withdraw_early_data_alone() {
    let mut first = sent(true, b"h3", true);
    let original = read_client_hello(&mut first.encoded).unwrap();
    assert!(
        original
            .extensions()
            .contains(&ClientHelloExtension::EarlyData)
    );
    let Ok(ServerReply::HelloRetryRequest(checked)) =
        first.sent.check_reply(&retry(AES_128, None, false))
    else {
        panic!("a HelloRetryRequest");
    };
    assert!(checked.requested_group().is_none());
    assert!(!checked.has_cookie());

    let mut second = checked
        .client_hello(&ManualClock::<MutexSynchronization>::new(now()))
        .unwrap();
    let retried = read_client_hello(&mut second.encoded).unwrap();
    assert!(
        !retried
            .extensions()
            .contains(&ClientHelloExtension::EarlyData)
    );
    assert!(retried.pre_shared_key().is_some());
    assert_eq!(retried.key_share().unwrap(), original.key_share().unwrap());
    assert!(
        second
            .sent
            .check_server_hello(&hello(AES_128, true))
            .is_ok()
    );
}

#[test]
fn a_retry_can_withdraw_a_ticket_of_another_hash_alone() {
    let mut first = sent(true, b"h3", false);
    let original = read_client_hello(&mut first.encoded).unwrap();
    let Ok(ServerReply::HelloRetryRequest(checked)) =
        first.sent.check_reply(&retry(AES_256, None, false))
    else {
        panic!("a HelloRetryRequest");
    };
    let mut second = checked
        .client_hello(&ManualClock::<MutexSynchronization>::new(now()))
        .unwrap();
    let retried = read_client_hello(&mut second.encoded).unwrap();
    assert!(retried.pre_shared_key().is_none());
    assert_eq!(retried.key_share().unwrap(), original.key_share().unwrap());
    assert!(
        second
            .sent
            .check_server_hello(&hello(AES_256, false))
            .is_ok()
    );
}

#[test]
fn a_checked_retry_request_says_what_it_asks_for() {
    let checked = |group, cookie| {
        let first = sent(false, b"h3", false).sent;
        match first.check_reply(&retry(CHACHA20, group, cookie)) {
            Ok(ServerReply::HelloRetryRequest(checked)) => checked,
            _ => panic!("a HelloRetryRequest"),
        }
    };
    for (group, cookie) in [
        (Some(SECP256R1), false),
        (Some(SECP256R1), true),
        (None, true),
    ] {
        let checked = checked(group, cookie);
        assert_eq!(
            checked.cipher_suite(),
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256
        );
        assert_eq!(
            checked.requested_group().map(|group| group.algorithm()),
            group.map(|_| NamedGroup::SECP256R1)
        );
        assert_eq!(checked.has_cookie(), cookie);
    }
}

/// The second hello after a request of `suite` that carries a cookie only.
fn retried(suite: u16) -> SentRetryClientHello<AwsLcBackend> {
    let first = sent(true, b"h3", true).sent;
    let Ok(ServerReply::HelloRetryRequest(checked)) = first.check_reply(&retry(suite, None, true))
    else {
        panic!("a HelloRetryRequest");
    };
    checked
        .client_hello(&ManualClock::<MutexSynchronization>::new(now()))
        .unwrap()
        .sent
}

#[test]
fn the_reply_after_a_retry_keeps_to_the_retry() {
    let sent = retried(AES_128);
    assert!(!sent.offered().has_extension(ExtensionType::EARLY_DATA));
    assert!(sent.check_server_hello(&hello(AES_128, false)).is_ok());

    // TLS 1.3 is settled, so supported_versions is missing, whether or not the
    // block could hold it.
    for extensions in [&[(41, &[0, 0][..])][..], &[]] {
        let reply = server_hello([1; 32], &[], AES_128, extensions);
        let error = retried(AES_128).check_server_hello(&reply).err().unwrap();
        assert_eq!(error.alert(), AlertDescription::MISSING_EXTENSION);
    }

    let again = retry(AES_128, Some(SECP256R1), false);
    assert!(matches!(
        retried(AES_128).check_server_hello(&again),
        Err(RetriedError::SecondRetry)
    ));
    assert!(matches!(
        retried(AES_128).check_server_hello(&hello(CHACHA20, false)),
        Err(RetriedError::RetrySuite { .. })
    ));
}

/// The error of EncryptedExtensions after a ServerHello of `suite` to a
/// hello with a 0-RTT ticket when `ticket`.
fn extensions_error(
    ticket: bool,
    suite: u16,
    psk: bool,
    extensions: &[(u16, &[u8])],
) -> Option<EeError> {
    let first = sent(ticket, b"h3", true).sent;
    let Ok(ServerReply::ServerHello(AcceptedServerHello { checked, .. })) =
        first.check_reply(&hello(suite, psk))
    else {
        panic!("a ServerHello");
    };
    checked
        .check_encrypted_extensions(&encrypted_extensions(extensions))
        .err()
}

#[test]
fn encrypted_extensions_that_do_not_fit_are_refused() {
    let error = |extensions| extensions_error(false, AES_128, false, extensions);
    assert!(error(&[TRANSPORT_PARAMETERS, H3]).is_none());
    assert!(matches!(
        error(&[H3]),
        Some(EeError::MissingTransportParameters)
    ));
    assert!(matches!(
        error(&[TRANSPORT_PARAMETERS]),
        Some(EeError::NoApplicationProtocol)
    ));
    assert!(matches!(
        error(&[TRANSPORT_PARAMETERS, H9]),
        Some(EeError::UnofferedProtocol)
    ));

    let early = [TRANSPORT_PARAMETERS, H3, EARLY_DATA];
    assert!(extensions_error(true, AES_128, true, &early).is_none());
    assert!(matches!(
        extensions_error(true, AES_128, false, &early),
        Some(EeError::EarlyDataWithoutPsk)
    ));
    assert!(matches!(
        extensions_error(true, CHACHA20, true, &early),
        Some(EeError::EarlyDataCipherSuite { .. })
    ));
}

/// Accepts any chain as the holder of the leaf key.
struct AcceptLeaf;

impl CertificateVerifier for AcceptLeaf {
    type Error = !;
    type Verifying<'a> = core::future::Ready<Result<SubjectPublicKey, !>>;

    fn support(&self) -> VerifierSupport {
        VerifierSupport::new(Vec::new(), false)
    }

    fn verify<'a>(
        &'a self,
        _: &'a ServerTarget,
        _: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        core::future::ready(Ok(leaf_key()))
    }
}

/// The certificate branch of a hello offering Ed25519.
fn awaiting_certificate() -> AwaitingServerCertificate<AwsLcBackend> {
    let first = sent(false, b"h3", false).sent;
    let Ok(ServerReply::ServerHello(AcceptedServerHello { checked, .. })) =
        first.check_reply(&hello(AES_128, false))
    else {
        panic!("a ServerHello");
    };
    let extensions = encrypted_extensions(&[TRANSPORT_PARAMETERS, H3]);
    let parts = checked
        .check_encrypted_extensions(&extensions)
        .unwrap()
        .into_parts();
    let ServerAuthentication::Certificate(awaiting) = parts.authentication else {
        panic!("no PSK was offered");
    };
    awaiting
}

/// RFC 9846 §4.5.1.3: an empty Certificate does not reach the verifier.
#[test]
fn an_empty_server_certificate_is_a_decode_error() {
    let certificate = message(11, &[0, 0, 0, 0]);
    let error = common::ready(awaiting_certificate().certificate(&AcceptLeaf, &certificate))
        .err()
        .unwrap();
    assert!(matches!(error, VerifyServerCertificateError::NoCertificate));
    assert_eq!(error.alert(), AlertDescription::DECODE_ERROR);
}

/// [`awaiting_certificate`], after the Certificate.
fn certificate_verified() -> AwaitingServerCertificateVerify<AwsLcBackend> {
    // An empty context, and one entry of one byte without extensions.
    let certificate = message(11, &[0, 0, 0, 6, 0, 0, 1, 0, 0, 0]);
    common::ready(awaiting_certificate().certificate(&AcceptLeaf, &certificate)).unwrap()
}

/// RFC 9846 §4.5.2: the scheme of a CertificateVerify is one the hello
/// offered.
#[test]
fn a_certificate_verify_of_an_unoffered_scheme_is_refused() {
    let error = |scheme: [u8; 2]| {
        let verify = message(15, &[scheme[0], scheme[1], 0, 1, 0]);
        certificate_verified()
            .certificate_verify(&verify)
            .err()
            .unwrap()
    };
    // ecdsa_secp256r1_sha256.
    assert!(matches!(
        error([0x04, 0x03]),
        ServerSignatureError::UnofferedScheme { .. }
    ));
    // ed25519, offered, so the signature is what fails.
    assert!(matches!(
        error([0x08, 0x07]),
        ServerSignatureError::CertificateVerify {
            source: CertificateVerifyError::Signature { .. }
        }
    ));
}

/// RFC 9846 §4.2.3, §4.2.4: a suite the client supports but did not offer.
#[test]
fn a_suite_that_was_not_offered_is_refused() {
    let error = |reply| {
        let suites = [
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_AES_256_GCM_SHA384,
        ];
        let clock = ManualClock::<MutexSynchronization>::new(now());
        let sent = sent_with(&suites, &clock, false, b"h3", false).sent;
        sent.check_reply(&reply).err().unwrap()
    };
    let server_hello = error(hello(CHACHA20, false));
    assert!(matches!(
        server_hello,
        CheckReplyError::ServerHello {
            source: ServerHelloError::Field {
                source: HelloFieldError::UnofferedSuite { .. }
            }
        }
    ));
    assert_eq!(server_hello.alert(), AlertDescription::ILLEGAL_PARAMETER);
    let request = error(retry(CHACHA20, Some(SECP256R1), false));
    assert!(matches!(
        request,
        CheckReplyError::HelloRetryRequest {
            source: RetryRequestError::Field {
                source: HelloFieldError::UnofferedSuite { .. }
            }
        }
    ));
    assert_eq!(request.alert(), AlertDescription::ILLEGAL_PARAMETER);
}

/// The client offers PSKs with (EC)DHE only, so a ServerHello needs a share
/// with a PSK and without one.
#[test]
fn a_server_hello_without_a_share_is_refused() {
    let without = server_hello([1; 32], &[], AES_128, &[(43, &[3, 4])]);
    let error = reply_error(false, without);
    assert!(matches!(
        error,
        CheckReplyError::ServerHello {
            source: ServerHelloError::MissingServerShare
        }
    ));
    // (EC)DHE requires the extension (RFC 9846 §9.2, §6.2).
    assert_eq!(error.alert(), AlertDescription::MISSING_EXTENSION);
    let with_psk = server_hello([1; 32], &[], AES_128, &[(43, &[3, 4]), (41, &[0, 0])]);
    let error = reply_error(true, with_psk);
    assert!(matches!(
        error,
        CheckReplyError::ServerHello {
            source: ServerHelloError::PskWithoutServerShare
        }
    ));
    // RFC 9846 §4.3.11 names the alert.
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
}

/// RFC 9846 §4.3.8: the server's share is of the group of a share of the
/// client, not only of a group it listed.
#[test]
fn a_server_share_of_a_group_without_a_client_share_is_refused() {
    let mut share = vec![0, 0x17, 0, 65, 4];
    share.resize(4 + 65, 1);
    let reply = server_hello([1; 32], &[], AES_128, &[(43, &[3, 4]), (51, &share)]);
    let error = reply_error(false, reply);
    assert!(matches!(
        error,
        CheckReplyError::ServerHello {
            source: ServerHelloError::UnsharedGroup {
                group: NamedGroup::SECP256R1
            }
        }
    ));
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
}

/// RFC 9846 §7.4.2, §4.3.8.2: an X25519 share that gives a shared secret of
/// zeros, and one that is not 32 bytes long. Both are well formed but
/// invalid, which calls for illegal_parameter (§6).
#[test]
fn an_invalid_server_share_is_refused() {
    let zeros = [&[0, 0x1d, 0, 32][..], &[0; 32]].concat();
    let short = [&[0, 0x1d, 0, 16][..], &[9; 16]].concat();
    for share in [zeros, short] {
        let reply = server_hello([1; 32], &[], AES_128, &[(43, &[3, 4]), (51, &share)]);
        let error = reply_error(false, reply);
        assert!(matches!(
            error,
            CheckReplyError::ServerHello {
                source: ServerHelloError::KeyExchange {
                    source: CompleteError::InvalidPeerShare { .. }
                }
            }
        ));
        assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    }
}

/// RFC 9846 §4.3.11: the client offered one PSK, of index 0.
#[test]
fn a_psk_index_out_of_range_is_refused() {
    let mut share = vec![0, 0x1d, 0, 32, 9];
    share.resize(4 + 32, 0);
    let extensions: [(u16, &[u8]); 3] = [(43, &[3, 4]), (51, &share), (41, &[0, 1])];
    let error = reply_error(true, server_hello([1; 32], &[], AES_128, &extensions));
    assert!(matches!(
        error,
        CheckReplyError::ServerHello {
            source: ServerHelloError::Psk { .. }
        }
    ));
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
}

/// RFC 9846 §4.3.8: a HelloRetryRequest asks for a group of the client's
/// supported_groups.
#[test]
fn a_retry_request_for_a_group_that_was_not_offered_is_refused() {
    let error = reply_error(false, retry(AES_128, Some(SECP384R1), false));
    assert!(matches!(
        error,
        CheckReplyError::HelloRetryRequest {
            source: RetryRequestError::RetryGroup {
                group: NamedGroup::SECP384R1
            }
        }
    ));
    assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
}

/// RFC 9001 §4.6.1 excepts no ticket: max_early_data_size is checked also in
/// one that is discarded.
#[test]
fn a_discarded_ticket_with_another_early_data_size_is_a_protocol_violation() {
    let check = |size| {
        let ticket = NewSessionTicket::new(
            TicketLifetime::new(0).unwrap(),
            0,
            TicketNonce::new(Bytes::from_static(b"nonce")).unwrap(),
            Bytes::from_static(b"ticket"),
            vec![NewSessionTicketExtension::EarlyData(size)],
        )
        .unwrap();
        let mut encoded = Vec::new();
        write_new_session_ticket(&mut encoded, &ticket);
        let message = encoded
            .as_slice()
            .sync_read_handshake_message_unpin(MessageLimits::default(), None)
            .unwrap();
        check_post_handshake_message(&message)
    };
    assert!(matches!(check(MaxEarlyDataSize::QUIC), Ok(None)));
    assert!(matches!(
        check(MaxEarlyDataSize::new(1024)),
        Err(CheckPostHandshakeMessageError::Violation {
            source: ProtocolViolationError::MaxEarlyDataSize { .. }
        })
    ));
}
