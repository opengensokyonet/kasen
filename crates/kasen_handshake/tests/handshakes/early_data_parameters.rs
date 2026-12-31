//! 0-RTT acceptance requires the ticket's exact cipher suite and ALPN
//! (RFC 8446/9846 §4.2.10), while ordinary PSK resumption only needs the same
//! hash.

use super::*;
use kasen_handshake::{
    key_log::{KeyLog, KeyLogLabel},
    verify::CertificateVerifier,
};
use nitori_crypto::{Hkdf as _, Hmac as _, RunningHash as _, Secret};

#[derive(Default)]
struct ServerHandshakeSecret(Mutex<Option<Vec<u8>>>);

impl KeyLog for ServerHandshakeSecret {
    fn log(&self, label: KeyLogLabel, _client_random: &HelloRandom, secret: &[u8]) {
        if label == KeyLogLabel::ServerHandshakeTrafficSecret {
            *self.0.lock().unwrap() = Some(secret.to_vec());
        }
    }
}

fn sha256_algorithm() -> nitori_crypto::Supported<AwsLcBackend, HashAlgorithm> {
    nitori_crypto::Hash::hash_algorithm(&AwsLcBackend, HashAlgorithm::Sha256).unwrap()
}

fn sha256(parts: &[&[u8]]) -> Vec<u8> {
    let mut running = nitori_crypto::Hash::start(&AwsLcBackend, sha256_algorithm());
    for part in parts {
        running.update(part);
    }
    running.finish().as_bytes().to_vec()
}

fn verify_data(base: &[u8], transcript_hash: &[u8]) -> Vec<u8> {
    let label: &[u8] = b"tls13 finished";
    let key = AwsLcBackend.expand(
        sha256_algorithm(),
        &Secret::new(base).unwrap(),
        &[&32u16.to_be_bytes(), &[label.len() as u8], label, &[0]],
        ExpandLength::new(32).unwrap(),
    );
    AwsLcBackend
        .sign(sha256_algorithm(), key.as_bytes(), transcript_hash)
        .as_bytes()
        .to_vec()
}

fn h2() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h2")).unwrap()
}

/// Appends `early_data` to `EncryptedExtensions` in a resumed handshake
/// (no HRR) and recomputes the server's `Finished` over `initial` (`[CH, SH]`).
fn inject_early_data_resumed(bytes: &mut Vec<u8>, initial: &[Vec<u8>], secret: &[u8]) {
    let found = messages(bytes);
    let mut changed = Vec::new();
    let mut transcript = Vec::new();
    for message in initial {
        transcript.extend(message);
    }
    for (message_type, range) in found {
        let mut message = bytes[range].to_vec();
        if message_type == HandshakeType::ENCRYPTED_EXTENSIONS {
            message.extend([0, 42, 0, 0]);
            let len = u32::from_be_bytes([0, message[1], message[2], message[3]]) + 4;
            message[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
            let block = u16::from_be_bytes([message[4], message[5]]) + 4;
            message[4..6].copy_from_slice(&block.to_be_bytes());
        } else if message_type == HandshakeType::FINISHED {
            let data = verify_data(secret, &sha256(&[&transcript]));
            message.truncate(4);
            message.extend(data);
        }
        transcript.extend(&message);
        changed.extend(message);
    }
    *bytes = changed;
}

type ClientEnd = Result<
    (),
    HandshakeError<ClientAlertError<<pki::Verifier as CertificateVerifier>::Error>, Fault>,
>;

struct ResumptionRun {
    server_ok: bool,
    server_events: Vec<ServerEvent>,
    client_events: Vec<ClientEvent>,
    client_end: Option<ClientEnd>,
}

fn run_resumption_with_tampered_ee(
    endpoints: &Endpoints,
    client_suites: Vec<CipherSuite>,
    server_suites: Vec<CipherSuite>,
    client_protocols: Vec<ProtocolName<Bytes>>,
    server_protocols: Vec<ProtocolName<Bytes>>,
    inject_early_data: bool,
) -> ResumptionRun {
    let secret = Arc::new(ServerHandshakeSecret::default());
    let mut targets = SniTargets::new();
    targets.insert("example.com", "web", server_protocols);
    let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
    let server = ServerHandshake::new(
        AwsLcBackend,
        PreferenceTable::new(
            server_suites,
            endpoints.server_groups.clone(),
            endpoints.group_preference,
        ),
        endpoints.server_tickets.clone(),
        PassThroughLayers,
        targets,
        identity,
        Arc::clone(&endpoints.clock),
        Arc::clone(&secret),
        ServerHandshakeSettings::default(),
    );
    let offering = PreferenceOffering::<MutexSynchronization, RandomState>::new(
        client_suites,
        vec![NamedGroup::X25519, NamedGroup::SECP256R1],
        vec![NamedGroup::X25519],
    )
    .unwrap();
    let client = ClientHandshake::new(
        AwsLcBackend,
        offering,
        Arc::clone(&endpoints.client_tickets),
        verifier(&endpoints.clock),
        Arc::clone(&endpoints.clock),
        (),
        ServerTarget::from_host_name("example.com").unwrap(),
        Some(ProtocolNameList::new(client_protocols).unwrap()),
        ClientHandshakeSettings {
            early_data: true,
            ..Default::default()
        },
    );
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
    let mut wire = Wire::new();
    let mut initial = Vec::new();
    let out = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        |from, level, bytes| match (from, level) {
            (_, CryptoLevel::Initial) => {
                for (_, range) in messages(bytes) {
                    initial.push(bytes[range].to_vec());
                }
            }
            (Sender::Server, CryptoLevel::Handshake) if inject_early_data => {
                let secret = secret
                    .0
                    .lock()
                    .unwrap()
                    .clone()
                    .expect("a handshake secret");
                inject_early_data_resumed(bytes, &initial, &secret);
            }
            _ => {}
        },
    );
    ResumptionRun {
        server_ok: matches!(out.server_end, Some(Ok(()))),
        server_events: out.server_events,
        client_events: out.client_events,
        client_end: out.client_end.map(|r| r.map(|never| match never {})),
    }
}

#[test]
fn early_data_accepted_with_changed_suite_fails_with_illegal_parameter() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);

    let run = run_resumption_with_tampered_ee(
        &endpoints,
        vec![
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ],
        vec![CipherSuite::TLS_CHACHA20_POLY1305_SHA256],
        vec![h3()],
        vec![h3()],
        true,
    );
    let end = run.client_end;
    assert!(
        matches!(
            end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
            Some(ClientAlertError::EncryptedExtensions {
                source: CheckEncryptedExtensionsError::EarlyDataCipherSuite {
                    suite: CipherSuite::TLS_CHACHA20_POLY1305_SHA256
                }
            })
        ),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn early_data_accepted_with_changed_alpn_fails_with_illegal_parameter() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);

    let run = run_resumption_with_tampered_ee(
        &endpoints,
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![h3(), h2()],
        vec![h2()],
        true,
    );
    let end = run.client_end;
    assert!(
        matches!(
            end.as_ref().and_then(|end| end.as_ref().err()?.failure()),
            Some(ClientAlertError::EncryptedExtensions {
                source: CheckEncryptedExtensionsError::EarlyDataApplicationProtocol
            })
        ),
        "{end:?}"
    );
    assert_eq!(alert_of(end), AlertDescription::ILLEGAL_PARAMETER);
}

#[test]
fn ordinary_psk_resumption_allows_changed_suite_and_alpn_when_early_data_is_rejected() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);

    let run = run_resumption_with_tampered_ee(
        &endpoints,
        vec![
            CipherSuite::TLS_AES_128_GCM_SHA256,
            CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
        ],
        vec![CipherSuite::TLS_CHACHA20_POLY1305_SHA256],
        vec![h3(), h2()],
        vec![h2()],
        false,
    );
    assert!(run.server_ok);
    assert!(matches!(
        run.server_events.last(),
        Some(ServerEvent::Completed(ServerHandshakeCompleted {
            resumed: true,
            selected,
            ..
        })) if selected.application_protocol == Some(h2())
    ));
    assert!(matches!(
        run.client_events.as_slice(),
        [
            ..,
            ClientEvent::EncryptedExtensionsRead(EncryptedExtensionsRead {
                application_protocol,
                early_data: EarlyDataOutcome::Rejected,
            }),
            ClientEvent::ServerFinishedRead(ServerFinishedRead { identity, .. }),
        ] if application_protocol == &Some(h2())
            && *identity == ServerIdentity::Resumed(leaf_key())
    ));
}
