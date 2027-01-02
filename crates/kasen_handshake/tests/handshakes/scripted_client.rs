//! A client that sends custom ClientHello messages and checks the server's replies.

use super::{
    key_schedule::{HandshakeSecrets, Transcript},
    *,
};
use kasen_handshake::{
    extension::UnknownExtension, message::certificate_verify::codec::read_certificate_verify,
};
use nitori_crypto::{AeadAlgorithm, SignatureVerify as _};

/// A client written out with a key schedule of its own, for a ClientHello the
/// client does not send: one that may leave out
/// psk_key_exchange_modes or server_name, or have
/// signature_algorithms_cert or values the server does not know. It offers one
/// suite, one group and Ed25519, verifies the server as the client does and
/// writes its Finished; what the server sends after that stays on the wire.
pub(super) struct ScriptedClient {
    psk_modes: bool,
    server_name: bool,
    certificate_schemes: Option<Vec<SignatureScheme>>,
    unknown_values: bool,
    step: ScriptedStep,
}

/// What a [`ScriptedClient`] waits for.
enum ScriptedStep {
    /// Nothing: its ClientHello is still to write.
    Start,
    /// The ServerHello, with the transcript and the started exchange.
    ServerHello(Transcript, <AwsLcBackend as KeyExchange>::Started),
    /// EncryptedExtensions to the server's Finished.
    ServerFlight(Transcript, HandshakeSecrets),
    /// Nothing: it wrote its Finished.
    Done,
}

impl ScriptedClient {
    fn new(psk_modes: bool) -> Self {
        Self {
            psk_modes,
            server_name: true,
            certificate_schemes: None,
            unknown_values: false,
            step: ScriptedStep::Start,
        }
    }

    /// The client whose signature_algorithms_cert, if any, has `schemes`.
    pub(super) fn with_certificate_schemes(schemes: Option<Vec<SignatureScheme>>) -> Self {
        Self {
            certificate_schemes: schemes,
            ..Self::new(true)
        }
    }

    /// The client whose ClientHello has no server_name.
    pub(super) fn without_server_name() -> Self {
        Self {
            server_name: false,
            ..Self::new(true)
        }
    }

    /// The client whose lists each start with values the server does not know
    /// or use, and whose ClientHello has an extension of an unknown type.
    fn with_unknown_values() -> Self {
        Self {
            unknown_values: true,
            ..Self::new(true)
        }
    }

    pub(super) fn poll(&mut self, wire: &mut Wire) -> Poll<ControlFlow<(), ()>> {
        let backend = AwsLcBackend;
        match core::mem::replace(&mut self.step, ScriptedStep::Done) {
            ScriptedStep::Start => {
                let group = backend.named_group(NamedGroup::X25519).unwrap();
                let exchange = KeyExchange::start(&backend, group).unwrap();
                let hello = self.hello(exchange.share().as_bytes());
                let mut encoded = Vec::new();
                write_client_hello(&mut encoded, &hello);
                wire.client.output.levels[index(CryptoLevel::Initial)].extend_from_slice(&encoded);
                let transcript = Transcript::new().add(&encoded);
                self.step = ScriptedStep::ServerHello(transcript, exchange);
                Poll::Ready(ControlFlow::Continue(()))
            }
            ScriptedStep::ServerHello(transcript, exchange) => {
                let Some([server_hello]) =
                    take_messages(&mut wire.client.input, CryptoLevel::Initial)
                else {
                    self.step = ScriptedStep::ServerHello(transcript, exchange);
                    return Poll::Pending;
                };
                let ServerHelloMessage::ServerHello(reply) =
                    read_server_hello_message(&mut server_hello.as_slice()).unwrap()
                else {
                    panic!("a HelloRetryRequest for the one group offered");
                };
                let shared = exchange
                    .complete(reply.key_share().unwrap().key_exchange())
                    .unwrap();
                let transcript = transcript.add(&server_hello);
                let secrets = transcript.handshake_secrets(shared.as_bytes());
                self.step = ScriptedStep::ServerFlight(transcript, secrets);
                Poll::Ready(ControlFlow::Continue(()))
            }
            ScriptedStep::ServerFlight(transcript, secrets) => {
                let Some(
                    [
                        encrypted_extensions,
                        certificate,
                        certificate_verify,
                        finished,
                    ],
                ) = take_messages(&mut wire.client.input, CryptoLevel::Handshake)
                else {
                    self.step = ScriptedStep::ServerFlight(transcript, secrets);
                    return Poll::Pending;
                };
                let transcript = transcript.add(&encrypted_extensions).add(&certificate);
                verify_server_signature(&certificate_verify, &transcript.hash());
                let transcript = transcript.add(&certificate_verify);
                assert_eq!(finished, secrets.server_finished(&transcript));
                let finished = secrets.client_finished(&transcript.add(&finished));
                wire.client.output.levels[index(CryptoLevel::Handshake)]
                    .extend_from_slice(&finished);
                Poll::Ready(ControlFlow::Break(()))
            }
            ScriptedStep::Done => Poll::Pending,
        }
    }

    /// The list of `value`, after `unknown` when `unknown_values`.
    fn list<T>(&self, unknown: impl IntoIterator<Item = T>, value: T) -> Vec<T> {
        let mut list = Vec::new();
        if self.unknown_values {
            list.extend(unknown);
        }
        list.push(value);
        list
    }

    /// The ClientHello, with psk_key_exchange_modes naming psk_dhe_ke when
    /// `psk_modes`, server_name when `server_name`,
    /// signature_algorithms_cert with `certificate_schemes`, and unknown
    /// values when `unknown_values`.
    fn hello(&self, share: &[u8]) -> ClientHello<Bytes> {
        let versions = self.list(
            [ProtocolVersion::new(0x1a1a), ProtocolVersion::TLS_1_2],
            ProtocolVersion::TLS_1_3,
        );
        let unknown_group = NamedGroup::new(0x2a2a);
        let groups = self.list([unknown_group], NamedGroup::X25519);
        let schemes = self.list([SignatureScheme::new(0x3a3a)], SignatureScheme::ED25519);
        let shares = self.list(
            [KeyShareEntry::new(unknown_group, Bytes::from_static(&[0xaa; 16])).unwrap()],
            KeyShareEntry::new(NamedGroup::X25519, Bytes::copy_from_slice(share)).unwrap(),
        );
        let modes = self.list(
            [PskKeyExchangeMode::new(0x55)],
            PskKeyExchangeMode::PSK_DHE_KE,
        );
        // QUIC does not use TLS_AES_128_CCM_8_SHA256 (RFC 9001 §5.3).
        let suites = self.list(
            [
                CipherSuite::new(0x0a0a),
                CipherSuite::TLS_AES_128_CCM_8_SHA256,
            ],
            CipherSuite::TLS_AES_128_GCM_SHA256,
        );
        let mut extensions = vec![
            ClientHelloExtension::SupportedVersions(CodePointList::new(versions).unwrap()),
            ClientHelloExtension::SupportedGroups(CodePointList::new(groups).unwrap()),
            ClientHelloExtension::SignatureAlgorithms(CodePointList::new(schemes).unwrap()),
            ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                ProtocolNameList::new(vec![h3()]).unwrap(),
            ),
            ClientHelloExtension::KeyShare(ClientShares::new(shares).unwrap()),
            ClientHelloExtension::QuicTransportParameters(
                OpaqueData::new(Bytes::from_static(b"client parameters")).unwrap(),
            ),
        ];
        if let Some(schemes) = &self.certificate_schemes {
            extensions.push(ClientHelloExtension::SignatureAlgorithmsCert(
                CodePointList::new(schemes.clone()).unwrap(),
            ));
        }
        if self.server_name {
            extensions.push(ClientHelloExtension::ServerName(
                ServerName::new(Bytes::from_static(b"example.com")).unwrap(),
            ));
        }
        if self.psk_modes {
            extensions.push(ClientHelloExtension::PskKeyExchangeModes(
                ByteCodePointList::new(modes).unwrap(),
            ));
        }
        if self.unknown_values {
            extensions.push(ClientHelloExtension::Unknown(
                UnknownExtension::new(ExtensionType::new(0x4a4a), Bytes::from_static(&[1, 2, 3]))
                    .unwrap(),
            ));
        }
        ClientHello::new(
            ProtocolVersion::TLS_1_2,
            HelloRandom([7; 32]),
            LegacySessionId::EMPTY,
            CodePointList::new(suites).unwrap(),
            extensions,
        )
        .unwrap()
    }
}

/// Checks the server's CertificateVerify over the transcript of hash
/// `transcript_hash` with the key of its leaf certificate (RFC 9846 §4.5.2).
fn verify_server_signature(certificate_verify: &[u8], transcript_hash: &[u8]) {
    let message = read_certificate_verify(&mut { certificate_verify }).unwrap();
    let mut content = vec![0x20; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    content.extend_from_slice(transcript_hash);
    let scheme = AwsLcBackend.signature_scheme(message.algorithm()).unwrap();
    AwsLcBackend
        .verify(scheme, leaf_key().key(), &content, message.signature())
        .unwrap();
}

#[test]
fn a_client_that_does_not_name_psk_dhe_ke_gets_no_tickets() {
    // With psk_dhe_ke the same client gets the table's two tickets, so the
    // client is not what keeps them away.
    for (psk_modes, tickets) in [(true, 2), (false, 0)] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(&endpoints),
            MessageLimits::default()
        )));
        let mut client = ScriptedClient::new(psk_modes);
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| client.poll(wire),
            unchanged,
        );
        assert!(
            matches!(run.server_end, Some(Ok(()))),
            "psk_modes {psk_modes}"
        );
        assert!(run.client_end.is_some());
        assert!(matches!(
            run.server_events.last(),
            Some(ServerEvent::Completed(ServerHandshakeCompleted { .. }))
        ));
        assert_eq!(
            wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
            tickets,
            "psk_modes {psk_modes}"
        );
        // The handshake is over at its own level, tickets or not.
        assert_eq!(wire.server.input.current, CryptoLevel::OneRtt);
        assert_eq!(wire.server.output.current, CryptoLevel::OneRtt);
    }
}

/// RFC 9001 §4.1.3: bytes left at Handshake end the connection, also when
/// there is no ticket to issue.
#[test]
fn bytes_after_the_clients_finished_fail_through_the_connection() {
    for psk_modes in [true, false] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(&endpoints),
            MessageLimits::default()
        )));
        let mut client = ScriptedClient::new(psk_modes);
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| client.poll(wire),
            |from, level, bytes: &mut Vec<u8>| {
                if from == Sender::Client && level == CryptoLevel::Handshake {
                    bytes.push(HandshakeType::FINISHED.get());
                }
            },
        );
        let Some(Err(error)) = run.server_end else {
            panic!("the server did not fail: psk_modes {psk_modes}")
        };
        assert_eq!(
            error.transport(),
            Some(&Fault::Unread(CryptoLevel::Handshake)),
            "psk_modes {psk_modes}"
        );
    }
}

/// RFC 9846 §9.3, RFC 9001 §5.3: the server ignores what it does not know or
/// use, and takes the value after it from each list.
#[test]
fn unknown_values_in_a_client_hello_are_ignored() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server_handshake!(&endpoints),
        MessageLimits::default()
    )));
    let mut client = ScriptedClient::with_unknown_values();
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| client.poll(wire),
        unchanged,
    );
    assert!(matches!(run.server_end, Some(Ok(()))));
    assert!(run.client_end.is_some());
    assert!(matches!(
        run.server_events.first(),
        Some(ServerEvent::ServerHelloWritten(ServerHelloWritten {
            aead: AeadAlgorithm::Aes128Gcm,
            ..
        }))
    ));
    // Tickets go only to a client that names psk_dhe_ke.
    assert_eq!(
        wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        2
    );
}
