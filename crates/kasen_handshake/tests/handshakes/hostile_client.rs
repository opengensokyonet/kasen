//! Client bytes written by hand: inputs the client does not send.
//!
//! Each case is for one security check of the server, and fails without it.

use super::{key_schedule::Transcript, *};
use kasen_handshake::{
    extension::pre_shared_key::{OfferedPsks, PskBinderEntry, PskIdentity},
    message::codec::ReadHandshakeMessageError,
    schedule::ResumptionPsk,
    server::ticket::{
        Issuing as _, RemainingResumption, Resumable, TicketPolicy as _, TicketSlot as _,
    },
};
use nitori_crypto::Secret;

pub(super) const PSK: [u8; 32] = [0x42; 32];
pub(super) const AGE_ADD: u32 = 0x0102_0304;

/// What varies between the hand-written ClientHellos.
#[derive(Clone, Copy)]
pub(super) struct Hello {
    pub(super) suite: CipherSuite,
    pub(super) groups: &'static [NamedGroup],
    pub(super) shares: &'static [NamedGroup],
    /// The ticket; without it, no early_data either.
    pub(super) pre_shared_key: bool,
    pub(super) psk_mode: Option<PskKeyExchangeMode>,
    pub(super) supported_groups: bool,
    pub(super) key_share: bool,
    pub(super) signature_algorithms: bool,
    /// The one application protocol it offers.
    pub(super) protocol: Option<&'static [u8]>,
    pub(super) early_data: bool,
    /// An identity the server does not know, before the ticket.
    pub(super) unknown_identity_first: bool,
    /// And one after it.
    pub(super) unknown_identity_last: bool,
    pub(super) session_id: &'static [u8],
    /// The age the client states for its ticket, in milliseconds.
    pub(super) age_millis: u32,
}

const BOTH: &[NamedGroup] = &[NamedGroup::X25519, NamedGroup::SECP256R1];
const X25519: &[NamedGroup] = &[NamedGroup::X25519];
const P256: &[NamedGroup] = &[NamedGroup::SECP256R1];

/// A ClientHello the server takes as it is, 0-RTT included.
pub(super) const GOOD: Hello = Hello {
    suite: CipherSuite::TLS_AES_128_GCM_SHA256,
    groups: BOTH,
    shares: X25519,
    pre_shared_key: true,
    psk_mode: Some(PskKeyExchangeMode::PSK_DHE_KE),
    supported_groups: true,
    key_share: true,
    signature_algorithms: true,
    protocol: Some(b"h3"),
    early_data: true,
    unknown_identity_first: false,
    unknown_identity_last: false,
    session_id: &[],
    age_millis: 0,
};

/// One connection: its ClientHellos, its ticket and the server's limit.
#[derive(Clone, Copy)]
pub(super) struct Case {
    pub(super) first: Hello,
    second: Option<Hello>,
    ticket_target: &'static str,
    ticket_suite: CipherSuite,
    /// How long ago the client authenticated, as the ticket records it.
    authenticated_ago: Duration,
    max_resumption_lifetime: Duration,
    /// The layers fail to open a second ClientHello.
    second_open_fails: bool,
}

pub(super) const CASE: Case = Case {
    first: GOOD,
    second: None,
    ticket_target: "web",
    ticket_suite: CipherSuite::TLS_AES_128_GCM_SHA256,
    authenticated_ago: Duration::ZERO,
    max_resumption_lifetime: Duration::from_secs(3600),
    second_open_fails: false,
};

/// Layers that fail to open a second ClientHello when told to.
struct SecondOpen {
    fails: bool,
}

#[derive(Debug)]
struct LayersFailure;

impl kasen_handshake::alert::CallsForAlert for LayersFailure {
    fn alert(&self) -> AlertDescription {
        AlertDescription::DECRYPT_ERROR
    }
}

impl HelloLayers for SecondOpen {
    type State = ();
    type Error = LayersFailure;
    type Opening<'a> = core::future::Ready<Result<AcceptedHello, LayersFailure>>;

    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        first: Option<&'a AcceptedHello>,
    ) -> Self::Opening<'a> {
        core::future::ready(if self.fails && first.is_some() {
            Err(LayersFailure)
        } else {
            Ok(hello)
        })
    }
}

/// A first share of P-256 alone, which draws a HelloRetryRequest.
pub(super) const RETRY: Case = Case {
    first: Hello {
        shares: P256,
        ..GOOD
    },
    second: Some(GOOD),
    ..CASE
};

/// Puts a ticket that allows 0-RTT into the server's table.
pub(super) fn ticket(endpoints: &Endpoints, case: &Case) -> Bytes {
    let session = Resumable {
        suite: case.ticket_suite,
        application_protocol: Some(h3()),
        target: case.ticket_target,
        transport_parameters: Bytes::from_static(b"server parameters"),
        scope: ResumptionScope::empty(),
        authenticated_at: now() - case.authenticated_ago,
    };
    let mut issuing = endpoints.server_tickets.issuing(&session);
    let slot = ready(issuing.next()).expect("a slot");
    let nonce =
        kasen_handshake::message::new_session_ticket::TicketNonce::new(Bytes::from_static(&[0; 8]))
            .unwrap();
    let sealed = ready(slot.seal(
        ResumptionPsk::new(Secret::new(&PSK).unwrap()),
        &nonce,
        AGE_ADD,
        RemainingResumption::at(now(), now(), None).unwrap(),
    ))
    .expect("a ticket");
    assert!(sealed.early_data());
    sealed.ticket().clone()
}

/// A ClientHello with one PSK and early_data, its binder over `transcript`,
/// which holds what precedes it.
pub(super) fn hello(spec: Hello, identity: &Bytes, transcript: Transcript) -> Vec<u8> {
    let shares: Vec<_> = spec
        .shares
        .iter()
        .map(|&group| {
            let exchange =
                KeyExchange::start(&AwsLcBackend, AwsLcBackend.named_group(group).unwrap())
                    .unwrap();
            KeyShareEntry::new(group, Bytes::copy_from_slice(exchange.share().as_bytes())).unwrap()
        })
        .collect();
    let build = |binder: Bytes| {
        let mut extensions = vec![
            ClientHelloExtension::ServerName(
                ServerName::new(Bytes::from_static(b"example.com")).unwrap(),
            ),
            ClientHelloExtension::SupportedVersions(
                CodePointList::new(vec![ProtocolVersion::TLS_1_3]).unwrap(),
            ),
            ClientHelloExtension::QuicTransportParameters(
                OpaqueData::new(Bytes::from_static(b"client parameters")).unwrap(),
            ),
        ];
        if let Some(protocol) = spec.protocol {
            let protocol = ProtocolName::new(Bytes::from_static(protocol)).unwrap();
            extensions.push(ClientHelloExtension::ApplicationLayerProtocolNegotiation(
                ProtocolNameList::new(vec![protocol]).unwrap(),
            ));
        }
        if spec.supported_groups {
            extensions.push(ClientHelloExtension::SupportedGroups(
                CodePointList::new(spec.groups.to_vec()).unwrap(),
            ));
        }
        if spec.signature_algorithms {
            extensions.push(ClientHelloExtension::SignatureAlgorithms(
                CodePointList::new(vec![SignatureScheme::ED25519]).unwrap(),
            ));
        }
        if spec.key_share {
            extensions.push(ClientHelloExtension::KeyShare(
                ClientShares::new(shares.clone()).unwrap(),
            ));
        }
        if let Some(mode) = spec.psk_mode {
            extensions.push(ClientHelloExtension::PskKeyExchangeModes(
                ByteCodePointList::new(vec![mode]).unwrap(),
            ));
        }
        if spec.pre_shared_key && spec.early_data {
            extensions.push(ClientHelloExtension::EarlyData);
        }
        let mut identities = vec![
            PskIdentity::new(identity.clone(), AGE_ADD.wrapping_add(spec.age_millis)).unwrap(),
        ];
        let mut binders = vec![PskBinderEntry::new(binder).unwrap()];
        if spec.unknown_identity_first {
            let unknown = PskIdentity::new(Bytes::from_static(&[9; 16]), 0).unwrap();
            identities.insert(0, unknown);
            binders.insert(
                0,
                PskBinderEntry::new(Bytes::from_static(&[0; 32])).unwrap(),
            );
        }
        if spec.unknown_identity_last {
            identities.push(PskIdentity::new(Bytes::from_static(&[9; 16]), 0).unwrap());
            binders.push(PskBinderEntry::new(Bytes::from_static(&[0; 32])).unwrap());
        }
        if spec.pre_shared_key {
            extensions.push(ClientHelloExtension::PreSharedKey(
                OfferedPsks::new(identities, binders).unwrap(),
            ));
        }
        let hello = ClientHello::new(
            ProtocolVersion::TLS_1_2,
            HelloRandom([7; 32]),
            LegacySessionId::new(spec.session_id).unwrap(),
            CodePointList::new(vec![spec.suite]).unwrap(),
            extensions,
        )
        .unwrap();
        let mut encoded = Vec::new();
        write_client_hello(&mut encoded, &hello);
        (encoded, hello.binders_len().unwrap_or(0))
    };
    let (unbound, binders) = build(Bytes::from_static(&[0; 32]));
    let binder = transcript
        .add(&unbound[..unbound.len() - binders])
        .binder(&PSK);
    build(Bytes::from(binder)).0
}

/// What the server did: 0-RTT, and whether the ServerHello took the PSK.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    zero_rtt: bool,
    resumed: bool,
    extensions_early_data: bool,
}

const ADMITTED: Outcome = Outcome {
    zero_rtt: true,
    resumed: true,
    extensions_early_data: true,
};
const RESUMED: Outcome = Outcome {
    zero_rtt: false,
    resumed: true,
    extensions_early_data: false,
};
const FULL: Outcome = Outcome {
    zero_rtt: false,
    resumed: false,
    extensions_early_data: false,
};

/// The alert and the failure the server ends with.
#[derive(Debug, PartialEq, Eq)]
struct Refused {
    alert: Option<AlertDescription>,
    failure: String,
}

fn refused(alert: AlertDescription, failure: &str) -> Result<Outcome, Refused> {
    Err(Refused {
        alert: Some(alert),
        failure: failure.to_owned(),
    })
}

/// Runs the server until it has written its flight, or fails.
fn drive(case: Case) -> Result<Outcome, Refused> {
    let endpoints = Endpoints::new();
    let identity = ticket(&endpoints, &case);
    let mut wire = Wire::new();
    let settings = ServerHandshakeSettings {
        max_resumption_lifetime: Some(case.max_resumption_lifetime),
        ..ServerHandshakeSettings::default()
    };
    // The server takes one group, so a share of another draws a retry.
    macro_rules! server {
        ($ctor:ident) => {
            $ctor::new(
                AwsLcBackend,
                PreferenceTable::new(
                    vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                    vec![NamedGroup::X25519],
                    GroupPreference::KeyShareFirst,
                ),
                endpoints.server_tickets.clone(),
                SecondOpen {
                    fails: case.second_open_fails,
                },
                sni_targets(&endpoints),
                CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap(),
                NoCertificateRequest,
                Arc::clone(&endpoints.clock),
                (),
                settings,
            )
        };
    }
    let initial = index(CryptoLevel::Initial);
    macro_rules! go {
        ($call:expr) => {{
            let mut call = pin!($call);
            let mut events: Vec<ServerEvent> = Vec::new();
            macro_rules! poll_all {
                () => {
                    loop {
                        match poll_server!(call, &mut wire) {
                            Poll::Ready(ControlFlow::Continue(event)) => events.push(event),
                            Poll::Ready(ControlFlow::Break(end)) => {
                                let error = end.expect_err("a failure");
                                return Err(Refused {
                                    alert: error.alert(),
                                    failure: error.failure().map_or_else(
                                        || "ProtocolViolation".to_owned(),
                                        |failure| format!("{failure:?}"),
                                    ),
                                });
                            }
                            Poll::Pending => break,
                        }
                    }
                };
            }
            let first = hello(case.first, &identity, Transcript::new());
            wire.server.input.levels[initial].extend(first.iter().copied());
            poll_all!();
            if let Some(second) = case.second {
                let retry = core::mem::take(&mut wire.server.output.levels[initial]);
                assert!(events.is_empty());
                let second = hello(
                    second,
                    &identity,
                    Transcript::new().add(&first).retry(&retry),
                );
                wire.server.input.levels[initial].extend(second.iter().copied());
                poll_all!();
            }
            let Some(ServerEvent::ServerHelloWritten(written)) = events.first() else {
                panic!("no ServerHello")
            };
            let zero_rtt = written.zero_rtt.is_some();
            let server_hello = wire.server.output.levels[initial].clone();
            let ServerHelloMessage::ServerHello(server_hello) =
                read_server_hello_message(&mut server_hello.as_slice()).unwrap()
            else {
                panic!("a second HelloRetryRequest")
            };
            let flight = wire.server.output.levels[index(CryptoLevel::Handshake)].clone();
            let (_, range) = messages(&flight).swap_remove(0);
            // The empty early_data extension: type 42, length 0.
            let extensions_early_data = flight[range].windows(4).any(|w| w == [0, 42, 0, 0]);
            Ok(Outcome {
                zero_rtt,
                resumed: server_hello.pre_shared_key().is_some(),
                extensions_early_data,
            })
        }};
    }
    go!(LentCall::<ServerSide, _>::new(Serve::new(
        server!(ServerHandshake),
        MessageLimits::default()
    )))
}

fn expect(case: Case, expected: Result<Outcome, Refused>) {
    assert_eq!(drive(case), expected);
}

/// The control: the same ClientHello is admitted, so it is well formed.
#[test]
fn the_written_client_hello_is_admitted_without_a_retry() {
    expect(CASE, Ok(ADMITTED));
}

/// early_data in a second ClientHello: resumed, without 0-RTT.
#[test]
fn early_data_after_a_retry_is_not_admitted() {
    expect(RETRY, Ok(RESUMED));
}

/// A stated age 60 seconds off what the server measures (RFC 9846 §8.3).
#[test]
fn early_data_with_a_stale_ticket_age_is_not_admitted() {
    let first = Hello {
        age_millis: 60_000,
        ..GOOD
    };
    expect(Case { first, ..CASE }, Ok(RESUMED));
}

/// Past the server's limit on resumption, while the table still takes the
/// ticket.
#[test]
fn a_session_past_the_resumption_limit_is_not_resumed() {
    let old = Case {
        authenticated_ago: Duration::from_secs(7200),
        ..CASE
    };
    expect(old, Ok(FULL));
    let allowed = Case {
        max_resumption_lifetime: Duration::from_secs(86_400),
        ..old
    };
    expect(allowed, Ok(ADMITTED));
}

#[test]
fn a_ticket_of_another_target_is_not_resumed() {
    let other = Case {
        ticket_target: "other",
        ..CASE
    };
    expect(other, Ok(FULL));
}

/// pre_shared_key without psk_key_exchange_modes (RFC 9846 §4.3.9).
#[test]
fn a_psk_without_key_exchange_modes_is_refused() {
    let first = Hello {
        psk_mode: None,
        ..GOOD
    };
    expect(
        Case { first, ..CASE },
        refused(
            AlertDescription::MISSING_EXTENSION,
            "ClientHelloRequirement { source: MissingPskKeyExchangeModes }",
        ),
    );
}

#[test]
fn a_psk_without_psk_dhe_ke_is_not_resumed() {
    let first = Hello {
        psk_mode: Some(PskKeyExchangeMode::PSK_KE),
        ..GOOD
    };
    expect(Case { first, ..CASE }, Ok(FULL));
}

#[test]
fn a_second_hello_with_another_share_besides_the_requested_one_is_refused() {
    let second = Some(Hello {
        shares: BOTH,
        ..GOOD
    });
    expect(
        Case { second, ..RETRY },
        refused(
            AlertDescription::ILLEGAL_PARAMETER,
            "Retry { source: KeyShare }",
        ),
    );
}

#[test]
fn a_second_hello_that_withdraws_the_group_is_refused() {
    let second = Some(Hello {
        groups: P256,
        ..GOOD
    });
    expect(
        Case { second, ..RETRY },
        refused(
            AlertDescription::ILLEGAL_PARAMETER,
            "Retry { source: GroupWithdrawn }",
        ),
    );
}

#[test]
fn a_second_hello_that_withdraws_the_suite_is_refused() {
    let second = Some(Hello {
        suite: CipherSuite::TLS_AES_256_GCM_SHA384,
        ..GOOD
    });
    expect(
        Case { second, ..RETRY },
        refused(
            AlertDescription::ILLEGAL_PARAMETER,
            "Retry { source: SuiteWithdrawn }",
        ),
    );
}

#[test]
fn a_hello_without_supported_groups_or_key_share_is_refused() {
    let without_groups = Hello {
        supported_groups: false,
        ..GOOD
    };
    expect(
        Case {
            first: without_groups,
            ..CASE
        },
        refused(
            AlertDescription::MISSING_EXTENSION,
            "ClientHelloRequirement { source: MissingSupportedGroups }",
        ),
    );
    let without_shares = Hello {
        key_share: false,
        ..GOOD
    };
    expect(
        Case {
            first: without_shares,
            ..CASE
        },
        refused(
            AlertDescription::MISSING_EXTENSION,
            "ClientHelloRequirement { source: MissingKeyShare }",
        ),
    );
}

/// signature_algorithms, required once the server must present a
/// certificate.
#[test]
fn a_full_handshake_without_signature_algorithms_is_refused() {
    let first = Hello {
        signature_algorithms: false,
        ..GOOD
    };
    expect(
        Case {
            first,
            ticket_target: "other",
            ..CASE
        },
        refused(
            AlertDescription::MISSING_EXTENSION,
            "SignatureAlgorithms { source: MissingSignatureAlgorithmsError }",
        ),
    );
}

#[test]
fn a_ticket_of_another_hash_is_not_resumed() {
    let other = Case {
        ticket_suite: CipherSuite::TLS_AES_256_GCM_SHA384,
        ..CASE
    };
    expect(other, Ok(FULL));
}

#[test]
fn early_data_is_not_admitted_without_the_extension() {
    let first = Hello {
        early_data: false,
        ..GOOD
    };
    expect(Case { first, ..CASE }, Ok(RESUMED));
}

#[test]
fn early_data_is_not_admitted_for_a_later_identity() {
    let first = Hello {
        unknown_identity_first: true,
        ..GOOD
    };
    expect(Case { first, ..CASE }, Ok(RESUMED));
}

/// The second ClientHello is checked like the first one (RFC 9001 §8.4).
#[test]
fn a_second_hello_with_a_session_id_is_a_protocol_violation() {
    let second = Some(Hello {
        session_id: &[1; 8],
        ..GOOD
    });
    expect(
        Case { second, ..RETRY },
        Err(Refused {
            alert: None,
            failure: "ProtocolViolation".to_owned(),
        }),
    );
}

/// A second ClientHello with a session ID is refused before the layers open
/// it, so their failure does not take its place.
#[test]
fn a_session_id_is_refused_before_the_layers_open_the_second_hello() {
    let failing = Case {
        second_open_fails: true,
        ..RETRY
    };
    expect(
        failing,
        refused(
            AlertDescription::DECRYPT_ERROR,
            "Layers { source: LayersFailure }",
        ),
    );
    let second = Some(Hello {
        session_id: &[1; 8],
        ..GOOD
    });
    expect(
        Case { second, ..failing },
        Err(Refused {
            alert: None,
            failure: "ProtocolViolation".to_owned(),
        }),
    );
}

/// Where the client's Finished is due, the header of another message, its
/// body not there: unexpected_message at once.
#[test]
fn another_message_instead_of_finished_is_rejected_from_its_header() {
    for (message_type, length) in [(11u8, 1000u32), (11, 0), (15, 1)] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(&endpoints),
            MessageLimits::default()
        )));
        let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(
            client_handshake!(&endpoints, "example.com")
        )));
        let mut end = None;
        for _ in 0..8 {
            if end.is_some() {
                break;
            }
            let mut side = pin!(Pin::new(&mut wire.client).view());
            let _ = client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()));
            wire.deliver(&mut |from, level, bytes: &mut Vec<u8>| {
                if from == Sender::Client && level == CryptoLevel::Handshake {
                    let header = length.to_be_bytes();
                    *bytes = vec![message_type, header[1], header[2], header[3]];
                }
            });
            if let Poll::Ready(ControlFlow::Break(result)) = poll_server!(server, &mut wire) {
                end = Some(result);
            }
            wire.deliver(&mut unchanged);
        }
        let error = end.expect("the server ends").expect_err("a failure");
        assert_eq!(error.alert(), Some(AlertDescription::UNEXPECTED_MESSAGE));
        assert!(matches!(
            error.failure(),
            Some(ServerAlertError::Message {
                source: ReadHandshakeMessageError::Unexpected { source }
            }) if source.message_type() == HandshakeType::new(message_type)
        ));
    }
}
