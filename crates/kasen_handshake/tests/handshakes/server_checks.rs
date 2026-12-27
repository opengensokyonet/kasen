//! The checks of the server's handshake by themselves, on client bytes
//! written by hand.

use super::{
    hostile_client::{AGE_ADD, CASE, GOOD, Hello, PSK, RETRY, hello, ticket},
    key_schedule::Transcript,
    *,
};
use kasen_handshake::{
    cipher_suite::SupportedSuite,
    extension::pre_shared_key::PskIndex,
    schedule::ResumptionPsk,
    server::{
        choice::{Choice, ClientOffer, NoCommonParametersError, ParameterChoice},
        handshake::Negotiated,
        hello::{CheckedClientHello, ClientHelloError},
        resumption::{DeclineReason, ResumptionDecision, VerifiedResumption},
        selection::{Selection, SelectionOutcome},
        targets::SelectedTarget,
        ticket::{ClientHelloKey, Opened, OpenedTicket, Resumable, TicketPolicy as _, TicketState},
    },
};
use nitori_crypto::{Hash, RunningHash, Secret};

/// What a ClientHello must offer (RFC 9846 §9.2, §4.2.1), and the alert
/// without it.
#[test]
fn a_client_hello_without_what_the_server_requires_is_refused() {
    use ClientHelloRequirementError as E;
    let without_psk = Hello {
        pre_shared_key: false,
        ..GOOD
    };
    let psk_ke = Hello {
        psk_mode: Some(PskKeyExchangeMode::PSK_KE),
        ..GOOD
    };
    let without_groups = |spec| Hello {
        supported_groups: false,
        key_share: false,
        ..spec
    };
    let without_schemes = |spec| Hello {
        signature_algorithms: false,
        ..spec
    };
    for (spec, expected) in [
        (without_psk, None),
        (psk_ke, None),
        (without_schemes(GOOD), None),
        (
            without_schemes(without_psk),
            Some((
                E::MissingSignatureAlgorithms {
                    source: MissingSignatureAlgorithmsError,
                },
                AlertDescription::MISSING_EXTENSION,
            )),
        ),
        (
            without_groups(psk_ke),
            Some((E::OnlyPskKeyExchange, AlertDescription::HANDSHAKE_FAILURE)),
        ),
        (
            without_groups(GOOD),
            Some((
                E::MissingSupportedGroups,
                AlertDescription::MISSING_EXTENSION,
            )),
        ),
        (
            Hello {
                key_share: false,
                ..psk_ke
            },
            Some((E::MissingKeyShare, AlertDescription::MISSING_EXTENSION)),
        ),
    ] {
        let message = hello(spec, &Bytes::from_static(&[9; 16]), Transcript::new());
        let failure = check(&message).err().map(|error| match error {
            ClientHelloError::Requirement { source } => (source, source.alert()),
            other => panic!("{other:?}"),
        });
        assert_eq!(failure, expected);
    }
}

/// A server that selects no application protocol accepts only a client that
/// offers none (RFC 9001 §8.1).
#[test]
fn a_client_that_offers_protocols_needs_one_selected() {
    let no_protocol = || SelectedTarget {
        target: "web",
        application_protocol: None,
    };
    let message = |protocol| {
        let spec = Hello { protocol, ..GOOD };
        checked(&hello(
            spec,
            &Bytes::from_static(&[9; 16]),
            Transcript::new(),
        ))
    };
    let selection = |protocol, selected| {
        Selection::check(&AwsLcBackend, message(protocol), selected, &choice())
    };
    assert!(selection(None, no_protocol()).is_ok());
    let error = selection(Some(b"h3"), no_protocol()).err().unwrap();
    assert!(matches!(
        error,
        SelectionError::NoApplicationProtocol { .. }
    ));
    assert_eq!(error.alert(), AlertDescription::NO_APPLICATION_PROTOCOL);
    assert!(matches!(
        selection(None, selected()),
        Err(SelectionError::ProtocolNotOffered)
    ));
}

/// The second ClientHello offers the protocol selected for the first one.
#[test]
fn a_second_hello_keeps_the_selected_protocol() {
    let retried = |first, second, selected| {
        let hello = |spec: Hello, protocol| {
            checked(&hello(
                Hello { protocol, ..spec },
                &Bytes::from_static(&[9; 16]),
                Transcript::new(),
            ))
        };
        let Ok(SelectionOutcome::Retry(request)) = Selection::check(
            &AwsLcBackend,
            hello(RETRY.first, first),
            selected,
            &choice(),
        ) else {
            panic!("no share of the group")
        };
        request.check_retried(b"retry", hello(GOOD, second)).err()
    };
    let h3: Option<&[u8]> = Some(b"h3");
    assert_eq!(retried(h3, h3, selected()), None);
    for changed in [None, Some(b"h2".as_slice())] {
        let error = retried(h3, changed, selected()).unwrap();
        assert_eq!(error, RetryError::ProtocolWithdrawn);
        assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
    }
    let no_protocol = SelectedTarget {
        target: "web",
        application_protocol: None,
    };
    let error = retried(None, h3, no_protocol).unwrap();
    assert!(matches!(error, RetryError::NoApplicationProtocol { .. }));
    assert_eq!(error.alert(), AlertDescription::NO_APPLICATION_PROTOCOL);
}

/// The check of the pieces refuses a session ID by itself, for layers that
/// hand over another ClientHello than the one received (RFC 9001 §8.4).
#[test]
fn a_checked_client_hello_has_no_session_id() {
    let spec = Hello {
        session_id: &[1; 8],
        ..GOOD
    };
    let message = hello(spec, &Bytes::from_static(&[9; 16]), Transcript::new());
    let result = check(&message);
    assert!(matches!(
        result,
        Err(ClientHelloError::LegacySessionId { .. })
    ));
}

/// A choice outside the client's offer is refused.
#[test]
fn a_choice_the_client_did_not_offer_is_refused() {
    struct Unoffered;
    impl ParameterChoice<AwsLcBackend, &'static str> for Unoffered {
        fn choose(
            &self,
            backend: &AwsLcBackend,
            _: &ClientOffer<'_>,
            _: &SelectedTarget<&'static str>,
        ) -> Result<Choice<AwsLcBackend>, NoCommonParametersError> {
            Ok(Choice::new(
                SupportedSuite::new(backend, CipherSuite::TLS_AES_256_GCM_SHA384).unwrap(),
                backend.named_group(NamedGroup::X25519).unwrap(),
            ))
        }
    }
    let message = hello(GOOD, &Bytes::from_static(&[9; 16]), Transcript::new());
    let result = Selection::check(&AwsLcBackend, checked(&message), selected(), &Unoffered);
    assert!(matches!(result, Err(SelectionError::SuiteNotOffered)));
}

#[test]
fn a_group_the_client_did_not_offer_is_refused() {
    struct Unoffered;
    impl ParameterChoice<AwsLcBackend, &'static str> for Unoffered {
        fn choose(
            &self,
            backend: &AwsLcBackend,
            _: &ClientOffer<'_>,
            _: &SelectedTarget<&'static str>,
        ) -> Result<Choice<AwsLcBackend>, NoCommonParametersError> {
            Ok(Choice::new(
                SupportedSuite::new(backend, CipherSuite::TLS_AES_128_GCM_SHA256).unwrap(),
                backend.named_group(NamedGroup::SECP384R1).unwrap(),
            ))
        }
    }
    let message = hello(GOOD, &Bytes::from_static(&[9; 16]), Transcript::new());
    let result = Selection::check(&AwsLcBackend, checked(&message), selected(), &Unoffered);
    assert!(matches!(result, Err(SelectionError::GroupNotOffered)));
}

/// A caller that opens tickets without [`CheckedClientHello::offered_psks`]
/// still cannot resume without psk_dhe_ke, nor name an identity that was not
/// offered; a PSK mode of psk_ke alone leaves no PSKs to open.
#[test]
fn verifying_a_resumption_checks_the_offer_itself() {
    let endpoints = Endpoints::new();
    let identity = ticket(&endpoints, &CASE);
    let psk_ke = Hello {
        psk_mode: Some(PskKeyExchangeMode::PSK_KE),
        ..GOOD
    };
    // psk_ke alone with the offered index, and psk_dhe_ke with one not offered.
    for (spec, psk_dhe, index) in [(psk_ke, false, 0), (GOOD, true, 1)] {
        let message = hello(spec, &identity, Transcript::new());
        let hello = checked(&message);
        assert_eq!(hello.psk_dhe(), psk_dhe);
        assert_eq!(hello.offered_psks().is_some(), psk_dhe);
        let offered = hello.client_hello().pre_shared_key().unwrap();
        let opened = ready(endpoints.server_tickets.open(offered))
            .unwrap()
            .opened;
        let result = VerifiedResumption::verify(
            &AwsLcBackend,
            select(&message),
            Some(OpenedTicket {
                index: PskIndex::new(index),
                opened,
            }),
            &ResumptionScope::empty(),
            None,
            endpoints.clock.as_ref(),
        );
        if !psk_dhe {
            assert!(matches!(
                result,
                Ok(ResumptionDecision::Declined {
                    reason: DeclineReason::PskDheNotOffered,
                    ..
                })
            ));
        } else {
            assert!(matches!(result, Err(ResumptionError::TicketIndex { .. })));
        }
    }
}

fn check(message: &[u8]) -> Result<CheckedClientHello, ClientHelloError> {
    let message = message
        .to_vec()
        .as_slice()
        .sync_read_handshake_message_unpin(MessageLimits::default(), None)
        .unwrap();
    CheckedClientHello::check(AcceptedHello::decode(message, ()).unwrap())
}

fn checked(message: &[u8]) -> CheckedClientHello {
    check(message).unwrap()
}

fn selected() -> SelectedTarget<&'static str> {
    SelectedTarget {
        target: "web",
        application_protocol: Some(h3()),
    }
}

fn choice() -> impl ParameterChoice<AwsLcBackend, &'static str> {
    PreferenceTable::new(
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![NamedGroup::X25519],
        GroupPreference::KeyShareFirst,
    )
}

/// The selection of a ClientHello taken as a first one.
fn select(message: &[u8]) -> Selection<AwsLcBackend, &'static str> {
    let Ok(SelectionOutcome::Selected(selection)) =
        Selection::check(&AwsLcBackend, checked(message), selected(), &choice())
    else {
        panic!("a share of the group")
    };
    selection
}

/// A ticket of a policy that answers `admits` to 0-RTT, whatever the ticket
/// says, and records the key it was asked about.
struct FixedPolicy<'a> {
    psk: ResumptionPsk,
    state: TicketState<&'static str>,
    admits: bool,
    key: Option<&'a core::cell::Cell<Option<ClientHelloKey>>>,
}

impl Opened<&'static str> for FixedPolicy<'_> {
    type Admitting = core::future::Ready<bool>;

    fn psk(&self) -> &ResumptionPsk {
        &self.psk
    }

    fn state(&self) -> &TicketState<&'static str> {
        &self.state
    }

    fn admit_early_data(self, hello: impl FnOnce() -> ClientHelloKey) -> Self::Admitting {
        if let Some(key) = self.key {
            key.set(Some(hello()));
        }
        core::future::ready(self.admits)
    }
}

/// A ticket the server takes, 0-RTT included.
fn fixed<'a>() -> FixedPolicy<'a> {
    FixedPolicy {
        admits: true,
        key: None,
        psk: ResumptionPsk::new(Secret::new(&PSK).unwrap()),
        state: TicketState {
            resumable: Resumable {
                suite: CipherSuite::TLS_AES_128_GCM_SHA256,
                application_protocol: Some(h3()),
                target: "web",
                transport_parameters: Bytes::from_static(b"server parameters"),
                scope: ResumptionScope::empty(),
                authenticated_at: now(),
            },
            ticket_age_add: AGE_ADD,
            issued_at: now(),
            lifetime: TicketLifetime::new(3600).unwrap(),
            early_data: true,
        },
    }
}

/// Verifies `ticket` for `selection`, under a limit of an hour.
fn decide<'a>(
    selection: Selection<AwsLcBackend, &'static str>,
    ticket: Option<FixedPolicy<'a>>,
    scope: &ResumptionScope,
) -> Result<ResumptionDecision<AwsLcBackend, &'static str, (), FixedPolicy<'a>>, ResumptionError> {
    VerifiedResumption::verify(
        &AwsLcBackend,
        selection,
        ticket.map(|opened| OpenedTicket {
            index: PskIndex::new(0),
            opened,
        }),
        scope,
        Some(Duration::from_secs(3600)),
        &Arc::clone(&Endpoints::new().clock),
    )
}

/// Asks for 0-RTT on a verified resumption.
fn admits(
    decision: Result<
        ResumptionDecision<AwsLcBackend, &'static str, (), FixedPolicy<'_>>,
        ResumptionError,
    >,
) -> bool {
    let Ok(ResumptionDecision::Verified(resumption)) = decision else {
        panic!("a verified resumption")
    };
    let negotiated = Negotiated {
        local: OpaqueData::new(Bytes::from_static(b"server parameters")).unwrap(),
        early_data: true,
        resumption_scope: ResumptionScope::empty(),
    };
    ready(resumption.admit_early_data(
        &negotiated,
        Endpoints::new().clock.as_ref(),
        Duration::from_secs(10),
    ))
    .zero_rtt
    .is_some()
}

/// The HelloRetryRequest and the second ClientHello of `RETRY`, with the
/// binder over the transcript a client keeps.
fn retried_hellos() -> (Vec<u8>, Vec<u8>) {
    let identity = Bytes::from_static(&[9; 16]);
    let first = hello(RETRY.first, &identity, Transcript::new());
    let second = hello(
        GOOD,
        &identity,
        Transcript::new().add(&first).retry(b"retry"),
    );
    (first, second)
}

#[test]
fn early_data_needs_a_ticket_that_allows_it() {
    let message = hello(GOOD, &Bytes::from_static(&[9; 16]), Transcript::new());
    let scope = ResumptionScope::empty();
    assert!(admits(decide(select(&message), Some(fixed()), &scope)));
    let mut ticket = fixed();
    ticket.state.early_data = false;
    assert!(!admits(decide(select(&message), Some(ticket), &scope)));
}

/// The policy's answer keeps replayed 0-RTT out (RFC 9846 §8).
#[test]
fn early_data_the_ticket_policy_refuses_is_not_admitted() {
    let message = hello(GOOD, &Bytes::from_static(&[9; 16]), Transcript::new());
    let mut ticket = fixed();
    ticket.admits = false;
    assert!(!admits(decide(
        select(&message),
        Some(ticket),
        &ResumptionScope::empty()
    )));
}

/// The selection a retry leads to knows of it, and keeps 0-RTT out.
#[test]
fn a_selection_after_a_retry_keeps_early_data_out() {
    let (first, second) = retried_hellos();
    let Ok(SelectionOutcome::Retry(request)) =
        Selection::check(&AwsLcBackend, checked(&first), selected(), &choice())
    else {
        panic!("no share of the group")
    };
    let selection = request.check_retried(b"retry", checked(&second)).unwrap();
    assert!(!admits(decide(
        selection,
        Some(fixed()),
        &ResumptionScope::empty()
    )));
}

/// A server that drops the retry request and takes the second ClientHello
/// for a first one has a transcript without the HelloRetryRequest: the binder
/// does not match.
#[test]
fn a_second_hello_taken_for_a_first_one_cannot_resume() {
    let (_, second) = retried_hellos();
    let result = decide(select(&second), Some(fixed()), &ResumptionScope::empty());
    assert!(matches!(result, Err(ResumptionError::Binder { .. })));
}

#[test]
fn a_server_that_does_not_resume_says_why() {
    let message = hello(GOOD, &Bytes::from_static(&[9; 16]), Transcript::new());
    let mut expired = fixed();
    expired.state.resumable.authenticated_at = now() - Duration::from_secs(7200);
    let mut hash = fixed();
    hash.state.resumable.suite = CipherSuite::TLS_AES_256_GCM_SHA384;
    let mut target = fixed();
    target.state.resumable.target = "other";
    let empty = ResumptionScope::empty();
    let other = ResumptionScope::from_static(b"other");
    for (ticket, scope, expected) in [
        (None, &empty, DeclineReason::NoTicket),
        (Some(expired), &empty, DeclineReason::ResumptionExpired),
        (Some(hash), &empty, DeclineReason::HashMismatch),
        (Some(target), &empty, DeclineReason::TargetMismatch),
        (Some(fixed()), &other, DeclineReason::ScopeMismatch),
    ] {
        let Ok(ResumptionDecision::Declined { reason, .. }) =
            decide(select(&message), ticket, scope)
        else {
            panic!("{expected:?}")
        };
        assert_eq!(reason, expected);
    }
}

/// The anti-replay key is the hash of the ClientHello up to its binders
/// (RFC 9846 §8.2): another binder does not change it.
#[test]
fn the_anti_replay_key_covers_the_client_hello_without_its_binders() {
    let spec = Hello {
        unknown_identity_last: true,
        ..GOOD
    };
    let mut message = hello(spec, &Bytes::from_static(&[9; 16]), Transcript::new());
    let key_of = |message: &[u8]| {
        let key = core::cell::Cell::new(None);
        let mut ticket = fixed();
        ticket.key = Some(&key);
        admits(decide(
            select(message),
            Some(ticket),
            &ResumptionScope::empty(),
        ));
        key.get().expect("the policy was asked")
    };
    let key = key_of(&message);

    let binders = checked(&message)
        .client_hello()
        .pre_shared_key()
        .unwrap()
        .binders_len();
    let sha256 = AwsLcBackend.hash_algorithm(HashAlgorithm::Sha256).unwrap();
    let mut digest = Hash::start(&AwsLcBackend, sha256);
    digest.update(&message[..message.len() - binders]);
    assert_eq!(key, ClientHelloKey::new(digest.finish()));

    // The last byte is in the binder of the unknown identity.
    *message.last_mut().unwrap() ^= 1;
    assert_eq!(key_of(&message), key);
}
