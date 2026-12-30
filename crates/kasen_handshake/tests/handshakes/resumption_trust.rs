//! Resumption checks the path authenticated in the original handshake.

use super::*;
use kasen_handshake::{
    client::{offering::VerifierSupport, ticket::ClientTicketStore as _},
    message::{certificate::CertificateEntry, client_hello::codec::read_client_hello},
    verify::{CertificateVerifier, PathPosition, SubjectPublicKey, VerifyCertificateChainError},
};

const ROOT: u8 = 1;
const LEAF: u8 = 2;
const ISSUER: u8 = 3;
const OTHER: u8 = 4;

/// The server also sends an unrelated certificate outside the verified path.
fn chain() -> Vec<Bytes> {
    let issuer = pki::key(ISSUER);
    let leaf = pki::certificate(
        LEAF,
        "Issuer",
        "example.com",
        pki::key(LEAF).public_key(),
        &pki::server(),
        &issuer,
    );
    let intermediate = pki::certificate(
        ISSUER,
        "Test Root",
        "Issuer",
        issuer.public_key(),
        &pki::authority(),
        &pki::key(ROOT),
    );
    vec![leaf.into(), other_root(OTHER).into(), intermediate.into()]
}

fn other_root(seed: u8) -> Vec<u8> {
    let key = pki::key(seed);
    pki::certificate(
        OTHER,
        "Other",
        "Other",
        key.public_key(),
        &pki::authority(),
        &key,
    )
}

type ChainError = VerifyCertificateChainError<!, !>;

fn handshake(
    endpoints: &Endpoints,
    verifier: impl CertificateVerifier<Error = ChainError>,
    certificates: Vec<Bytes>,
    resume: bool,
) -> Result<(), (AlertDescription, ChainError)> {
    let identity = CertifiedKey::new(certificates, pki::key(LEAF)).unwrap();
    let server = server_handshake!(
        endpoints,
        PassThroughLayers,
        sni_targets(endpoints),
        identity
    );
    let client = client_handshake!(endpoints, "example.com", verifier);
    let inspect = |from, level, bytes: &mut Vec<u8>| {
        if from == Sender::Client && level == CryptoLevel::Initial {
            let hello = read_client_hello(&mut bytes.as_slice()).unwrap();
            assert_eq!(hello.pre_shared_key().is_some(), resume);
            assert_eq!(
                hello
                    .extensions()
                    .contains(&ClientHelloExtension::EarlyData),
                resume
            );
        }
    };
    let connection = connect!(@run server, client, Wire::new(), inspect);
    assert_eq!(
        connection
            .wire
            .seen(Sender::Client, HandshakeType::CLIENT_HELLO),
        1
    );
    assert_eq!(
        connection
            .wire
            .seen(Sender::Server, HandshakeType::CERTIFICATE),
        usize::from(!resume)
    );
    assert_eq!(
        connection
            .client_events
            .iter()
            .any(|event| matches!(event, ClientEvent::EarlyDataOffered(_))),
        resume
    );
    if let Some(Err(error)) = connection.client_end {
        let alert = error.alert().unwrap();
        let HandshakeError::Alert {
            source:
                ClientAlertError::Certificate {
                    source: VerifyServerCertificateError::Verify { source },
                },
        } = error
        else {
            panic!("{error:?}");
        };
        return Err((alert, source));
    }
    assert!(matches!(connection.server_end, Some(Ok(()))));
    let facts = agreed(&connection.server_events, &connection.client_events);
    assert_eq!(facts.resumed, resume);
    assert_eq!(facts.zero_rtt, resume);
    assert_eq!(
        facts.identity,
        if resume {
            ServerIdentity::Resumed(leaf_key())
        } else {
            ServerIdentity::Verified(leaf_key())
        }
    );

    // Confirm a fresh ticket is available before changing the policy.
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let ticket = endpoints.client_tickets.take(&target, &scope).unwrap();
    assert!(endpoints.client_tickets.take(&target, &scope).is_none());
    assert!(ticket.early_data);
    assert_eq!(ticket.identity, leaf_key());
    endpoints.client_tickets.store(&target, &scope, ticket);
    Ok(())
}

fn single_ticket_endpoints() -> Endpoints {
    let mut endpoints = Endpoints::new();
    // Issue exactly one ticket so a renewal cannot be confused with an unused original.
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        true,
        16,
    );
    endpoints
}

fn authenticated() -> Endpoints {
    let endpoints = single_ticket_endpoints();
    handshake(&endpoints, verifier(&endpoints.clock), chain(), false).unwrap();
    endpoints
}

fn distrusting(endpoints: &Endpoints, seed: u8) -> pki::Verifier {
    let verifier = verifier(&endpoints.clock);
    verifier
        .distrust()
        .insert(&pki::spki(pki::key(seed).public_key()));
    verifier
}

#[test]
fn distrusting_each_key_on_the_path_forces_certificate_authentication() {
    for (seed, expected) in [
        (LEAF, PathPosition::EndEntity),
        (ISSUER, PathPosition::Intermediate { depth: 1 }),
        (ROOT, PathPosition::Anchor),
    ] {
        let endpoints = authenticated();
        let (alert, error) =
            handshake(&endpoints, distrusting(&endpoints, seed), chain(), false).unwrap_err();
        assert_eq!(alert, AlertDescription::BAD_CERTIFICATE);
        let ChainError::Distrusted { position } = error else {
            panic!("{error:?}")
        };
        assert_eq!(position, expected);
    }
}

#[test]
fn replacing_the_anchor_forces_certificate_authentication() {
    // A different subject is a different anchor even if the key is reused.
    for seed in [OTHER, ROOT] {
        let endpoints = authenticated();
        let verifier = verifier(&endpoints.clock);
        verifier
            .anchors()
            .replace([other_root(seed).as_slice()])
            .unwrap();
        let (alert, error) = handshake(&endpoints, verifier, chain(), false).unwrap_err();
        assert_eq!(alert, AlertDescription::UNKNOWN_CA);
        assert!(
            matches!(&error, ChainError::Path { source } if matches!(source.get(), webpki::Error::UnknownIssuer)),
            "{error:?}"
        );
    }
}

#[test]
fn renewal_preserves_the_verified_path_and_excludes_unrelated_certificates() {
    let endpoints = authenticated();
    handshake(&endpoints, verifier(&endpoints.clock), chain(), true).unwrap();
    handshake(&endpoints, distrusting(&endpoints, OTHER), chain(), true).unwrap();
    let (alert, error) =
        handshake(&endpoints, distrusting(&endpoints, ISSUER), chain(), false).unwrap_err();
    assert_eq!(alert, AlertDescription::BAD_CERTIFICATE);
    assert!(matches!(
        error,
        ChainError::Distrusted {
            position: PathPosition::Intermediate { depth: 1 }
        }
    ));
}

#[test]
fn a_refused_ticket_does_not_hide_another_valid_ticket() {
    let endpoints = authenticated();
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let through_issuer = endpoints.client_tickets.take(&target, &scope).unwrap();
    // Get a second ticket for the same leaf key, signed directly by the root.
    handshake(
        &endpoints,
        verifier(&endpoints.clock),
        vec![pki::leaf().into()],
        false,
    )
    .unwrap();
    // The store hands out the last insertion first. Both tickets must be
    // consumed, leaving only the renewal in the store.
    endpoints
        .client_tickets
        .store(&target, &scope, through_issuer);
    handshake(&endpoints, distrusting(&endpoints, ISSUER), chain(), true).unwrap();
}

#[test]
fn a_new_valid_path_replaces_the_distrusted_one_for_future_tickets() {
    let endpoints = authenticated();
    for resume in [false, true] {
        handshake(
            &endpoints,
            distrusting(&endpoints, ISSUER),
            vec![pki::leaf().into()],
            resume,
        )
        .unwrap();
    }
}

/// An external verifier returning just the authenticated leaf key.
struct LeafVerifier(pki::Verifier);

impl CertificateVerifier for LeafVerifier {
    type Error = ChainError;
    type Verifying<'a> = core::future::Ready<Result<SubjectPublicKey, ChainError>>;

    fn support(&self) -> VerifierSupport {
        self.0.support()
    }

    fn verify<'a>(
        &'a self,
        target: &'a ServerTarget,
        certificates: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        core::future::ready(self.0.verify_now(target, certificates).map(|key| {
            assert_eq!(key, leaf_key());
            leaf_key()
        }))
    }
}

#[test]
fn an_external_verifier_can_resume_with_only_the_leaf_key() {
    let endpoints = single_ticket_endpoints();
    for resume in [false, true] {
        handshake(
            &endpoints,
            LeafVerifier(verifier(&endpoints.clock)),
            chain(),
            resume,
        )
        .unwrap();
    }
    // Switching to WebPKI requires a path, which these tickets lack.
    handshake(&endpoints, verifier(&endpoints.clock), chain(), false).unwrap();
}
