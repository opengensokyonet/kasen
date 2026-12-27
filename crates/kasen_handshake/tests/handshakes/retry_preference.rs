//! HelloRetryRequest group preference is only updated after the server's
//! Finished message authenticates the handshake.

use super::*;
use kasen_handshake::client::offering::VerifierSupport;

#[test]
fn unauthenticated_retry_does_not_update_group_preference() {
    let mut endpoints = Endpoints::new();
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;

    // Server sends HRR for SECP256R1, then server Finished fails verification.
    let failed = connect!(&endpoints, Wire::new(), "example.com", |from,
                                                                   level,
                                                                   bytes: &mut Vec<
        u8,
    >| {
        if from == Sender::Server && level == CryptoLevel::Handshake {
            flip_last(bytes, HandshakeType::FINISHED);
        }
    });
    assert!(matches!(
        failed
            .client_end
            .as_ref()
            .and_then(|end| end.as_ref().err()?.failure()),
        Some(ClientAlertError::Finished {
            source: FinishedError::Mismatch
        })
    ));

    // PreferenceOffering must NOT remember SECP256R1 from the unauthenticated HRR.
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let support = VerifierSupport::new(vec![SignatureScheme::ED25519], false);
    let offer = endpoints
        .offering
        .offer(&AwsLcBackend, &target, &support)
        .unwrap()
        .offer;
    let groups: Vec<NamedGroup> = offer
        .key_share_groups()
        .iter()
        .map(|g| g.algorithm())
        .collect();
    assert_eq!(groups, vec![NamedGroup::X25519]);

    // The next handshake still sends X25519 initially and triggers HRR.
    let next = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(next.server_end, Some(Ok(()))));
    assert_eq!(
        next.wire.seen(Sender::Server, HandshakeType::SERVER_HELLO),
        2
    );
}

#[test]
fn authenticated_retry_updates_group_preference() {
    let mut endpoints = Endpoints::new();
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;

    let first = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(first.server_end, Some(Ok(()))));
    assert_eq!(
        first.wire.seen(Sender::Server, HandshakeType::SERVER_HELLO),
        2
    );

    // After server Finished succeeds, PreferenceOffering remembers SECP256R1.
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let support = VerifierSupport::new(vec![SignatureScheme::ED25519], false);
    let offer = endpoints
        .offering
        .offer(&AwsLcBackend, &target, &support)
        .unwrap()
        .offer;
    let groups: Vec<NamedGroup> = offer
        .key_share_groups()
        .iter()
        .map(|g| g.algorithm())
        .collect();
    assert_eq!(groups, vec![NamedGroup::SECP256R1]);

    // Subsequent handshake succeeds without HRR.
    let second = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(second.server_end, Some(Ok(()))));
    assert_eq!(
        second
            .wire
            .seen(Sender::Server, HandshakeType::SERVER_HELLO),
        1
    );
}
