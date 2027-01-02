//! Ticket resumption with 0-RTT omitted, accepted or rejected.

use super::*;

#[test]
fn default_client_resumes_without_offering_0_rtt() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let mut client = client_handshake!(&endpoints, "example.com");
    client.0.settings = ClientHandshakeSettings::default();
    let second = connect!(@run server_handshake!(&endpoints), client, Wire::new(), unchanged);
    let resumed = agreed(&second.server_events, &second.client_events);
    assert!(resumed.resumed && !resumed.zero_rtt);
    assert_eq!(resumed.early_data, EarlyDataOutcome::NotOffered);
}

#[test]
fn a_ticket_resumes_with_0_rtt_accepted() {
    let endpoints = Endpoints::new();
    let first = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    agreed(&first.server_events, &first.client_events);
    let second = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    assert!(matches!(second.server_end, Some(Ok(()))));
    assert!(matches!(
        second.client_events.first(),
        Some(ClientEvent::EarlyDataOffered(EarlyDataOffered { transport_parameters, application_protocol, .. }))
            if transport_parameters.as_ref() == b"server parameters"
                && application_protocol == &Some(h3())
    ));
    let resumed = agreed(&second.server_events, &second.client_events);
    assert!(resumed.resumed && resumed.zero_rtt);
    assert_eq!(resumed.early_data, EarlyDataOutcome::Accepted);
    assert_eq!(resumed.identity, ServerIdentity::Resumed(leaf_key()));
    let wire = &second.wire;
    assert_eq!(wire.seen(Sender::Server, HandshakeType::CERTIFICATE), 0);
    assert_eq!(
        wire.seen(Sender::Server, HandshakeType::CERTIFICATE_VERIFY),
        0
    );
    // The resumed connection issues tickets of its own, which resume again.
    assert_eq!(
        wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET),
        2
    );
    let third = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let agreed = agreed(&third.server_events, &third.client_events);
    assert!(agreed.resumed);
    assert_eq!(agreed.identity, ServerIdentity::Resumed(leaf_key()));
}

#[test]
fn the_connection_can_reject_0_rtt() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let mut wire = Wire::new();
    wire.server.parameters.early_data = false;
    let second = connect!(&endpoints, wire, "example.com", unchanged);
    assert!(matches!(second.server_end, Some(Ok(()))));
    let agreed = agreed(&second.server_events, &second.client_events);
    assert!(agreed.resumed && !agreed.zero_rtt);
    assert_eq!(agreed.early_data, EarlyDataOutcome::Rejected);
}

#[test]
fn a_retry_rejects_0_rtt_but_resumes() {
    let mut endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    // The server now wants a group the client does not share.
    endpoints.server_groups = vec![NamedGroup::SECP256R1, NamedGroup::X25519];
    endpoints.group_preference = GroupPreference::TableOrder;
    let mut retries = Vec::new();
    let second = connect!(
        &endpoints,
        Wire::new(),
        "example.com",
        record_retries(&mut retries)
    );
    assert_eq!(
        retries,
        [(
            CipherSuite::TLS_AES_128_GCM_SHA256,
            Some(NamedGroup::SECP256R1),
            false
        )]
    );
    assert!(matches!(second.server_end, Some(Ok(()))));
    assert_eq!(
        second
            .wire
            .seen(Sender::Server, HandshakeType::SERVER_HELLO),
        2
    );
    let agreed = agreed(&second.server_events, &second.client_events);
    assert!(agreed.resumed && !agreed.zero_rtt);
    assert_eq!(agreed.early_data, EarlyDataOutcome::Rejected);
}

#[test]
fn a_ticket_without_0_rtt_resumes_without_offering_it() {
    let mut endpoints = Endpoints::new();
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        1,
        TicketLifetime::new(3600).unwrap(),
        false,
        16,
    );
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let second = connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let agreed = agreed(&second.server_events, &second.client_events);
    assert!(agreed.resumed && !agreed.zero_rtt);
    assert_eq!(agreed.early_data, EarlyDataOutcome::NotOffered);
}

/// RFC 9846 §8, §8.1: a server accepts the 0-RTT of one ClientHello once. Its
/// ticket is spent then, so the same ClientHello gets a full handshake.
#[test]
fn a_replayed_client_hello_gets_no_0_rtt() {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    let mut hello = Vec::new();
    let record = |from, level, bytes: &mut Vec<u8>| {
        if from == Sender::Client && level == CryptoLevel::Initial {
            hello.clone_from(bytes);
        }
    };
    let first = connect!(&endpoints, Wire::new(), "example.com", record);
    let agreed = agreed(&first.server_events, &first.client_events);
    assert!(agreed.resumed && agreed.zero_rtt);

    let replay = |from, level, bytes: &mut Vec<u8>| {
        if from == Sender::Client && level == CryptoLevel::Initial {
            bytes.clone_from(&hello);
        }
    };
    let second = connect!(&endpoints, Wire::new(), "example.com", replay);
    assert!(matches!(
        second.server_events.first(),
        Some(ServerEvent::ServerHelloWritten(ServerHelloWritten {
            zero_rtt: None,
            ..
        }))
    ));
    assert_eq!(
        second.wire.seen(Sender::Server, HandshakeType::CERTIFICATE),
        1
    );
}
