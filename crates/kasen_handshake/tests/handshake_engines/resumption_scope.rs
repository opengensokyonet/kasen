//! Tests for transport-agnostic `ResumptionScope` isolation on both server
//! and client handshake engines.

use super::*;
use kasen_handshake::client::ticket::ClientTicketStore as _;

fn scope_a() -> ResumptionScope {
    ResumptionScope::from_static(b"scope-a")
}

fn scope_b() -> ResumptionScope {
    ResumptionScope::from_static(b"scope-b")
}

#[test]
fn server_rejects_resumption_and_early_data_across_scopes() {
    let endpoints = Endpoints::new();

    // Connection 1 issues tickets under scope A (allowing 0-RTT).
    let mut wire1 = Wire::new();
    wire1.server.parameters.open_scope = scope_a();
    wire1.server.parameters.negotiated_scope = scope_a();
    wire1.client.parameters.take_scope = scope_a();
    wire1.client.parameters.store_scope = scope_a();

    let c1 = connect!(&endpoints, wire1, "example.com", unchanged);
    assert!(matches!(c1.server_end, Some(Ok(()))));
    let a1 = agreed(&c1.server_events, &c1.client_events);
    assert!(!a1.resumed);
    assert!(!a1.zero_rtt);

    // Connection 2: server switches open_scope to B while client forces the
    // scope-A ticket and 0-RTT onto the wire.
    let mut wire2 = Wire::new();
    wire2.server.parameters.open_scope = scope_b();
    wire2.server.parameters.negotiated_scope = scope_b();
    wire2.client.parameters.take_scope = scope_a();
    wire2.client.parameters.store_scope = scope_b();

    let c2 = connect!(&endpoints, wire2, "example.com", unchanged);
    assert!(matches!(c2.server_end, Some(Ok(()))));
    assert!(matches!(
        c2.client_events.first(),
        Some(ClientEvent::EarlyDataOffered(_))
    ));
    let a2 = agreed(&c2.server_events, &c2.client_events);
    assert!(!a2.resumed);
    assert!(!a2.zero_rtt);
    assert_eq!(a2.early_data, EarlyDataOutcome::Rejected);
    assert_eq!(a2.identity, ServerIdentity::Verified(leaf_key()));
    assert_eq!(c2.wire.seen(Sender::Server, HandshakeType::CERTIFICATE), 1);
}

#[test]
fn server_binds_newly_issued_tickets_to_negotiated_resumption_scope() {
    let target = ServerTarget::from_host_name("example.com").unwrap();

    // First verify: a ticket issued with open_scope=A and negotiated_scope=B
    // is bound to scope B and resumes + accepts 0-RTT when open_scope=B.
    {
        let endpoints = Endpoints::new();
        let mut wire1 = Wire::new();
        wire1.server.parameters.open_scope = scope_a();
        wire1.server.parameters.negotiated_scope = scope_b();
        wire1.client.parameters.take_scope = scope_a();
        wire1.client.parameters.store_scope = scope_b();

        let c1 = connect!(&endpoints, wire1, "example.com", unchanged);
        assert!(matches!(c1.server_end, Some(Ok(()))));
        assert!(!agreed(&c1.server_events, &c1.client_events).resumed);

        let mut wire2 = Wire::new();
        wire2.server.parameters.open_scope = scope_b();
        wire2.server.parameters.negotiated_scope = scope_b();
        wire2.client.parameters.take_scope = scope_b();
        wire2.client.parameters.store_scope = scope_b();

        let c2 = connect!(&endpoints, wire2, "example.com", unchanged);
        assert!(matches!(c2.server_end, Some(Ok(()))));
        let a2 = agreed(&c2.server_events, &c2.client_events);
        assert!(a2.resumed);
        assert!(a2.zero_rtt);
        assert_eq!(a2.early_data, EarlyDataOutcome::Accepted);
        assert_eq!(a2.identity, ServerIdentity::Resumed(leaf_key()));
    }

    // Second verify: the same ticket (issued with negotiated_scope=B) is
    // rejected when offered to a server whose open_scope=A.
    {
        let endpoints = Endpoints::new();
        let mut wire1 = Wire::new();
        wire1.server.parameters.open_scope = scope_a();
        wire1.server.parameters.negotiated_scope = scope_b();
        wire1.client.parameters.take_scope = scope_a();
        wire1.client.parameters.store_scope = scope_b();

        let c1 = connect!(&endpoints, wire1, "example.com", unchanged);
        assert!(matches!(c1.server_end, Some(Ok(()))));
        assert!(endpoints.client_tickets.take(&target, &scope_a()).is_none());

        let mut wire2 = Wire::new();
        wire2.server.parameters.open_scope = scope_a();
        wire2.server.parameters.negotiated_scope = scope_a();
        wire2.client.parameters.take_scope = scope_b();
        wire2.client.parameters.store_scope = scope_a();

        let c2 = connect!(&endpoints, wire2, "example.com", unchanged);
        assert!(matches!(c2.server_end, Some(Ok(()))));
        let a2 = agreed(&c2.server_events, &c2.client_events);
        assert!(!a2.resumed);
        assert!(!a2.zero_rtt);
        assert_eq!(a2.early_data, EarlyDataOutcome::Rejected);
        assert_eq!(a2.identity, ServerIdentity::Verified(leaf_key()));
    }
    // Third verify: a resumed connection whose open_scope=A and
    // negotiated_scope=B writes `scope = B` into the renewed ticket.
    {
        let endpoints = Endpoints::new();
        let mut wire1 = Wire::new();
        wire1.server.parameters.open_scope = scope_a();
        wire1.server.parameters.negotiated_scope = scope_a();
        wire1.client.parameters.take_scope = scope_a();
        wire1.client.parameters.store_scope = scope_a();
        let c1 = connect!(&endpoints, wire1, "example.com", unchanged);
        assert!(matches!(c1.server_end, Some(Ok(()))));

        let mut wire2 = Wire::new();
        wire2.server.parameters.open_scope = scope_a();
        wire2.server.parameters.negotiated_scope = scope_b();
        wire2.client.parameters.take_scope = scope_a();
        wire2.client.parameters.store_scope = scope_b();
        let c2 = connect!(&endpoints, wire2, "example.com", unchanged);
        assert!(matches!(c2.server_end, Some(Ok(()))));
        assert!(agreed(&c2.server_events, &c2.client_events).resumed);

        let mut wire3 = Wire::new();
        wire3.server.parameters.open_scope = scope_b();
        wire3.server.parameters.negotiated_scope = scope_b();
        wire3.client.parameters.take_scope = scope_b();
        wire3.client.parameters.store_scope = scope_b();
        let c3 = connect!(&endpoints, wire3, "example.com", unchanged);
        assert!(matches!(c3.server_end, Some(Ok(()))));
        let a3 = agreed(&c3.server_events, &c3.client_events);
        assert!(a3.resumed);
        assert!(a3.zero_rtt);
    }
}

#[test]
fn client_engine_reads_and_stores_tickets_under_separate_scopes() {
    let endpoints = Endpoints::new();
    let target = ServerTarget::from_host_name("example.com").unwrap();

    // Connection 1: client take_scope=A, peer() returns store_scope=B; server
    // issues tickets under scope B.
    let mut wire1 = Wire::new();
    wire1.server.parameters.open_scope = scope_a();
    wire1.server.parameters.negotiated_scope = scope_b();
    wire1.client.parameters.take_scope = scope_a();
    wire1.client.parameters.store_scope = scope_b();

    let c1 = connect!(&endpoints, wire1, "example.com", unchanged);
    assert!(matches!(c1.server_end, Some(Ok(()))));
    assert!(!agreed(&c1.server_events, &c1.client_events).resumed);

    // Connection 2: client uses take_scope=A (and store_scope=A); finds no
    // ticket under (target, A) so it performs a full handshake without 0-RTT,
    // while leaving (target, B) intact.
    let mut wire2 = Wire::new();
    wire2.server.parameters.open_scope = scope_a();
    wire2.server.parameters.negotiated_scope = scope_a();
    wire2.client.parameters.take_scope = scope_a();
    wire2.client.parameters.store_scope = scope_a();

    let c2 = connect!(&endpoints, wire2, "example.com", unchanged);
    assert!(matches!(c2.server_end, Some(Ok(()))));
    let a2 = agreed(&c2.server_events, &c2.client_events);
    assert!(!a2.resumed);
    assert!(!a2.zero_rtt);
    assert_eq!(a2.early_data, EarlyDataOutcome::NotOffered);
    assert_eq!(a2.identity, ServerIdentity::Verified(leaf_key()));

    // Connection 3: client uses take_scope=B; finds the ticket stored in
    // (target, B) from Connection 1 and resumes with 0-RTT.
    let mut wire3 = Wire::new();
    wire3.server.parameters.open_scope = scope_b();
    wire3.server.parameters.negotiated_scope = scope_b();
    wire3.client.parameters.take_scope = scope_b();
    wire3.client.parameters.store_scope = scope_b();

    let c3 = connect!(&endpoints, wire3, "example.com", unchanged);
    assert!(matches!(c3.server_end, Some(Ok(()))));
    let a3 = agreed(&c3.server_events, &c3.client_events);
    assert!(a3.resumed);
    assert!(a3.zero_rtt);
    assert_eq!(a3.early_data, EarlyDataOutcome::Accepted);
    assert_eq!(a3.identity, ServerIdentity::Resumed(leaf_key()));

    // Sanity check: both (target, A) from Connection 2 and (target, B) from
    // Connection 3 hold tickets, isolated from each other.
    assert!(endpoints.client_tickets.take(&target, &scope_a()).is_some());
    assert!(endpoints.client_tickets.take(&target, &scope_b()).is_some());
}
