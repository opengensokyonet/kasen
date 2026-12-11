//! Client tickets stored during a handshake hold detached byte buffers
//! rather than slices of the received handshake messages.

use super::*;
use kasen_handshake::client::ticket::ClientTicketStore as _;

fn ranges_disjoint(a: &[u8], b_start: usize, b_len: usize) -> bool {
    let a_start = a.as_ptr().addr();
    let a_end = a_start + a.len();
    let b_end = b_start + b_len;
    a_end <= b_start || b_end <= a_start
}

#[test]
fn stored_ticket_detaches_from_received_encrypted_extensions_and_completed_slices() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let server = server_handshake!(&endpoints);
    let client = client_handshake!(&endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        unchanged,
    );
    assert!(matches!(run.server_end, Some(Ok(()))));

    let ee = run
        .client_events
        .iter()
        .find_map(|event| match event {
            ClientEvent::EncryptedExtensionsRead(ee) => Some(ee),
            _ => None,
        })
        .expect("client read EncryptedExtensions");
    let completed_alpn = ee.application_protocol.as_ref().expect("ALPN selected");
    let completed_alpn_addr = completed_alpn.name().as_ptr().addr();
    let completed_alpn_len = completed_alpn.name().len();

    let target = ServerTarget::from_host_name("example.com").unwrap();
    let stored = endpoints
        .client_tickets
        .take(&target, &ResumptionScope::empty())
        .expect("stored ticket");

    assert_eq!(stored.transport_parameters.as_ref(), b"server parameters");
    assert_eq!(
        stored
            .application_protocol
            .as_ref()
            .map(|p| p.name().as_ref()),
        Some(completed_alpn.name().as_ref())
    );
    assert!(!stored.ticket.is_empty());

    let stored_alpn = stored.application_protocol.as_ref().unwrap().name();
    assert!(ranges_disjoint(
        stored_alpn,
        completed_alpn_addr,
        completed_alpn_len
    ));
    assert!(ranges_disjoint(
        &stored.transport_parameters,
        completed_alpn_addr,
        completed_alpn_len
    ));
    assert!(ranges_disjoint(
        &stored.ticket,
        completed_alpn_addr,
        completed_alpn_len
    ));
}
