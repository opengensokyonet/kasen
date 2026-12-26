//! Messages after the handshake that QUIC forbids.

use super::*;
use kasen_handshake::message::MessageLimit;

#[test]
fn a_certificate_request_after_the_handshake_is_a_protocol_violation() {
    for limit in [3, 2, 0] {
        let endpoints = Endpoints::new();
        let mut wire = Wire::new();
        let server = server_handshake!(&endpoints);
        let mut client = client_handshake!(&endpoints, "example.com");
        client.0.settings.limits.certificate_request = MessageLimit::new(limit).unwrap();
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server,
            MessageLimits::default()
        )));
        let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(client)));
        let run = run(
            &mut wire,
            |wire| poll_server!(server, wire),
            |wire| {
                let mut side = pin!(Pin::new(&mut wire.client).view());
                client
                    .as_mut()
                    .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
            },
            |from, level, bytes| {
                if from == Sender::Server && level == CryptoLevel::OneRtt {
                    // An empty context and no extensions before the tickets.
                    let request = [HandshakeType::CERTIFICATE_REQUEST.get(), 0, 0, 3, 0, 0, 0];
                    bytes.splice(0..0, request);
                }
            },
        );
        assert!(matches!(run.server_end, Some(Ok(()))));
        let Some(Err(error)) = run.client_end else {
            panic!("the client did not fail at limit {limit}");
        };
        assert_eq!(
            error.protocol_violation(),
            Some(&ProtocolViolationError::PostHandshakeCertificateRequest)
        );
        assert!(error.alert().is_none());
        let unread = &wire.client.input.levels[index(CryptoLevel::OneRtt)];
        assert!(unread.iter().take(3).copied().eq([0, 0, 0]));
    }
}
