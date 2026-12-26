//! How the functions end when the connection closes.

use crate::{
    calls::{ClientHandshake, ClientRun, Serve, ServerHandshake, ServerRun, ServerStart},
    common::{
        pki::{self, verifier},
        streams::{ClientSide, ConnectionState, Fault, ServerSide},
    },
    suite::{Endpoints, Sender, Wire, agreed, h3, run, sni_targets, unchanged},
};
use bytes::Bytes;
use core::{
    ops::ControlFlow,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{ServerTarget, handshake::ClientHandshakeSettings, identity::NoClientCertificate},
    extension::alpn::ProtocolNameList,
    handshake::HandshakeError,
    message::{HandshakeType, MessageLimits},
    server::{
        choice::PreferenceTable,
        handshake::{ServerHandshakeConfigurationError, ServerHandshakeSettings},
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
    },
};
use nitori_call::{LentCall, Receiver};
use nitori_crypto_aws_lc::AwsLcBackend;
use std::sync::Arc;

macro_rules! poll_client {
    ($client:expr, $wire:expr) => {{
        let wire: &mut Wire = $wire;
        let mut side = pin!(Pin::new(&mut wire.client).view());
        $client
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
    }};
}

fn no_mistake<G, H: core::fmt::Debug>(_: &mut ConnectionState, _: &mut G, mistake: H) {
    panic!("{mistake:?}")
}

/// A connection that closed before or during the check of its configuration
/// is not given back for a mistake, so a host does not correct it in vain.
#[test]
fn a_closed_connection_is_not_given_back() {
    for during_the_check in [false, true] {
        let mut wire = Wire::new();
        for connection in [
            &mut wire.server.parameters.connection,
            &mut wire.client.parameters.connection,
        ] {
            connection.windows = Some([0; 3]);
            connection.close_at_window = during_the_check;
            if !during_the_check {
                connection.close();
            }
        }
        both_end_as_closed(wire);
    }
}

fn both_end_as_closed(mut wire: Wire) {
    let endpoints = Endpoints::new();
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerRun::new(
        server_handshake!(&endpoints).0,
        ServerStart::default(),
        no_mistake,
    )));
    assert!(matches!(
        poll_server!(server, &mut wire),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientRun::new(
        client_handshake!(&endpoints, "example.com").0,
        no_mistake,
        || (),
    )));
    assert!(matches!(
        poll_client!(client, &mut wire),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert!(wire.server.parameters.connection.log.is_empty());
    assert!(wire.client.parameters.connection.log.is_empty());
}

/// The connection closes while the host corrects a mistake.
#[test]
fn a_connection_that_closes_while_it_is_held_is_not_given_back_again() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    wire.server.parameters.connection.windows = Some([0; 3]);
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerRun::new(
        server_handshake!(&endpoints).0,
        ServerStart::default(),
        |connection: &mut ConnectionState, _: &mut _, mistake| {
            assert!(connection.closed.is_none());
            assert!(matches!(
                mistake,
                ServerHandshakeConfigurationError::InitialWindow { .. }
            ));
            connection.close();
        },
    )));
    assert!(matches!(
        poll_server!(server, &mut wire),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert_eq!(wire.server.parameters.connection.failures, 0);
}

/// A connection that closes before the handshake completes makes the
/// function fail with the connection's error, which it does not report back.
#[test]
fn closing_during_the_handshake_is_a_failure_not_reported_again() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientRun::new(
        client_handshake!(&endpoints, "example.com").0,
        no_mistake,
        || (),
    )));
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server_handshake!(&endpoints),
        MessageLimits::default(),
    )));
    assert!(poll_client!(client, &mut wire).is_pending());
    assert!(poll_server!(server, &mut wire).is_pending());
    wire.client.parameters.connection.close();
    wire.server.parameters.connection.close();
    assert!(matches!(
        poll_client!(client, &mut wire),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert!(matches!(
        poll_server!(server, &mut wire),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert_eq!(wire.client.parameters.connection.failures, 0);
    assert_eq!(wire.server.parameters.connection.failures, 0);
}

/// Once the handshake has completed, the connection closing is how a client's
/// function ends, and does not make a server's fail that issues tickets.
#[test]
fn closing_after_the_handshake_is_no_failure() {
    let endpoints = Endpoints::new();
    let mut wire = Wire::new();
    wire.server.parameters.connection.close_at_ticket = true;
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientRun::new(
        client_handshake!(&endpoints, "example.com").0,
        no_mistake,
        || "closed",
    )));
    let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
        server_handshake!(&endpoints),
        MessageLimits::default(),
    )));
    let run = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| poll_client!(client, wire),
        unchanged,
    );
    agreed(&run.server_events, &run.client_events);
    assert!(matches!(run.server_end, Some(Ok(()))));
    assert!(run.client_end.is_none());
    let sent = wire.seen(Sender::Server, HandshakeType::NEW_SESSION_TICKET);
    assert_eq!(sent, 0);

    wire.client.parameters.connection.close();
    assert!(matches!(
        poll_client!(client, &mut wire),
        Poll::Ready(ControlFlow::Break(Ok("closed")))
    ));
    assert_eq!(wire.client.parameters.connection.failures, 0);
    assert_eq!(wire.server.parameters.connection.failures, 0);
}
