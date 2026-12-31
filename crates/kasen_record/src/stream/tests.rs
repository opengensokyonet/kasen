//! Exercise small per-connection limits over real handshakes.
#[allow(dead_code)]
#[path = "../../tests/records/endpoints.rs"]
mod endpoints;
#[allow(dead_code)]
#[path = "../../../kasen_handshake/tests/common/pki.rs"]
mod pki;
#[allow(dead_code)]
#[path = "../../tests/records/wire.rs"]
mod wire;

use super::State;
use crate::{ReceiveTicket, RecordError, TlsError, wire::Wire};
use alloc::vec::Vec;
use core::pin::Pin;
use endpoints::*;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::prelude::*;
use wire::{cancel, ready};

fn transport(stream: &mut Stream<impl ReceiveTicket>) -> &mut Wire<wire::Io, AwsLcBackend> {
    let State::Open { wire, .. } = &mut stream.state else {
        panic!("expected open stream")
    };
    wire
}

fn limit_data(stream: &mut Stream<impl ReceiveTicket>, records: u64) {
    transport(stream).send.as_mut().unwrap().send_limit = records + 8;
}

fn request_after(stream: &mut Stream<impl ReceiveTicket>, records: u64) {
    transport(stream).receive.as_mut().unwrap().request_at = records;
}

#[test]
fn writes_rotate_across_generations_without_requesting_a_reply() {
    let Session {
        mut client,
        mut server,
        sent,
        received,
    } = Endpoints::new().open(1);
    let start = sent.len();
    let replies = received.len();
    limit_data(&mut client, 2);
    for i in 0..9 {
        send(&mut client, &[i]);
        assert_eq!(client.send_records_remaining(), 1 - u64::from(i % 2));
        receive(&mut server, &[i]);
        ready(Pin::new(&mut server).flush()).unwrap();
    }
    assert_eq!(sent.records(start).len(), 9 + 4);
    assert_eq!(received.len(), replies);
}

#[test]
fn cancelled_rotation_does_not_accept_or_replay_input() {
    let Session {
        mut client,
        mut server,
        sent,
        ..
    } = Endpoints::new().open(1);
    let start = sent.len();
    limit_data(&mut client, 1);
    ready(Pin::new(&mut client).write_all(&b"a"[..], ())).unwrap();
    assert_eq!(client.send_records_remaining(), 0);
    let mut input = &b"cancelled"[..];
    sent.pause_after(1);
    cancel(Pin::new(&mut client).write(&mut input, &()));
    assert_eq!(input, b"cancelled");
    assert_eq!(client.send_records_remaining(), 0);
    ready(Pin::new(&mut client).flush()).unwrap();
    sent.pause_after(1);
    cancel(Pin::new(&mut client).write(&mut input, &()));
    assert_eq!(input, b"cancelled");
    assert_eq!(client.send_records_remaining(), 1);
    send(&mut client, b"b");
    receive(&mut server, b"ab");
    assert_eq!(sent.records(start).len(), 3);
}

#[test]
fn receive_requests_once_per_key_and_tolerates_in_flight_data() {
    let Session {
        mut client,
        mut server,
        sent,
        received,
    } = Endpoints::new().open(1);
    request_after(&mut server, 2);
    for _ in 0..2 {
        let start = received.len();
        for i in 0..6 {
            send(&mut client, &[i]);
            receive(&mut server, &[i]);
            assert_eq!(received.records(start).len(), usize::from(i >= 1));
        }
        // A requested update obliges the peer to send exactly one reply.
        let replies = sent.len();
        cancel(Pin::new(&mut client).read(&mut Vec::new()));
        ready(Pin::new(&mut client).flush()).unwrap();
        assert_eq!(sent.records(replies).len(), 1);
        cancel(Pin::new(&mut server).read(&mut Vec::new()));
        assert_eq!(received.records(start).len(), 1);
    }
}

#[test]
fn reserved_slots_allow_update_close_and_fatal_alert() {
    let Session {
        mut client,
        mut server,
        sent,
        ..
    } = Endpoints::new().open(1);
    limit_data(&mut client, 1);
    send(&mut client, b"a");
    assert_eq!(client.send_records_remaining(), 0);
    ready(client.key_update(false)).unwrap();
    assert_eq!(client.send_records_remaining(), 1);
    send(&mut client, b"b");
    assert_eq!(client.send_records_remaining(), 0);
    let start = sent.len();
    ready(client.shutdown()).unwrap();
    assert_eq!(sent.records(start).len(), 1);
    assert_eq!(client.send_records_remaining(), 0);
    receive(&mut server, b"ab");
    expect_eof(&mut server);

    let Session {
        mut client,
        mut server,
        received,
        ..
    } = Endpoints::new().open(1);
    limit_data(&mut client, 1);
    send(&mut client, b"x");
    receive(&mut server, b"x");
    received.edit(|bytes| bytes.extend_from_slice(CCS));
    assert!(matches!(
        ready(Pin::new(&mut client).read(&mut Vec::new())),
        Err(TlsError::Record {
            source: RecordError::ChangeCipherSpec
        })
    ));
    assert!(matches!(
        ready(Pin::new(&mut server).read(&mut Vec::new())),
        Err(TlsError::PeerAlert { .. })
    ));
}

#[test]
fn crossed_update_cannot_strand_a_partially_written_request() {
    let Session {
        mut client,
        mut server,
        received,
        ..
    } = Endpoints::new().open(1);
    // Consume the tickets before applying transport backpressure.
    cancel(Pin::new(&mut client).read(&mut Vec::new()));
    let start = received.len();
    received.set_capacity(1);
    request_after(&mut server, 2);
    send(&mut client, b"a");
    send(&mut client, b"b");
    receive(&mut server, b"ab");
    assert_eq!(received.len(), start + 1);

    ready(client.key_update(true)).unwrap();
    cancel(Pin::new(&mut server).read(&mut Vec::new()));
    received.set_capacity(usize::MAX);
    send(&mut client, b"c");
    receive(&mut server, b"c");
    assert_eq!(received.records(start).len(), 1);
    send(&mut server, b"d");
    receive(&mut client, b"d");
    // Our request, the mandatory response to the crossed request, then data.
    assert_eq!(received.records(start).len(), 3);
    send(&mut client, b"e");
    receive(&mut server, b"e");
    assert_eq!(received.records(start).len(), 3);
}

#[test]
fn reads_finish_a_partial_response_after_a_crossed_update() {
    let Session {
        mut client,
        mut server,
        sent,
        received,
    } = Endpoints::new().open(1);
    cancel(Pin::new(&mut client).read(&mut Vec::new()));
    request_after(&mut server, 2);
    let start = received.len();
    received.set_capacity(1);
    ready(client.key_update(true)).unwrap();
    cancel(Pin::new(&mut server).read(&mut Vec::new()));
    assert_eq!(received.len(), start);

    // The threshold triggers a response before the server's own request.
    send(&mut client, b"a");
    send(&mut client, b"b");
    receive(&mut server, b"ab");
    assert_eq!(received.len(), start + 1);
    ready(client.key_update(false)).unwrap();
    cancel(Pin::new(&mut server).read(&mut Vec::new()));
    assert_eq!(received.len(), start + 1);

    // The new receiving key no longer needs a request. A read alone must
    // still finish the response encrypted with the old sending key.
    received.set_capacity(usize::MAX);
    cancel(Pin::new(&mut server).read(&mut Vec::new()));
    // Record header, KeyUpdate, inner type and AEAD tag.
    assert_eq!(received.len() - start, 5 + 5 + 1 + 16);
    assert_eq!(received.records(start).len(), 1);
    let before = sent.len();
    cancel(Pin::new(&mut client).read(&mut Vec::new()));
    ready(Pin::new(&mut client).flush()).unwrap();
    assert_eq!(sent.len(), before);
    send(&mut server, b"c");
    receive(&mut client, b"c");
}

#[test]
fn cancelled_write_while_flushing_request_preserves_input_and_order() {
    let Session {
        mut client,
        mut server,
        sent,
        received,
    } = Endpoints::new().open(1);
    cancel(Pin::new(&mut client).read(&mut Vec::new()));
    request_after(&mut server, 2);
    let start = received.len();
    received.set_capacity(1);
    send(&mut client, b"a");
    send(&mut client, b"b");
    receive(&mut server, b"ab");
    assert_eq!(received.len(), start + 1);
    let remaining = server.send_records_remaining();

    received.set_capacity(2);
    let mut input = &b"cancelled"[..];
    cancel(Pin::new(&mut server).write(&mut input, &()));
    assert_eq!(received.len(), start + 2);
    assert_eq!(input, b"cancelled");
    assert_eq!(server.send_records_remaining(), remaining);

    received.set_capacity(usize::MAX);
    send(&mut server, b"replacement");
    assert_eq!(server.send_records_remaining(), remaining - 1);
    assert_eq!(received.records(start).len(), 2);
    receive(&mut client, b"replacement");
    let replies = sent.len();
    send(&mut client, b"reply");
    assert_eq!(sent.records(replies).len(), 2);
    receive(&mut server, b"reply");
    assert_eq!(received.records(start).len(), 2);
}

#[test]
fn peer_update_at_threshold_and_manual_request_avoid_redundant_requests() {
    let Session {
        mut client,
        mut server,
        received,
        ..
    } = Endpoints::new().open(1);
    request_after(&mut server, 2);
    let start = received.len();
    send(&mut client, b"a");
    ready(client.key_update(false)).unwrap();
    send(&mut client, b"b");
    receive(&mut server, b"ab");
    assert_eq!(received.len(), start);
    ready(server.key_update(true)).unwrap();
    send(&mut client, b"c");
    receive(&mut server, b"c");
    assert_eq!(received.records(start).len(), 1);
    ready(server.shutdown()).unwrap();
    ready(client.key_update(false)).unwrap();
    send(&mut client, b"d");
    send(&mut client, b"e");
    receive(&mut server, b"de");
    assert_eq!(received.records(start).len(), 2);
}
