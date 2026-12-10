//! Tests for `AcceptedHello<S>` carrying custom layer state across a
//! HelloRetryRequest in the server handshake engine.

use super::*;

#[derive(Clone, Debug, PartialEq, Eq)]
struct RetryTag {
    phase: &'static str,
}

#[derive(Default)]
struct TaggedLayers {
    seen_first_states: Arc<Mutex<Vec<Option<RetryTag>>>>,
}

impl HelloLayers for TaggedLayers {
    type State = RetryTag;
    type Error = !;
    type Opening<'a> = core::future::Ready<Result<AcceptedHello<RetryTag>, !>>;

    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        first: Option<&'a AcceptedHello<RetryTag>>,
    ) -> Self::Opening<'a> {
        self.seen_first_states
            .lock()
            .unwrap()
            .push(first.map(|first| first.state().clone()));
        let next = match first {
            None => RetryTag { phase: "first" },
            Some(_) => RetryTag { phase: "second" },
        };
        core::future::ready(Ok(hello.with_state(next)))
    }
}

#[test]
fn hello_layers_carry_custom_state_across_hello_retry_request() {
    let mut endpoints = Endpoints::new();
    endpoints.offering = offering(&[NamedGroup::SECP256R1]);
    endpoints.group_preference = GroupPreference::TableOrder;

    let seen = Arc::new(Mutex::new(Vec::new()));
    let layers = TaggedLayers {
        seen_first_states: Arc::clone(&seen),
    };
    let server = server_handshake!(&endpoints, layers, sni_targets(&endpoints));
    let client = client_handshake!(&endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
    let mut wire = Wire::new();
    let res = run(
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
    assert!(matches!(res.server_end, Some(Ok(()))));
    assert_eq!(wire.seen(Sender::Server, HandshakeType::SERVER_HELLO), 2);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![None, Some(RetryTag { phase: "first" })]
    );
}
