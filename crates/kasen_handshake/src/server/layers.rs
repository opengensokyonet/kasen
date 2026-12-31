//! The layers of a ClientHello a server opens before it handles it.
//!
//! A ClientHello can carry encrypted layers, such as an inner ClientHello
//! of ECH. [`HelloLayers::open`] takes the ClientHello as received and
//! hands over the one the handshake continues with, as an
//! [`AcceptedHello`].
//!
//! After a HelloRetryRequest the second ClientHello is opened with what
//! opening the first gave: its outer ClientHello is opened with the HPKE
//! context of the first, and its payload is not opened when the first
//! rejected ECH (RFC 9849 §7.1.1). That state lives in the first
//! [`AcceptedHello`], which the handshake hands to the second
//! [`HelloLayers::open`], so the layers keep no state of a connection.
//!
//! [`PassThroughLayers`] opens nothing and hands the ClientHello over as it
//! came.
//!
//! [`PreopenedLayers`] hands over a first ClientHello opened before the
//! handshake began, such as by a server that decided what to do with the
//! connection, and opens a second one with the layers it wraps.

use crate::{
    message::{
        HandshakeMessage,
        client_hello::{
            ClientHello,
            codec::{ReadClientHelloError, read_client_hello},
        },
    },
    server::hello::{FirstClientHello, FirstClientHelloParts},
};
use bytes::Bytes;
use core::future::{Future, Ready, ready};
use nitori_sync::{SharedState as _, Synchronization};

/// A decoded and validated ClientHello together with layer state `S`.
///
/// The encoded message and decoded [`ClientHello`] are private and only
/// constructed together (by decoding from one [`HandshakeMessage`] or from a
/// [`FirstClientHello`]), so `encoded` and `client_hello` are guaranteed to
/// refer to the same message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedHello<S = ()> {
    encoded: HandshakeMessage,
    client_hello: ClientHello<Bytes>,
    state: S,
}

impl<S> AcceptedHello<S> {
    /// Decodes `encoded` as a ClientHello and attaches `state`.
    ///
    /// # Errors
    ///
    /// [`ReadClientHelloError`] if `encoded` is not a valid ClientHello
    /// message.
    pub fn decode(encoded: HandshakeMessage, state: S) -> Result<Self, ReadClientHelloError> {
        let client_hello = read_client_hello(&mut encoded.encoded().clone())?;
        Ok(Self {
            encoded,
            client_hello,
            state,
        })
    }

    /// Wraps a previously decoded [`FirstClientHello`] together with `state`.
    pub fn from_first(first: FirstClientHello, state: S) -> Self {
        let FirstClientHelloParts {
            encoded,
            client_hello,
        } = first.into_parts();
        Self {
            encoded,
            client_hello,
            state,
        }
    }

    /// Replaces the layer state while preserving the validated message and
    /// decoded ClientHello.
    #[must_use = "with_state returns the updated AcceptedHello and consumes self"]
    pub fn with_state<U>(self, state: U) -> AcceptedHello<U> {
        AcceptedHello {
            encoded: self.encoded,
            client_hello: self.client_hello,
            state,
        }
    }

    /// The encoding of the ClientHello, which goes into the transcript.
    pub fn encoded(&self) -> &HandshakeMessage {
        &self.encoded
    }

    /// The decoded ClientHello.
    pub fn client_hello(&self) -> &ClientHello<Bytes> {
        &self.client_hello
    }

    /// The layer state carried by this opening.
    pub fn state(&self) -> &S {
        &self.state
    }

    /// Consumes the wrapper and returns its layer state.
    pub fn into_state(self) -> S {
        self.state
    }
}

/// How a server opens the layers of a ClientHello.
pub trait HelloLayers {
    /// Layer state carried from the first ClientHello to the second after a
    /// HelloRetryRequest (for example, ECH retry state).
    type State;

    /// A failure to open.
    type Error;

    /// Opening in progress.
    type Opening<'a>: Future<Output = Result<AcceptedHello<Self::State>, Self::Error>> + 'a
    where
        Self: 'a;

    /// Opens `hello`. `first` is `None` for the first ClientHello of a
    /// connection, and for the second, sent after a HelloRetryRequest, what
    /// opening the first gave.
    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        first: Option<&'a AcceptedHello<Self::State>>,
    ) -> Self::Opening<'a>;
}

/// Layers that open nothing: the ClientHello is handed over as it came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PassThroughLayers;

impl HelloLayers for PassThroughLayers {
    type State = ();
    type Error = !;
    type Opening<'a> = Ready<Result<AcceptedHello, !>>;

    /// Hands `hello` over; `first` changes nothing.
    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        _first: Option<&'a AcceptedHello>,
    ) -> Self::Opening<'a> {
        ready(Ok(hello))
    }
}

/// Layers whose first ClientHello was opened before the handshake began.
///
/// The first [`HelloLayers::open`] hands that opening over and ignores the
/// ClientHello it is given, which is the one already opened. A second
/// ClientHello, after a HelloRetryRequest, is opened by `L` with the first
/// opening, as the handshake hands it over. The opening waits as shared
/// state of the family `Y`.
pub struct PreopenedLayers<L: HelloLayers, Y: Synchronization> {
    preopened: Y::SharedState<Option<AcceptedHello<L::State>>>,
    layers: L,
}

impl<L: HelloLayers, Y: Synchronization> PreopenedLayers<L, Y> {
    /// Layers that hand over `preopened` first, and open with `layers`
    /// after.
    pub fn new(preopened: AcceptedHello<L::State>, layers: L) -> Self {
        Self {
            preopened: Y::share(Some(preopened)),
            layers,
        }
    }

    /// The opening made before the handshake, until it is handed over.
    fn take(&self) -> Option<AcceptedHello<L::State>> {
        self.preopened.with(Option::take)
    }
}

impl<L: HelloLayers, Y: Synchronization> HelloLayers for PreopenedLayers<L, Y> {
    type State = L::State;
    type Error = L::Error;
    type Opening<'a>
        = impl Future<Output = Result<AcceptedHello<L::State>, L::Error>> + 'a
    where
        Self: 'a;

    /// Hands the opening made before over for the first ClientHello, and
    /// opens with `L` otherwise. A first ClientHello after the opening was
    /// handed over, as when the layers serve another handshake, is opened
    /// with `L` too.
    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        first: Option<&'a AcceptedHello<L::State>>,
    ) -> Self::Opening<'a> {
        let preopened = match first {
            None => self.take(),
            Some(_) => None,
        };
        async move {
            match preopened {
                Some(accepted) => Ok(accepted),
                None => self.layers.open(hello, first).await,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AcceptedHello, HelloLayers, PassThroughLayers, PreopenedLayers};
    use crate::{
        crypto_stream::{CryptoInput, CryptoLevel},
        message::{
            HandshakeType, MessageLimits, client_hello::codec::ReadClientHelloError,
            codec::ReadHandshakeMessageHostExt as _,
        },
        server::hello::ReadFirstClientHello,
        test_support::{VERSIONS, client_hello, extension, message, ready_now},
    };
    use alloc::vec::Vec;
    use bytes::BufMut;
    use core::{
        future::ready,
        num::NonZeroUsize,
        pin::{Pin, pin},
        task::{Context, Poll, Waker},
    };
    use nitori_call::{LentCall, Receiver};
    use nitori_io::{Read, ReadSegment};
    use std::sync::Mutex;

    struct ByteInput(Vec<u8>);

    nitori_call::family_receiver!(impl [] for ByteInput);

    impl Read for ByteInput {
        type Error = !;
        type Metadata = ();

        fn poll_read<'visit, Output: BufMut + ?Sized>(
            host: Pin<&mut Self::ReceiverView<'visit>>,
            _cx: &mut Context<'_>,
            destination: &mut Output,
        ) -> Poll<Result<Option<ReadSegment<()>>, Self::Error>>
        where
            Self: 'visit,
        {
            let input = host.get_pin_mut().get_mut();
            let count = input.0.len().min(destination.remaining_mut());
            let Some(non_zero) = NonZeroUsize::new(count) else {
                return Poll::Ready(Ok(None));
            };
            destination.put_slice(&input.0[..count]);
            input.0.drain(..count);
            Poll::Ready(Ok(Some(ReadSegment {
                count: non_zero,
                metadata: (),
            })))
        }
    }

    impl CryptoInput for ByteInput {
        type LevelError = !;

        fn move_input_to<'v>(
            _view: Pin<&mut Self::ReceiverView<'v>>,
            _level: CryptoLevel,
        ) -> Result<(), Self::LevelError>
        where
            Self: 'v,
        {
            Ok(())
        }
    }

    fn decode_accepted(bytes: &[u8]) -> AcceptedHello {
        let msg = { bytes }
            .sync_read_handshake_message_unpin(MessageLimits::default(), None)
            .unwrap();
        AcceptedHello::decode(msg, ()).unwrap()
    }

    #[test]
    fn accepted_hello_decode_and_from_first_preserve_message_and_state() {
        let bytes = client_hello(&extension(43, VERSIONS));
        let accepted = decode_accepted(&bytes);
        assert_eq!(accepted.encoded().encoded().as_ref(), &bytes[..]);
        assert_eq!(accepted.state(), &());

        let with_tag = accepted.with_state(42_u32);
        assert_eq!(with_tag.encoded().encoded().as_ref(), &bytes[..]);
        assert_eq!(with_tag.state(), &42);
        assert_eq!(with_tag.into_state(), 42);

        // Non-ClientHello message is rejected by decode.
        let not_hello = message(HandshakeType::SERVER_HELLO.get(), &[1, 2, 3, 4]);
        let msg = { not_hello.as_slice() }
            .sync_read_handshake_message_unpin(MessageLimits::default(), None)
            .unwrap();
        assert!(matches!(
            AcceptedHello::decode(msg, ()),
            Err(ReadClientHelloError::Header { .. })
        ));

        // from_first constructs AcceptedHello from FirstClientHello.
        let mut input = ByteInput(bytes.clone());
        let mut call = pin!(LentCall::<ByteInput, _>::new(ReadFirstClientHello::new(
            MessageLimits::default(),
        )));
        let mut view = pin!(Pin::new(&mut input).view());
        let Poll::Ready(core::ops::ControlFlow::Break(Ok(first))) = call
            .as_mut()
            .poll_with_views(view.as_mut(), &mut Context::from_waker(Waker::noop()))
        else {
            panic!("expected FirstClientHello");
        };
        let from_first = AcceptedHello::from_first(first, "ech-state");
        assert_eq!(from_first.encoded().encoded().as_ref(), &bytes[..]);
        assert_eq!(from_first.state(), &"ech-state");
    }

    #[test]
    fn the_hello_passes_through_as_it_came() {
        let bytes = client_hello(&extension(43, VERSIONS));
        let hello = decode_accepted(&bytes);
        let expected_client_hello = hello.client_hello().clone();
        let Ok(accepted) = ready_now(PassThroughLayers.open(hello, None));
        assert_eq!(accepted.encoded().encoded().as_ref(), &bytes[..]);
        assert_eq!(accepted.client_hello(), &expected_client_hello);
    }

    /// Layers with custom `State` that record each `first` state they are
    /// given and pass the hello through.
    #[derive(Default)]
    struct StatefulLayers {
        seen_first_states: Mutex<Vec<Option<u32>>>,
    }

    impl HelloLayers for StatefulLayers {
        type State = u32;
        type Error = !;
        type Opening<'a> = core::future::Ready<Result<AcceptedHello<u32>, !>>;

        fn open<'a>(
            &'a self,
            hello: AcceptedHello,
            first: Option<&'a AcceptedHello<u32>>,
        ) -> Self::Opening<'a> {
            self.seen_first_states
                .lock()
                .unwrap()
                .push(first.map(|first| *first.state()));
            let next_state = first.map_or(10, |first| first.state() + 1);
            ready(Ok(hello.with_state(next_state)))
        }
    }

    #[test]
    fn preopened_layers_hand_the_first_opening_over_and_open_the_second() {
        let first_bytes = client_hello(&extension(43, VERSIONS));
        let preopened = decode_accepted(&first_bytes).with_state(7);
        let layers = PreopenedLayers::<_, nitori_sync::RefCellSynchronization>::new(
            preopened,
            StatefulLayers::default(),
        );

        // The first ClientHello is the one opened before: the wrapped layers
        // are not asked.
        let Ok(first) = ready_now(layers.open(decode_accepted(&first_bytes), None));
        assert_eq!(first.encoded().encoded().as_ref(), &first_bytes[..]);
        assert_eq!(first.state(), &7);
        assert!(layers.layers.seen_first_states.lock().unwrap().is_empty());

        // The second goes to the wrapped layers, with the first opening and its state.
        let second_bytes = client_hello(&extension(43, &[6, 0x03, 0x04, 0x03, 0x03, 0x03, 0x02]));
        let Ok(second) = ready_now(layers.open(decode_accepted(&second_bytes), Some(&first)));
        assert_eq!(second.encoded().encoded().as_ref(), &second_bytes[..]);
        assert_eq!(second.state(), &8);
        assert_eq!(*layers.layers.seen_first_states.lock().unwrap(), [Some(7)]);

        // Once handed over, a first ClientHello is opened by the wrapped
        // layers too.
        let Ok(again) = ready_now(layers.open(decode_accepted(&second_bytes), None));
        assert_eq!(again.encoded().encoded().as_ref(), &second_bytes[..]);
        assert_eq!(again.state(), &10);
        assert_eq!(
            *layers.layers.seen_first_states.lock().unwrap(),
            [Some(7), None]
        );
    }
}
