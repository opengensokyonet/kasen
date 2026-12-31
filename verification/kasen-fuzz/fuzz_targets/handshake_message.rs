//! Collect TLS handshake messages (RFC 9846 §4, the framing of RFC 8446 §4)
//! from a byte stream that arrives in pieces, and compare each one with an
//! independent decoding of the four-octet header.
//!
//! Input layout:
//!
//! - octet 0: bits 0-1 the hash of the cipher suite (0 none, 1 SHA-256,
//!   otherwise SHA-384); bit 2 small limits instead of the defaults; bit 3
//!   read with `read_expected_handshake_message` and a set of types;
//! - octet 1: the set of expected types, one bit per received type;
//! - octet 2: the base of the small limits;
//! - octets 3-6: piece sizes, used in turn; zero makes the source wait;
//! - the rest: the stream.
//!
//! Properties checked for every message read, until the first failure:
//!
//! - the result (message, or failure with its fields and alert) and the
//!   number of octets taken from the stream equal those of the reference;
//! - reading the stream in pieces gives what reading it whole gives;
//! - a length above the limit of its type fails with the header alone taken;
//! - no allocation is larger than 4096 octets or twice the octets the source
//!   has delivered for the message, plus 64, whatever length the header
//!   states.
#![no_main]
#![feature(impl_trait_in_assoc_type)]

use bytes::BufMut;
use core::{
    cell::Cell,
    future::Future,
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    alert::AlertDescription,
    message::{
        HandshakeMessage, MessageLimit, MessageLimits, ReceivedMessageType,
        codec::{
            ReadHandshakeMessageError, ReadHandshakeMessageHostExt as _,
            read_expected_handshake_message,
        },
    },
};
use libfuzzer_sys::fuzz_target;
use nitori_call::{ReceiverAccess, call};
use nitori_crypto::HashAlgorithm;
use nitori_io::{Read, ReadSegment, calls::ReadArrayError};
use std::alloc::{GlobalAlloc, Layout, System};

/// The system allocator, noting the largest request of the thread.
struct Largest;

thread_local! {
    static LARGEST: Cell<usize> = const { Cell::new(0) };
}

fn note(size: usize) {
    let _ = LARGEST.try_with(|largest| largest.set(largest.get().max(size)));
}

// SAFETY: every call goes to `System` as it came.
unsafe impl GlobalAlloc for Largest {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note(layout.size());
        // SAFETY: the caller's contract, passed on.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller's contract, passed on.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note(new_size);
        // SAFETY: the caller's contract, passed on.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Largest = Largest;

/// A source that hands out its bytes in pieces.
struct Pieces<'a> {
    bytes: &'a [u8],
    sizes: [u8; 4],
    turn: usize,
    left: usize,
}

nitori_call::family_receiver!(impl ['a] for Pieces<'a>);

impl Read for Pieces<'_> {
    type Error = !;
    type Metadata = ();

    fn poll_read<'visit, Output: BufMut + ?Sized>(
        host: Pin<&mut Self::ReceiverView<'visit>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'visit,
    {
        let source = host.get_pin_mut().get_mut();
        if source.left == 0 {
            source.left = usize::from(source.sizes[source.turn % 4]);
            source.turn += 1;
            // Four zeros in a row would never make progress.
            if source.left == 0 {
                if source.sizes == [0; 4] {
                    source.left = 1;
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
        }
        let len = source
            .left
            .min(source.bytes.len())
            .min(destination.remaining_mut());
        let (now, later) = source.bytes.split_at(len);
        destination.put_slice(now);
        source.bytes = later;
        source.left -= len;
        Poll::Ready(Ok(NonZeroUsize::new(len).map(|count| ReadSegment {
            count,
            metadata: (),
        })))
    }
}

/// `read_expected_handshake_message` as a call of a receiver.
// `#[call]` names the lifetime in the struct it generates.
#[call]
#[allow(clippy::needless_lifetimes)]
async fn read_allowed<'a, F: Read<Metadata = ()>>(
    io: &mut impl ReceiverAccess<Family = F>,
    limits: MessageLimits,
    hash: Option<HashAlgorithm>,
    allowed: &'a [ReceivedMessageType],
) -> Result<HandshakeMessage, ReadHandshakeMessageError<F::Error>> {
    read_expected_handshake_message(io, limits, hash, allowed).await
}

fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Message(Vec<u8>),
    /// The stream ended within the header.
    HeaderCut {
        expected: usize,
        completed: usize,
    },
    Unexpected(u8),
    TooLong {
        kind: u8,
        len: u32,
        limit: u32,
    },
    BodyCut {
        expected: usize,
        completed: usize,
    },
}

/// The received types, in the order of the bits of the expected set.
const TYPES: [(u8, ReceivedMessageType); 8] = [
    (1, ReceivedMessageType::ClientHello),
    (2, ReceivedMessageType::ServerHello),
    (4, ReceivedMessageType::NewSessionTicket),
    (8, ReceivedMessageType::EncryptedExtensions),
    (11, ReceivedMessageType::Certificate),
    (13, ReceivedMessageType::CertificateRequest),
    (15, ReceivedMessageType::CertificateVerify),
    (20, ReceivedMessageType::Finished),
];

struct Config {
    hash: Option<HashAlgorithm>,
    /// The limit of each of [`TYPES`], but for Finished.
    limits: [u32; 8],
    expected: Option<u8>,
}

impl Config {
    fn message_limits(&self) -> MessageLimits {
        let limit = |i: usize| MessageLimit::new(self.limits[i]).unwrap();
        MessageLimits {
            client_hello: limit(0),
            server_hello: limit(1),
            new_session_ticket: limit(2),
            encrypted_extensions: limit(3),
            certificate: limit(4),
            certificate_request: limit(5),
            certificate_verify: limit(6),
        }
    }

    /// The reference: what the first message of `stream` is, and how many
    /// octets reading it takes.
    fn decode(&self, stream: &[u8]) -> (Outcome, usize) {
        let [kind, a, b, c, body @ ..] = stream else {
            return (
                Outcome::HeaderCut {
                    expected: 4,
                    completed: stream.len(),
                },
                stream.len(),
            );
        };
        let (kind, len) = (*kind, u32::from_be_bytes([0, *a, *b, *c]));
        let Some(index) = TYPES.iter().position(|&(t, _)| t == kind) else {
            return (Outcome::Unexpected(kind), 4);
        };
        if self.expected.is_some_and(|set| set & (1 << index) == 0) {
            return (Outcome::Unexpected(kind), 4);
        }
        let limit = if kind == 20 {
            // Finished.verify_data is Hash.length (RFC 9846 §4.5.3).
            match self.hash {
                None => return (Outcome::Unexpected(kind), 4),
                Some(HashAlgorithm::Sha256) => 32,
                Some(_) => 48,
            }
        } else {
            self.limits[index]
        };
        if len > limit {
            return (Outcome::TooLong { kind, len, limit }, 4);
        }
        let len = len as usize;
        if body.len() < len {
            let outcome = Outcome::BodyCut {
                expected: len,
                completed: body.len(),
            };
            return (outcome, stream.len());
        }
        (Outcome::Message(stream[..4 + len].to_vec()), 4 + len)
    }
}

fn outcome(read: Result<HandshakeMessage, ReadHandshakeMessageError<!>>) -> Outcome {
    let error = match read {
        Ok(message) => {
            assert_eq!(message.handshake_type().get(), message.encoded()[0]);
            return Outcome::Message(message.encoded().to_vec());
        }
        Err(error) => error,
    };
    let alert = error.alert();
    let cut = |source: &ReadArrayError<!>| {
        let ReadArrayError::Incomplete { source } = source else {
            unreachable!("the source never fails")
        };
        (source.expected(), source.completed())
    };
    let (outcome, expected_alert) = match &error {
        ReadHandshakeMessageError::Header { source } => {
            let (expected, completed) = cut(source);
            let outcome = Outcome::HeaderCut {
                expected,
                completed,
            };
            (outcome, AlertDescription::DECODE_ERROR)
        }
        ReadHandshakeMessageError::Body { source } => {
            let (expected, completed) = cut(source);
            let outcome = Outcome::BodyCut {
                expected,
                completed,
            };
            (outcome, AlertDescription::DECODE_ERROR)
        }
        // RFC 9846 §4: a message out of place is unexpected_message.
        ReadHandshakeMessageError::Unexpected { source } => (
            Outcome::Unexpected(source.message_type().get()),
            AlertDescription::UNEXPECTED_MESSAGE,
        ),
        ReadHandshakeMessageError::NonEmptyEndOfEarlyData { .. } => {
            unreachable!("the general reader rejects EndOfEarlyData by type")
        }
        ReadHandshakeMessageError::TooLong { source } => {
            let kind = source.message_type().handshake_type().get();
            let outcome = Outcome::TooLong {
                kind,
                len: source.length(),
                limit: source.limit(),
            };
            let expected_alert = if kind == 20 {
                AlertDescription::DECODE_ERROR
            } else {
                AlertDescription::ILLEGAL_PARAMETER
            };
            (outcome, expected_alert)
        }
    };
    assert_eq!(alert, expected_alert, "{error:?}");
    outcome
}

fuzz_target!(|data: &[u8]| {
    let [mode, set, base, s0, s1, s2, s3, stream @ ..] = data else {
        return;
    };
    let hash = match mode & 3 {
        0 => None,
        1 => Some(HashAlgorithm::Sha256),
        _ => Some(HashAlgorithm::Sha384),
    };
    let limits = if mode & 4 != 0 {
        // Distinct per type, so that a limit taken from another type shows.
        core::array::from_fn(|i| u32::from(*base) + 3 * i as u32)
    } else {
        // The documented defaults, in KiB.
        [16, 16, 16, 16, 64, 16, 8, 0].map(|kib| kib * 1024)
    };
    let config = Config {
        hash,
        limits,
        expected: (mode & 8 != 0).then_some(*set),
    };
    let allowed: Vec<ReceivedMessageType> = TYPES
        .iter()
        .enumerate()
        .filter(|(i, _)| set & (1 << i) != 0)
        .map(|(_, &(_, t))| t)
        .collect();

    let mut pieces = Pieces {
        bytes: stream,
        sizes: [*s0, *s1, *s2, *s3],
        turn: 0,
        left: 0,
    };
    let mut whole = stream;
    loop {
        let before = pieces.bytes;
        let (reference, taken) = config.decode(before);
        LARGEST.set(0);
        let read = if config.expected.is_some() {
            run(pieces.read_allowed_unpin(config.message_limits(), config.hash, &allowed))
        } else {
            run(pieces.read_handshake_message_unpin(config.message_limits(), config.hash))
        };
        let largest = LARGEST.get();
        // A first reservation of 4096 octets, and doubling after it.
        let arrived = before.len() - pieces.bytes.len();
        assert!(
            largest <= 4096.max(2 * arrived) + 64,
            "{largest} octets allocated for {arrived} arrived"
        );
        let in_pieces = outcome(read);
        assert_eq!(in_pieces, reference);
        assert_eq!(before.len() - pieces.bytes.len(), taken);
        if config.expected.is_none() {
            let read =
                whole.sync_read_handshake_message_unpin(config.message_limits(), config.hash);
            assert_eq!(outcome(read), reference);
            assert_eq!(whole, pieces.bytes);
        }
        if !matches!(reference, Outcome::Message(_)) {
            break;
        }
    }
});
