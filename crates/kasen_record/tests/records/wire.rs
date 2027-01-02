//! In-memory duplex transport. Keep the transcript for wire assertions and
//! allow changes only to the bytes the other end has yet to read.

use bytes::{Buf, BufMut};
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_io::{Flush, Read, ReadSegment, Write, WriteSegment};
use std::{
    boxed::Box,
    cell::RefCell,
    num::NonZeroUsize,
    pin::{Pin, pin},
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering::Relaxed},
    },
    task::{Context, Poll, Wake, Waker},
    time::{Duration, Instant},
    vec::Vec,
};

#[derive(Default)]
struct Pipe {
    bytes: Vec<u8>,
    consumed: usize,
    reader: Option<Waker>,
    writer: Option<Waker>,
    capacity: Option<usize>,
    reads: usize,
    eof: bool,
    pause_at: Option<usize>,
}

/// A shared transcript and controls for one direction of the transport.
#[derive(Clone, Default)]
pub struct Trace(Rc<RefCell<Pipe>>);

impl Trace {
    /// Limit how many bytes the writer can leave unread.
    pub fn set_capacity(&self, capacity: usize) {
        self.0.borrow_mut().capacity = Some(capacity);
    }

    /// Replace the unread part of the transcript with the edited bytes.
    pub fn edit(&self, edit: impl FnOnce(&mut Vec<u8>)) {
        let mut pipe = self.0.borrow_mut();
        let offset = pipe.consumed;
        let mut unread = pipe.bytes.split_off(offset);
        edit(&mut unread);
        pipe.bytes.extend(unread);
    }

    /// Stall the writer once after it has delivered the next n bytes.
    pub fn pause_after(&self, n: usize) {
        let mut pipe = self.0.borrow_mut();
        pipe.pause_at = Some(pipe.bytes.len() + n);
    }

    /// Report EOF once the reader drains the buffered bytes.
    pub fn end(&self) {
        self.0.borrow_mut().eof = true;
    }

    /// The transcript length in bytes, including bytes already read.
    pub fn len(&self) -> usize {
        self.0.borrow().bytes.len()
    }

    /// The number of reads that delivered bytes.
    pub fn reads(&self) -> usize {
        self.0.borrow().reads
    }

    /// Inspect complete records starting at a known record boundary.
    pub fn records(&self, offset: usize) -> Vec<Vec<u8>> {
        let pipe = self.0.borrow();
        let mut bytes = &pipe.bytes[offset..];
        let mut records = Vec::new();
        while !bytes.is_empty() {
            let length = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
            let (record, rest) = bytes.split_at(5 + length);
            records.push(record.to_vec());
            bytes = rest;
        }
        records
    }
}

/// One endpoint of the in-memory transport.
pub struct Io {
    input: Trace,
    /// The transcript of bytes sent to the other endpoint.
    pub output: Trace,
    chunk: usize,
}

/// Connect two endpoints that transfer at most `chunk` bytes per read or write.
pub fn pair(chunk: usize) -> (Io, Io) {
    let a = Trace::default();
    let b = Trace::default();
    (
        Io {
            input: a.clone(),
            output: b.clone(),
            chunk,
        },
        Io {
            input: b,
            output: a,
            chunk,
        },
    )
}

family_receiver!(impl [] for Io);

impl Read for Io {
    type Metadata = ();
    type Error = !;

    fn poll_read<'v, B: BufMut + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
        dst: &mut B,
    ) -> Poll<Result<Option<ReadSegment<()>>, !>>
    where
        Self: 'v,
    {
        let waker = cx.waker().clone();
        let io = host.get_pin_mut().get_mut();
        let mut pipe = io.input.0.borrow_mut();
        let unread = &pipe.bytes[pipe.consumed..];
        if unread.is_empty() {
            if pipe.eof {
                return Poll::Ready(Ok(None));
            }
            let old = pipe.reader.replace(waker);
            drop(pipe);
            drop(old);
            return Poll::Pending;
        }
        let n = unread.len().min(dst.remaining_mut()).min(io.chunk);
        dst.put_slice(&unread[..n]);
        pipe.consumed += n;
        pipe.reads += 1;
        let wake = pipe.writer.take();
        drop(pipe);
        if let Some(waker) = wake {
            waker.wake();
        }
        Poll::Ready(Ok(Some(ReadSegment {
            count: NonZeroUsize::new(n).unwrap(),
            metadata: (),
        })))
    }
}

impl Write<()> for Io {
    type Report = ();
    type Error = !;

    fn poll_write<'v, B: Buf + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
        src: &mut B,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, !>>
    where
        Self: 'v,
    {
        let io = host.get_pin_mut().get_mut();
        let waker = cx.waker().clone();
        let mut pipe = io.output.0.borrow_mut();
        let mut n = src.chunk().len().min(io.chunk);
        if let Some(capacity) = pipe.capacity {
            n = n.min(capacity.saturating_sub(pipe.bytes.len() - pipe.consumed));
            if n == 0 {
                let old = pipe.writer.replace(waker);
                drop(pipe);
                drop(old);
                return Poll::Pending;
            }
        }
        if let Some(stop) = pipe.pause_at {
            if pipe.bytes.len() == stop {
                pipe.pause_at = None;
                drop(pipe);
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            n = n.min(stop - pipe.bytes.len());
        }
        pipe.bytes.extend_from_slice(&src.chunk()[..n]);
        let wake = pipe.reader.take();
        drop(pipe);
        src.advance(n);
        if let Some(waker) = wake {
            waker.wake();
        }
        Poll::Ready(Ok(Some(WriteSegment {
            count: NonZeroUsize::new(n).unwrap(),
            report: (),
        })))
    }
}

impl Flush for Io {
    type Error = !;

    fn poll_flush<'v>(
        _: Pin<&mut BorrowedReceiver<'v, Self>>,
        _: &mut Context<'_>,
    ) -> Poll<Result<(), !>>
    where
        Self: 'v,
    {
        Poll::Ready(Ok(()))
    }
}

#[derive(Default)]
struct Signals(AtomicUsize);

impl Wake for Signals {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Relaxed);
    }
}

struct Task<F: Future> {
    future: Pin<Box<F>>,
    signals: Arc<Signals>,
    seen: Option<usize>,
    output: Option<F::Output>,
}

impl<F: Future> Task<F> {
    fn new(future: F) -> Self {
        Self {
            future: Box::pin(future),
            signals: Arc::default(),
            seen: None,
            output: None,
        }
    }

    fn step(&mut self) -> bool {
        let wakes = self.signals.0.load(Relaxed);
        if self.output.is_some() || self.seen == Some(wakes) {
            return false;
        }
        self.seen = Some(wakes);
        let waker = Waker::from(self.signals.clone());
        if let Poll::Ready(value) = self.future.as_mut().poll(&mut Context::from_waker(&waker)) {
            self.output = Some(value);
        }
        true
    }
}

/// Both peers run on this thread. A pending task can make progress only
/// through a wake from one of the two peers.
pub fn run<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = Task::new(a);
    let mut b = Task::new(b);
    let start = Instant::now();
    while a.output.is_none() || b.output.is_none() {
        let progressed = a.step() | b.step();
        assert!(
            progressed && start.elapsed() < Duration::from_secs(10),
            "stalled peers, wakes {:?}/{:?}, done {}/{}",
            a.seen,
            b.seen,
            a.output.is_some(),
            b.output.is_some()
        );
    }
    (a.output.unwrap(), b.output.unwrap())
}

/// Cancel the operation on the first wait.
#[track_caller]
pub fn cancel(future: impl Future) {
    assert!(
        pin!(future)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
}

/// Once all input for an operation is available, it must finish immediately.
pub fn ready<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(output) => output,
        Poll::Pending => panic!("operation stalled with all input available"),
    }
}
