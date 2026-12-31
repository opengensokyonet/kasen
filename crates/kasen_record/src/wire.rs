//! Partial records and the send cursor stay with the stream across cancellation.
use crate::{
    StreamError, TlsError,
    record::{self, AlertLevel, Fragment, Protection},
};
use alloc::vec::Vec;
use bytes::{Buf, BufMut, Bytes};
use core::{
    num::NonZeroUsize,
    pin::{Pin, pin},
    task::{Context, Poll, ready},
};
use kasen_handshake::{alert::AlertDescription as Alert, crypto::TlsCrypto};
use nitori_call::Receiver;
use nitori_crypto::Aead;
use nitori_io::{Flush, PollReadExt, PollWriteExt, Read, ReadSegment, Write, WriteSegment};

pub struct Wire<I, B: Aead> {
    pub io: I,
    pub backend: B,
    pub send: Option<Protection<B>>,
    pub receive: Option<Protection<B>>,
    input: Vec<u8>,
    // One output record, plus at most one compatibility or fatal alert.
    pub output: Vec<u8>,
    written: usize,
}

pub fn deliver<O: BufMut + ?Sized>(bytes: &mut Bytes, out: &mut O) -> Option<ReadSegment<()>> {
    let count = NonZeroUsize::new(out.remaining_mut().min(bytes.len()))?;
    out.put_slice(&bytes.split_to(count.get()));
    Some(ReadSegment {
        count,
        metadata: (),
    })
}

impl<I: Receiver + Unpin, B: TlsCrypto + Aead> Wire<I, B>
where
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
{
    pub fn new(io: I, backend: B) -> Self {
        Self {
            io,
            backend,
            send: None,
            receive: None,
            input: Vec::new(),
            output: Vec::new(),
            written: 0,
        }
    }

    pub fn read(
        &mut self,
        cx: &mut Context<'_>,
        fragmented: bool,
    ) -> Poll<Result<Fragment, StreamError<I>>> {
        let packet = ready!(self.read_packet(cx, fragmented))?;
        let fragment = record::decode(packet, self.receive.as_mut())?;
        fragment.check_interleaving(fragmented)?;
        Poll::Ready(Ok(fragment))
    }

    pub fn read_packet(
        &mut self,
        cx: &mut Context<'_>,
        fragmented: bool,
    ) -> Poll<Result<Vec<u8>, StreamError<I>>> {
        loop {
            let goal = if self.input.len() < 5 {
                5
            } else {
                let length = record::length(&self.input)?;
                // Before ServerHello an outer application_data type cannot
                // carry the continuation of a fragmented plaintext hello.
                if fragmented && self.receive.is_none() && self.input[0] == record::DATA {
                    return Poll::Ready(Err(crate::RecordError::Boundary.into()));
                }
                5 + length
            };
            if self.input.len() == goal {
                return Poll::Ready(Ok(core::mem::take(&mut self.input)));
            }
            let left = goal - self.input.len();
            let mut out = (&mut self.input).limit(left);
            if ready!(Pin::new(&mut self.io).poll_read(cx, &mut out))
                .map_err(|source| TlsError::Read { source })?
                .is_none()
            {
                return Poll::Ready(Err(TlsError::Truncated));
            }
        }
    }

    pub fn drain(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError<I>>> {
        while self.written < self.output.len() {
            let mut remaining = &self.output[self.written..];
            let Some(segment) = ready!(Pin::new(&mut self.io).poll_write(cx, &mut remaining, &()))
                .map_err(|source| TlsError::Write { source })?
            else {
                return Poll::Ready(Err(TlsError::WriteZero));
            };
            self.written += segment.count.get();
        }
        self.output.clear();
        self.written = 0;
        Poll::Ready(Ok(()))
    }
    pub fn flush(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamError<I>>> {
        ready!(self.drain(cx))?;
        I::Family::poll_flush(pin!(Pin::new(&mut self.io).view()), cx)
            .map_err(|source| TlsError::Flush { source })
    }
    pub fn queue(&mut self, kind: u8, body: &[u8]) -> Result<(), StreamError<I>> {
        Ok(record::encode(
            &mut self.output,
            self.send.as_mut(),
            kind,
            body,
            0,
        )?)
    }
    pub fn write<D: Buf + ?Sized>(
        &mut self,
        cx: &mut Context<'_>,
        kind: u8,
        input: &mut D,
    ) -> Poll<Result<Option<WriteSegment<()>>, StreamError<I>>> {
        ready!(self.drain(cx))?;
        let chunk = input.chunk();
        let Some(count) = NonZeroUsize::new(chunk.len().min(record::MAX)) else {
            return Poll::Ready(Ok(None));
        };
        self.queue(kind, &chunk[..count.get()])?;
        input.advance(count.get());
        Poll::Ready(Ok(Some(WriteSegment { count, report: () })))
    }
    pub fn alert(&mut self, description: Alert) -> Result<(), StreamError<I>> {
        let level = if description == Alert::CLOSE_NOTIFY {
            AlertLevel::Warning
        } else {
            AlertLevel::Fatal
        };
        self.queue(record::ALERT, &[level as u8, description.get()])
    }
}
