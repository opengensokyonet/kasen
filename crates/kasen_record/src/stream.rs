use crate::{
    AlertLevel, RecordError, StreamError, TlsError,
    handshake::Negotiation,
    record::{self, Fragment},
    wire::{Wire, deliver},
};
use alloc::vec::Vec;
use bytes::{Buf, BufMut, Bytes};
use core::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll, ready},
};
use kasen_handshake::{
    alert::AlertDescription as Alert,
    cipher_suite::CipherSuite,
    client::{handshake::TicketReception, ticket::ClientTicketStore},
    clock::Clock,
    crypto::TlsCrypto,
    message::{
        HandshakeMessage, MessageLimit,
        key_update::{KeyUpdateRequest, PostHandshake, PostHandshakeReader},
        new_session_ticket::codec::ReadNewSessionTicketError,
    },
    schedule::{Exporter, ExporterLabel},
};
use nitori_call::{BorrowedReceiver, Receiver};
use nitori_crypto::{Aead, ExpandLength, Secret};
use nitori_io::{Flush, Read, ReadResult, Write, WriteResult};

/// Processes session tickets on the client read path. The server rejects
/// tickets at framing time. Implementations run synchronously without an
/// outstanding transport view or lock.
pub trait ReceiveTicket {
    /// Check the message and store a usable ticket.
    fn receive_ticket(
        &mut self,
        message: &HandshakeMessage,
    ) -> Result<(), ReadNewSessionTicketError>;
}
impl<B: TlsCrypto + Clone, K: ClientTicketStore, Z: Clock> ReceiveTicket
    for TicketReception<B, K, Z>
{
    fn receive_ticket(
        &mut self,
        message: &HandshakeMessage,
    ) -> Result<(), ReadNewSessionTicketError> {
        self.receive(message)
    }
}
impl ReceiveTicket for () {
    fn receive_ticket(&mut self, _: &HandshakeMessage) -> Result<(), ReadNewSessionTicketError> {
        Ok(())
    }
}

// Count records before post-handshake reassembly, including fragments.
// Interleaved empty records must not replenish the HKDF budget.
#[derive(Default)]
struct ControlBudget {
    records: u8,
    updates: u8,
}

impl ControlBudget {
    fn record(&mut self) -> Result<(), RecordError> {
        if self.records >= 32 {
            return Err(RecordError::ControlRecordLimit);
        }
        self.records += 1;
        Ok(())
    }
    fn key_update(&mut self) -> Result<(), RecordError> {
        if self.updates >= 8 {
            return Err(RecordError::KeyUpdateLimit);
        }
        self.updates += 1;
        Ok(())
    }
}

struct Session<B: TlsCrypto, T> {
    // The request belongs to the receiving generation. Its output can
    // still be in flight when a crossed peer update starts the next one.
    requested: bool,
    flushing_request: bool,
    budget: ControlBudget,
    exporter: Exporter<B>,
    tickets: T,
    limit: Option<MessageLimit>,
    post: PostHandshakeReader,
    pending: Bytes,
    eof: bool,
    shutdown: bool,
    respond: bool,
}
enum State<I, B: TlsCrypto + Aead, T> {
    Open {
        wire: Wire<I, B>,
        session: Session<B, T>,
    },
    SendingAlert {
        wire: Wire<I, B>,
        error: RecordError,
    },
    Failed,
}

/// An authenticated byte stream. A write accepts at most one TLS record.
/// Flush before waiting for a peer that needs the output. Reads keep one
/// record and at most one partially collected post-handshake message.
/// A canceled operation leaves accepted writes and partial input in place.
///
/// The [transport requirements](crate#transport-requirements) apply to both
/// directions. TLS cannot preserve per-segment attributes across record
/// boundaries. A transport with read metadata is rejected:
///
/// ```compile_fail,E0271
/// use kasen_record::TlsStream;
/// use nitori_call::Receiver;
/// use nitori_crypto_aws_lc::AwsLcBackend;
/// use nitori_io::{Flush, Read, Write};
///
/// fn check<I: Receiver + Unpin>()
/// where
///     I::Family: Read<Metadata = u8> + Write<(), Report = ()> + Flush,
/// {
///     fn readable<R: Read>() {}
///     readable::<TlsStream<I, AwsLcBackend>>();
/// }
/// ```
///
/// A transport with write reports is also rejected:
///
/// ```compile_fail,E0271
/// use kasen_record::TlsStream;
/// use nitori_call::Receiver;
/// use nitori_crypto_aws_lc::AwsLcBackend;
/// use nitori_io::{Flush, Read, Write};
///
/// fn check<I: Receiver + Unpin>()
/// where
///     I::Family: Read<Metadata = ()> + Write<(), Report = u8> + Flush,
/// {
///     fn writable<W: Write<()>>() {}
///     writable::<TlsStream<I, AwsLcBackend>>();
/// }
/// ```
///
/// The underlying receiver owns its wait registrations. This stream holds
/// no waker or internal lock. A borrowed transport can be passed as a pinned
/// reference if the transport itself is not Unpin.
pub struct TlsStream<I, B: TlsCrypto + Aead, T = ()> {
    state: State<I, B, T>,
    alpn: Option<Bytes>,
    suite: CipherSuite,
    resumed: bool,
    early: Option<Bytes>,
    certificates: Vec<Bytes>,
}

// No API projects a pin to a policy or crypto field.
impl<I: Unpin, B: TlsCrypto + Aead, T> Unpin for TlsStream<I, B, T> {}
nitori_call::family_receiver!(impl [I,B:TlsCrypto+Aead,T] for TlsStream<I,B,T>);

impl<I: Receiver + Unpin, B: TlsCrypto + Aead, T: ReceiveTicket> TlsStream<I, B, T>
where
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
{
    pub(crate) fn new(
        wire: Wire<I, B>,
        info: Negotiation<B>,
        certificates: Vec<Bytes>,
        tickets: T,
        limit: Option<MessageLimit>,
    ) -> Self {
        Self {
            alpn: info.alpn.map(|name| name.name().clone()),
            suite: info.suite,
            resumed: info.resumed,
            early: info.early,
            certificates,
            state: State::Open {
                wire,
                session: Session {
                    budget: ControlBudget::default(),
                    exporter: info.exporter,
                    tickets,
                    limit,
                    post: PostHandshakeReader::default(),
                    pending: Bytes::new(),
                    eof: false,
                    shutdown: false,
                    respond: false,
                    requested: false,
                    flushing_request: false,
                },
            },
        }
    }
    /// The selected ALPN protocol, if any.
    pub fn alpn(&self) -> Option<&[u8]> {
        self.alpn.as_deref()
    }
    /// The cipher suite selected by the server.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.suite
    }
    /// Application records left under the current sending key, excluding
    /// the eight slots reserved for control records. An accepted record
    /// counts immediately, even before flush. Zero means the next nonempty
    /// write will rotate the key, or the write half is closed.
    #[must_use]
    pub fn send_records_remaining(&self) -> u64 {
        match &self.state {
            State::Open { wire, .. } => wire.send.as_ref().map_or(0, |keys| keys.data_remaining()),
            _ => 0,
        }
    }
    /// Whether a ticket authenticated this connection.
    pub fn resumed(&self) -> bool {
        self.resumed
    }
    /// Whether the endpoints negotiated 0-RTT. A false result leaves
    /// any retry decision to the application.
    pub fn early_data_accepted(&self) -> bool {
        self.early.is_some()
    }

    /// Accepted application bytes on the server, separate from 1-RTT
    /// reads. Empty on clients and after [`Self::take_early_data`].
    /// Treat early requests as replayable even after Finished.
    pub fn early_data(&self) -> &[u8] {
        self.early.as_deref().unwrap_or_default()
    }

    /// Move the buffered early request out of the stream exactly once.
    pub fn take_early_data(&mut self) -> Bytes {
        self.early.as_mut().map(core::mem::take).unwrap_or_default()
    }

    /// DER certificates presented in this handshake, leaf first. Empty
    /// when the peer sent no chain, including during PSK resumption.
    pub fn peer_certificates(&self) -> &[Bytes] {
        &self.certificates
    }
    /// TLS exporter (RFC 8446 §7.5), independent of record key updates.
    pub fn export_keying_material<L: AsRef<[u8]>>(
        &self,
        label: &ExporterLabel<L>,
        context: &[u8],
        len: ExpandLength,
    ) -> Result<Secret, StreamError<I>> {
        let State::Open { session, .. } = &self.state else {
            return Err(TlsError::Closed);
        };
        Ok(session.exporter.export(label, context, len))
    }

    // A local failure commits a single alert and forgets all keys before
    // waiting for the sink. Any subsequent operation resumes that flush.
    fn poll<R>(
        &mut self,
        cx: &mut Context<'_>,
        op: impl FnOnce(
            &mut Session<B, T>,
            &mut Wire<I, B>,
            &mut Context<'_>,
        ) -> Poll<Result<R, StreamError<I>>>,
    ) -> Poll<Result<R, StreamError<I>>> {
        if let State::Open { wire, session } = &mut self.state {
            let result = op(session, wire, cx);
            let Poll::Ready(Err(error)) = result else {
                return result;
            };
            if matches!(error, TlsError::WriteClosed) {
                return Poll::Ready(Err(error));
            }

            // Publish the terminal state before releasing the policies and
            // transport. No peer alert is echoed, even across a partial read.
            let State::Open { mut wire, session } =
                core::mem::replace(&mut self.state, State::Failed)
            else {
                unreachable!("only this poll owns the open stream")
            };
            // Never release additional application bytes after a fatal error
            // (RFC 8446 §6.2). A queued or partially sent record already
            // consumed a sequence number, so we cannot replace it either.
            match error {
                TlsError::Record { source }
                    if !session.shutdown
                        && wire.output.is_empty()
                        && wire.alert(source.alert()).is_ok() =>
                {
                    wire.send = None;
                    wire.receive = None;
                    self.state = State::SendingAlert {
                        wire,
                        error: source,
                    };
                }
                other => return Poll::Ready(Err(other)),
            }
        }
        if let State::SendingAlert { wire, .. } = &mut self.state {
            let _ = ready!(wire.flush(cx));
            if let State::SendingAlert { error, .. } =
                core::mem::replace(&mut self.state, State::Failed)
            {
                return Poll::Ready(Err(error.into()));
            }
        }
        Poll::Ready(Err(TlsError::Closed))
    }

    // Drain previous output before committing the update. From queueing
    // through installing the new key there is no cancellation point.
    fn poll_rotate(
        session: &mut Session<B, T>,
        wire: &mut Wire<I, B>,
        cx: &mut Context<'_>,
        request: KeyUpdateRequest,
    ) -> Poll<Result<(), StreamError<I>>> {
        ready!(wire.drain(cx))?;
        let mut encoded = [0; 5];
        request.write(&mut encoded.as_mut_slice());
        wire.queue(record::HANDSHAKE, &encoded)?;
        wire.send
            .as_mut()
            .expect("established sending key")
            .update(&wire.backend)?;
        match request {
            KeyUpdateRequest::UpdateRequested => {
                session.requested = true;
                session.flushing_request = true;
            }
            KeyUpdateRequest::UpdateNotRequested => session.respond = false,
        }
        Poll::Ready(Ok(()))
    }
    fn respond(
        session: &mut Session<B, T>,
        wire: &mut Wire<I, B>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamError<I>>> {
        if session.respond && !session.shutdown {
            return Self::poll_rotate(session, wire, cx, KeyUpdateRequest::UpdateNotRequested);
        }
        Poll::Ready(Ok(()))
    }
    fn queue_request(
        session: &mut Session<B, T>,
        wire: &mut Wire<I, B>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamError<I>>> {
        if session.shutdown {
            return Poll::Ready(Ok(()));
        }
        if !session.requested
            && wire
                .receive
                .as_ref()
                .is_some_and(|keys| keys.needs_peer_update())
        {
            // A reciprocal update must carry update_not_requested (§4.6.3).
            let responded = session.respond;
            ready!(Self::respond(session, wire, cx))?;
            if responded {
                // A crossed update can make our request unnecessary while
                // the response is still draining. Reads must finish it.
                session.flushing_request = true;
            }
            return Self::poll_rotate(session, wire, cx, KeyUpdateRequest::UpdateRequested);
        }
        Poll::Ready(Ok(()))
    }

    fn flush_output(
        session: &mut Session<B, T>,
        wire: &mut Wire<I, B>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamError<I>>> {
        ready!(wire.flush(cx))?;
        session.flushing_request = false;
        Poll::Ready(Ok(()))
    }

    fn poll_request(
        session: &mut Session<B, T>,
        wire: &mut Wire<I, B>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), StreamError<I>>> {
        ready!(Self::queue_request(session, wire, cx))?;
        if session.flushing_request && !session.shutdown {
            return Self::flush_output(session, wire, cx);
        }
        Poll::Ready(Ok(()))
    }

    /// Queue and flush a sending key update. Optionally request a reciprocal
    /// update. Once queued the change remains committed across cancellation.
    pub async fn key_update(&mut self, request_peer: bool) -> Result<(), StreamError<I>> {
        let mut queued = false;
        poll_fn(|cx| {
            self.poll(cx, |session, wire, cx| {
                if session.shutdown {
                    return Poll::Ready(Err(TlsError::WriteClosed));
                }
                if !queued {
                    ready!(Self::respond(session, wire, cx))?;
                    let request = if request_peer {
                        KeyUpdateRequest::UpdateRequested
                    } else {
                        KeyUpdateRequest::UpdateNotRequested
                    };
                    ready!(Self::poll_rotate(session, wire, cx, request))?;
                    queued = true;
                }
                Self::flush_output(session, wire, cx)
            })
        })
        .await
    }
    /// Flush accepted data and send close_notify exactly once. The read
    /// half stays usable until the peer also sends close_notify.
    pub async fn shutdown(&mut self) -> Result<(), StreamError<I>> {
        poll_fn(|cx| {
            self.poll(cx, |session, wire, cx| {
                if !session.shutdown {
                    ready!(Self::respond(session, wire, cx))?;
                    ready!(wire.drain(cx))?;
                    wire.alert(Alert::CLOSE_NOTIFY)?;
                    session.shutdown = true;
                    wire.send = None;
                }
                Self::flush_output(session, wire, cx)
            })
        })
        .await
    }
}

impl<I: Receiver + Unpin, B: TlsCrypto + Aead, T: ReceiveTicket> Read for TlsStream<I, B, T>
where
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
{
    type Error = StreamError<I>;
    type Metadata = ();
    fn poll_read<'v, O: BufMut + ?Sized>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
        out: &mut O,
    ) -> Poll<ReadResult<Self>>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().poll(cx, |session, wire, cx| {
            if !out.has_remaining_mut() || session.eof {
                return Poll::Ready(Ok(None));
            }
            loop {
                // Check after processing the whole record: a peer KeyUpdate
                // at the threshold has already reset the receiving counter.
                // With backpressure in both directions, still let the
                // reader free transport space. Propagate errors immediately.
                let _ = Self::poll_request(session, wire, cx)?;
                if !session.pending.is_empty() {
                    break;
                }
                let fragment = ready!(wire.read(cx, session.post.is_fragmented()))?;
                match fragment {
                    Fragment::ChangeCipherSpec => {
                        return Poll::Ready(Err(RecordError::ChangeCipherSpec.into()));
                    }
                    Fragment::Alert {
                        level: AlertLevel::Warning,
                        description: Alert::USER_CANCELED,
                    } => session.budget.record()?,
                    Fragment::Alert {
                        level: AlertLevel::Warning,
                        description: Alert::CLOSE_NOTIFY,
                    } => {
                        session.eof = true;
                        wire.receive = None;
                        return Poll::Ready(Ok(None));
                    }
                    Fragment::Alert { level, description } => {
                        return Poll::Ready(Err(TlsError::PeerAlert { level, description }));
                    }
                    Fragment::Data(bytes) if bytes.is_empty() => session.budget.record()?,
                    Fragment::Data(bytes) => session.pending = bytes,
                    Fragment::Handshake(mut bytes) => {
                        session.budget.record()?;
                        while !bytes.is_empty() {
                            match session
                                .post
                                .read(&mut bytes, session.limit)
                                .map_err(RecordError::from)?
                            {
                                None => break,
                                Some(PostHandshake::Ticket(ticket)) => session
                                    .tickets
                                    .receive_ticket(&ticket)
                                    .map_err(RecordError::from)?,
                                Some(PostHandshake::KeyUpdate(request)) => {
                                    session.budget.key_update()?;
                                    wire.receive
                                        .as_mut()
                                        .expect("open receiving key")
                                        .update(&wire.backend)?;
                                    session.requested = false;
                                    session.respond |= request == KeyUpdateRequest::UpdateRequested;
                                }
                            }
                        }
                    }
                }
            }
            let segment = deliver(&mut session.pending, out);
            if segment.is_some() {
                session.budget = ControlBudget::default();
            }
            Poll::Ready(Ok(segment))
        })
    }
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead, T: ReceiveTicket> Write<()> for TlsStream<I, B, T>
where
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
{
    type Error = StreamError<I>;
    type Report = ();
    fn poll_write<'v, D: Buf + ?Sized>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
        input: &mut D,
        _: &(),
    ) -> Poll<WriteResult<Self, ()>>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().poll(cx, |session, wire, cx| {
            if session.shutdown {
                return Poll::Ready(Err(TlsError::WriteClosed));
            }
            ready!(Self::respond(session, wire, cx))?;
            ready!(Self::poll_request(session, wire, cx))?;
            if input.has_remaining()
                && wire
                    .send
                    .as_ref()
                    .expect("open sending key")
                    .data_remaining()
                    == 0
            {
                ready!(Self::poll_rotate(
                    session,
                    wire,
                    cx,
                    KeyUpdateRequest::UpdateNotRequested
                ))?;
            }
            // Drain any committed KeyUpdate before consuming caller bytes.
            wire.write(cx, record::DATA, input)
        })
    }
}
impl<I: Receiver + Unpin, B: TlsCrypto + Aead, T: ReceiveTicket> Flush for TlsStream<I, B, T>
where
    I::Family: Read<Metadata = ()> + Write<(), Report = ()> + Flush,
{
    type Error = StreamError<I>;
    fn poll_flush<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().poll(cx, |session, wire, cx| {
            ready!(Self::respond(session, wire, cx))?;
            ready!(Self::queue_request(session, wire, cx))?;
            Self::flush_output(session, wire, cx)
        })
    }
}

#[cfg(test)]
mod tests;
