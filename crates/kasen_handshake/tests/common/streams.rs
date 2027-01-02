//! CRYPTO streams and transport parameters in memory, as the receiver a
//! handshake function is lent: a buffer per level for what a side
//! receives and for what it sends.

use bytes::{Buf, BufMut, Bytes};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    client::handshake::ClientTransport,
    crypto_stream::{CryptoInput, CryptoLevel, CryptoOutput},
    extension::OpaqueData,
    resumption::ResumptionScope,
    server::{
        handshake::{FirstMessage, Negotiated, ServerTransport},
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use std::{
    any::Any,
    collections::VecDeque,
    sync::{Arc, Mutex},
};

/// A failure of the receivers in memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Bytes of the level left were not read.
    Unread(CryptoLevel),
    /// The transport parameters were refused.
    Parameters,
    /// The connection has closed.
    Closed,
    /// The receive window of the level is too small.
    Window(CryptoLevel),
}

/// What happened to a session ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketOutcome {
    /// The server issued the ticket.
    Issued,
    /// The ticket table had no free slot.
    TableFull,
    /// The random source failed during ticket sealing.
    RandomError,
    /// Ticket issuance failed for another reason.
    OtherError,
}

/// The rest of a side's connection: what a handshake function hands over
/// and asks for, beyond the streams.
#[derive(Default)]
pub struct ConnectionState {
    /// What was handed over, in order: the events of the side's driver.
    pub events: Arc<Mutex<VecDeque<Box<dyn Any + Send>>>>,
    /// What happened to the tickets the server issues, in order.
    pub tickets: Arc<Mutex<Vec<TicketOutcome>>>,
    /// The connection has a reason to close, and which.
    pub closed: Option<Fault>,
    /// The task that waits for the close, woken by [`close`](Self::close).
    pub close_waker: Option<Waker>,
    /// The task that waits to read, woken by [`close`](Self::close). The
    /// tests put bytes in by hand and poll the task themselves.
    pub read_waker: Option<Waker>,
    /// How often a handshake function reported a failure.
    pub failures: usize,
    /// The receive windows by level; without them every message fits.
    pub windows: Option<[usize; 3]>,
    /// Where the first ClientHello is; `None` for not read.
    pub first: Option<FirstMessage>,
    /// What a handshake did with the connection, in order, but for reads.
    pub log: Vec<&'static str>,
    /// The receive window handed over with the keys of a level.
    pub handed_windows: Vec<(CryptoLevel, usize)>,
    /// The connection closes at the first write at 1-RTT, a ticket.
    pub close_at_ticket: bool,
    /// The connection closes when a receive window is checked.
    pub close_at_window: bool,
    /// The failure reported, as an `Option` of the side's failure.
    pub reported: Option<Box<dyn Any + Send>>,
}

impl ConnectionState {
    /// Closes the connection.
    pub fn close(&mut self) {
        self.close_for(Fault::Closed);
    }

    /// Closes the connection for `fault`, and wakes the tasks that wait for
    /// the close and for bytes to read.
    pub fn close_for(&mut self, fault: Fault) {
        self.closed = Some(fault);
        let waiting = [self.close_waker.take(), self.read_waker.take()];
        waiting.into_iter().flatten().for_each(Waker::wake);
    }

    /// Ready with the reason once the connection has one to close; keeps the
    /// task of `cx` until then.
    pub fn poll_closing(&mut self, cx: &mut Context<'_>) -> Poll<Fault> {
        if let Some(fault) = self.closed {
            return Poll::Ready(fault);
        }
        self.close_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

/// The transport parameters of one side, with the state of its connection.
pub trait Parameters: Unpin + 'static {
    /// Borrow the state shared by the transport and the handshake.
    fn connection(&mut self) -> &mut ConnectionState;
}

impl Parameters for ServerParameters {
    fn connection(&mut self) -> &mut ConnectionState {
        &mut self.connection
    }
}

impl Parameters for ClientParameters {
    fn connection(&mut self) -> &mut ConnectionState {
        &mut self.connection
    }
}

/// The buffer index for a CRYPTO level.
pub fn index(level: CryptoLevel) -> usize {
    match level {
        CryptoLevel::Initial => 0,
        CryptoLevel::Handshake => 1,
        CryptoLevel::OneRtt => 2,
    }
}

/// CRYPTO levels in buffer order.
pub const LEVELS: [CryptoLevel; 3] = [
    CryptoLevel::Initial,
    CryptoLevel::Handshake,
    CryptoLevel::OneRtt,
];

/// What one side receives: a buffer per level and the current level.
pub struct Incoming {
    /// Unread CRYPTO bytes by level.
    pub levels: [VecDeque<u8>; 3],
    /// The level the next read draws from.
    pub current: CryptoLevel,
}

impl Default for Incoming {
    fn default() -> Self {
        Self {
            levels: Default::default(),
            current: CryptoLevel::Initial,
        }
    }
}

impl Incoming {
    /// Moves what is buffered at the current level into `destination`;
    /// waits while nothing is.
    fn poll_read<Output: BufMut + ?Sized>(&mut self, destination: &mut Output) -> Poll<usize> {
        let buffer = &mut self.levels[index(self.current)];
        if buffer.is_empty() {
            return Poll::Pending;
        }
        let len = buffer.len().min(destination.remaining_mut());
        for byte in buffer.drain(..len) {
            destination.put_u8(byte);
        }
        Poll::Ready(len)
    }

    /// Moves to `level`, unless bytes of the current level are unread.
    fn move_to(&mut self, level: CryptoLevel) -> Result<(), Fault> {
        if !self.levels[index(self.current)].is_empty() {
            return Err(Fault::Unread(self.current));
        }
        self.current = level;
        Ok(())
    }
}

/// What one side sends: a buffer per level and the current level.
pub struct Outgoing {
    /// CRYPTO bytes written at each level.
    pub levels: [Vec<u8>; 3],
    /// The level that receives the next write.
    pub current: CryptoLevel,
}

impl Default for Outgoing {
    fn default() -> Self {
        Self {
            levels: Default::default(),
            current: CryptoLevel::Initial,
        }
    }
}

impl Outgoing {
    /// Appends `input` to the current level.
    fn write(&mut self, input: &mut (impl Buf + ?Sized)) -> usize {
        let buffer = &mut self.levels[index(self.current)];
        let len = input.remaining();
        while input.has_remaining() {
            let chunk = input.chunk();
            let chunk_len = chunk.len();
            buffer.extend_from_slice(chunk);
            input.advance(chunk_len);
        }
        len
    }
}

/// The server's connection side of the transport parameters.
#[derive(Default)]
pub struct ServerParameters {
    /// The transport parameters the server sends.
    pub local: Bytes,
    /// The client parameters accepted by the server.
    pub peer: Option<Bytes>,
    /// Whether to allow early data when the saved parameters match.
    pub early_data: bool,
    /// Whether to reject transport parameter negotiation.
    pub refuse: bool,
    /// The scope used to open a resumption ticket.
    pub open_scope: ResumptionScope,
    /// The scope returned by transport parameter negotiation.
    pub negotiated_scope: ResumptionScope,
    /// The state of the server connection.
    pub connection: ConnectionState,
}

impl ServerParameters {
    fn negotiate(
        &mut self,
        peer: &[u8],
        resumed: Option<&TicketState<&'static str>>,
    ) -> Result<Negotiated, Fault> {
        self.connection.log.push("negotiate");
        if self.refuse {
            return Err(Fault::Parameters);
        }
        self.peer = Some(Bytes::copy_from_slice(peer));
        let compatible =
            resumed.is_some_and(|state| state.resumable.transport_parameters == self.local);
        Ok(Negotiated {
            local: OpaqueData::new(self.local.clone()).unwrap(),
            early_data: self.early_data && compatible,
            resumption_scope: self.negotiated_scope.clone(),
        })
    }
}

/// The client's connection side of the transport parameters.
#[derive(Default)]
pub struct ClientParameters {
    /// The transport parameters the client sends.
    pub local: Bytes,
    /// The server parameters received by the client.
    pub peer: Option<Bytes>,
    /// The scope for taking tickets; empty once the connection has closed.
    pub take_scope: ResumptionScope,
    /// The connection closes when its scope for taking tickets is read.
    pub close_at_scope: bool,
    /// The scope for storing newly received tickets.
    pub store_scope: ResumptionScope,
    /// The state of the client connection.
    pub connection: ConnectionState,
}

/// What one side's handshake is lent: its CRYPTO streams and its side of
/// the transport parameters, as one receiver.
pub struct Side<P> {
    /// Bytes received from the peer.
    pub input: Incoming,
    /// Bytes written for the peer.
    pub output: Outgoing,
    /// Transport parameters and connection state for this endpoint.
    pub parameters: P,
}

/// The server's receiver.
pub type ServerSide = Side<ServerParameters>;

/// The client's receiver.
pub type ClientSide = Side<ClientParameters>;

family_receiver!(impl [P: Parameters] for Side<P>);

impl<P: Parameters> Read for Side<P> {
    type Error = Fault;
    type Metadata = ();

    fn poll_read<'v, Output: BufMut + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Side<P>>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, Fault>>
    where
        Self: 'v,
    {
        let side = host.get_pin_mut().get_mut();
        if side.parameters.connection().closed.is_some() {
            return Poll::Ready(Err(Fault::Closed));
        }
        let Poll::Ready(count) = side.input.poll_read(destination) else {
            side.parameters.connection().read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        };
        Poll::Ready(Ok(NonZeroUsize::new(count).map(|count| ReadSegment {
            count,
            metadata: (),
        })))
    }
}

impl<P: Parameters> CryptoInput for Side<P> {
    type LevelError = Fault;

    fn move_input_to<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Side<P>>>,
        level: CryptoLevel,
    ) -> Result<(), Fault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        side.parameters.connection().log.push(match level {
            CryptoLevel::Initial => "to Initial",
            CryptoLevel::Handshake => "to Handshake",
            CryptoLevel::OneRtt => "to 1-RTT",
        });
        side.input.move_to(level)
    }
}

impl<P: Parameters> Write<()> for Side<P> {
    type Error = Fault;
    type Report = ();

    fn poll_write<'v, Input: Buf + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Side<P>>>,
        _: &mut Context<'_>,
        input: &mut Input,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, Fault>>
    where
        Self: 'v,
    {
        let side = host.get_pin_mut().get_mut();
        let connection = side.parameters.connection();
        if connection.closed.is_some() {
            return Poll::Ready(Err(Fault::Closed));
        }
        if side.output.current == CryptoLevel::OneRtt {
            // Only a server writes at 1-RTT, a ticket with each call.
            if connection.close_at_ticket {
                connection.close();
                return Poll::Ready(Err(Fault::Closed));
            }
            connection
                .tickets
                .lock()
                .unwrap()
                .push(TicketOutcome::Issued);
        }
        // Each write is one message.
        connection.log.push(match input.chunk().first() {
            Some(1) => "ClientHello",
            Some(2) => "ServerHello",
            Some(4) => "NewSessionTicket",
            Some(8) => "EncryptedExtensions",
            Some(11) => "Certificate",
            Some(15) => "CertificateVerify",
            Some(20) => "Finished",
            other => panic!("a write that starts with {other:?}"),
        });
        let count = side.output.write(input);
        Poll::Ready(Ok(
            NonZeroUsize::new(count).map(|count| WriteSegment { count, report: () })
        ))
    }
}

impl<P: Parameters> CryptoOutput for Side<P> {
    fn move_output_to<'v>(view: Pin<&mut BorrowedReceiver<'v, Side<P>>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().output.current = level;
    }
}

impl ServerTransport<&'static str> for ServerSide {
    type Error = Fault;

    fn resumption_scope<'v>(view: Pin<&mut BorrowedReceiver<'v, ServerSide>>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().parameters.open_scope.clone()
    }

    fn negotiate<'v>(
        view: Pin<&mut BorrowedReceiver<'v, ServerSide>>,
        peer: &[u8],
        _selected: &SelectedTarget<&'static str>,
        resumed: Option<&TicketState<&'static str>>,
    ) -> Result<Negotiated, Fault>
    where
        Self: 'v,
    {
        view.get_pin_mut()
            .get_mut()
            .parameters
            .negotiate(peer, resumed)
    }
}

impl ClientTransport for ClientSide {
    type Error = Fault;

    fn local<'v>(view: Pin<&mut BorrowedReceiver<'v, ClientSide>>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        let parameters = &mut view.get_pin_mut().get_mut().parameters;
        parameters.connection.log.push("local");
        OpaqueData::new(parameters.local.clone()).unwrap()
    }

    fn resumption_scope<'v>(view: Pin<&mut BorrowedReceiver<'v, ClientSide>>) -> ResumptionScope
    where
        Self: 'v,
    {
        let parameters = &mut view.get_pin_mut().get_mut().parameters;
        if parameters.close_at_scope {
            parameters.connection.close();
        }
        if parameters.connection.closed.is_some() {
            return ResumptionScope::empty();
        }
        parameters.take_scope.clone()
    }

    fn peer<'v>(
        view: Pin<&mut BorrowedReceiver<'v, ClientSide>>,
        peer: &[u8],
    ) -> Result<ResumptionScope, Fault>
    where
        Self: 'v,
    {
        let parameters = &mut view.get_pin_mut().get_mut().parameters;
        parameters.connection.log.push("peer");
        parameters.peer = Some(Bytes::copy_from_slice(peer));
        Ok(parameters.store_scope.clone())
    }
}
