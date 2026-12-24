//! Input cursor, strict connection host, and per-step protocol invariant
//! ledger for the hostile-peer handshake fuzz target.

use crate::PauseAllocTracking;
use bytes::{Buf, BufMut, Bytes};
use core::{
    num::NonZeroUsize,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    alert::{AlertDescription, CallsForAlert},
    client::{
        checks::{client_hello::EarlyDataOffered, server_hello::ServerHelloRead},
        handshake::{
            ClientConnection, ClientTransport, EncryptedExtensionsRead, ServerFinishedRead,
        },
    },
    crypto_stream::{CryptoInput, CryptoLevel, CryptoOutput},
    extension::OpaqueData,
    handshake::{CryptoReceiveWindow, HandshakeError},
    resumption::ResumptionScope,
    schedule::OneRttSendTrafficSecret,
    server::{
        handshake::{
            FirstMessage, FirstMessageSource, Negotiated, ServerConnection,
            ServerHandshakeCompleted, ServerHelloWritten, ServerTransport,
        },
        targets::SelectedTarget,
        ticket::TicketState,
    },
};
use nitori_call::{BorrowedReceiver, family_receiver};
use nitori_crypto::AeadAlgorithm;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_io::{Read, ReadSegment, Write, WriteSegment};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

/// Maximum ticket payload bytes a client store may ever receive from `kasen`.
pub const MAX_STORED_TICKET_LEN: usize = 32 * 1024;
/// Capacity of the client ticket store per `(target, scope)`.
pub const CLIENT_TICKETS_PER_TARGET: usize = 4;
/// Capacity of the server's `ZeroRttOnceTicketTable`.
pub const SERVER_TICKET_CAPACITY: usize = 4;
/// Maximum configured single handshake message limit (Certificate / NST).
pub const MAX_MESSAGE_LIMIT: usize = 64 * 1024;
/// Base single-allocation ceiling for a step with minimal I/O, tight enough
/// to catch eager pre-allocation of a 64 KiB declared message header when only
/// a few bytes arrived (M3).
pub const STEP_BASE_SINGLE_ALLOC: usize = 24 * 1024;
/// Hard single-allocation cap anchored to the 64 KiB message limit (+ 4 KiB
/// framing/crypto slack).
pub const MAX_STEP_SINGLE_ALLOC: usize = MAX_MESSAGE_LIMIT + 4 * 1024;
/// Base cumulative allocation ceiling for a step with minimal I/O.
pub const STEP_BASE_TOTAL_ALLOC: usize = 48 * 1024;

/// Independent error category reported by a handshake function or `fail()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FailureKind {
    Alert(AlertDescription),
    ProtocolViolation,
    Transport,
}

/// Fuzz byte cursor that yields zeros once exhausted.
pub struct Input<'a>(pub &'a [u8]);

impl<'a> Input<'a> {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn byte(&mut self) -> u8 {
        self.0.split_off_first().copied().unwrap_or(0)
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }

    pub fn bytes(&mut self, count: usize) -> &'a [u8] {
        let (head, tail) = self.0.split_at(count.min(self.0.len()));
        self.0 = tail;
        head
    }
}

/// Failure reported by the in-memory transport host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostFault {
    Unread(CryptoLevel),
    Closed,
}

pub fn level_index(level: CryptoLevel) -> usize {
    match level {
        CryptoLevel::Initial => 0,
        CryptoLevel::Handshake => 1,
        CryptoLevel::OneRtt => 2,
    }
}

pub const LEVELS: [CryptoLevel; 3] = [
    CryptoLevel::Initial,
    CryptoLevel::Handshake,
    CryptoLevel::OneRtt,
];

/// Strict per-step ledger attached to one endpoint under test.
#[derive(Default)]
pub struct Ledger {
    pub input_level: u8,
    pub output_level: u8,
    pub early_data_offered: Option<EarlyDataOffered>,
    pub early_data_rejected: bool,
    pub peer_params_received: bool,
    pub client_handshake_keys: Option<ServerHelloRead>,
    pub client_ee: Option<EncryptedExtensionsRead>,
    pub client_one_rtt_aead: Option<AeadAlgorithm>,
    pub client_completed: Option<ServerFinishedRead<AwsLcBackend>>,
    pub server_hello_written: Option<ServerHelloWritten<&'static str>>,
    pub server_one_rtt_aead: Option<AeadAlgorithm>,
    pub server_one_rtt_send: Option<OneRttSendTrafficSecret>,
    pub server_completed: Option<ServerHandshakeCompleted<AwsLcBackend, &'static str>>,
    pub completed: bool,
    pub complete_count: usize,
    pub failed: bool,
    pub fail_count: usize,
    pub fail_sent_lens: Option<[usize; 3]>,
    pub closed: Option<HostFault>,
    pub reported_alert: Option<AlertDescription>,
    pub reported_violation: bool,
    pub reported_transport: bool,
    pub close_waker: Option<Waker>,
    pub read_waker: Option<Waker>,
    pub sent_by_level: [Vec<u8>; 3],
    pub consumed_by_level: [Vec<u8>; 3],
}

impl Ledger {
    fn assert_not_failed(&self, action: &str) {
        assert!(
            !self.failed,
            "R2 violation: endpoint performed `{action}` after reporting failure"
        );
    }

    /// Returns the recorded `FailureKind` if `fail()` was called.
    pub fn failure_kind(&self) -> Option<FailureKind> {
        if !self.failed {
            return None;
        }
        if let Some(alert) = self.reported_alert {
            Some(FailureKind::Alert(alert))
        } else if self.reported_violation {
            Some(FailureKind::ProtocolViolation)
        } else if self.reported_transport {
            Some(FailureKind::Transport)
        } else {
            panic!("R2/R8 violation: failed ledger recorded no error kind");
        }
    }

    /// Checks monotonic level invariants at every step.
    pub fn assert_invariants(&self, is_server: bool) {
        assert!(
            self.fail_count <= 1,
            "R2 violation: fail() called {} times",
            self.fail_count
        );
        assert!(
            self.complete_count <= 1,
            "R2 violation: complete() called {} times",
            self.complete_count
        );
        assert!(self.input_level <= 2 && self.output_level <= 2);
        if self.input_level >= 1 || self.output_level >= 1 {
            let has_hs = if is_server {
                self.server_hello_written.is_some()
            } else {
                self.client_handshake_keys.is_some()
            };
            assert!(
                has_hs,
                "R3 violation: moved to Handshake level before handing out Handshake keys"
            );
        }
        if self.input_level >= 2 || self.output_level >= 2 {
            assert!(
                self.completed,
                "R3 violation: moved to 1-RTT level before completing handshake"
            );
        }
        if is_server && self.completed {
            assert!(
                self.server_one_rtt_send.is_some(),
                "R3 violation: server completed without handing out 1-RTT send key"
            );
        }
        if let Some(fail_lens) = self.fail_sent_lens {
            for i in 0..3 {
                assert_eq!(
                    self.sent_by_level[i].len(),
                    fail_lens[i],
                    "R2 violation: endpoint wrote CRYPTO bytes after reporting failure"
                );
            }
        }
    }

    pub fn close(&mut self, fault: HostFault) {
        if self.closed.is_none() {
            self.closed = Some(fault);
            if let Some(w) = self.close_waker.take() {
                w.wake();
            }
            if let Some(w) = self.read_waker.take() {
                w.wake();
            }
        }
    }
}

/// Returns how many bytes of the currently incomplete TLS handshake message at
/// the tail of `stream` have already been consumed from one encryption level.
fn in_flight_message_bytes(mut stream: &[u8]) -> usize {
    while stream.len() >= 4 {
        let body_len = u32::from_be_bytes([0, stream[1], stream[2], stream[3]]) as usize;
        let total = 4usize.saturating_add(body_len);
        if stream.len() < total {
            return stream.len();
        }
        stream = &stream[total..];
    }
    stream.len()
}

/// In-memory CRYPTO streams + strict protocol observer for one side.
pub struct HostSide {
    pub is_server: bool,
    pub incoming: [VecDeque<u8>; 3],
    pub outgoing: [Vec<u8>; 3],
    pub input_level: CryptoLevel,
    pub output_level: CryptoLevel,
    pub local_params: Bytes,
    pub allow_early_data: bool,
    pub scope: ResumptionScope,
    pub step_in_flight_before: usize,
    pub step_read_bytes: usize,
    pub step_written_bytes: usize,
    pub ledger: Arc<Mutex<Ledger>>,
}

impl HostSide {
    pub fn new(is_server: bool, allow_early_data: bool) -> Self {
        let local_params = if is_server {
            Bytes::from_static(b"server parameters")
        } else {
            Bytes::from_static(b"client parameters")
        };
        Self {
            is_server,
            incoming: Default::default(),
            outgoing: Default::default(),
            input_level: CryptoLevel::Initial,
            output_level: CryptoLevel::Initial,
            local_params,
            allow_early_data,
            scope: ResumptionScope::empty(),
            step_in_flight_before: 0,
            step_read_bytes: 0,
            step_written_bytes: 0,
            ledger: Arc::new(Mutex::new(Ledger::default())),
        }
    }

    pub fn reset_step_io(&mut self) {
        let lvl = level_index(self.input_level);
        self.step_in_flight_before =
            in_flight_message_bytes(&self.ledger.lock().unwrap().consumed_by_level[lvl]);
        self.step_read_bytes = 0;
        self.step_written_bytes = 0;
    }

    /// Bytes of the current message already arrived before/during this step
    /// (or written during this step), used to bound proportional R6 growth.
    pub fn step_alloc_basis(&self) -> usize {
        self.step_in_flight_before
            .saturating_add(self.step_read_bytes)
            .max(self.step_written_bytes)
    }

    pub fn push_incoming(&mut self, level: CryptoLevel, bytes: &[u8]) {
        self.incoming[level_index(level)].extend(bytes);
        let mut ledger = self.ledger.lock().unwrap();
        if let Some(waker) = ledger.read_waker.take() {
            waker.wake();
        }
    }

    pub fn close(&mut self, fault: HostFault) {
        self.ledger.lock().unwrap().close(fault);
    }

    pub fn take_outgoing(&mut self) -> [(CryptoLevel, Vec<u8>); 3] {
        [
            (CryptoLevel::Initial, core::mem::take(&mut self.outgoing[0])),
            (
                CryptoLevel::Handshake,
                core::mem::take(&mut self.outgoing[1]),
            ),
            (CryptoLevel::OneRtt, core::mem::take(&mut self.outgoing[2])),
        ]
    }
}

family_receiver!(impl [] for HostSide);

impl Read for HostSide {
    type Error = HostFault;
    type Metadata = ();

    fn poll_read<'v, Output: BufMut + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
        destination: &mut Output,
    ) -> Poll<Result<Option<ReadSegment<()>>, HostFault>>
    where
        Self: 'v,
    {
        let side = host.get_pin_mut().get_mut();
        {
            let ledger = side.ledger.lock().unwrap();
            ledger.assert_not_failed("poll_read");
            if let Some(fault) = ledger.closed {
                return Poll::Ready(Err(fault));
            }
        }
        let lvl = level_index(side.input_level);
        let buf = &mut side.incoming[lvl];
        if buf.is_empty() {
            let _pause = PauseAllocTracking::pause();
            side.ledger.lock().unwrap().read_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(destination.remaining_mut());
        let mut chunk = {
            let _pause = PauseAllocTracking::pause();
            Vec::with_capacity(n)
        };
        for b in buf.drain(..n) {
            destination.put_u8(b);
            chunk.push(b);
        }
        side.step_read_bytes = side.step_read_bytes.saturating_add(n);
        {
            let _pause = PauseAllocTracking::pause();
            side.ledger.lock().unwrap().consumed_by_level[lvl].extend_from_slice(&chunk);
        }
        Poll::Ready(Ok(NonZeroUsize::new(n).map(|count| ReadSegment {
            count,
            metadata: (),
        })))
    }
}

impl CryptoInput for HostSide {
    type LevelError = HostFault;

    fn move_input_to<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        level: CryptoLevel,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let next = level_index(level) as u8;
        {
            let mut ledger = side.ledger.lock().unwrap();
            ledger.assert_not_failed("move_input_to");
            assert_eq!(
                next,
                ledger.input_level + 1,
                "R3 violation: non-monotonic input level move {} -> {}",
                ledger.input_level,
                next
            );
            ledger.input_level = next;
            ledger.assert_invariants(side.is_server);
        }
        if !side.incoming[level_index(side.input_level)].is_empty() {
            return Err(HostFault::Unread(side.input_level));
        }
        side.input_level = level;
        Ok(())
    }
}

impl Write<()> for HostSide {
    type Error = HostFault;
    type Report = ();

    fn poll_write<'v, Src: Buf + ?Sized>(
        host: Pin<&mut BorrowedReceiver<'v, Self>>,
        _: &mut Context<'_>,
        input: &mut Src,
        _: &(),
    ) -> Poll<Result<Option<WriteSegment<()>>, HostFault>>
    where
        Self: 'v,
    {
        let side = host.get_pin_mut().get_mut();
        {
            let ledger = side.ledger.lock().unwrap();
            ledger.assert_not_failed("poll_write");
            if let Some(fault) = ledger.closed {
                return Poll::Ready(Err(fault));
            }
        }
        let _pause = PauseAllocTracking::pause();
        let lvl = level_index(side.output_level);
        let len = input.remaining();
        let mut written = Vec::with_capacity(len);
        while input.has_remaining() {
            let chunk = input.chunk();
            written.extend_from_slice(chunk);
            let n = chunk.len();
            input.advance(n);
        }
        side.step_written_bytes = side.step_written_bytes.saturating_add(len);
        side.outgoing[lvl].extend_from_slice(&written);
        {
            let mut ledger = side.ledger.lock().unwrap();
            ledger.sent_by_level[lvl].extend_from_slice(&written);
        }
        Poll::Ready(Ok(
            NonZeroUsize::new(len).map(|count| WriteSegment { count, report: () })
        ))
    }
}

impl CryptoOutput for HostSide {
    fn move_output_to<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>, level: CryptoLevel)
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let next = level_index(level) as u8;
        {
            let mut ledger = side.ledger.lock().unwrap();
            ledger.assert_not_failed("move_output_to");
            assert_eq!(
                next,
                ledger.output_level + 1,
                "R3 violation: non-monotonic output level move {} -> {}",
                ledger.output_level,
                next
            );
            ledger.output_level = next;
            ledger.assert_invariants(side.is_server);
        }
        side.output_level = level;
    }
}

impl CryptoReceiveWindow for HostSide {
    type WindowError = HostFault;

    fn check_receive_window<'v>(
        _: Pin<&mut BorrowedReceiver<'v, Self>>,
        _: CryptoLevel,
        _: usize,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        Ok(())
    }
}

impl FirstMessageSource for HostSide {
    fn first_message_read_elsewhere<'v>(_: Pin<&mut BorrowedReceiver<'v, Self>>) -> bool
    where
        Self: 'v,
    {
        false
    }

    fn take_first_message<'v>(_: Pin<&mut BorrowedReceiver<'v, Self>>) -> FirstMessage
    where
        Self: 'v,
    {
        FirstMessage::NotRead
    }
}

impl ServerTransport<&'static str> for HostSide {
    type Error = HostFault;

    fn resumption_scope<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().scope.clone()
    }

    fn negotiate<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        _peer: &[u8],
        _: &SelectedTarget<&'static str>,
        resumed: Option<&TicketState<&'static str>>,
    ) -> Result<Negotiated, HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        {
            let mut ledger = side.ledger.lock().unwrap();
            ledger.assert_not_failed("negotiate");
            ledger.peer_params_received = true;
        }
        let compatible =
            resumed.is_some_and(|state| state.resumable.transport_parameters == side.local_params);
        Ok(Negotiated {
            local: OpaqueData::new(side.local_params.clone()).unwrap(),
            early_data: side.allow_early_data && compatible,
            resumption_scope: side.scope.clone(),
        })
    }
}

impl ClientTransport for HostSide {
    type Error = HostFault;

    fn local<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>) -> OpaqueData<Bytes>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        OpaqueData::new(side.local_params.clone()).unwrap()
    }

    fn resumption_scope<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>) -> ResumptionScope
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().scope.clone()
    }

    fn peer<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        _peer: &[u8],
    ) -> Result<ResumptionScope, HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        {
            let mut ledger = side.ledger.lock().unwrap();
            ledger.assert_not_failed("peer");
            ledger.peer_params_received = true;
        }
        Ok(side.scope.clone())
    }
}

fn record_fail<F: CallsForAlert>(ledger: &mut Ledger, error: &HandshakeError<F, HostFault>) {
    assert!(
        ledger.closed.is_none(),
        "R2 violation: fail() called after connection already closed"
    );
    ledger.failed = true;
    ledger.fail_count += 1;
    ledger.fail_sent_lens = Some([
        ledger.sent_by_level[0].len(),
        ledger.sent_by_level[1].len(),
        ledger.sent_by_level[2].len(),
    ]);
    match error {
        HandshakeError::Alert { source } => {
            ledger.reported_alert = Some(source.alert());
        }
        HandshakeError::ProtocolViolation { .. } => {
            ledger.reported_violation = true;
        }
        HandshakeError::Transport { .. } => {
            ledger.reported_transport = true;
        }
    }
    ledger.close(*error.transport().unwrap_or(&HostFault::Closed));
}

impl<F: CallsForAlert> ServerConnection<AwsLcBackend, &'static str, F> for HostSide {
    fn handshake_keys<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        hello: ServerHelloWritten<&'static str>,
        _: usize,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("server::handshake_keys");
        assert_eq!(
            side.output_level,
            CryptoLevel::Initial,
            "R3 violation: server handshake_keys handed out after leaving Initial"
        );
        assert!(
            ledger.server_hello_written.is_none(),
            "R2 violation: server handshake_keys handed out twice"
        );
        ledger.server_hello_written = Some(hello);
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn one_rtt_send_key<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        aead: AeadAlgorithm,
        secret: OneRttSendTrafficSecret,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("server::one_rtt_send_key");
        assert!(
            ledger.server_hello_written.is_some(),
            "R3 violation: server 1-RTT send key handed out before Handshake keys"
        );
        assert!(
            ledger.server_one_rtt_send.is_none(),
            "R2 violation: server 1-RTT send key handed out twice"
        );
        ledger.server_one_rtt_aead = Some(aead);
        ledger.server_one_rtt_send = Some(secret);
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn complete<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        completed: ServerHandshakeCompleted<AwsLcBackend, &'static str>,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("server::complete");
        assert_eq!(
            side.input_level,
            CryptoLevel::Handshake,
            "R3 violation: server completed outside Handshake input level"
        );
        assert!(
            ledger.server_one_rtt_send.is_some(),
            "R3 violation: server completed before handing out 1-RTT send key"
        );
        ledger.completed = true;
        ledger.complete_count += 1;
        ledger.server_completed = Some(completed);
        ledger.assert_invariants(true);
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn closed<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>) -> Option<HostFault>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().ledger.lock().unwrap().closed
    }

    fn poll_closing<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
    ) -> Poll<HostFault>
    where
        Self: 'v,
    {
        let mut ledger = view.get_pin_mut().get_mut().ledger.lock().unwrap();
        if let Some(fault) = ledger.closed {
            return Poll::Ready(fault);
        }
        let _pause = PauseAllocTracking::pause();
        ledger.close_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn fail<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>, error: &HandshakeError<F, HostFault>)
    where
        Self: 'v,
    {
        let mut ledger = view.get_pin_mut().get_mut().ledger.lock().unwrap();
        record_fail(&mut ledger, error);
    }
}

impl<F: CallsForAlert> ClientConnection<AwsLcBackend, F> for HostSide {
    fn early_data<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        offered: Option<EarlyDataOffered>,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("client::early_data");
        if let Some(offered) = offered {
            assert!(
                ledger.early_data_offered.is_none(),
                "R2 violation: client offered 0-RTT twice"
            );
            ledger.early_data_offered = Some(offered);
        }
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn reject_early_data<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("client::reject_early_data");
        assert!(
            ledger.early_data_offered.is_some(),
            "R7 violation: reject_early_data called when 0-RTT was not offered"
        );
        ledger.early_data_rejected = true;
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn handshake_keys<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        hello: ServerHelloRead,
        _: usize,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("client::handshake_keys");
        assert_eq!(
            side.input_level,
            CryptoLevel::Initial,
            "R3 violation: client handshake_keys handed out after leaving Initial"
        );
        assert!(
            ledger.client_handshake_keys.is_none(),
            "R2 violation: client handshake_keys handed out twice"
        );
        ledger.client_handshake_keys = Some(hello);
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn complete<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        aead: AeadAlgorithm,
        extensions: EncryptedExtensionsRead,
        finished: ServerFinishedRead<AwsLcBackend>,
        _: usize,
    ) -> Result<(), HostFault>
    where
        Self: 'v,
    {
        let side = view.get_pin_mut().get_mut();
        let mut ledger = side.ledger.lock().unwrap();
        ledger.assert_not_failed("client::complete");
        assert_eq!(
            side.input_level,
            CryptoLevel::Handshake,
            "R3 violation: client completed outside Handshake input level"
        );
        assert!(
            ledger.client_handshake_keys.is_some(),
            "R3 violation: client completed before Handshake keys"
        );
        ledger.completed = true;
        ledger.complete_count += 1;
        ledger.client_ee = Some(extensions);
        ledger.client_one_rtt_aead = Some(aead);
        ledger.client_completed = Some(finished);
        ledger.assert_invariants(false);
        if let Some(fault) = ledger.closed {
            return Err(fault);
        }
        Ok(())
    }

    fn closed<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>) -> Option<HostFault>
    where
        Self: 'v,
    {
        view.get_pin_mut().get_mut().ledger.lock().unwrap().closed
    }

    fn poll_closing<'v>(
        view: Pin<&mut BorrowedReceiver<'v, Self>>,
        cx: &mut Context<'_>,
    ) -> Poll<HostFault>
    where
        Self: 'v,
    {
        let mut ledger = view.get_pin_mut().get_mut().ledger.lock().unwrap();
        if let Some(fault) = ledger.closed {
            return Poll::Ready(fault);
        }
        let _pause = PauseAllocTracking::pause();
        ledger.close_waker = Some(cx.waker().clone());
        Poll::Pending
    }

    fn fail<'v>(view: Pin<&mut BorrowedReceiver<'v, Self>>, error: &HandshakeError<F, HostFault>)
    where
        Self: 'v,
    {
        let mut ledger = view.get_pin_mut().get_mut().ledger.lock().unwrap();
        record_fail(&mut ledger, error);
    }
}
