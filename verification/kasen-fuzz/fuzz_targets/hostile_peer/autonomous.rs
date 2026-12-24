//! Call adapters, autonomous hostile peer driver, and shared context for the
//! hostile-peer handshake fuzz target.

use crate::common::{
    now,
    pki::{self, verifier},
};
use crate::finish_step_alloc;
use crate::impersonator::forged_server_flight;
use crate::messages::{hostile_client_message, hostile_server_message};
use crate::model::{
    FailureKind, HostFault, HostSide, Input, Ledger, MAX_STEP_SINGLE_ALLOC, SERVER_TICKET_CAPACITY,
    STEP_BASE_SINGLE_ALLOC, STEP_BASE_TOTAL_ALLOC, level_index,
};
use crate::observers::{
    ObservedTicketStore, ObservedVerifier, assert_ticket_map_bound_for, new_client_tickets,
};
use crate::wire::{
    split_messages, wire_client_hello_key_shares, wire_client_input_has_quic_violation,
    wire_server_input_has_quic_violation,
};
use bytes::Bytes;
use core::{ops::ControlFlow, pin::pin, task::Poll, time::Duration};
use kasen_handshake::{
    alert::CallsForAlert,
    cipher_suite::CipherSuite,
    client::{
        ServerTarget,
        handshake::{
            ClientConnection, ClientHandshakeConfiguration, ClientHandshakeSettings,
            ClientTransport, SharedClientAlertError, handshake as client_handshake,
        },
        identity::NoClientCertificate,
        offering::{Offering, PreferenceOffering},
        ticket::{ClientTicketStore, TakeOnceTicketMap},
    },
    clock::ManualClock,
    crypto_stream::CryptoLevel,
    extension::alpn::{ProtocolName, ProtocolNameList},
    handshake::{HandshakeError, RunHandshakeError},
    message::{MessageLimit, MessageLimits, new_session_ticket::TicketLifetime},
    resumption::ResumptionScope,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::{
            ServerConnection, ServerHandshakeConfiguration, ServerHandshakeSettings,
            ServerTransport, SharedServerAlertError, handshake as server_handshake,
        },
        identity::CertifiedKey,
        layers::PassThroughLayers,
        peer::NoCertificateRequest,
        targets::SniTargets,
        ticket::ZeroRttOnceTicketTable,
    },
    verify::CertificateVerifier,
};
use nitori_call::{LentCall, Receiver as _, call};
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use std::{
    collections::{HashSet, VecDeque},
    hash::RandomState,
    sync::Arc,
};

pub type Clock = Arc<ManualClock<MutexSynchronization>>;
pub type ServerTickets =
    ZeroRttOnceTicketTable<&'static str, AwsLcBackend, Clock, MutexSynchronization, RandomState>;
pub type ClientTickets = Arc<TakeOnceTicketMap<Clock, MutexSynchronization, RandomState>>;
pub type ClientOffering = PreferenceOffering<MutexSynchronization, RandomState>;
pub type ServerConfig = ServerHandshakeConfiguration<
    AwsLcBackend,
    PreferenceTable,
    ServerTickets,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<nitori_crypto_aws_lc::Ed25519SigningKey>,
    NoCertificateRequest,
    Clock,
    (),
    (),
    (),
>;

#[call]
#[allow(clippy::type_complexity)]
pub async fn run_client_call<W, V, K>(
    io: &mut impl nitori_call::LentAccess<Family = W>,
    config: ClientHandshakeConfiguration<
        AwsLcBackend,
        ClientOffering,
        K,
        V,
        NoClientCertificate,
        Clock,
        (),
        (),
    >,
) -> Result<(), FailureKind>
where
    W: ClientConnection<AwsLcBackend, SharedClientAlertError<V>, WindowError = HostFault>
        + ClientTransport<Error = HostFault>,
    V: CertificateVerifier<Error: CallsForAlert>,
    K: ClientTicketStore,
{
    match client_handshake(io, config).await {
        Ok(()) => Ok(()),
        Err(RunHandshakeError::Configuration { .. }) => {
            panic!("fuzz harness supplied an invalid client configuration")
        }
        Err(RunHandshakeError::Handshake { source }) => Err(match &source {
            HandshakeError::Alert { source } => FailureKind::Alert(source.alert()),
            HandshakeError::ProtocolViolation { .. } => FailureKind::ProtocolViolation,
            HandshakeError::Transport { .. } => FailureKind::Transport,
        }),
    }
}

#[call]
#[allow(clippy::type_complexity)]
pub async fn run_server_call<W>(
    io: &mut impl nitori_call::LentAccess<Family = W>,
    config: ServerConfig,
) -> Result<(), FailureKind>
where
    W: ServerConnection<
            AwsLcBackend,
            &'static str,
            SharedServerAlertError<
                PassThroughLayers,
                SniTargets<&'static str>,
                CertifiedKey<nitori_crypto_aws_lc::Ed25519SigningKey>,
            >,
            WindowError = HostFault,
        > + ServerTransport<&'static str, Error = HostFault>,
{
    match server_handshake(io, config).await {
        Ok(()) => Ok(()),
        Err(RunHandshakeError::Configuration { .. }) => {
            panic!("fuzz harness supplied an invalid server configuration")
        }
        Err(RunHandshakeError::Handshake { source }) => Err(match &source {
            HandshakeError::Alert { source } => FailureKind::Alert(source.alert()),
            HandshakeError::ProtocolViolation { .. } => FailureKind::ProtocolViolation,
            HandshakeError::Transport { .. } => FailureKind::Transport,
        }),
    }
}

pub fn h3() -> ProtocolName<Bytes> {
    ProtocolName::new(Bytes::from_static(b"h3")).unwrap()
}

/// Shared state across connections in one fuzz input.
pub struct ContextState {
    pub clock: Clock,
    pub server_tickets: ServerTickets,
    pub client_tickets: ClientTickets,
    pub offering: ClientOffering,
    pub server_groups: Vec<NamedGroup>,
    /// Tracks which 0-RTT ticket bytes have already been admitted by the server
    /// across connections to enforce R5 anti-replay.
    pub admitted_zero_rtt_tickets: HashSet<Vec<u8>>,
}

impl ContextState {
    pub fn new(force_retry: bool) -> Self {
        let clock: Clock = Arc::new(ManualClock::new(now()));
        let server_tickets = ZeroRttOnceTicketTable::new(
            AwsLcBackend,
            Arc::clone(&clock),
            2,
            TicketLifetime::new(3600).unwrap(),
            true,
            SERVER_TICKET_CAPACITY,
        );
        let client_tickets = new_client_tickets(&clock);
        let offering = PreferenceOffering::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            vec![NamedGroup::X25519, NamedGroup::SECP256R1],
            vec![NamedGroup::X25519],
        )
        .unwrap();
        let server_groups = if force_retry {
            vec![NamedGroup::SECP256R1]
        } else {
            vec![NamedGroup::X25519, NamedGroup::SECP256R1]
        };
        Self {
            clock,
            server_tickets,
            client_tickets,
            offering,
            server_groups,
            admitted_zero_rtt_tickets: HashSet::new(),
        }
    }

    pub fn client_offered_key_share_groups(&self) -> Vec<NamedGroup> {
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let support = verifier(&self.clock).support();
        let (offer, _) =
            Offering::<AwsLcBackend>::offer(&self.offering, &AwsLcBackend, &target, &support)
                .unwrap();
        offer
            .key_share_groups()
            .iter()
            .map(|g| g.algorithm())
            .collect()
    }

    pub fn make_server_config(&self) -> ServerConfig {
        let mut targets = SniTargets::new();
        targets.insert("example.com", "web", vec![h3()]);
        let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
        ServerHandshakeConfiguration {
            backend: AwsLcBackend,
            choice: PreferenceTable::new(
                vec![
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    CipherSuite::TLS_AES_256_GCM_SHA384,
                ],
                self.server_groups.clone(),
                GroupPreference::KeyShareFirst,
            ),
            tickets: self.server_tickets.clone(),
            layers: PassThroughLayers,
            targets,
            identity,
            peer: NoCertificateRequest,
            clock: Arc::clone(&self.clock),
            key_log: (),
            ticket_issue_failures: (),
            protocol_configuration: (),
            settings: ServerHandshakeSettings::default(),
        }
    }

    pub fn make_client_config<V, K>(
        &self,
        tickets: K,
        verifier: V,
    ) -> ClientHandshakeConfiguration<
        AwsLcBackend,
        ClientOffering,
        K,
        V,
        NoClientCertificate,
        Clock,
        (),
        (),
    > {
        ClientHandshakeConfiguration {
            backend: AwsLcBackend,
            offering: self.offering.clone(),
            tickets,
            verifier,
            identity: NoClientCertificate,
            clock: Arc::clone(&self.clock),
            key_log: (),
            protocol_configuration: (),
            target: ServerTarget::from_host_name("example.com").unwrap(),
            application_protocols: Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            settings: ClientHandshakeSettings {
                limits: MessageLimits {
                    new_session_ticket: MessageLimit::new(64 * 1024).unwrap(),
                    ..MessageLimits::default()
                },
                ..ClientHandshakeSettings::default()
            },
        }
    }

    pub fn assert_server_ticket_bound(&self) {
        assert!(
            self.server_tickets.len() <= SERVER_TICKET_CAPACITY,
            "R6 violation: server ticket table len {} exceeds capacity {}",
            self.server_tickets.len(),
            SERVER_TICKET_CAPACITY
        );
    }
}

/// Checks R6 (both largest single allocation and cumulative per-step allocation
/// bounded relative to the 64 KiB message limit and arrived message bytes) and
/// per-step ledger invariants around one `poll_with_views` call.
pub fn check_polled(
    polled: Poll<ControlFlow<Result<(), FailureKind>, !>>,
    host: &mut HostSide,
    is_server: bool,
) -> Poll<Result<(), FailureKind>> {
    let (largest, total) = finish_step_alloc();
    let basis = host.step_alloc_basis();
    let single_limit = STEP_BASE_SINGLE_ALLOC
        .max(basis.saturating_mul(2).saturating_add(4096))
        .min(MAX_STEP_SINGLE_ALLOC);
    let total_limit = STEP_BASE_TOTAL_ALLOC.saturating_add(basis.saturating_mul(4));
    assert!(
        largest <= single_limit,
        "R6 violation: single allocation {largest} bytes exceeds step limit {single_limit} (basis={basis}, in_flight_before={}, read={}, written={})",
        host.step_in_flight_before,
        host.step_read_bytes,
        host.step_written_bytes,
    );
    assert!(
        total <= total_limit,
        "R6 violation: cumulative step allocation {total} bytes exceeds step limit {total_limit} (basis={basis}, in_flight_before={}, read={}, written={})",
        host.step_in_flight_before,
        host.step_read_bytes,
        host.step_written_bytes,
    );
    host.ledger.lock().unwrap().assert_invariants(is_server);
    match polled {
        Poll::Pending => Poll::Pending,
        Poll::Ready(ControlFlow::Break(res)) => Poll::Ready(res),
        Poll::Ready(ControlFlow::Continue(never)) => match never {},
    }
}

#[macro_export]
macro_rules! poll_once {
    ($call:expr, $host:expr, $is_server:expr) => {{
        $host.reset_step_io();
        $crate::start_step_alloc();
        let polled = {
            let mut view = core::pin::pin!(core::pin::Pin::new(&mut *$host).view());
            $call.as_mut().poll_with_views(
                view.as_mut(),
                &mut core::task::Context::from_waker(core::task::Waker::noop()),
            )
        };
        $crate::autonomous::check_polled(polled, $host, $is_server)
    }};
}

/// Checks that `TakeOnceTicketMap` never holds more than `CLIENT_TICKETS_PER_TARGET`
/// entries for `(example.com, empty)`, restoring drained tickets afterward.
pub fn assert_client_ticket_store_bound(tickets: &ClientTickets) {
    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    assert_ticket_map_bound_for(tickets, &target, &scope);
}

/// R2 post-failure and post-close check: if an endpoint reported failure yet its
/// future has not terminated, feed additional CRYPTO bytes and poll it once more
/// (so any read/write/level/key/second-fail activity panics via `assert_not_failed`),
/// read out any outgoing buffers, verify zero bytes were written after `fail()`,
/// and assert the future terminated with a matching `FailureKind`.
pub fn verify_termination_and_silence(
    is_server: bool,
    host: &mut HostSide,
    done: &mut Option<Result<(), FailureKind>>,
    mut poll_fn: impl FnMut(&mut HostSide) -> Poll<Result<(), FailureKind>>,
) {
    let failed = host.ledger.lock().unwrap().failed;
    if failed {
        if done.is_none() {
            host.push_incoming(CryptoLevel::Initial, &[1, 0, 0, 4, 1, 2, 3, 4]);
            host.push_incoming(CryptoLevel::Handshake, &[20, 0, 0, 4, 1, 2, 3, 4]);
            host.push_incoming(CryptoLevel::OneRtt, &[4, 0, 0, 4, 1, 2, 3, 4]);
            if let Poll::Ready(res) = poll_fn(host) {
                *done = Some(res);
            }
        }
        let _ = host.take_outgoing();
    }

    let ledger = host.ledger.lock().unwrap();
    ledger.assert_invariants(is_server);

    if ledger.failed {
        let res = done.expect("R2 violation: endpoint reported failure without terminating");
        let expected = ledger.failure_kind().unwrap();
        assert_eq!(
            res,
            Err(expected),
            "R2/R8 violation: handshake return value disagreed with fail() callback"
        );
    } else if ledger.closed.is_some() {
        let res = done.expect("R2 violation: endpoint did not terminate after connection close");
        if ledger.completed {
            assert_eq!(
                res,
                Ok(()),
                "R2 violation: completed handshake failed on post-completion close"
            );
        } else {
            assert_eq!(
                res,
                Err(FailureKind::Transport),
                "R2/R8 violation: pre-completion close did not return Transport failure"
            );
        }
    }
}

/// Independent R8 classification check (does not query `kasen`'s own `alert()`
/// on `HandshakeError`):
/// - A failure cannot report both an alert and a protocol violation.
/// - Any non-transport failure whose delivered wire bytes contain none of the
///   three RFC 9001 QUIC protocol violations MUST carry a TLS alert and MUST NOT
///   be classified as `ProtocolViolation`.
pub fn assert_r8_error_classification(is_server: bool, ledger: &Ledger, delivered: &[Vec<u8>; 3]) {
    assert!(
        !(ledger.reported_alert.is_some() && ledger.reported_violation),
        "R8 violation: failure reported both a TLS alert and a QUIC protocol violation"
    );
    if ledger.failed && !ledger.reported_transport {
        let has_quic_violation = if is_server {
            wire_server_input_has_quic_violation(&delivered[0])
        } else {
            wire_client_input_has_quic_violation(&delivered[2])
        };
        if !has_quic_violation {
            assert!(
                ledger.reported_alert.is_some() && !ledger.reported_violation,
                "R8 violation: non-QUIC failure was classified as ProtocolViolation without a TLS alert (is_server={is_server})"
            );
        }
    }
}

/// Autonomous hostile peer mode: no honest counterpart exists at all.
/// Neither the client nor the server can ever authenticate a peer that holds
/// neither the trusted leaf private key nor any PSK, so `completed` MUST remain
/// `false` throughout the entire run (R4 / R5).
pub fn run_autonomous(
    ctx: &mut ContextState,
    under_test_server: bool,
    allow_early_data: bool,
    input: &mut Input<'_>,
) {
    let groups_before = ctx.client_offered_key_share_groups();
    let mut host = HostSide::new(under_test_server, allow_early_data);
    let ledger_ref = Arc::clone(&host.ledger);
    let mut done: Option<Result<(), FailureKind>> = None;
    let delivered;

    if under_test_server {
        let mut server_call = pin!(LentCall::<HostSide, _>::new(RunServerCall::new(
            ctx.make_server_config()
        )));
        delivered = run_autonomous_loop(ctx, true, &mut host, &mut done, input, |host| {
            crate::poll_once!(server_call, host, true)
        });
        verify_termination_and_silence(true, &mut host, &mut done, |host| {
            crate::poll_once!(server_call, host, true)
        });
    } else {
        let (observed_verifier, _) = ObservedVerifier::new(verifier(&ctx.clock));
        let observed_store =
            ObservedTicketStore::new(Arc::clone(&ctx.client_tickets), Arc::clone(&ledger_ref));
        let mut client_call = pin!(LentCall::<HostSide, _>::new(RunClientCall::new(
            ctx.make_client_config(observed_store, observed_verifier)
        )));
        delivered = run_autonomous_loop(ctx, false, &mut host, &mut done, input, |host| {
            crate::poll_once!(client_call, host, false)
        });
        verify_termination_and_silence(false, &mut host, &mut done, |host| {
            crate::poll_once!(client_call, host, false)
        });
    }

    let ledger = ledger_ref.lock().unwrap();
    assert_r8_error_classification(under_test_server, &ledger, &delivered);
    ctx.assert_server_ticket_bound();
    assert_client_ticket_store_bound(&ctx.client_tickets);

    // R4 & R5: an autonomous peer holds no private key and no PSK -> NEVER completes.
    assert!(
        !ledger.completed,
        "R4/R5 violation: endpoint completed handshake against an autonomous peer with no credentials"
    );
    if under_test_server {
        assert!(
            ledger
                .server_hello_written
                .as_ref()
                .is_none_or(|sh| sh.zero_rtt.is_none()),
            "R5 violation: server admitted 0-RTT with an autonomous peer"
        );
    } else {
        assert_eq!(
            ctx.client_offered_key_share_groups(),
            groups_before,
            "R6 violation: unauthenticated autonomous HRR mutated PreferenceOffering"
        );
        if let Some(first_ch) = split_messages(&ledger.sent_by_level[0]).first()
            && let Some(shares) = wire_client_hello_key_shares(first_ch)
        {
            let wire_groups: Vec<NamedGroup> = shares
                .into_iter()
                .map(|(raw, _)| NamedGroup::new(raw))
                .collect();
            assert_eq!(
                wire_groups, groups_before,
                "R6 violation: initial wire ClientHello key_share groups disagreed with PreferenceOffering"
            );
        }
    }
}

fn run_autonomous_loop(
    ctx: &mut ContextState,
    is_server: bool,
    host: &mut HostSide,
    done: &mut Option<Result<(), FailureKind>>,
    input: &mut Input<'_>,
    mut poll_fn: impl FnMut(&mut HostSide) -> Poll<Result<(), FailureKind>>,
) -> [Vec<u8>; 3] {
    let mut queue: VecDeque<(CryptoLevel, Vec<u8>)> = VecDeque::new();
    let mut history: Vec<(CryptoLevel, Vec<u8>)> = Vec::new();
    let mut delivered: [Vec<u8>; 3] = Default::default();
    let mut last_client_hello: Vec<u8> = Vec::new();
    let mut injected_count: usize = 0;
    let mut closed_early = false;
    let mut expected_initial_violation = false;

    let capture_client_hello = |host: &mut HostSide, last_client_hello: &mut Vec<u8>| {
        if !is_server {
            for (level, bytes) in host.take_outgoing() {
                if level == CryptoLevel::Initial
                    && !bytes.is_empty()
                    && let Some(msg) = split_messages(&bytes).into_iter().last()
                {
                    *last_client_hello = msg;
                }
            }
        }
    };

    if let Poll::Ready(res) = poll_fn(host) {
        *done = Some(res);
    }
    capture_client_hello(host, &mut last_client_hello);

    for _ in 0..24 {
        if input.is_empty() {
            break;
        }
        let op = input.byte() % 7;
        match op {
            0 => {
                let template = input.byte();
                let sub = input.byte();
                let (level, msgs, is_viol) = if is_server {
                    hostile_client_message(template, sub, input)
                } else {
                    hostile_server_message(template, sub, input)
                };
                if is_viol && level == CryptoLevel::Initial && injected_count == 0 {
                    expected_initial_violation = true;
                }
                injected_count += msgs.len();
                for msg in msgs {
                    queue.push_back((level, msg));
                }
            }
            1 => {
                let chunk_len = usize::from(input.byte() % 32) + 1;
                if let Some((level, mut msg)) = queue.pop_front() {
                    if msg.len() <= chunk_len {
                        history.push((level, msg.clone()));
                        delivered[level_index(level)].extend_from_slice(&msg);
                        host.push_incoming(level, &msg);
                    } else {
                        let rest = msg.split_off(chunk_len);
                        delivered[level_index(level)].extend_from_slice(&msg);
                        host.push_incoming(level, &msg);
                        queue.push_front((level, rest));
                    }
                }
            }
            2 => {
                if let Some((level, msg)) = queue.pop_front() {
                    history.push((level, msg.clone()));
                    delivered[level_index(level)].extend_from_slice(&msg);
                    host.push_incoming(level, &msg);
                }
            }
            3 => {
                let idx = usize::from(input.byte());
                if !history.is_empty() {
                    let (level, msg) = history[idx % history.len()].clone();
                    delivered[level_index(level)].extend_from_slice(&msg);
                    host.push_incoming(level, &msg);
                }
            }
            4 => {
                closed_early = true;
                host.close(HostFault::Closed);
            }
            5 => {
                let secs = u64::from(input.byte()) * 60;
                if secs > 0 {
                    // Check ticket store bound before clock advance expires entries.
                    assert_client_ticket_store_bound(&ctx.client_tickets);
                    let _ = ctx.clock.advance(Duration::from_secs(secs));
                }
            }
            _ => {
                let variant = input.byte();
                if !is_server
                    && !last_client_hello.is_empty()
                    && let Some(msgs) = forged_server_flight(&last_client_hello, variant, input)
                {
                    injected_count += msgs.len();
                    for msg in msgs {
                        queue.push_back(msg);
                    }
                }
            }
        }
        if done.is_none()
            && let Poll::Ready(res) = poll_fn(host)
        {
            *done = Some(res);
        }
        capture_client_hello(host, &mut last_client_hello);
        ctx.assert_server_ticket_bound();
    }

    while let Some((level, msg)) = queue.pop_front() {
        history.push((level, msg.clone()));
        delivered[level_index(level)].extend_from_slice(&msg);
        host.push_incoming(level, &msg);
        if done.is_none()
            && let Poll::Ready(res) = poll_fn(host)
        {
            *done = Some(res);
        }
        ctx.assert_server_ticket_bound();
    }

    let ledger = host.ledger.lock().unwrap();
    if expected_initial_violation && injected_count == 1 && !closed_early {
        assert!(
            ledger.failed && ledger.reported_violation && ledger.reported_alert.is_none(),
            "R8 violation: Initial QUIC protocol violation must fail with ProtocolViolation and no alert"
        );
    }
    delivered
}
