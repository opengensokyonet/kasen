//! Hybrid adversarial handshake connection runner enforcing R1–R8 after every
//! step.

use crate::autonomous::{
    ContextState, RunClientCall, RunServerCall, assert_client_ticket_store_bound,
    assert_r8_error_classification, verify_termination_and_silence,
};
use crate::common::pki::verifier;
use crate::messages::{hostile_client_message, hostile_server_message, reframe};
use crate::model::{FailureKind, HostFault, HostSide, Input, LEVELS, level_index};
use crate::observers::{ObservedTicketStore, ObservedVerifier};
use crate::scenarios::assert_early_and_handshake_secrets;
use crate::wire::{split_messages, wire_client_hello_key_shares};
use core::{
    pin::{Pin, pin},
    task::Poll,
    time::Duration,
};
use kasen_handshake::{
    client::handshake::ServerIdentity, crypto_stream::CryptoLevel, schedule::ExporterLabel,
};
use nitori_call::{LentCall, Receiver as _};
use nitori_crypto::{ExpandLength, NamedGroup};
use std::{collections::VecDeque, sync::Arc};

/// Outcome of one connection run.
pub(crate) struct ConnectionOutcome {
    pub server_completed: bool,
    pub client_completed: bool,
    pub server_resumed: bool,
    pub server_zero_rtt: bool,
    pub untouched: bool,
    pub tickets_intact: bool,
}

/// Runs a single connection where `under_test_server` picks which side is under
/// hostile attack (`false` = client under test, `true` = server under test).
/// When `hostile_input` is `None`, runs cleanly with no modifications.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_connection(
    ctx: &mut ContextState,
    under_test_server: bool,
    allow_early_data: bool,
    hostile_input: Option<&mut Input<'_>>,
    past_untouched: bool,
    past_tickets_intact: bool,
    offered_ticket_bytes: Option<&[u8]>,
) -> ConnectionOutcome {
    let groups_before = ctx.client_offered_key_share_groups();

    let mut server_host = HostSide::new(true, allow_early_data);
    let mut client_host = HostSide::new(false, allow_early_data);
    let server_ledger = Arc::clone(&server_host.ledger);
    let client_ledger = Arc::clone(&client_host.ledger);

    let (observed_verifier, verifier_obs) = ObservedVerifier::new(verifier(&ctx.clock));
    let observed_store =
        ObservedTicketStore::new(Arc::clone(&ctx.client_tickets), Arc::clone(&client_ledger));
    let taken_identity_ref = Arc::clone(&observed_store.last_taken_identity);
    let taken_ticket_ref = Arc::clone(&observed_store.last_taken_ticket);

    let mut server_call = pin!(LentCall::<HostSide, _>::new(RunServerCall::new(
        ctx.make_server_config()
    )));
    let mut client_call = pin!(LentCall::<HostSide, _>::new(RunClientCall::new(
        ctx.make_client_config(observed_store, observed_verifier)
    )));

    let (mut server_done, mut client_done) = (None, None);
    let mut to_target: VecDeque<(CryptoLevel, Vec<u8>, bool)> = VecDeque::new();
    let mut to_counterpart: VecDeque<(CryptoLevel, Vec<u8>)> = VecDeque::new();
    let mut held: Option<(CryptoLevel, Vec<u8>, bool)> = None;
    let mut history: Vec<(CryptoLevel, Vec<u8>)> = Vec::new();
    let mut delivered_to_client: [Vec<u8>; 3] = Default::default();
    let mut delivered_to_server: [Vec<u8>; 3] = Default::default();
    let mut closed_by_hostile = false;
    let mut mutated_any = false;
    let mut injected_one_rtt_violation = false;
    let mut injected_post_hrr_session_id = false;
    let mut dropped_ch2_for_violation = false;
    let mut chunk_default: usize = 0;

    let drain_outputs =
        |server_host: &mut HostSide,
         client_host: &mut HostSide,
         to_target: &mut VecDeque<(CryptoLevel, Vec<u8>, bool)>,
         to_counterpart: &mut VecDeque<(CryptoLevel, Vec<u8>)>| {
            for (level, bytes) in server_host.take_outgoing() {
                if bytes.is_empty() {
                    continue;
                }
                for msg in split_messages(&bytes) {
                    if under_test_server {
                        to_counterpart.push_back((level, msg));
                    } else {
                        to_target.push_back((level, msg, false));
                    }
                }
            }
            for (level, bytes) in client_host.take_outgoing() {
                if bytes.is_empty() {
                    continue;
                }
                for msg in split_messages(&bytes) {
                    if under_test_server {
                        to_target.push_back((level, msg, false));
                    } else {
                        to_counterpart.push_back((level, msg));
                    }
                }
            }
        };

    let poll_both = |server_call: &mut Pin<&mut LentCall<HostSide, _>>,
                     client_call: &mut Pin<&mut LentCall<HostSide, _>>,
                     server_host: &mut HostSide,
                     client_host: &mut HostSide,
                     server_done: &mut Option<Result<(), FailureKind>>,
                     client_done: &mut Option<Result<(), FailureKind>>,
                     ctx: &ContextState| {
        for _ in 0..8 {
            let mut moved = false;
            if client_done.is_none()
                && let Poll::Ready(res) = crate::poll_once!(client_call, client_host, false)
            {
                *client_done = Some(res);
                moved = true;
            }
            if server_done.is_none()
                && let Poll::Ready(res) = crate::poll_once!(server_call, server_host, true)
            {
                *server_done = Some(res);
                moved = true;
            }
            ctx.assert_server_ticket_bound();
            if !moved {
                break;
            }
        }
    };

    let deliver_to_target = |level: CryptoLevel,
                             chunk: &[u8],
                             server_host: &mut HostSide,
                             client_host: &mut HostSide,
                             delivered_to_server: &mut [Vec<u8>; 3],
                             delivered_to_client: &mut [Vec<u8>; 3]| {
        if under_test_server {
            delivered_to_server[level_index(level)].extend_from_slice(chunk);
            server_host.push_incoming(level, chunk);
        } else {
            delivered_to_client[level_index(level)].extend_from_slice(chunk);
            client_host.push_incoming(level, chunk);
        }
    };

    let deliver_to_counterpart =
        |server_host: &mut HostSide,
         client_host: &mut HostSide,
         to_counterpart: &mut VecDeque<(CryptoLevel, Vec<u8>)>,
         delivered_to_server: &mut [Vec<u8>; 3],
         delivered_to_client: &mut [Vec<u8>; 3]| {
            while let Some((level, msg)) = to_counterpart.pop_front() {
                if under_test_server {
                    delivered_to_client[level_index(level)].extend_from_slice(&msg);
                    client_host.push_incoming(level, &msg);
                } else {
                    delivered_to_server[level_index(level)].extend_from_slice(&msg);
                    server_host.push_incoming(level, &msg);
                }
            }
        };

    let pump_counterpart = |server_call: &mut Pin<&mut LentCall<HostSide, _>>,
                            client_call: &mut Pin<&mut LentCall<HostSide, _>>,
                            server_host: &mut HostSide,
                            client_host: &mut HostSide,
                            server_done: &mut Option<Result<(), FailureKind>>,
                            client_done: &mut Option<Result<(), FailureKind>>,
                            to_target: &mut VecDeque<(CryptoLevel, Vec<u8>, bool)>,
                            to_counterpart: &mut VecDeque<(CryptoLevel, Vec<u8>)>,
                            delivered_to_server: &mut [Vec<u8>; 3],
                            delivered_to_client: &mut [Vec<u8>; 3],
                            ctx: &ContextState| {
        for _ in 0..8 {
            let had_counterpart = !to_counterpart.is_empty();
            if had_counterpart {
                deliver_to_counterpart(
                    server_host,
                    client_host,
                    to_counterpart,
                    delivered_to_server,
                    delivered_to_client,
                );
            }
            poll_both(
                server_call,
                client_call,
                server_host,
                client_host,
                server_done,
                client_done,
                ctx,
            );
            let before_target = to_target.len();
            let before_counterpart = to_counterpart.len();
            drain_outputs(server_host, client_host, to_target, to_counterpart);
            if !had_counterpart
                && to_target.len() == before_target
                && to_counterpart.len() == before_counterpart
            {
                break;
            }
        }
    };

    pump_counterpart(
        &mut server_call,
        &mut client_call,
        &mut server_host,
        &mut client_host,
        &mut server_done,
        &mut client_done,
        &mut to_target,
        &mut to_counterpart,
        &mut delivered_to_server,
        &mut delivered_to_client,
        ctx,
    );

    if let Some(input) = hostile_input {
        for _ in 0..32 {
            if input.is_empty() {
                break;
            }
            let op = input.byte() % 12;
            if injected_one_rtt_violation && matches!(op, 2..=8) {
                injected_one_rtt_violation = false;
            }
            if injected_post_hrr_session_id && matches!(op, 2..=8) {
                injected_post_hrr_session_id = false;
            }
            if dropped_ch2_for_violation && op != 7 {
                dropped_ch2_for_violation = false;
            }
            match op {
                0 => {
                    let arg = input.byte();
                    let chunk_len = usize::from(arg % 32) + 1;
                    chunk_default = chunk_len;
                    if let Some((level, mut msg, _)) = to_target.pop_front() {
                        if msg.len() <= chunk_len {
                            history.push((level, msg.clone()));
                            deliver_to_target(
                                level,
                                &msg,
                                &mut server_host,
                                &mut client_host,
                                &mut delivered_to_server,
                                &mut delivered_to_client,
                            );
                        } else {
                            let rest = msg.split_off(chunk_len);
                            deliver_to_target(
                                level,
                                &msg,
                                &mut server_host,
                                &mut client_host,
                                &mut delivered_to_server,
                                &mut delivered_to_client,
                            );
                            to_target.push_front((level, rest, true));
                        }
                    }
                }
                1 => {
                    if let Some((level, msg, _)) = to_target.pop_front() {
                        history.push((level, msg.clone()));
                        deliver_to_target(
                            level,
                            &msg,
                            &mut server_host,
                            &mut client_host,
                            &mut delivered_to_server,
                            &mut delivered_to_client,
                        );
                    }
                }
                2 => {
                    let offset = usize::from(input.u16());
                    let mask = input.byte().max(1);
                    if let Some((_, msg, _)) = to_target.front_mut()
                        && !msg.is_empty()
                    {
                        let idx = offset % msg.len();
                        msg[idx] ^= mask;
                        mutated_any = true;
                    }
                }
                3 => {
                    let offset = usize::from(input.u16());
                    if let Some((_, msg, _)) = to_target.front_mut()
                        && !msg.is_empty()
                    {
                        let new_len = offset % msg.len();
                        msg.truncate(new_len);
                        mutated_any = true;
                    }
                }
                4 => {
                    let sub = input.byte();
                    let offset = usize::from(input.u16());
                    if let Some((_, msg, _)) = to_target.front_mut()
                        && msg.len() >= 4
                    {
                        let body_len = msg.len() - 4;
                        if sub & 1 == 0 && body_len > 0 {
                            let pos = 4 + (offset % body_len);
                            let count = (usize::from(sub >> 1) % 8 + 1).min(msg.len() - pos);
                            msg.drain(pos..pos + count);
                            reframe(msg);
                            mutated_any = true;
                        } else {
                            let pos = 4 + (offset % (body_len + 1));
                            let count = usize::from((sub >> 1) % 8) + 1;
                            msg.splice(pos..pos, core::iter::repeat_n(sub, count));
                            reframe(msg);
                            mutated_any = true;
                        }
                    }
                }
                5 => {
                    if to_target.len() >= 2 {
                        to_target.swap(0, 1);
                        mutated_any = true;
                    } else if let Some(msg) = to_target.pop_front() {
                        if let Some(prev) = held.replace(msg) {
                            to_target.push_back(prev);
                        }
                        mutated_any = true;
                    }
                }
                6 => {
                    let idx = usize::from(input.byte());
                    if idx & 1 == 0
                        && let Some((level, msg, _)) = to_target.front().cloned()
                    {
                        to_target.push_front((level, msg, false));
                        mutated_any = true;
                    } else if !history.is_empty() {
                        let (level, msg) = history[(idx >> 1) % history.len()].clone();
                        to_target.push_front((level, msg, false));
                        mutated_any = true;
                    }
                }
                7 => {
                    let template = input.byte();
                    let sub = input.byte();
                    let (level, msgs, is_viol) = if under_test_server {
                        hostile_client_message(template, sub, input)
                    } else {
                        hostile_server_message(template, sub, input)
                    };
                    let one_rtt_partial = to_target
                        .iter()
                        .any(|(lvl, _, partial)| *lvl == CryptoLevel::OneRtt && *partial);
                    if !under_test_server
                        && is_viol
                        && level == CryptoLevel::OneRtt
                        && !mutated_any
                        && !one_rtt_partial
                        && !client_ledger.lock().unwrap().failed
                    {
                        injected_one_rtt_violation = true;
                    }
                    let init_partial = to_target
                        .iter()
                        .any(|(lvl, _, partial)| *lvl == CryptoLevel::Initial && *partial);
                    if under_test_server
                        && is_viol
                        && level == CryptoLevel::Initial
                        && dropped_ch2_for_violation
                        && !init_partial
                        && !server_ledger.lock().unwrap().failed
                    {
                        injected_post_hrr_session_id = true;
                    }
                    dropped_ch2_for_violation = false;
                    for msg in msgs.into_iter().rev() {
                        to_target.push_front((level, msg, false));
                    }
                    mutated_any = true;
                }
                8 => {
                    if let Some((level, _, partial)) = to_target.pop_front() {
                        if under_test_server
                            && !mutated_any
                            && !partial
                            && level == CryptoLevel::Initial
                            && !delivered_to_server[0].is_empty()
                        {
                            let s_guard = server_ledger.lock().unwrap();
                            if !s_guard.failed
                                && s_guard.input_level == 0
                                && !s_guard.sent_by_level[0].is_empty()
                            {
                                dropped_ch2_for_violation = true;
                            }
                        }
                        mutated_any = true;
                    }
                }
                9 => {
                    closed_by_hostile = true;
                    mutated_any = true;
                    if under_test_server {
                        server_host.close(HostFault::Closed);
                    } else {
                        client_host.close(HostFault::Closed);
                    }
                }
                10 => {
                    if let Some(msg) = held.take() {
                        to_target.push_front(msg);
                    }
                }
                _ => {
                    let secs = u64::from(input.byte()) * 60;
                    if secs > 0 {
                        // Check ticket store bound before clock advance expires entries.
                        assert_client_ticket_store_bound(&ctx.client_tickets);
                        let _ = ctx.clock.advance(Duration::from_secs(secs));
                        mutated_any = true;
                    }
                }
            }

            pump_counterpart(
                &mut server_call,
                &mut client_call,
                &mut server_host,
                &mut client_host,
                &mut server_done,
                &mut client_done,
                &mut to_target,
                &mut to_counterpart,
                &mut delivered_to_server,
                &mut delivered_to_client,
                ctx,
            );
        }
    }

    if let Some(msg) = held.take() {
        to_target.push_back(msg);
    }
    let mut max_queued_bytes: usize = 0;
    for round in 0..4096 {
        let mut progress = false;
        let target_done = if under_test_server {
            server_done.is_some()
        } else {
            client_done.is_some()
        };
        let queued_bytes: usize = to_target.iter().map(|(_, m, _)| m.len()).sum();
        max_queued_bytes = max_queued_bytes.max(queued_bytes);
        if let Some((level, mut msg, _)) = to_target.pop_front() {
            let step = if chunk_default > 0 && !target_done {
                chunk_default.max(max_queued_bytes / 1024)
            } else {
                0
            };
            if step > 0 && msg.len() > step {
                let rest = msg.split_off(step);
                deliver_to_target(
                    level,
                    &msg,
                    &mut server_host,
                    &mut client_host,
                    &mut delivered_to_server,
                    &mut delivered_to_client,
                );
                to_target.push_front((level, rest, true));
            } else {
                deliver_to_target(
                    level,
                    &msg,
                    &mut server_host,
                    &mut client_host,
                    &mut delivered_to_server,
                    &mut delivered_to_client,
                );
            }
            progress = true;
        }
        if !to_counterpart.is_empty() {
            deliver_to_counterpart(
                &mut server_host,
                &mut client_host,
                &mut to_counterpart,
                &mut delivered_to_server,
                &mut delivered_to_client,
            );
            progress = true;
        }
        poll_both(
            &mut server_call,
            &mut client_call,
            &mut server_host,
            &mut client_host,
            &mut server_done,
            &mut client_done,
            ctx,
        );
        let before_q = to_target.len() + to_counterpart.len();
        drain_outputs(
            &mut server_host,
            &mut client_host,
            &mut to_target,
            &mut to_counterpart,
        );
        if to_target.len() + to_counterpart.len() > before_q {
            progress = true;
        }
        if !progress {
            break;
        }
        assert!(round < 4095, "R1 violation: handshake did not settle");
    }

    // R2: actively verify post-failure / post-close termination and silence on both sides.
    verify_termination_and_silence(true, &mut server_host, &mut server_done, |host| {
        crate::poll_once!(server_call, host, true)
    });
    verify_termination_and_silence(false, &mut client_host, &mut client_done, |host| {
        crate::poll_once!(client_call, host, false)
    });

    let s = server_ledger.lock().unwrap();
    let c = client_ledger.lock().unwrap();
    assert_r8_error_classification(true, &s, &delivered_to_server);
    assert_r8_error_classification(false, &c, &delivered_to_client);
    ctx.assert_server_ticket_bound();

    // R4/R5: compare exact bytes actually consumed by each side against the
    // honest peer's sent stream (catches silently swallowed trailing messages
    // without false positives from unread bytes pushed after leaving a level).
    let client_consumed_init_exact =
        c.consumed_by_level[0] == s.sent_by_level[0] && !s.sent_by_level[0].is_empty();
    let client_consumed_hs_exact =
        c.consumed_by_level[1] == s.sent_by_level[1] && !s.sent_by_level[1].is_empty();
    let client_consumed_hs_prefix = !c.consumed_by_level[1].is_empty()
        && s.sent_by_level[1].starts_with(&c.consumed_by_level[1]);
    let server_consumed_init_exact =
        s.consumed_by_level[0] == c.sent_by_level[0] && !c.sent_by_level[0].is_empty();
    let server_consumed_hs_exact =
        s.consumed_by_level[1] == c.sent_by_level[1] && !c.sent_by_level[1].is_empty();

    assert_early_and_handshake_secrets(
        &s,
        &c,
        server_consumed_init_exact,
        client_consumed_init_exact,
        client_consumed_hs_prefix,
        client_consumed_hs_exact,
    );

    if let Some(finished) = &c.client_completed {
        assert!(
            server_consumed_init_exact && client_consumed_init_exact && client_consumed_hs_exact,
            "R4 violation: client completed despite tampered, extra, or missing handshake transcript"
        );
        match &finished.identity {
            ServerIdentity::Verified(key) => {
                let obs = verifier_obs.lock().unwrap();
                assert!(
                    obs.calls >= 1 && obs.accepted_key.as_ref() == Some(key),
                    "R4 violation: client reported Verified identity without verifier acceptance"
                );
            }
            ServerIdentity::Resumed(key) => {
                let expected = taken_identity_ref.lock().unwrap();
                assert_eq!(
                    expected.as_ref(),
                    Some(key),
                    "R4 violation: client reported Resumed identity that was never offered"
                );
            }
        }
    }

    if !c.completed && !under_test_server {
        assert_eq!(
            ctx.client_offered_key_share_groups(),
            groups_before,
            "R6 violation: unauthenticated handshake mutated PreferenceOffering"
        );
        if let Some(first_ch) = split_messages(&c.sent_by_level[0]).first()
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

    if let Some(completed) = &s.server_completed {
        assert!(
            server_consumed_init_exact
                && client_consumed_init_exact
                && client_consumed_hs_exact
                && server_consumed_hs_exact,
            "R5 violation: server completed despite tampered, extra, or missing peer Finished/transcript"
        );
        if !completed.resumed {
            assert!(
                s.server_hello_written
                    .as_ref()
                    .is_none_or(|sh| sh.zero_rtt.is_none()),
                "R5 violation: server admitted 0-RTT on a non-resumed handshake"
            );
        }
    }

    let server_zero_rtt = s
        .server_hello_written
        .as_ref()
        .is_some_and(|sh| sh.zero_rtt.is_some());
    if server_zero_rtt {
        assert!(
            allow_early_data,
            "R5 violation: server admitted 0-RTT when transport refused early_data"
        );
        let taken_ticket = taken_ticket_ref.lock().unwrap().clone();
        let ticket_to_record = offered_ticket_bytes
            .map(<[u8]>::to_vec)
            .or_else(|| server_consumed_init_exact.then_some(taken_ticket).flatten());
        if let Some(ticket_bytes) = ticket_to_record {
            assert!(
                ctx.admitted_zero_rtt_tickets.insert(ticket_bytes),
                "R5 violation: server admitted the same 0-RTT ticket twice"
            );
        }
    }

    if let (Some(sc), Some(cc)) = (&s.server_completed, &c.client_completed) {
        let s_send = s.server_one_rtt_send.as_ref().unwrap();
        assert_eq!(
            s.server_one_rtt_aead, c.client_one_rtt_aead,
            "R7 violation: 1-RTT AEAD algorithms disagreed"
        );
        assert_eq!(s_send.0.as_bytes(), cc.secrets.receive.as_bytes());
        assert_eq!(sc.one_rtt_receive.0.as_bytes(), cc.secrets.send.as_bytes());
        assert_ne!(cc.secrets.send.as_bytes(), cc.secrets.receive.as_bytes());
        let label = ExporterLabel::new(b"EXPORTER-hostile").unwrap();
        let len = ExpandLength::new(32).unwrap();
        assert_eq!(
            sc.exporter.export(&label, b"ctx", len).as_bytes(),
            cc.exporter.export(&label, b"ctx", len).as_bytes()
        );
    }

    let untouched = !mutated_any
        && !closed_by_hostile
        && LEVELS.iter().all(|&lvl| {
            let i = level_index(lvl);
            delivered_to_client[i] == s.sent_by_level[i]
                && delivered_to_server[i] == c.sent_by_level[i]
        });
    let tickets_intact = delivered_to_client[2] == s.sent_by_level[2];

    if untouched && past_untouched && past_tickets_intact {
        assert!(
            s.completed && c.completed,
            "R7 violation: clean untouched handshake failed to complete"
        );
        assert!(matches!(server_done, Some(Ok(()))));
        assert!(
            client_done.is_none(),
            "R7 violation: client stopped reading 1-RTT tickets after clean handshake"
        );
    }

    // R8 positive check (client 1-RTT QUIC violations):
    if injected_one_rtt_violation
        && !closed_by_hostile
        && c.completed
        && server_consumed_init_exact
        && client_consumed_init_exact
        && client_consumed_hs_exact
        && c.input_level == 2
        && !c.reported_transport
    {
        assert!(
            c.failed && c.reported_violation && c.reported_alert.is_none(),
            "R8 violation: 1-RTT QUIC violation did not end with ProtocolViolation and no alert"
        );
    }

    // R8 positive check (server post-HRR second ClientHello legacy_session_id):
    if injected_post_hrr_session_id && !closed_by_hostile && !s.reported_transport {
        assert!(
            s.failed && s.reported_violation && s.reported_alert.is_none(),
            "R8 violation: post-HRR ClientHello non-empty legacy_session_id did not end with ProtocolViolation and no alert"
        );
    }

    assert_client_ticket_store_bound(&ctx.client_tickets);

    ConnectionOutcome {
        server_completed: s.completed,
        client_completed: c.completed,
        server_resumed: s.server_completed.as_ref().is_some_and(|c| c.resumed),
        server_zero_rtt,
        untouched: untouched && past_untouched,
        tickets_intact,
    }
}
