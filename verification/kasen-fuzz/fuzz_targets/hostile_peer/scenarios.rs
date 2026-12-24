//! Multi-connection scenario dispatcher and early/handshake secret consistency
//! assertions (R5, R6, R7) for the hostile-peer fuzz target.

use crate::autonomous::{ContextState, run_autonomous};
use crate::messages::clone_ticket;
use crate::model::{Input, Ledger};
use crate::runner::run_connection;
use kasen_handshake::{
    client::{
        ServerTarget,
        checks::encrypted_extensions::EarlyDataOutcome,
        ticket::{ClientTicketStore as _, StoredTicket},
    },
    resumption::ResumptionScope,
};

/// Checks consistency of 0-RTT and Handshake secrets, AEAD algorithms, and
/// client 0-RTT rejection callbacks whenever the relevant CRYPTO bytes arrived
/// unaltered.
pub fn assert_early_and_handshake_secrets(
    s: &Ledger,
    c: &Ledger,
    server_consumed_init_exact: bool,
    client_consumed_init_exact: bool,
    client_consumed_hs_prefix: bool,
    client_consumed_hs_exact: bool,
) {
    if let Some(ee) = &c.client_ee {
        if c.early_data_offered.is_none() {
            assert_eq!(
                ee.early_data,
                EarlyDataOutcome::NotOffered,
                "R7 violation: 0-RTT accepted or rejected without being offered"
            );
        }
        match ee.early_data {
            EarlyDataOutcome::Rejected => {
                assert!(
                    c.early_data_rejected,
                    "R7 violation: client did not call reject_early_data on rejected 0-RTT"
                );
            }
            EarlyDataOutcome::Accepted => {
                assert!(
                    !c.early_data_rejected,
                    "R7 violation: client called reject_early_data on accepted 0-RTT"
                );
            }
            EarlyDataOutcome::NotOffered => {}
        }
    }

    let Some(written) = &s.server_hello_written else {
        return;
    };

    if let Some(ee) = &c.client_ee
        && client_consumed_hs_exact
    {
        assert_eq!(
            ee.early_data == EarlyDataOutcome::Accepted,
            written.zero_rtt.is_some(),
            "R7 violation: 0-RTT acceptance disagreed between client and server"
        );
    }

    if !server_consumed_init_exact {
        return;
    }
    if let Some(received) = &written.zero_rtt {
        let sent = c
            .early_data_offered
            .as_ref()
            .expect("R5 violation: server admitted 0-RTT on a non-resumed or non-0-RTT handshake");
        assert_eq!(
            received.0.as_bytes(),
            sent.secret.0.as_bytes(),
            "R7 violation: 0-RTT secrets disagreed"
        );
        assert_eq!(
            written.aead, sent.aead,
            "R7 violation: 0-RTT AEAD algorithms disagreed"
        );
    }

    if !client_consumed_init_exact {
        return;
    }
    if c.early_data_offered.is_some() && client_consumed_hs_prefix {
        if c.early_data_rejected {
            assert!(
                written.zero_rtt.is_none(),
                "R7 violation: client rejected 0-RTT that server admitted"
            );
        }
        if c.peer_params_received && written.zero_rtt.is_none() {
            assert!(
                c.early_data_rejected,
                "R7 violation: client read EncryptedExtensions without acting on 0-RTT rejection"
            );
        }
    }
    if let Some(read) = &c.client_handshake_keys {
        assert_eq!(
            written.aead, read.aead,
            "R7 violation: Handshake AEAD algorithms disagreed"
        );
        assert_eq!(
            written.secrets.send.as_bytes(),
            read.secrets.receive.as_bytes(),
            "R7 violation: server Handshake send secret disagreed with client receive secret"
        );
        assert_eq!(
            written.secrets.receive.as_bytes(),
            read.secrets.send.as_bytes(),
            "R7 violation: client Handshake send secret disagreed with server receive secret"
        );
    }
}

/// Entry point dispatched from `fuzz_target!`.
/// Mode precedence when multiple bits are set:
/// `autonomous > table_pressure > replay_zero_rtt > multi_conn`.
pub fn run_scenario(flags: u8, input: &mut Input<'_>) {
    let under_test_server = flags & 0x01 != 0;
    let force_retry = flags & 0x02 != 0;
    let multi_conn = flags & 0x04 != 0;
    let attack_second = multi_conn && flags & 0x08 != 0;
    let replay_zero_rtt = flags & 0x10 != 0;
    let allow_early_data = flags & 0x20 == 0;
    let autonomous = flags & 0x40 != 0;
    let table_pressure = flags & 0x80 != 0;

    let mut ctx = ContextState::new(force_retry);

    if autonomous {
        run_autonomous(&mut ctx, under_test_server, allow_early_data, input);
        return;
    }

    if table_pressure {
        for round in 0..6 {
            let hostile = if round == 5 { Some(&mut *input) } else { None };
            run_connection(&mut ctx, true, allow_early_data, hostile, true, true, None);
            ctx.assert_server_ticket_bound();
        }
        return;
    }

    if replay_zero_rtt {
        let first = run_connection(&mut ctx, true, true, None, true, true, None);
        assert!(first.server_completed && first.client_completed);

        let target = ServerTarget::from_host_name("example.com").unwrap();
        let scope = ResumptionScope::empty();
        let Some(ticket) = ctx.client_tickets.take(&target, &scope) else {
            return;
        };
        while ctx.client_tickets.take(&target, &scope).is_some() {}
        let ticket_bytes = ticket.ticket.to_vec();
        let replay: StoredTicket = clone_ticket(&ticket);

        ctx.client_tickets.store(&target, &scope, ticket);
        let second = run_connection(
            &mut ctx,
            under_test_server,
            allow_early_data,
            None,
            true,
            true,
            Some(&ticket_bytes),
        );
        if allow_early_data {
            assert!(second.server_resumed && second.server_zero_rtt);
        }

        while ctx.client_tickets.take(&target, &scope).is_some() {}
        ctx.client_tickets.store(&target, &scope, replay);
        let third = run_connection(
            &mut ctx,
            under_test_server,
            allow_early_data,
            Some(input),
            true,
            true,
            Some(&ticket_bytes),
        );
        assert!(
            !third.server_zero_rtt,
            "R5 violation: replayed 0-RTT ticket was admitted a second time"
        );
        return;
    }

    let first_input = if attack_second {
        None
    } else {
        Some(&mut *input)
    };
    let first = run_connection(
        &mut ctx,
        under_test_server,
        allow_early_data,
        first_input,
        true,
        true,
        None,
    );

    if multi_conn {
        let second_input = if attack_second { Some(input) } else { None };
        let second = run_connection(
            &mut ctx,
            under_test_server,
            allow_early_data,
            second_input,
            first.untouched,
            first.tickets_intact,
            None,
        );
        if second.untouched {
            assert!(
                second.server_resumed,
                "R7 violation: clean second connection did not resume"
            );
        }
    }
}
