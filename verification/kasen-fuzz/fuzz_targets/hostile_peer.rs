//! Hostile-peer fuzz target for the full TLS 1.3 handshake functions.
//!
//! Each input selects a role under test (client or server) and drives the real
//! `kasen_handshake::client::handshake` or `kasen_handshake::server::handshake`
//! function against a peer that breaks every protocol rule: rewriting,
//! splitting into arbitrary byte chunks, reordering, replaying, truncating,
//! dropping, and inserting handshake messages across Initial, Handshake, and
//! 1-RTT CRYPTO streams, including HelloRetryRequest, session resumption,
//! 0-RTT replay, certificate messages, ticket floods, oversized and
//! within-limit truncated length headers, and mid-handshake connection closes.
//!
//! Input layout:
//!
//! - octet 0 (`flags`):
//!   - bit 0: role under test (`0` = client, `1` = server);
//!   - bit 1: force HelloRetryRequest (server accepts only secp256r1);
//!   - bit 2: multi-connection run (initial handshake followed by resumption);
//!   - bit 3: apply hostile actions on the resumed connection rather than the
//!     first;
//!   - bit 4: replay the same 0-RTT ticket across two consecutive connections;
//!   - bit 5: server refuses 0-RTT at the transport parameter layer;
//!   - bit 6: autonomous hostile peer (no honest counterpart at all);
//!   - bit 7: multi-connection ticket-table pressure (6 consecutive handshakes
//!     against a server table of capacity 4; server role under test).
//!
//!   Precedence when multiple mode bits are set:
//!   `autonomous > table_pressure > replay_zero_rtt > multi_conn`.
//! - remaining octets: step opcodes parsed by [`model::Input`] (up to 32 steps).
//!
//! Protocol invariants checked after every step and at connection end:
//!
//! - R1: neither handshake function panics or fails to settle;
//! - R2: once a side reports failure (or closes), its future terminates and it
//!   never reads or writes more CRYPTO bytes, never hands out keys, never
//!   completes, never changes CRYPTO levels, never stores tickets, and never
//!   reports a second failure;
//! - R3: CRYPTO input/output levels advance monotonically (`Initial ->
//!   Handshake -> OneRtt`) and never enter a level before its keys are handed
//!   out;
//! - R4: a client never completes unless the peer proved its identity
//!   (trusted leaf certificate + valid signature + exact consumed transcript,
//!   or a resumption ticket previously authenticated for that identity with an
//!   exact consumed transcript);
//! - R5: a server never completes unless the peer proved possession of the
//!   exact consumed handshake transcript via Finished; a server never admits
//!   0-RTT without a valid unspent ticket and never admits the same 0-RTT
//!   ticket twice across connections;
//! - R6: retained state is bounded: server ticket table `len() <= capacity`,
//!   client ticket store rejects tickets over 32 KiB or lifetime 0 and retains
//!   at most `per_target` entries (checked immediately on store and before
//!   advancing the clock), unauthenticated HelloRetryRequests do not update
//!   `PreferenceOffering`, and per-step single and cumulative allocations stay
//!   bounded relative to the 64 KiB message limit and arrived message bytes;
//! - R7: untouched clean runs complete with matching 0-RTT, Handshake, and
//!   1-RTT secrets, AEAD algorithms, and exporter outputs, consistent 0-RTT
//!   rejection callbacks, and the client stays alive reading 1-RTT tickets;
//! - R8: error classification is verified independently of `kasen`'s own
//!   `alert()` helper: only the three RFC 9001 QUIC rules (non-empty
//!   ClientHello `legacy_session_id` on initial or post-HRR ClientHello,
//!   invalid `max_early_data_size` in 1-RTT `NewSessionTicket`, and 1-RTT
//!   `CertificateRequest`) may be reported as `ProtocolViolation` with no
//!   alert; all other non-transport failures must carry a TLS alert.
#![no_main]
#![feature(impl_trait_in_assoc_type)]

#[allow(dead_code, unused_imports, clippy::all)]
#[path = "../../../crates/kasen_handshake/tests/common/mod.rs"]
mod common;

#[path = "hostile_peer/autonomous.rs"]
mod autonomous;
#[path = "hostile_peer/impersonator.rs"]
mod impersonator;
#[path = "hostile_peer/messages.rs"]
mod messages;
#[path = "hostile_peer/model.rs"]
mod model;
#[path = "hostile_peer/observers.rs"]
mod observers;
#[path = "hostile_peer/runner.rs"]
mod runner;
#[path = "hostile_peer/scenarios.rs"]
mod scenarios;
#[path = "hostile_peer/wire.rs"]
mod wire;

use core::cell::Cell;
use libfuzzer_sys::fuzz_target;
use model::Input;
use std::alloc::{GlobalAlloc, Layout, System};

/// System allocator recording the largest single allocation and cumulative
/// allocated bytes within an active handshake poll step.
struct StepAlloc;

thread_local! {
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static STEP_LARGEST: Cell<usize> = const { Cell::new(0) };
    static STEP_TOTAL: Cell<usize> = const { Cell::new(0) };
}

fn note_alloc(size: usize) {
    let _ = TRACKING.try_with(|tracking| {
        if tracking.get() {
            let _ = STEP_LARGEST.try_with(|largest| largest.set(largest.get().max(size)));
            let _ = STEP_TOTAL.try_with(|total| total.set(total.get().saturating_add(size)));
        }
    });
}

/// Begins tracking allocations for one handshake poll step.
pub(crate) fn start_step_alloc() {
    STEP_LARGEST.set(0);
    STEP_TOTAL.set(0);
    TRACKING.set(true);
}

/// Stops tracking allocations and returns `(largest_single, cumulative_total)`.
pub(crate) fn finish_step_alloc() -> (usize, usize) {
    TRACKING.set(false);
    (STEP_LARGEST.get(), STEP_TOTAL.get())
}

/// RAII guard that temporarily suspends allocation tracking while harness
/// bookkeeping allocates memory inside host callbacks.
pub(crate) struct PauseAllocTracking(bool);

impl PauseAllocTracking {
    pub(crate) fn pause() -> Self {
        let prev = TRACKING.replace(false);
        Self(prev)
    }
}

impl Drop for PauseAllocTracking {
    fn drop(&mut self) {
        TRACKING.set(self.0);
    }
}

// SAFETY: forwards every allocation request unchanged to `System`.
unsafe impl GlobalAlloc for StepAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_alloc(layout.size());
        // SAFETY: caller upholds `GlobalAlloc::alloc` preconditions.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: caller upholds `GlobalAlloc::dealloc` preconditions.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        note_alloc(new_size);
        // SAFETY: caller upholds `GlobalAlloc::realloc` preconditions.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: StepAlloc = StepAlloc;

fuzz_target!(|data: &[u8]| {
    let mut input = Input(data);
    if input.is_empty() {
        return;
    }
    let flags = input.byte();
    scenarios::run_scenario(flags, &mut input);
});
