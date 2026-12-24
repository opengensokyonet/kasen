//! Observing wrappers around certificate verification and client ticket storage
//! enforcing R2, R4, and R6 independently of the wrapped implementations.

use crate::PauseAllocTracking;
use crate::common::pki;
use crate::model::{CLIENT_TICKETS_PER_TARGET, Ledger, MAX_STORED_TICKET_LEN};
use bytes::Bytes;
use core::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use kasen_handshake::{
    client::{
        ServerTarget,
        offering::VerifierSupport,
        ticket::{ClientTicketStore, StoredTicket, TakeOnceTicketMap},
    },
    clock::ManualClock,
    message::certificate::CertificateEntry,
    resumption::ResumptionScope,
    verify::{CertificateVerifier, SubjectPublicKey, public_key::PublicKeyAlgorithm},
};
use nitori_sync::MutexSynchronization;
use std::{
    hash::RandomState,
    sync::{Arc, Mutex},
};

/// Wrapper around `CertificateVerifier` recording whether verification ran and
/// independently checking that the verifier never accepts an untrusted or
/// altered leaf certificate (even if the wrapped verifier is compromised).
pub struct ObservedVerifier<V> {
    inner: V,
    pub state: Arc<Mutex<VerifierObservation>>,
}

#[derive(Default)]
pub struct VerifierObservation {
    pub calls: usize,
    pub accepted_key: Option<SubjectPublicKey>,
}

impl<V> ObservedVerifier<V> {
    pub fn new(inner: V) -> (Self, Arc<Mutex<VerifierObservation>>) {
        let state = Arc::new(Mutex::new(VerifierObservation::default()));
        (
            Self {
                inner,
                state: Arc::clone(&state),
            },
            state,
        )
    }
}

impl<V: CertificateVerifier> CertificateVerifier for ObservedVerifier<V> {
    type Error = V::Error;
    type Verifying<'a>
        = ObservedVerifying<V::Verifying<'a>>
    where
        Self: 'a;

    fn support(&self) -> VerifierSupport {
        self.inner.support()
    }

    fn verify<'a>(
        &'a self,
        target: &'a ServerTarget,
        certificates: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        let is_trusted_leaf = {
            let _pause = PauseAllocTracking::pause();
            let expected_target = ServerTarget::from_host_name("example.com").unwrap();
            *target == expected_target
                && certificates
                    .first()
                    .is_some_and(|entry| entry.data().as_ref() == pki::leaf().as_slice())
        };
        self.state.lock().unwrap().calls += 1;
        ObservedVerifying {
            inner: self.inner.verify(target, certificates),
            state: Arc::clone(&self.state),
            is_trusted_leaf,
        }
    }
}

pub struct ObservedVerifying<F> {
    inner: F,
    state: Arc<Mutex<VerifierObservation>>,
    is_trusted_leaf: bool,
}

impl<F, E> Future for ObservedVerifying<F>
where
    F: Future<Output = Result<SubjectPublicKey, E>>,
{
    type Output = Result<SubjectPublicKey, E>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        // SAFETY: structural projection to pinned `inner`.
        let (inner, state, is_trusted_leaf) = unsafe {
            let this = self.get_unchecked_mut();
            (
                Pin::new_unchecked(&mut this.inner),
                &this.state,
                this.is_trusted_leaf,
            )
        };
        match inner.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                if let Ok(key) = &result {
                    let _pause = PauseAllocTracking::pause();
                    assert!(
                        is_trusted_leaf
                            && key.algorithm() == PublicKeyAlgorithm::Ed25519
                            && key.key() == pki::key(2).public_key(),
                        "R4 violation: verifier accepted an untrusted or altered certificate chain"
                    );
                    state.lock().unwrap().accepted_key = Some(key.clone());
                }
                Poll::Ready(result)
            }
        }
    }
}

/// Checks that `TakeOnceTicketMap` holds at most `CLIENT_TICKETS_PER_TARGET`
/// entries for `(target, scope)`, restoring drained tickets in original order.
pub fn assert_ticket_map_bound_for(
    tickets: &TakeOnceTicketMap<
        Arc<ManualClock<MutexSynchronization>>,
        MutexSynchronization,
        RandomState,
    >,
    target: &ServerTarget,
    scope: &ResumptionScope,
) {
    let _pause = PauseAllocTracking::pause();
    let mut drained = Vec::new();
    while let Some(ticket) = tickets.take(target, scope) {
        drained.push(ticket);
        assert!(
            drained.len() <= CLIENT_TICKETS_PER_TARGET,
            "R6 violation: client ticket store retained {} > {} tickets",
            drained.len(),
            CLIENT_TICKETS_PER_TARGET
        );
    }
    for ticket in drained.into_iter().rev() {
        tickets.store(target, scope, ticket);
    }
}

/// Wrapper around `TakeOnceTicketMap` checking R2 (no store after failure) and
/// R6 (ticket length <= 32 KiB, lifetime > 0, immediate per-target bound check
/// before any later clock advance can hide excess entries via expiration).
pub struct ObservedTicketStore {
    pub inner: Arc<
        TakeOnceTicketMap<
            Arc<ManualClock<MutexSynchronization>>,
            MutexSynchronization,
            RandomState,
        >,
    >,
    pub ledger: Arc<Mutex<Ledger>>,
    pub last_taken_identity: Arc<Mutex<Option<SubjectPublicKey>>>,
    pub last_taken_ticket: Arc<Mutex<Option<Vec<u8>>>>,
}

impl ObservedTicketStore {
    pub fn new(
        inner: Arc<
            TakeOnceTicketMap<
                Arc<ManualClock<MutexSynchronization>>,
                MutexSynchronization,
                RandomState,
            >,
        >,
        ledger: Arc<Mutex<Ledger>>,
    ) -> Self {
        Self {
            inner,
            ledger,
            last_taken_identity: Arc::new(Mutex::new(None)),
            last_taken_ticket: Arc::new(Mutex::new(None)),
        }
    }
}

impl ClientTicketStore for ObservedTicketStore {
    fn take(&self, target: &ServerTarget, scope: &ResumptionScope) -> Option<StoredTicket> {
        let taken = self.inner.take(target, scope);
        let _pause = PauseAllocTracking::pause();
        *self.last_taken_identity.lock().unwrap() = taken.as_ref().map(|t| t.identity.clone());
        *self.last_taken_ticket.lock().unwrap() = taken.as_ref().map(|t| t.ticket.to_vec());
        taken
    }

    fn store(&self, target: &ServerTarget, scope: &ResumptionScope, ticket: StoredTicket) {
        assert!(
            !self.ledger.lock().unwrap().failed,
            "R2 violation: client stored a ticket after reporting failure"
        );
        assert!(
            ticket.ticket.len() <= MAX_STORED_TICKET_LEN,
            "R6 violation: stored ticket length {} exceeds 32 KiB cap",
            ticket.ticket.len()
        );
        assert!(
            ticket.lifetime.seconds() > 0,
            "R6 violation: stored a ticket with lifetime 0"
        );
        self.inner.store(target, scope, ticket);
        assert_ticket_map_bound_for(&self.inner, target, scope);
    }
}

/// Creates a bounded client ticket map with capacity `CLIENT_TICKETS_PER_TARGET`.
pub fn new_client_tickets(
    clock: &Arc<ManualClock<MutexSynchronization>>,
) -> Arc<TakeOnceTicketMap<Arc<ManualClock<MutexSynchronization>>, MutexSynchronization, RandomState>>
{
    Arc::new(TakeOnceTicketMap::new(
        Arc::clone(clock),
        Duration::from_secs(86_400),
        CLIENT_TICKETS_PER_TARGET,
    ))
}
