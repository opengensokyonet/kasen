//! Whether a server resumes with a ticket, and whether it admits 0-RTT.
//!
//! [`VerifiedResumption::verify`] takes the [`Selection`] and checks a ticket
//! a [`TicketPolicy`](crate::server::ticket::TicketPolicy) opened against it,
//! and the binder against its transcript. It hands the selection back only
//! in a [`ResumptionDecision`]: a failed binder leaves nothing to go on
//! with. Only a [`VerifiedResumption`] leads to keys derived from the PSK: the
//! Handshake Secret, through a [`ServerEarlySecret`], and the 0-RTT secret,
//! through [`VerifiedResumption::admit_early_data`].
//!
//! How long a ticket itself is valid is the ticket policy's to check: a
//! policy does not open an expired one.

use crate::{
    alert::AlertDescription,
    clock::{Clock, elapsed},
    crypto::TlsCrypto,
    extension::pre_shared_key::PskIndex,
    profile::{QuicProfile, TransportProfile},
    resumption::ResumptionScope,
    role::Server,
    schedule::{BinderMismatchError, PskEarlySecret, ResumptionPsk, ZeroRttReceiveTrafficSecret},
    server::{
        handshake::Negotiated,
        selection::{Selection, ServerEarlySecret},
        ticket::{ClientHelloKey, Opened, OpenedTicket, TicketState},
    },
};
use core::{future::Future, time::Duration};
use nitori_crypto::{Hash, RunningHash, Secret};
use snafu::{ResultExt, Snafu};
use time::UtcDateTime;

/// A ticket that the server resumes with: the ClientHello offers it with
/// psk_dhe_ke, its binder verifies, and it fits the handshake.
///
/// `C` is the backend, `T` the type of the target, `S` the state of the
/// layers and `O` the opened ticket.
pub struct VerifiedResumption<C: TlsCrypto, T, S, O, R = QuicProfile> {
    // invariant: the ClientHello of `selection` has a PSK identity at `index`
    // and its `pre_shared_key` last.
    selection: Selection<C, T, S, R>,
    early: PskEarlySecret<Server, C>,
    index: PskIndex,
    opened: O,
    backend: C,
    /// The length of the ClientHello up to its binders.
    covered: usize,
    /// The `obfuscated_ticket_age` of the identity.
    offered_age: u32,
}

/// What [`VerifiedResumption::verify`] decides.
#[allow(clippy::large_enum_variant)]
pub enum ResumptionDecision<C: TlsCrypto, T, S, O, R = QuicProfile> {
    /// The server resumes with the ticket.
    Verified(VerifiedResumption<C, T, S, O, R>),
    /// The server authenticates with a certificate.
    Declined {
        /// The selection to go on with, through
        /// [`Selection::without_psk`].
        selection: Selection<C, T, S, R>,
        /// Why the server does not resume.
        reason: DeclineReason,
    },
}

/// Why a server does not resume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeclineReason {
    /// The ticket policy opened none of the identities, or none were offered.
    NoTicket,
    /// The client did not name psk_dhe_ke (RFC 9846 §4.3.9).
    PskDheNotOffered,
    /// `max_resumption_lifetime` has passed since the client authenticated
    /// with a certificate (RFC 9846 §4.7.1).
    ResumptionExpired,
    /// The ticket is of another hash (RFC 9846 §4.3.11).
    HashMismatch,
    /// The ticket is of another target.
    TargetMismatch,
    /// The ticket is of another resumption scope.
    ScopeMismatch,
}

impl<C: TlsCrypto, T, S, O: Opened<T>, R: TransportProfile> ResumptionDecision<C, T, S, O, R> {
    /// The selection, for the connection to negotiate against.
    pub fn selection(&self) -> &Selection<C, T, S, R> {
        match self {
            Self::Verified(resumption) => &resumption.selection,
            Self::Declined { selection, .. } => selection,
        }
    }

    /// What the ticket policy recorded of the ticket the server resumes
    /// with.
    pub fn ticket_state(&self) -> Option<&TicketState<T>> {
        match self {
            Self::Verified(resumption) => Some(resumption.opened.state()),
            Self::Declined { .. } => None,
        }
    }
}

impl<C: TlsCrypto + Clone, T, S, O, R: TransportProfile> VerifiedResumption<C, T, S, O, R> {
    /// Checks the [`OpenedTicket`] returned by the ticket policy, including
    /// the binder at its identity index over the transcript of `selection`.
    ///
    /// The server goes on with a certificate, [`ResumptionDecision::Declined`],
    /// without a ticket or for one of the [`DeclineReason`]s.
    ///
    /// # Errors
    ///
    /// [`ResumptionError`] for an index that was not offered, and for a
    /// binder that does not match (RFC 9846 §4.3.11.2). The handshake ends
    /// then: `selection` is gone.
    pub fn verify<K: Clock + ?Sized>(
        backend: &C,
        selection: Selection<C, T, S, R>,
        ticket: Option<OpenedTicket<O>>,
        scope: &ResumptionScope,
        max_resumption_lifetime: Option<Duration>,
        clock: &K,
    ) -> Result<ResumptionDecision<C, T, S, O, R>, ResumptionError>
    where
        T: PartialEq,
        O: Opened<T>,
    {
        let declined = |selection, reason| Ok(ResumptionDecision::Declined { selection, reason });
        let Some(OpenedTicket { index, opened }) = ticket else {
            return declined(selection, DeclineReason::NoTicket);
        };
        let hello = selection.hello();
        if !hello.psk_dhe() {
            return declined(selection, DeclineReason::PskDheNotOffered);
        }
        let position = usize::from(index.get());
        let Some((offered, identity)) = hello
            .client_hello()
            .pre_shared_key()
            .and_then(|offered| Some((offered, offered.identities().get(position)?)))
        else {
            return TicketIndexSnafu { index }.fail();
        };
        let state = opened.state();
        let within_max_resumption = max_resumption_lifetime.is_none_or(|limit| {
            elapsed(state.resumable.authenticated_at, clock.now()).unwrap_or_default() < limit
        });
        if !within_max_resumption {
            return declined(selection, DeclineReason::ResumptionExpired);
        }
        if state.resumable.suite.hash() != Some(selection.suite().hash().algorithm()) {
            return declined(selection, DeclineReason::HashMismatch);
        }
        if state.resumable.target != selection.selected().target {
            return declined(selection, DeclineReason::TargetMismatch);
        }
        if state.resumable.scope != *scope {
            return declined(selection, DeclineReason::ScopeMismatch);
        }
        let encoded = hello.encoded().encoded();
        // invariant: `AcceptedHello` decoded the ClientHello from `encoded`,
        // and a ClientHello with `pre_shared_key` has binders within it.
        let covered = encoded
            .len()
            .checked_sub(offered.binders_len())
            .expect("binders within ClientHello");
        let early = selection
            .transcript()
            .clone()
            .add(&encoded[..covered])
            .early_secret_with_psk(copy_psk(opened.psk()));
        // invariant: there is one binder for each identity.
        early
            .verify_binder(offered.binders()[position].binder().as_ref())
            .context(BinderSnafu)?;
        let early = early.add(&encoded[covered..]);
        let offered_age = identity.obfuscated_ticket_age();
        Ok(ResumptionDecision::Verified(Self {
            early,
            index,
            opened,
            backend: backend.clone(),
            covered,
            offered_age,
            selection,
        }))
    }

    /// The selection the ticket is checked against.
    pub fn selection(&self) -> &Selection<C, T, S, R> {
        &self.selection
    }

    /// What the ticket policy recorded of the ticket, for the connection to
    /// negotiate against.
    pub fn ticket_state(&self) -> &TicketState<T>
    where
        O: Opened<T>,
    {
        self.opened.state()
    }

    /// Resumes without 0-RTT.
    pub fn without_early_data(self) -> ServerEarlySecret<C, T, S, R> {
        self.selection.with_psk(self.early, self.index)
    }

    /// Resumes and admits 0-RTT when all of these hold: no
    /// HelloRetryRequest was sent (RFC 9846 §4.3.10), the ticket is the
    /// first identity and the ClientHello has `early_data` (§4.3.10), the
    /// ticket allows it, its suite and application protocol are those of
    /// this handshake, the age the client states is within `tolerance` of
    /// the age measured (§8.3), the connection allows it with `negotiated`
    /// (RFC 9000 §7.4.1), and the ticket policy lets it in, at most once
    /// (RFC 9846 §8).
    pub fn admit_early_data<K: Clock + ?Sized>(
        self,
        negotiated: &Negotiated,
        clock: &K,
        tolerance: Duration,
    ) -> impl Future<Output = EarlyDataAdmission<C, T, S, R>> + use<C, T, S, O, K, R>
    where
        O: Opened<T>,
    {
        let Self {
            selection,
            early,
            index,
            opened,
            backend,
            covered,
            offered_age,
        } = self;
        let suite = selection.suite();
        let state = opened.state();
        let allowed = (R::QUIC
            || crate::profile::RecordProfile::ticket_limit(&state.resumable.transport_parameters)
                .is_some())
            && !selection.retried()
            && index == PskIndex::new(0)
            && selection.hello().offers_early_data()
            && state.early_data
            && state.resumable.suite == suite.suite()
            && state.resumable.application_protocol == selection.selected().application_protocol
            && ticket_age_fits(state, offered_age, clock.now(), tolerance)
            && negotiated.early_data;
        let covered = selection.hello().encoded().encoded().slice(..covered);
        async move {
            let admitted = allowed
                && opened
                    .admit_early_data(|| {
                        let mut digest = Hash::start(&backend, suite.hash());
                        digest.update(&covered);
                        ClientHelloKey::new(digest.finish())
                    })
                    .await;
            let zero_rtt = admitted.then(|| early.early_receive());
            EarlyDataAdmission {
                secret: selection.with_psk(early, index),
                zero_rtt,
            }
        }
    }
}

/// What [`VerifiedResumption::admit_early_data`] decides.
pub struct EarlyDataAdmission<C: TlsCrypto, T, S = (), R = QuicProfile> {
    /// The Early Secret the handshake continues with.
    pub secret: ServerEarlySecret<C, T, S, R>,
    /// The 0-RTT secret, `None` when 0-RTT is not admitted.
    pub zero_rtt: Option<ZeroRttReceiveTrafficSecret>,
}

/// A copy of the PSK of an opened ticket, which the chain consumes.
fn copy_psk(psk: &ResumptionPsk) -> ResumptionPsk {
    // invariant: the bytes come from a `Secret`.
    ResumptionPsk::new(Secret::new(psk.secret().as_bytes()).expect("a PSK fits a secret"))
}

/// Whether the client's age of its ticket is within `tolerance` of the
/// age the server measures (RFC 9846 §4.3.11.1, §8.3).
fn ticket_age_fits<T>(
    state: &TicketState<T>,
    obfuscated_age: u32,
    now: UtcDateTime,
    tolerance: Duration,
) -> bool {
    let stated =
        Duration::from_millis(u64::from(obfuscated_age.wrapping_sub(state.ticket_age_add)));
    let Some(measured) = elapsed(state.issued_at, now) else {
        return false;
    };
    stated.abs_diff(measured) <= tolerance
}

/// Failures of [`VerifiedResumption::verify`].
#[derive(Debug, Snafu)]
pub enum ResumptionError {
    /// The ticket policy named an identity the ClientHello does not have.
    #[snafu(display("ticket policy named PSK {}, which was not offered", index.get()))]
    TicketIndex {
        /// The index.
        index: PskIndex,
    },
    /// The binder of the PSK does not match.
    #[snafu(display("PSK binder rejected"))]
    Binder {
        /// The failure.
        source: BinderMismatchError,
    },
}

impl ResumptionError {
    /// The alert the failure calls for: internal_error for the ticket
    /// policy's own mistake, and that of the source otherwise.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::TicketIndex { .. } => AlertDescription::INTERNAL_ERROR,
            Self::Binder { source } => source.alert(),
        }
    }
}
