//! The connection closes while a function waits for a service outside it.
//! One service at a time is held back, one test for each place a function
//! waits.

use crate::{
    calls::{ClientHandshake, Connect, Serve, ServerHandshake},
    common::{
        pki::{self, verifier},
        streams::{ClientSide, Fault, ServerSide, TicketOutcome},
    },
    suite::{
        Connection, Endpoints, Sender, Wire, h3, messages, offering, run, sni_targets, unchanged,
    },
};
use bytes::Bytes;
use core::{
    future::{Future, poll_fn},
    ops::ControlFlow,
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst},
    task::{Context, Poll, Waker},
};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    client::{ServerTarget, handshake::ClientHandshakeSettings, offering::VerifierSupport},
    crypto_stream::CryptoLevel,
    extension::{alpn::ProtocolNameList, pre_shared_key::OfferedPsks},
    handshake::HandshakeError,
    message::{
        HandshakeType, MessageLimits, certificate::CertificateEntry, client_hello::ClientHello,
        new_session_ticket::TicketNonce,
    },
    schedule::ResumptionPsk,
    server::{
        choice::{GroupPreference, PreferenceTable},
        handshake::ServerHandshakeSettings,
        identity::CertifiedKey,
        layers::{AcceptedHello, HelloLayers, PassThroughLayers},
        targets::{SelectedTarget, TargetSelection},
        ticket::{
            ClientHelloKey, Issuing, Opened, OpenedTicket, RemainingResumption, Resumable, Ticket,
            TicketPolicy, TicketSlot, TicketState,
        },
    },
    verify::{CertificateVerifier, SubjectPublicKey},
};
use nitori_call::{LentCall, Receiver};
use nitori_crypto::{NamedGroup, Signature, SignatureScheme, SigningKey};
use nitori_crypto_aws_lc::AwsLcBackend;
use std::{sync::Arc, task::Wake};

/// A service outside the connection, by where a function waits for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Service {
    FirstLayers,
    RetriedLayers,
    Target,
    TicketOpening,
    EarlyDataAdmission,
    Signature,
    NextTicket,
    Sealing,
    Verification,
}

/// Holds one service back: its request does not answer until it is released,
/// and never wakes the task.
#[derive(Clone)]
struct Holding {
    service: Service,
    /// How many requests of the service answer before one is held.
    pass: Arc<AtomicUsize>,
    state: Arc<State>,
}

#[derive(Default)]
struct State {
    slots: AtomicUsize,
    seals: AtomicUsize,
    waiting: AtomicBool,
    released: AtomicBool,
    answered: AtomicBool,
    dropped: AtomicBool,
}

/// Records that the future of the held request is dropped.
struct Request(Arc<State>);

impl Drop for Request {
    fn drop(&mut self) {
        self.0.dropped.store(true, SeqCst);
    }
}

impl Holding {
    fn new(service: Service) -> Self {
        Self::after(service, 0)
    }

    /// Holds `service` back once `pass` of its requests have answered.
    fn after(service: Service, pass: usize) -> Self {
        Self {
            service,
            pass: Arc::new(AtomicUsize::new(pass)),
            state: Arc::default(),
        }
    }

    /// `inner` with its requests going through this.
    fn around<T>(&self, inner: T) -> Held<T> {
        Held {
            inner,
            holding: self.clone(),
        }
    }

    /// `answer`, a request of `service`, held back if it is the one.
    fn request<F: Future>(
        &self,
        service: Service,
        answer: F,
    ) -> impl Future<Output = F::Output> + use<F> {
        let held = service == self.service
            && self
                .pass
                .try_update(SeqCst, SeqCst, |pass| pass.checked_sub(1))
                .is_err();
        let state = held.then(|| Arc::clone(&self.state));
        async move {
            let mut answer = pin!(answer);
            let Some(state) = state else {
                return answer.await;
            };
            let request = Request(state);
            let state = &request.0;
            state.waiting.store(true, SeqCst);
            let answer = poll_fn(|cx| match state.released.load(SeqCst) {
                true => answer.as_mut().poll(cx),
                false => Poll::Pending,
            })
            .await;
            state.answered.store(true, SeqCst);
            answer
        }
    }

    fn release(&self) {
        self.state.released.store(true, SeqCst);
    }

    fn waiting(&self) -> bool {
        self.state.waiting.load(SeqCst)
    }

    fn answered(&self) -> bool {
        self.state.answered.load(SeqCst)
    }

    fn dropped(&self) -> bool {
        self.state.dropped.load(SeqCst)
    }
}

/// A service of the handshake whose requests may be held back.
struct Held<T> {
    inner: T,
    holding: Holding,
}

impl<L> HelloLayers for Held<L>
where
    L: HelloLayers,
{
    type State = L::State;
    type Error = L::Error;
    type Opening<'a>
        = impl Future<Output = Result<AcceptedHello<L::State>, L::Error>> + 'a
    where
        Self: 'a;

    fn open<'a>(
        &'a self,
        hello: AcceptedHello,
        first: Option<&'a AcceptedHello<L::State>>,
    ) -> Self::Opening<'a> {
        let service = match first {
            None => Service::FirstLayers,
            Some(_) => Service::RetriedLayers,
        };
        self.holding.request(service, self.inner.open(hello, first))
    }
}

impl<S: TargetSelection> TargetSelection for Held<S> {
    type Target = S::Target;
    type Error = S::Error;
    type Selecting<'a>
        = impl Future<Output = Result<SelectedTarget<S::Target>, S::Error>> + 'a
    where
        Self: 'a;

    fn select<'a>(&'a self, hello: &'a ClientHello<Bytes>) -> Self::Selecting<'a> {
        self.holding
            .request(Service::Target, self.inner.select(hello))
    }
}

impl<K: TicketPolicy<&'static str>> TicketPolicy<&'static str> for Held<K> {
    type Issuing = Held<K::Issuing>;
    type Opened = Held<K::Opened>;
    type Opening<'a, B: 'a>
        = impl Future<Output = Option<OpenedTicket<Self::Opened>>> + 'a
    where
        Self: 'a;

    fn issuing(&self, session: &Resumable<&'static str>) -> Held<K::Issuing> {
        self.holding.around(self.inner.issuing(session))
    }

    fn open<'a, B: AsRef<[u8]> + 'a>(
        &'a self,
        offered: &'a OfferedPsks<B>,
    ) -> Self::Opening<'a, B> {
        let opening = self
            .holding
            .request(Service::TicketOpening, self.inner.open(offered));
        held_opened(opening, &self.holding)
    }
}

/// The ticket `opening` finds, behind `holding`. A function of its own, as the
/// future of an opening may not ask more of the identities than the trait does.
async fn held_opened<T>(
    opening: impl Future<Output = Option<OpenedTicket<T>>>,
    holding: &Holding,
) -> Option<OpenedTicket<Held<T>>> {
    let OpenedTicket { index, opened } = opening.await?;
    Some(OpenedTicket {
        index,
        opened: holding.around(opened),
    })
}

impl<O: Opened<&'static str>> Opened<&'static str> for Held<O> {
    type Admitting = impl Future<Output = bool>;

    fn psk(&self) -> &ResumptionPsk {
        self.inner.psk()
    }

    fn state(&self) -> &TicketState<&'static str> {
        self.inner.state()
    }

    fn admit_early_data(self, hello: impl FnOnce() -> ClientHelloKey) -> Self::Admitting {
        let admitting = self.inner.admit_early_data(hello);
        self.holding.request(Service::EarlyDataAdmission, admitting)
    }
}

impl<I: Issuing> Issuing for Held<I> {
    type Slot = Held<I::Slot>;
    type Next<'a>
        = impl Future<Output = Option<Held<I::Slot>>> + 'a
    where
        Self: 'a;

    fn next(&mut self) -> Self::Next<'_> {
        let holding = self.holding.clone();
        holding.state.slots.fetch_add(1, SeqCst);
        let next = holding.request(Service::NextTicket, self.inner.next());
        async move { next.await.map(|slot| holding.around(slot)) }
    }
}

impl<S: TicketSlot> TicketSlot for Held<S> {
    type Error = S::Error;
    type Sealing = impl Future<Output = Result<Ticket, S::Error>>;

    fn seal<N: AsRef<[u8]>>(
        self,
        psk: ResumptionPsk,
        nonce: &TicketNonce<N>,
        ticket_age_add: u32,
        remaining: RemainingResumption,
    ) -> Self::Sealing {
        self.holding.state.seals.fetch_add(1, SeqCst);
        let sealing = self.inner.seal(psk, nonce, ticket_age_add, remaining);
        self.holding.request(Service::Sealing, sealing)
    }
}

impl<K: SigningKey> SigningKey for Held<K> {
    type Error = K::Error;
    type Signing<'a>
        = impl Future<Output = Result<Signature, K::Error>> + 'a
    where
        Self: 'a;

    fn schemes(&self) -> &[SignatureScheme] {
        self.inner.schemes()
    }

    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Self::Signing<'a> {
        self.holding
            .request(Service::Signature, self.inner.sign(scheme, message))
    }
}

impl<V: CertificateVerifier> CertificateVerifier for Held<V> {
    type Error = V::Error;
    type Verifying<'a>
        = impl Future<Output = Result<SubjectPublicKey, V::Error>> + 'a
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
        self.holding.request(
            Service::Verification,
            self.inner.verify(target, certificates),
        )
    }
}

/// The server's handshake of `endpoints` with its services behind
/// `holding`.
macro_rules! held_server {
    ($endpoints:expr, $holding:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        let holding: &Holding = $holding;
        let key = holding.around(pki::key(2));
        let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], key).unwrap();
        ServerHandshake::new(
            AwsLcBackend,
            PreferenceTable::new(
                vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                endpoints.server_groups.clone(),
                endpoints.group_preference,
            ),
            holding.around(endpoints.server_tickets.clone()),
            holding.around(PassThroughLayers),
            holding.around(sni_targets(endpoints)),
            identity,
            Arc::clone(&endpoints.clock),
            (),
            ServerHandshakeSettings::default(),
        )
    }};
}

/// The client's handshake of `endpoints` with its verifier behind `holding`.
macro_rules! held_client {
    ($endpoints:expr, $holding:expr, $host:expr) => {{
        let endpoints: &Endpoints = $endpoints;
        ClientHandshake::new(
            AwsLcBackend,
            endpoints.offering.clone(),
            Arc::clone(&endpoints.client_tickets),
            $holding.around(verifier(&endpoints.clock)),
            Arc::clone(&endpoints.clock),
            (),
            ServerTarget::from_host_name($host).unwrap(),
            Some(ProtocolNameList::new(vec![h3()]).unwrap()),
            ClientHandshakeSettings::default(),
        )
    }};
}

/// Counts the wakes of a task.
#[derive(Default)]
struct Wakes(AtomicUsize);

impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, SeqCst);
    }
}

/// Polls `$call` once on `$side` for the task of `$waker`.
macro_rules! poll_on {
    ($call:expr, $side:expr, $waker:expr) => {{
        let mut side = pin!(Pin::new(&mut $side).view());
        $call
            .as_mut()
            .poll_with_views(side.as_mut(), &mut Context::from_waker($waker))
    }};
}

/// Closes the connection of `$side`, whose function waits for the service
/// `$holding` holds back, and gives what the task it woke gets.
macro_rules! close_while_held {
    ($call:expr, $side:expr, $holding:expr) => {{
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        assert!($holding.waiting(), "the function waits for the service");
        // While the connection is open the function goes on waiting.
        for _ in 0..2 {
            assert!(poll_on!($call, $side, &waker).is_pending());
        }
        assert_eq!(wakes.0.load(SeqCst), 0);
        assert!(!$holding.dropped());

        $side.parameters.connection.close();
        assert_ne!(wakes.0.load(SeqCst), 0, "the close wakes the task");
        let end = poll_on!($call, $side, &waker);
        assert!($holding.dropped(), "the service's future is dropped");
        assert!(!$holding.answered());
        assert_eq!($side.parameters.connection.failures, 0);
        end
    }};
}

/// Runs a server with `holding` against a client of `$host` until neither
/// moves, and pins the server's call as `$server`.
macro_rules! run_to_the_held_server {
    ($server:ident, $wire:ident, $endpoints:expr, $holding:expr) => {
        run_to_the_held_server!($server, $wire, $endpoints, $holding, "example.com");
    };
    ($server:ident, $wire:ident, $endpoints:expr, $holding:expr, $host:expr) => {
        // Both sides are of the same endpoints: the expression runs once.
        let endpoints: &Endpoints = $endpoints;
        let mut $server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            held_server!(endpoints, $holding),
            MessageLimits::default(),
        )));
        let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(
            client_handshake!(endpoints, $host)
        )));
        let mut $wire = Wire::new();
        let settled = run(
            &mut $wire,
            |wire| poll_on!($server, wire.server, Waker::noop()),
            |wire| poll_on!(client, wire.client, Waker::noop()),
            unchanged,
        );
        assert!(settled.server_end.is_none());
    };
}

/// A server whose connection closes while it waits for `$holding` before the
/// handshake completes.
macro_rules! server_fails_with_the_close {
    ($endpoints:expr, $holding:expr) => {{
        let holding: Holding = $holding;
        run_to_the_held_server!(server, wire, $endpoints, &holding);
        assert!(!wire.server.parameters.connection.log.contains(&"complete"));
        let end = close_while_held!(server, wire.server, holding);
        assert!(matches!(
            end,
            Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
                source: Fault::Closed
            })))
        ));
    }};
}

/// A server whose connection closes while it waits for `$holding` to issue
/// tickets, after `$issued` of them.
macro_rules! server_returns_at_the_close {
    ($holding:expr, $issued:expr) => {{
        let holding: Holding = $holding;
        run_to_the_held_server!(server, wire, &Endpoints::new(), &holding);
        assert!(wire.server.parameters.connection.log.contains(&"complete"));
        let end = close_while_held!(server, wire.server, holding);
        assert!(matches!(end, Poll::Ready(ControlFlow::Break(Ok(())))));
        let tickets = wire.server.parameters.connection.tickets.lock().unwrap();
        assert_eq!(*tickets, [TicketOutcome::Issued; $issued]);
    }};
}

/// Endpoints whose client holds a ticket of an earlier connection.
fn endpoints_with_a_ticket() -> Endpoints {
    let endpoints = Endpoints::new();
    connect!(&endpoints, Wire::new(), "example.com", unchanged);
    endpoints
}

#[test]
fn closing_while_the_layers_open_the_first_client_hello() {
    let holding = Holding::new(Service::FirstLayers);
    server_fails_with_the_close!(&Endpoints::new(), holding);
}

#[test]
fn closing_while_the_layers_open_the_second_client_hello() {
    let mut endpoints = Endpoints::new();
    // No key share of the group the server takes first: a HelloRetryRequest.
    endpoints.offering = offering(&[NamedGroup::SECP256R1]);
    endpoints.group_preference = GroupPreference::TableOrder;
    let holding = Holding::new(Service::RetriedLayers);
    server_fails_with_the_close!(&endpoints, holding);
}

#[test]
fn closing_while_the_target_is_selected() {
    let holding = Holding::new(Service::Target);
    server_fails_with_the_close!(&Endpoints::new(), holding);
}

#[test]
fn closing_while_the_offered_ticket_is_opened() {
    let holding = Holding::new(Service::TicketOpening);
    server_fails_with_the_close!(&endpoints_with_a_ticket(), holding);
}

#[test]
fn closing_while_0_rtt_is_admitted() {
    let holding = Holding::new(Service::EarlyDataAdmission);
    server_fails_with_the_close!(&endpoints_with_a_ticket(), holding);
}

#[test]
fn closing_while_the_transcript_is_signed() {
    let holding = Holding::new(Service::Signature);
    server_fails_with_the_close!(&Endpoints::new(), holding);
}

#[test]
fn closing_while_the_next_ticket_is_awaited_is_no_failure() {
    server_returns_at_the_close!(Holding::new(Service::NextTicket), 0);
}

#[test]
fn closing_between_two_tickets_is_no_failure() {
    server_returns_at_the_close!(Holding::after(Service::NextTicket, 1), 1);
}

#[test]
fn closing_while_a_ticket_is_sealed_is_no_failure() {
    server_returns_at_the_close!(Holding::new(Service::Sealing), 0);
}

/// Runs a client of `$host` with `holding` against a server until neither
/// moves, with the messages going through `change`, and pins the client's call
/// as `$client`.
macro_rules! run_to_the_held_client {
    ($client:ident, $wire:ident, $endpoints:expr, $holding:expr, $host:expr, $change:expr) => {
        let endpoints: &Endpoints = $endpoints;
        let mut $client = pin!(LentCall::<ClientSide, _>::new(Connect::new(held_client!(
            endpoints, $holding, $host
        ))));
        let mut server = pin!(LentCall::<ServerSide, _>::new(Serve::new(
            server_handshake!(endpoints),
            MessageLimits::default(),
        )));
        let mut $wire = Wire::new();
        let settled = run(
            &mut $wire,
            |wire| poll_on!(server, wire.server, Waker::noop()),
            |wire| poll_on!($client, wire.client, Waker::noop()),
            $change,
        );
        assert!(settled.client_end.is_none());
    };
}

/// A client whose connection closes while its verifier is held back, with the
/// server's messages going through `change`.
macro_rules! client_fails_with_the_close {
    ($change:expr) => {{
        let holding = Holding::new(Service::Verification);
        run_to_the_held_client!(
            client,
            wire,
            &Endpoints::new(),
            &holding,
            "example.com",
            $change
        );
        let end = close_while_held!(client, wire.client, holding);
        assert!(matches!(
            end,
            Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
                source: Fault::Closed
            })))
        ));
    }};
}

#[test]
fn closing_while_the_certificate_is_verified() {
    client_fails_with_the_close!(unchanged);
}

/// The server's function asks for no certificate, so the request is put into
/// what it sends; the client gets no further than verifying.
#[test]
fn closing_while_the_certificate_after_a_request_is_verified() {
    // An empty context and signature_algorithms: Ed25519.
    const REQUEST: [u8; 15] = [13, 0, 0, 11, 0, 0, 8, 0, 13, 0, 4, 0, 2, 0x08, 0x07];
    let mut requested = false;
    client_fails_with_the_close!(|from, level, bytes: &mut Vec<u8>| {
        if from == Sender::Server
            && level == CryptoLevel::Handshake
            && let Some((_, certificate)) = messages(bytes)
                .into_iter()
                .find(|(found, _)| *found == HandshakeType::CERTIFICATE)
        {
            bytes.splice(certificate.start..certificate.start, REQUEST);
            requested = true;
        }
    });
    assert!(requested);
}

/// A service that answers after the function has waited for it, with the
/// connection open: the close was only waited for.
#[test]
fn a_late_answer_goes_on_with_the_handshake() {
    let holding = Holding::new(Service::Signature);
    run_to_the_held_server!(server, wire, &Endpoints::new(), &holding);
    assert!(holding.waiting() && !holding.answered());
    holding.release();
    assert!(matches!(
        poll_on!(server, wire.server, Waker::noop()),
        Poll::Ready(ControlFlow::Continue(_))
    ));
    assert!(holding.answered());
    assert_eq!(wire.server.parameters.connection.failures, 0);
}

/// The service is asked first: an answer that is there is taken although the
/// connection has closed, and the function ends at its next use.
#[test]
fn an_answer_that_is_there_at_the_close_is_taken() {
    let holding = Holding::new(Service::Signature);
    run_to_the_held_server!(server, wire, &Endpoints::new(), &holding);
    holding.release();
    wire.server.parameters.connection.close();
    assert!(matches!(
        poll_on!(server, wire.server, Waker::noop()),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert!(holding.answered());
}

/// A service that refuses once the connection has closed: no alert is sent, so
/// the failure is the close, which came first.
#[test]
fn a_refusal_that_is_there_at_the_close_is_not_the_failure() {
    // The server has no target of this name.
    let holding = Holding::new(Service::Target);
    let endpoints = Endpoints::new();
    run_to_the_held_server!(server, wire, &endpoints, &holding, "other.example");
    holding.release();
    wire.server.parameters.connection.close();
    assert!(matches!(
        poll_on!(server, wire.server, Waker::noop()),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert!(holding.answered());
    assert_eq!(wire.server.parameters.connection.failures, 0);

    // The server answers with a certificate that is not for this name.
    let holding = Holding::new(Service::Verification);
    let mut endpoints = Endpoints::new();
    endpoints.fallback = true;
    run_to_the_held_client!(
        client,
        wire,
        &endpoints,
        &holding,
        "other.example",
        unchanged
    );
    holding.release();
    wire.client.parameters.connection.close();
    assert!(matches!(
        poll_on!(client, wire.client, Waker::noop()),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert!(holding.answered());
    assert_eq!(wire.client.parameters.connection.failures, 0);
}

#[test]
fn a_slot_ready_at_close_does_not_seal_or_store_a_ticket() {
    let endpoints = Endpoints::new();
    let holding = Holding::new(Service::NextTicket);
    run_to_the_held_server!(server, wire, &endpoints, &holding);
    assert!(holding.waiting());
    assert!(endpoints.server_tickets.is_empty());
    holding.release();
    wire.server.parameters.connection.close();
    assert!(matches!(
        poll_on!(server, wire.server, Waker::noop()),
        Poll::Ready(ControlFlow::Break(Ok(())))
    ));
    assert!(holding.answered());
    assert_eq!(holding.state.seals.load(SeqCst), 0);
    assert!(endpoints.server_tickets.is_empty());
    assert_eq!(wire.server.parameters.connection.failures, 0);
}

#[test]
fn a_seal_failure_ready_at_close_does_not_request_another_slot() {
    use kasen_handshake::{
        message::new_session_ticket::TicketLifetime, server::ticket::ZeroRttOnceTicketTable,
    };

    let mut endpoints = Endpoints::new();
    endpoints.server_tickets = ZeroRttOnceTicketTable::new(
        AwsLcBackend,
        Arc::clone(&endpoints.clock),
        2,
        TicketLifetime::MAX,
        true,
        0,
    );
    let holding = Holding::new(Service::Sealing);
    run_to_the_held_server!(server, wire, &endpoints, &holding);
    assert!(holding.waiting());
    holding.release();
    wire.server.parameters.connection.close();
    assert!(matches!(
        poll_on!(server, wire.server, Waker::noop()),
        Poll::Ready(ControlFlow::Break(Ok(())))
    ));
    assert!(holding.answered());
    assert_eq!(holding.state.slots.load(SeqCst), 1);
    assert_eq!(holding.state.seals.load(SeqCst), 1);
    assert!(endpoints.server_tickets.is_empty());
}

/// Once the handshake has completed, an answer that is there does not make the
/// close a failure either.
#[test]
fn a_ticket_that_is_there_at_the_close_is_no_failure() {
    let holding = Holding::new(Service::Sealing);
    run_to_the_held_server!(server, wire, &Endpoints::new(), &holding);
    holding.release();
    wire.server.parameters.connection.close();
    assert!(matches!(
        poll_on!(server, wire.server, Waker::noop()),
        Poll::Ready(ControlFlow::Break(Ok(())))
    ));
    assert!(holding.answered());
    assert_eq!(wire.server.parameters.connection.failures, 0);
}

/// A read is not waited for beside the close: the connection wakes the read
/// itself, which fails.
#[test]
fn closing_while_a_message_is_awaited_wakes_the_function() {
    let endpoints = Endpoints::new();
    let wakes = Arc::new(Wakes::default());
    let waker = Waker::from(Arc::clone(&wakes));
    let mut wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(Connect::new(
        client_handshake!(&endpoints, "example.com")
    )));
    assert!(poll_on!(client, wire.client, &waker).is_pending());
    assert_eq!(wakes.0.load(SeqCst), 0);
    // Only the read waits.
    assert!(wire.client.parameters.connection.close_waker.is_none());

    wire.client.parameters.connection.close();
    assert_eq!(wakes.0.load(SeqCst), 1);
    assert!(matches!(
        poll_on!(client, wire.client, &waker),
        Poll::Ready(ControlFlow::Break(Err(HandshakeError::Transport {
            source: Fault::Closed
        })))
    ));
    assert_eq!(wire.client.parameters.connection.failures, 0);
}
