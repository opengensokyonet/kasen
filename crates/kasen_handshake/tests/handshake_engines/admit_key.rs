//! Tests for lazy `ClientHelloKey` evaluation and RFC 8446 §8.2 prefix-only
//! hashing (binders excluded) in `Opened::admit_early_data`.

use super::*;
use core::future::{Ready, ready};
use core::sync::atomic::{AtomicUsize, Ordering};
use kasen_handshake::{
    cipher_suite::CipherSuite,
    clock::Clock,
    crypto::TlsCrypto,
    extension::pre_shared_key::{OfferedPsks, PskBinderEntry, PskIdentity, PskIndex},
    message::new_session_ticket::{TicketLifetime, TicketNonce},
    schedule::{ResumptionPsk, Transcript},
    server::ticket::{
        ClientHelloKey, Issuing, Opened, Resumable, SealTicketError, Ticket, TicketPolicy,
        TicketSlot, TicketState,
    },
};
use nitori_crypto::{
    BadSignatureError, Digest, ExpandLength, Hash, HashAlgorithm, Hkdf, Hmac, Issuer, KeyExchange,
    KeyGenerationFailedError, KeyShare, Random, RandomError, Secret, ServerShareError,
    SignatureScheme, SignatureVerify, Supported, TagMismatchError,
};

mod token {
    pub struct Token(());
    impl Token {
        pub(super) fn new() -> Self {
            Self(())
        }
    }
}

/// `AwsLcBackend` wrapper that counts `Hash::start` calls.
#[derive(Clone)]
struct HashCountingBackend {
    inner: AwsLcBackend,
    hash_starts: Arc<AtomicUsize>,
}

impl HashCountingBackend {
    fn new(hash_starts: Arc<AtomicUsize>) -> Self {
        Self {
            inner: AwsLcBackend,
            hash_starts,
        }
    }
}

impl Issuer for HashCountingBackend {
    type Token = token::Token;
}

impl Hash for HashCountingBackend {
    type Running = <AwsLcBackend as Hash>::Running;

    fn hash_algorithm(&self, algorithm: HashAlgorithm) -> Option<Supported<Self, HashAlgorithm>> {
        self.inner
            .hash_algorithm(algorithm)
            .map(|_| Supported::new(token::Token::new(), algorithm))
    }

    fn start(&self, algorithm: Supported<Self, HashAlgorithm>) -> Self::Running {
        self.hash_starts.fetch_add(1, Ordering::Relaxed);
        let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
        Hash::start(&self.inner, inner)
    }
}

impl Hmac for HashCountingBackend {
    fn sign(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        key: &[u8],
        message: &[u8],
    ) -> Digest {
        let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
        Hmac::sign(&self.inner, inner, key, message)
    }

    fn verify(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        key: &[u8],
        message: &[u8],
        tag: &[u8],
    ) -> Result<(), TagMismatchError> {
        let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
        Hmac::verify(&self.inner, inner, key, message, tag)
    }
}

impl Hkdf for HashCountingBackend {
    fn extract(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        salt: &[u8],
        ikm: &[u8],
    ) -> Secret {
        let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
        Hkdf::extract(&self.inner, inner, salt, ikm)
    }

    fn expand(
        &self,
        algorithm: Supported<Self, HashAlgorithm>,
        prk: &Secret,
        info: &[&[u8]],
        len: ExpandLength,
    ) -> Secret {
        let inner = self.inner.hash_algorithm(algorithm.algorithm()).unwrap();
        Hkdf::expand(&self.inner, inner, prk, info, len)
    }
}

impl KeyExchange for HashCountingBackend {
    type Started = <AwsLcBackend as KeyExchange>::Started;

    fn named_groups(&self) -> &[NamedGroup] {
        self.inner.named_groups()
    }

    fn named_group(&self, group: NamedGroup) -> Option<Supported<Self, NamedGroup>> {
        self.inner
            .named_group(group)
            .map(|_| Supported::new(token::Token::new(), group))
    }

    fn start(
        &self,
        group: Supported<Self, NamedGroup>,
    ) -> Result<Self::Started, KeyGenerationFailedError> {
        let inner = self.inner.named_group(group.algorithm()).unwrap();
        KeyExchange::start(&self.inner, inner)
    }

    fn server_share(
        &self,
        group: Supported<Self, NamedGroup>,
        peer_share: &[u8],
    ) -> Result<(KeyShare, Secret), ServerShareError> {
        let inner = self.inner.named_group(group.algorithm()).unwrap();
        KeyExchange::server_share(&self.inner, inner, peer_share)
    }
}

impl SignatureVerify for HashCountingBackend {
    fn signature_schemes(&self) -> &[SignatureScheme] {
        self.inner.signature_schemes()
    }

    fn signature_scheme(
        &self,
        scheme: SignatureScheme,
    ) -> Option<Supported<Self, SignatureScheme>> {
        self.inner
            .signature_scheme(scheme)
            .map(|_| Supported::new(token::Token::new(), scheme))
    }

    fn verify(
        &self,
        scheme: Supported<Self, SignatureScheme>,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), BadSignatureError> {
        let inner = self.inner.signature_scheme(scheme.algorithm()).unwrap();
        SignatureVerify::verify(&self.inner, inner, public_key, message, signature)
    }
}

impl Random for HashCountingBackend {
    fn random<const N: usize>(&self) -> Result<[u8; N], RandomError> {
        Random::random(&self.inner)
    }
}

struct StoredAdmitEntry {
    id: Bytes,
    secret: Secret,
    state: TicketState<&'static str>,
}

/// Ticket policy keeping one reusable ticket so two ClientHellos can be tested
/// against the same ticket, with optional evaluation of `ClientHelloKey`.
#[derive(Clone)]
struct RecordingAdmitPolicy {
    evaluate_key: bool,
    stored: Arc<Mutex<Option<StoredAdmitEntry>>>,
    recorded_keys: Arc<Mutex<Vec<ClientHelloKey>>>,
    clock: Arc<ManualClock<MutexSynchronization>>,
}

impl RecordingAdmitPolicy {
    fn new(evaluate_key: bool, clock: Arc<ManualClock<MutexSynchronization>>) -> Self {
        Self {
            evaluate_key,
            stored: Arc::new(Mutex::new(None)),
            recorded_keys: Arc::new(Mutex::new(Vec::new())),
            clock,
        }
    }
}

struct SingleIssuing {
    policy: RecordingAdmitPolicy,
    resumable: Resumable<&'static str>,
    done: bool,
}

impl Issuing for SingleIssuing {
    type Slot = SingleSlot;
    type Next<'a> = Ready<Option<SingleSlot>>;

    fn next(&mut self) -> Self::Next<'_> {
        if self.done || self.policy.stored.lock().unwrap().is_some() {
            return ready(None);
        }
        self.done = true;
        ready(Some(SingleSlot {
            policy: self.policy.clone(),
            resumable: self.resumable.clone(),
        }))
    }
}

struct SingleSlot {
    policy: RecordingAdmitPolicy,
    resumable: Resumable<&'static str>,
}

impl TicketSlot for SingleSlot {
    type Error = SealTicketError;
    type Sealing = Ready<Result<Ticket, SealTicketError>>;

    fn seal<N: AsRef<[u8]>>(
        self,
        psk: ResumptionPsk,
        _nonce: &TicketNonce<N>,
        ticket_age_add: u32,
    ) -> Self::Sealing {
        let id = Bytes::from_static(&[0x42; 16]);
        let state = TicketState {
            resumable: self.resumable,
            ticket_age_add,
            issued_at: self.policy.clock.now(),
            lifetime: TicketLifetime::new(3600).unwrap(),
            early_data: true,
        };
        let psk_secret = Secret::new(psk.secret().as_bytes()).unwrap();
        *self.policy.stored.lock().unwrap() = Some(StoredAdmitEntry {
            id: id.clone(),
            secret: psk_secret,
            state,
        });
        ready(Ok(Ticket::new(
            TicketLifetime::new(3600).unwrap(),
            id,
            true,
        )
        .unwrap()))
    }
}

struct RecordingOpened {
    evaluate_key: bool,
    recorded_keys: Arc<Mutex<Vec<ClientHelloKey>>>,
    psk: ResumptionPsk,
    state: TicketState<&'static str>,
}

impl Opened<&'static str> for RecordingOpened {
    type Admitting = Ready<bool>;

    fn psk(&self) -> &ResumptionPsk {
        &self.psk
    }

    fn state(&self) -> &TicketState<&'static str> {
        &self.state
    }

    fn admit_early_data(self, hello: impl FnOnce() -> ClientHelloKey) -> Ready<bool> {
        if self.evaluate_key {
            self.recorded_keys.lock().unwrap().push(hello());
        }
        ready(true)
    }
}

impl TicketPolicy<&'static str> for RecordingAdmitPolicy {
    type Issuing = SingleIssuing;
    type Opened = RecordingOpened;
    type Opening<'a, B: 'a> = Ready<Option<(PskIndex, RecordingOpened)>>;

    fn issuing(&self, session: &Resumable<&'static str>) -> Self::Issuing {
        SingleIssuing {
            policy: self.clone(),
            resumable: session.clone(),
            done: false,
        }
    }

    fn open<'a, B: AsRef<[u8]> + 'a>(
        &'a self,
        offered: &'a OfferedPsks<B>,
    ) -> Self::Opening<'a, B> {
        let guard = self.stored.lock().unwrap();
        let Some(entry) = guard.as_ref() else {
            return ready(None);
        };
        let found = offered
            .identities()
            .iter()
            .position(|ident| ident.identity().as_ref() == entry.id.as_ref())
            .map(|index| {
                let psk = ResumptionPsk::new(Secret::new(entry.secret.as_bytes()).unwrap());
                (
                    PskIndex::new(u16::try_from(index).unwrap()),
                    RecordingOpened {
                        evaluate_key: self.evaluate_key,
                        recorded_keys: Arc::clone(&self.recorded_keys),
                        psk,
                        state: entry.state.clone(),
                    },
                )
            });
        ready(found)
    }
}

type PolicyServerHandshake<C> = ServerHandshake<
    C,
    PreferenceTable,
    RecordingAdmitPolicy,
    PassThroughLayers,
    SniTargets<&'static str>,
    CertifiedKey<nitori_crypto_aws_lc::Ed25519SigningKey>,
    NoCertificateRequest,
    Arc<ManualClock<MutexSynchronization>>,
    (),
>;

type PolicyRunResult<C> = (
    Option<Result<(), steps::ServerFailed<PolicyServerHandshake<C>, ServerSide>>>,
    Vec<steps::ServerEvent<C, &'static str>>,
);

fn run_with_policy<C: TlsCrypto + Clone + Send + 'static>(
    backend: C,
    endpoints: &Endpoints,
    policy: RecordingAdmitPolicy,
    mut change: impl FnMut(Sender, CryptoLevel, &mut Vec<u8>),
) -> PolicyRunResult<C> {
    let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
    let server = ServerHandshake::new(
        backend,
        PreferenceTable::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_256_GCM_SHA384,
            ],
            endpoints.server_groups.clone(),
            endpoints.group_preference,
        ),
        policy,
        PassThroughLayers,
        sni_targets(endpoints),
        identity,
        NoCertificateRequest,
        Arc::clone(&endpoints.clock),
        (),
        ServerHandshakeSettings::default(),
    );
    let client = client_handshake!(endpoints, "example.com");
    let mut server = pin!(LentCall::<ServerSide, _>::new(ServerSteps::new(
        server,
        MessageLimits::default()
    )));
    let mut client = pin!(LentCall::<ClientSide, _>::new(ClientSteps::new(client)));
    let mut wire = Wire::new();
    let res = run(
        &mut wire,
        |wire| poll_server!(server, wire),
        |wire| {
            let mut side = pin!(Pin::new(&mut wire.client).view());
            client
                .as_mut()
                .poll_with_views(side.as_mut(), &mut Context::from_waker(Waker::noop()))
        },
        &mut change,
    );
    (res.server_end, res.server_events)
}

#[test]
fn admit_early_data_closure_skips_hashing_when_not_called() {
    let endpoints = Endpoints::new();
    let hash_starts = Arc::new(AtomicUsize::new(0));
    let backend = HashCountingBackend::new(Arc::clone(&hash_starts));

    // Issue a ticket using a full handshake with evaluate_key = false.
    let policy_lazy = RecordingAdmitPolicy::new(false, Arc::clone(&endpoints.clock));
    let (end, _) = run_with_policy(backend.clone(), &endpoints, policy_lazy.clone(), unchanged);
    assert!(matches!(end, Some(Ok(()))));

    // First 0-RTT handshake: evaluate_key = false -> closure not invoked, no key hash started.
    let ticket_stored = endpoints
        .client_tickets
        .take(
            &ServerTarget::from_host_name("example.com").unwrap(),
            &ResumptionScope::empty(),
        )
        .unwrap();
    // Put a copy back for the second run.
    let ticket_copy = kasen_handshake::client::ticket::StoredTicket {
        ticket: ticket_stored.ticket.clone(),
        psk: ResumptionPsk::new(Secret::new(ticket_stored.psk.secret().as_bytes()).unwrap()),
        suite: ticket_stored.suite,
        ticket_age_add: ticket_stored.ticket_age_add,
        lifetime: ticket_stored.lifetime,
        received_at: ticket_stored.received_at,
        early_data: ticket_stored.early_data,
        application_protocol: ticket_stored.application_protocol.clone(),
        transport_parameters: ticket_stored.transport_parameters.clone(),
        identity: ticket_stored.identity.clone(),
        authenticated_at: ticket_stored.authenticated_at,
    };
    use kasen_handshake::client::ticket::ClientTicketStore as _;
    endpoints.client_tickets.store(
        &ServerTarget::from_host_name("example.com").unwrap(),
        &ResumptionScope::empty(),
        ticket_stored,
    );

    hash_starts.store(0, Ordering::Relaxed);
    let (end1, events1) =
        run_with_policy(backend.clone(), &endpoints, policy_lazy.clone(), unchanged);
    assert!(matches!(end1, Some(Ok(()))));
    assert!(events1.iter().any(|e| matches!(
        e,
        steps::ServerEvent::ServerHelloWritten(ServerHelloWritten {
            zero_rtt: Some(_),
            ..
        })
    )));
    assert!(policy_lazy.recorded_keys.lock().unwrap().is_empty());
    let starts_without_key = hash_starts.load(Ordering::Relaxed);

    // Second 0-RTT handshake with the same ticket: evaluate_key = true -> exactly one extra Hash::start.
    endpoints.client_tickets.store(
        &ServerTarget::from_host_name("example.com").unwrap(),
        &ResumptionScope::empty(),
        ticket_copy,
    );
    let policy_eager = RecordingAdmitPolicy {
        evaluate_key: true,
        stored: policy_lazy.stored,
        recorded_keys: Arc::new(Mutex::new(Vec::new())),
        clock: Arc::clone(&endpoints.clock),
    };
    hash_starts.store(0, Ordering::Relaxed);
    let (end2, events2) = run_with_policy(backend, &endpoints, policy_eager.clone(), unchanged);
    assert!(matches!(end2, Some(Ok(()))));
    assert!(events2.iter().any(|e| matches!(
        e,
        steps::ServerEvent::ServerHelloWritten(ServerHelloWritten {
            zero_rtt: Some(_),
            ..
        })
    )));
    let starts_with_key = hash_starts.load(Ordering::Relaxed);
    assert_eq!(policy_eager.recorded_keys.lock().unwrap().len(), 1);
    assert_eq!(starts_with_key, starts_without_key + 1);
}

/// Rewrites a single-PSK ClientHello to carry a second dummy PSK identity and
/// binder, recomputing the valid binder for identity 0 over the truncated
/// hello.
fn add_second_psk_and_rebind(
    bytes: &mut Vec<u8>,
    psk: &ResumptionPsk,
    hash_alg: HashAlgorithm,
    second_binder_byte: u8,
) {
    use kasen_handshake::message::client_hello::codec::read_client_hello;
    let parsed = read_client_hello(&mut Bytes::copy_from_slice(bytes)).unwrap();
    let offered = parsed.pre_shared_key().unwrap();
    assert_eq!(offered.identities().len(), 1);
    let mut identities = offered.identities().to_vec();
    identities.push(PskIdentity::new(Bytes::from_static(b"unused-second-psk"), 0).unwrap());
    let mut binders = offered.binders().to_vec();
    let hash_len = binders[0].binder().len();
    binders.push(PskBinderEntry::new(Bytes::from(vec![second_binder_byte; hash_len])).unwrap());
    let new_offered = OfferedPsks::new(identities, binders).unwrap();
    let new_extensions: Vec<_> = parsed
        .extensions()
        .iter()
        .map(|ext| match ext {
            ClientHelloExtension::PreSharedKey(_) => {
                ClientHelloExtension::PreSharedKey(new_offered.clone())
            }
            other => other.clone(),
        })
        .collect();
    let rebuilt = ClientHello::new(
        parsed.legacy_version(),
        *parsed.random(),
        *parsed.legacy_session_id(),
        parsed.cipher_suites().clone(),
        new_extensions,
    )
    .unwrap();
    let mut out = Vec::with_capacity(rebuilt.encoded_len());
    write_client_hello(&mut out, &rebuilt);
    let covered = out.len() - rebuilt.binders_len().unwrap();
    let hash = AwsLcBackend.hash_algorithm(hash_alg).unwrap();
    let psk_copy = ResumptionPsk::new(Secret::new(psk.secret().as_bytes()).unwrap());
    let early = Transcript::<Client, _>::new(&AwsLcBackend, hash)
        .add(&out[..covered])
        .early_secret_with_psk(psk_copy);
    let binder0 = early.binder();
    // Layout of `out[covered..]`: 2-byte binders_len, 1-byte binder0_len, binder0, ...
    let binder0_start = covered + 2 + 1;
    out[binder0_start..binder0_start + binder0.as_bytes().len()]
        .copy_from_slice(binder0.as_bytes());
    *bytes = out;
}

#[test]
fn client_hello_key_covers_only_authenticated_prefix_excluding_binders() {
    let endpoints = Endpoints::new();
    let policy = RecordingAdmitPolicy::new(true, Arc::clone(&endpoints.clock));

    // Initial full handshake to obtain a ticket.
    let (end, _) = run_with_policy(AwsLcBackend, &endpoints, policy.clone(), unchanged);
    assert!(matches!(end, Some(Ok(()))));

    let target = ServerTarget::from_host_name("example.com").unwrap();
    let scope = ResumptionScope::empty();
    let ticket_stored = endpoints.client_tickets.take(&target, &scope).unwrap();
    let psk = ResumptionPsk::new(Secret::new(ticket_stored.psk.secret().as_bytes()).unwrap());
    use kasen_handshake::client::ticket::ClientTicketStore as _;
    endpoints
        .client_tickets
        .store(&target, &scope, ticket_stored);

    // Produce a 0-RTT ClientHello from the client engine.
    let mut client_wire = Wire::new();
    let mut client = pin!(LentCall::<ClientSide, _>::new(WriteClientHelloStep::new(
        client_handshake!(&endpoints, "example.com")
    )));
    let mut cside = pin!(Pin::new(&mut client_wire.client).view());
    let Poll::Ready(ControlFlow::Break(Ok((offered, _)))) = client
        .as_mut()
        .poll_with_views(cside.as_mut(), &mut Context::from_waker(Waker::noop()))
    else {
        panic!("client hello not written");
    };
    assert!(offered.is_some());
    let base_ch =
        core::mem::take(&mut client_wire.client.output.levels[index(CryptoLevel::Initial)]);

    // Run two ClientHellos with two PSK identities through the server's
    // `write_server_hello` step, differing only in the second (unauthenticated)
    // binder.
    for binder2_byte in [0xaa_u8, 0x55_u8] {
        let mut ch_bytes = base_ch.clone();
        add_second_psk_and_rebind(&mut ch_bytes, &psk, HashAlgorithm::Sha256, binder2_byte);

        let mut wire = Wire::new();
        wire.server.input.levels[index(CryptoLevel::Initial)].extend(ch_bytes);

        let mut read = pin!(LentCall::<ServerSide, _>::new(ReadFirstClientHello::new(
            MessageLimits::default(),
        )));
        let Poll::Ready(ControlFlow::Break(Ok(first))) = poll_server!(read, &mut wire) else {
            panic!("failed to read ClientHello");
        };

        let identity = CertifiedKey::new(vec![Bytes::from(pki::leaf())], pki::key(2)).unwrap();
        let server = ServerHandshake::new(
            AwsLcBackend,
            PreferenceTable::new(
                vec![
                    CipherSuite::TLS_AES_128_GCM_SHA256,
                    CipherSuite::TLS_AES_256_GCM_SHA384,
                ],
                endpoints.server_groups.clone(),
                endpoints.group_preference,
            ),
            policy.clone(),
            PassThroughLayers,
            sni_targets(&endpoints),
            identity,
            NoCertificateRequest,
            Arc::clone(&endpoints.clock),
            (),
            ServerHandshakeSettings::default(),
        );
        let mut step = pin!(LentCall::<ServerSide, _>::new(WriteServerHelloStep::new(
            server, first,
        )));
        let Poll::Ready(ControlFlow::Break(Ok(ServerHelloWriteOutcome::ServerHello(written, _)))) =
            poll_server!(step, &mut wire)
        else {
            panic!("write_server_hello failed");
        };
        assert!(written.zero_rtt.is_some());
    }

    let keys = policy.recorded_keys.lock().unwrap();
    assert_eq!(keys.len(), 2);
    assert_eq!(keys[0], keys[1]);
}
