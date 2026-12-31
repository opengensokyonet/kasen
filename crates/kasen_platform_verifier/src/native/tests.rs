use super::*;
use std::{
    error::Error,
    future::{Pending, Ready, pending, ready},
    sync::mpsc,
    task::{Context, Poll, Waker},
    thread,
    time::Duration,
};

const PATH: [&[u8]; 3] = [
    include_bytes!("../../../kasen_handshake/testdata/docsrs/docsrs-com.der"),
    include_bytes!("../../../kasen_handshake/testdata/docsrs/amazon-rsa-2048-m04.der"),
    include_bytes!("../../../kasen_handshake/testdata/docsrs/amazon-root-ca-1.der"),
];

#[test]
fn check_every_key_in_the_os_path() {
    let list = SpkiDistrustList::<MutexSynchronization>::default();
    for (index, cert) in PATH.iter().enumerate() {
        list.replace([x509::spki(cert).unwrap()]);
        let err = check_path(PATH, &list).unwrap_err();
        assert!(matches!(err, VerifyError::Distrusted { index: i } if i == index));
        assert_eq!(err.alert(), AlertDescription::BAD_CERTIFICATE);
    }
    list.replace([b"other".as_slice()]);
    #[cfg(target_os = "linux")]
    let backend = nitori_crypto_aws_lc::AwsLcBackend;
    #[cfg(any(windows, target_os = "macos"))]
    let backend = crate::fixture::Schemes;
    let generation = TrustGeneration::default();
    let key = check_path(PATH, &list)
        .unwrap()
        .identity(&generation, &backend, &list)
        .unwrap();
    assert!(generation.clone().allows(&key, &backend, &list));
    assert!(!TrustGeneration::default().allows(&key, &backend, &list));
    for cert in PATH {
        list.replace([x509::spki(cert).unwrap()]);
        assert!(!generation.allows(&key, &backend, &list));
    }
    assert_eq!(
        key,
        SubjectPublicKey::from_spki(x509::spki(PATH[0]).unwrap()).unwrap()
    );
    assert!(matches!(
        check_path([], &list),
        Err(VerifyError::System { .. })
    ));
    assert!(matches!(
        check_path([PATH[0], &[]], &list),
        Err(VerifyError::ChainCertificateMalformed { index: 1 })
    ));
}

#[test]
fn native_alerts() {
    use AlertDescription as A;
    let cases: [(VerifyError, _); 11] = [
        (
            VerifyError::OutsideValidity { code: 1 },
            A::CERTIFICATE_EXPIRED,
        ),
        (VerifyError::UnknownIssuer { code: 2 }, A::UNKNOWN_CA),
        (VerifyError::NoCertificate, A::DECODE_ERROR),
        (
            VerifyError::ChainCertificateMalformed { index: 1 },
            A::BAD_CERTIFICATE,
        ),
        (
            VerifyError::RevocationUnknown { code: 9 },
            A::BAD_CERTIFICATE,
        ),
        (VerifyError::Revoked { code: 3 }, A::CERTIFICATE_REVOKED),
        (VerifyError::Name { code: 4 }, A::BAD_CERTIFICATE),
        (VerifyError::WrongUsage { code: 7 }, A::BAD_CERTIFICATE),
        (VerifyError::Policy { code: 5 }, A::BAD_CERTIFICATE),
        (
            VerifyError::System {
                operation: "test",
                code: 6,
            },
            A::INTERNAL_ERROR,
        ),
        (
            VerifyError::LeafKey {
                source: InvalidPublicKeyError::UnsupportedAlgorithm,
            },
            A::UNSUPPORTED_CERTIFICATE,
        ),
    ];
    for (err, alert) in cases {
        assert_eq!(err.alert(), alert);
    }
}

#[derive(Clone)]
struct Failed(TaskJoinError);
impl SpawnBlocking for Failed {
    type Blocking<T: Send + 'static> = Ready<Result<T, TaskJoinError>>;
    fn spawn_blocking<F, T>(&self, _: F) -> Self::Blocking<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        ready(Err(self.0))
    }
}

fn entries() -> Vec<CertificateEntry<Bytes>> {
    PATH.iter()
        .map(|der| CertificateEntry::new(Bytes::copy_from_slice(der), vec![]).unwrap())
        .collect()
}

#[test]
fn preserve_join_failures() {
    for cause in [TaskJoinError::Cancelled, TaskJoinError::Panicked] {
        let target = ServerTarget::from_host_name("docsrs.com").unwrap();
        let task = offload(&Failed(cause), &target, &entries(), |_, _| {
            panic!("not scheduled")
        });
        let Poll::Ready(Err(err)) =
            std::pin::pin!(task).poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("expected join failure")
        };
        assert_eq!(err.alert(), AlertDescription::INTERNAL_ERROR);
        assert_eq!(
            err.source().unwrap().downcast_ref::<TaskJoinError>(),
            Some(&cause)
        );
        assert_eq!(err.to_string(), "blocking verification task failed");
    }
}

// The test retains the join handle independently and only exercises the
// pending branch. Delivery cannot happen until after cancellation.
#[derive(Clone)]
struct Worker(mpsc::Sender<thread::JoinHandle<()>>);
impl SpawnBlocking for Worker {
    type Blocking<T: Send + 'static> = Pending<Result<T, TaskJoinError>>;
    fn spawn_blocking<F, T>(&self, work: F) -> Self::Blocking<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.0.send(thread::spawn(move || drop(work()))).unwrap();
        pending()
    }
}

#[test]
fn cancellation_stops_waiting_and_worker_keeps_the_same_bytes() {
    const LIMIT: Duration = Duration::from_secs(5);
    let (send, handle) = mpsc::channel();
    let (started, wait) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let target = ServerTarget::from_host_name("docsrs.com").unwrap();
    let entries = entries();
    let addresses: Vec<_> = entries
        .iter()
        .map(|entry| entry.data().as_ptr().addr())
        .collect();
    let caller = thread::current().id();
    let mut task = Box::pin(offload(
        &Worker(send),
        &target,
        &entries,
        move |name, certs| {
            assert_ne!(thread::current().id(), caller);
            started.send(()).unwrap();
            paused.recv_timeout(LIMIT).unwrap();
            assert_eq!(name.host_name(), "docsrs.com");
            assert_eq!(
                certs.iter().map(|c| c.as_ptr().addr()).collect::<Vec<_>>(),
                addresses
            );
            Err(VerifyError::NoCertificate)
        },
    ));
    assert!(
        task.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    wait.recv_timeout(LIMIT).unwrap();
    drop(task);
    drop(entries);
    drop(target);
    resume.send(()).unwrap();
    handle.recv_timeout(LIMIT).unwrap().join().unwrap();
}

#[test]
fn delivered_key_and_native_support() {
    use nitori_crypto::SignatureScheme;
    #[cfg(target_os = "linux")]
    let backend = nitori_crypto_aws_lc::AwsLcBackend;
    #[cfg(any(windows, target_os = "macos"))]
    let backend = crate::fixture::Schemes;
    let offer = support(&backend);
    assert!(
        offer
            .signature_schemes()
            .contains(&SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
    assert!(
        !offer
            .signature_schemes()
            .contains(&SignatureScheme::ED25519)
    );
    assert!(!offer.signed_certificate_timestamps());
    let target = ServerTarget::from_host_name("docsrs.com").unwrap();
    let worker = crate::worker::Thread::default();
    let task = offload(&worker, &target, &entries(), |_, certs| {
        check_path(
            certs.iter().map(Bytes::as_ref),
            &SpkiDistrustList::<MutexSynchronization>::default(),
        )
    });
    assert_eq!(worker.submitted(), 1);
    assert_eq!(
        crate::worker::wait(task)
            .unwrap()
            .identity(
                &TrustGeneration::default(),
                &backend,
                &SpkiDistrustList::<MutexSynchronization>::default(),
            )
            .unwrap(),
        SubjectPublicKey::from_spki(x509::spki(PATH[0]).unwrap()).unwrap()
    );
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn offline_native_ssl_policy_with_an_exclusive_test_anchor() {
    use crate::{
        fixture::{self, FixedTime, Schemes},
        worker,
    };
    use kasen_handshake::verify::CertificateVerifier;
    let build = |time| {
        let mut verifier = PlatformVerifier::from_parts(
            Schemes,
            worker::Thread::default(),
            FixedTime(time),
            SpkiDistrustList::<MutexSynchronization>::default(),
            NoRevocationCheck,
        )
        .unwrap()
        .with_network_fetch_allowed(false);
        verifier.policy.test_anchor = Some(fixture::CA);
        verifier
    };
    let verifier = build(1_800_000_000);
    let target = fixture::target();
    let chain = fixture::entries();
    let expected = SubjectPublicKey::from_spki(x509::spki(fixture::LEAF).unwrap()).unwrap();
    assert_eq!(verifier.verify_now(&target, &chain).unwrap(), expected);
    assert_eq!(
        worker::wait(verifier.verify(&target, &chain)).unwrap(),
        expected
    );
    let identity = worker::wait(verifier.verify(&target, &chain)).unwrap();
    assert!(verifier.allow_resumption(&target, &identity));
    verifier.clone().reload().unwrap();
    assert!(!verifier.allow_resumption(&target, &identity));
    let wrong = ServerTarget::from_host_name("other.test").unwrap();
    let err = verifier.verify_now(&wrong, &chain).unwrap_err();
    assert!(matches!(err, VerifyError::Name { .. }), "{err:?}");
    assert_eq!(err.alert(), AlertDescription::BAD_CERTIFICATE);

    let err = build(1_820_000_000)
        .verify_now(&target, &chain)
        .unwrap_err();
    assert!(
        matches!(err, VerifyError::OutsideValidity { .. }),
        "{err:?}"
    );
    assert_eq!(err.alert(), AlertDescription::CERTIFICATE_EXPIRED);

    let strict = verifier
        .clone()
        .with_revocation_unknown_policy(RevocationUnknownPolicy::Reject);
    let err = strict.verify_now(&target, &chain).unwrap_err();
    assert!(
        matches!(err, VerifyError::RevocationUnknown { .. }),
        "{err:?}"
    );
    assert_eq!(err.alert(), AlertDescription::BAD_CERTIFICATE);

    verifier.distrust().insert(x509::spki(fixture::CA).unwrap());
    let err = verifier.verify_now(&target, &chain).unwrap_err();
    assert!(
        matches!(err, VerifyError::Distrusted { index: 1 }),
        "{err:?}"
    );
}

// OpenSSL fixtures signed by one P-256 root, with serverAuth, digitalSignature
// and CN=server.test. The leaves are valid Jan through Mar 2027. The SHA-1
// and name cases share the P-256 control's key. No private keys are needed.
const P256: &[u8] = include_bytes!("../../tests/data/p256.der");
const P384: &[u8] = include_bytes!("../../tests/data/p384.der");
const RSA2048: &[u8] = include_bytes!("../../tests/data/rsa2048.der");
const RSA1024: &[u8] = include_bytes!("../../tests/data/rsa1024.der");
const SHA1: &[u8] = include_bytes!("../../tests/data/ecdsa-sha1.der");
const CN_ONLY: &[u8] = include_bytes!("../../tests/data/cn-only.der");
const WRONG_SAN: &[u8] = include_bytes!("../../tests/data/wrong-san.der");

#[test]
fn windows_supplemental_checks() {
    let target = ServerTarget::from_host_name("SERVER.test.").unwrap();
    for leaf in [P256, P384, RSA2048, SHA1, RSA1024] {
        cryptoapi::check_dns_name(&target, leaf).unwrap();
    }
    for leaf in [P256, P384, RSA2048] {
        cryptoapi::check_key(x509::spki(leaf).unwrap(), 0).unwrap();
    }
    assert!(matches!(
        cryptoapi::check_key(x509::spki(RSA1024).unwrap(), 0),
        Err(VerifyError::Policy { .. })
    ));
}

#[test]
fn windows_dns_check_preserves_webpki_sources() {
    use kasen_handshake::verify::{WebPkiError, verify_server_name};

    fn assert_worker_error<T: Error + Send + Sync + 'static>() {}
    assert_worker_error::<VerifyError>();

    let target = ServerTarget::from_host_name("SERVER.test.").unwrap();
    let malformed = &[0x30][..];
    let parse_error = verify_server_name(&target, malformed).unwrap_err();
    for leaf in [CN_ONLY, WRONG_SAN, malformed] {
        let expected = verify_server_name(&target, leaf).unwrap_err();
        assert_eq!(expected == parse_error, leaf == malformed);
        let error = cryptoapi::check_dns_name(&target, leaf).unwrap_err();
        let error = native_error::<VerifyError>(error);
        assert_eq!(error.alert(), AlertDescription::BAD_CERTIFICATE);
        assert_eq!(error.to_string(), "system CA verification failed");
        let chain = error
            .source()
            .unwrap()
            .downcast_ref::<VerifyCertificateChainError<VerifyError, !>>()
            .unwrap();
        assert!(
            matches!(chain, VerifyCertificateChainError::Name { source } if source == &expected)
        );
        let cause = chain
            .source()
            .unwrap()
            .downcast_ref::<WebPkiError>()
            .unwrap();
        assert_eq!(cause.get(), expected.get());
        assert_eq!(cause.to_string(), expected.to_string());
    }
}

#[cfg(any(windows, target_os = "macos"))]
#[test]
fn offline_native_signature_strength_and_dns_san() {
    use crate::fixture::{FixedTime, Schemes};
    const ROOT: &[u8] = include_bytes!("../../tests/data/policy-ca.der");
    let mut verifier = PlatformVerifier::from_parts(
        Schemes,
        (),
        FixedTime(1_800_000_000),
        SpkiDistrustList::<MutexSynchronization>::default(),
        NoRevocationCheck,
    )
    .unwrap()
    .with_network_fetch_allowed(false);
    verifier.policy.test_anchor = Some(ROOT);
    let target = crate::fixture::target();
    let verify = |leaf: &'static [u8]| {
        let entries =
            [leaf, ROOT].map(|der| CertificateEntry::new(Bytes::from_static(der), vec![]).unwrap());
        verifier.verify_now(&target, &entries)
    };
    for leaf in [P256, P384, RSA2048] {
        let expected = SubjectPublicKey::from_spki(x509::spki(leaf).unwrap()).unwrap();
        assert_eq!(verify(leaf).unwrap(), expected);
    }
    for (case, leaf) in [("ECDSA with SHA-1", SHA1), ("RSA-1024", RSA1024)] {
        let result = verify(leaf);
        assert!(
            matches!(result, Err(VerifyError::Policy { .. })),
            "{case}: {result:?}"
        );
    }
    for (case, leaf) in [("CN only", CN_ONLY), ("wrong DNS SAN", WRONG_SAN)] {
        let result = verify(leaf);
        match result.unwrap_err() {
            VerifyError::Name { .. } => {}
            #[cfg(windows)]
            VerifyError::WebPki {
                source: VerifyCertificateChainError::Name { source },
            } => {
                assert_eq!(
                    source,
                    kasen_handshake::verify::verify_server_name(&target, leaf).unwrap_err()
                );
            }
            other => panic!("{case}: {other:?}"),
        }
    }
}
