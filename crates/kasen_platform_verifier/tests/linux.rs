//! Linux trust store loading, certificate verification and TLS alerts.

#![cfg(target_os = "linux")]
mod common;

use bytes::Bytes;
use common::{NeverSpawn, isolated, pki, ready, verifier};
use kasen_handshake::{
    alert::{AlertDescription as Alert, CallsForAlert},
    client::ServerTarget,
    clock::Clock,
    message::certificate::CertificateEntry,
    verify::{
        CertificateVerifier, NoRevocationCheck, PathPosition, SpkiDistrustList,
        VerifyCertificateChainError as ChainError,
    },
};
use kasen_platform_verifier::{LoadRootsError, PlatformVerifier, VerifyError};
use nitori_crypto_aws_lc::AwsLcBackend;
use nitori_sync::MutexSynchronization;
use std::{
    error::Error,
    fs,
    num::NonZeroU32,
    sync::{Mutex, mpsc},
    time::Duration,
};
use time::UtcDateTime;

fn target() -> ServerTarget {
    ServerTarget::from_host_name("EXAMPLE.com.").unwrap()
}
fn entry(der: Vec<u8>) -> CertificateEntry<Bytes> {
    CertificateEntry::new(der.into(), vec![]).unwrap()
}

#[test]
fn certificate_and_alerts() {
    isolated("certificate_and_alerts", |dir| {
        let (verifier, clock) = verifier();
        let verifier = verifier
            .with_network_fetch_allowed(false)
            .with_url_retrieval_timeout_ms(NonZeroU32::new(200).unwrap());
        let entries = [entry(pki::leaf())];
        let name = target();
        fs::remove_file(dir.join("a1b2c3d4.0")).unwrap();
        assert_eq!(
            verifier.verify_now(&name, &entries).unwrap(),
            pki::leaf_key()
        );
        assert_eq!(
            ready(verifier.verify(&name, &entries)).unwrap(),
            pki::leaf_key()
        );
        let mismatch = ServerTarget::from_host_name("another.example").unwrap();
        let err = verifier.verify_now(&mismatch, &entries).unwrap_err();
        assert_eq!(err.alert(), Alert::BAD_CERTIFICATE);
        assert!(matches!(
            err,
            VerifyError::WebPki {
                source: ChainError::Name { .. }
            }
        ));
        assert_eq!(err.to_string(), "system CA verification failed");
        assert!(err.source().unwrap().source().is_some());

        for entries in [
            &[][..],
            &[entry(vec![0x30])],
            &[entry(pki::leaf()), entry(vec![0xff])],
        ] {
            let err = ready(verifier.verify(&name, entries)).unwrap_err();
            assert_eq!(
                err.alert(),
                if entries.is_empty() {
                    Alert::DECODE_ERROR
                } else {
                    Alert::BAD_CERTIFICATE
                }
            );
            match entries.len() {
                0 => assert!(matches!(err, VerifyError::NoCertificate)),
                n => assert!(matches!(err, VerifyError::Malformed { index } if index == n - 1)),
            }
        }
        let mut changed = pki::leaf();
        *changed.last_mut().unwrap() ^= 1;
        let err = verifier.verify_now(&name, &[entry(changed)]).unwrap_err();
        assert_eq!(err.alert(), Alert::BAD_CERTIFICATE);
        assert!(matches!(
            err,
            VerifyError::WebPki {
                source: ChainError::Path { .. }
            }
        ));
        for timestamp in [1_600_000_000, 2_600_000_000] {
            clock.set(UtcDateTime::from_unix_timestamp(timestamp).unwrap());
            let err = ready(verifier.verify(&name, &entries)).unwrap_err();
            assert_eq!(err.alert(), Alert::CERTIFICATE_EXPIRED);
            assert!(matches!(
                err,
                VerifyError::WebPki {
                    source: ChainError::Path { .. }
                }
            ));
        }
    });
}

#[test]
fn all_path_positions() {
    isolated("all_path_positions", |_| {
        let (verifier, _) = verifier();
        let intermediate = pki::certificate(
            3,
            "Test Root",
            "Issuer",
            pki::key(3).public_key(),
            &pki::authority(),
            &pki::key(1),
        );
        let leaf = pki::certificate(
            2,
            "Issuer",
            "example.com",
            pki::key(2).public_key(),
            &pki::server(),
            &pki::key(3),
        );
        let entries = [entry(leaf), entry(intermediate)];
        let name = target();
        let identity = verifier.verify_now(&name, &entries).unwrap();
        assert!(verifier.allow_resumption(&name, &identity));
        assert!(!verifier.allow_resumption(&name, &pki::leaf_key()));
        for (seed, expected) in [
            (2, PathPosition::EndEntity),
            (3, PathPosition::Intermediate { depth: 1 }),
            (1, PathPosition::Anchor),
        ] {
            let spki = pki::spki(pki::key(seed).public_key());
            verifier.clone().distrust().replace([spki.as_slice()]);
            assert!(!verifier.allow_resumption(&name, &identity));
            let err = verifier.verify_now(&name, &entries).unwrap_err();
            assert_eq!(err.alert(), Alert::BAD_CERTIFICATE);
            assert!(
                matches!(err, VerifyError::WebPki { source: ChainError::Distrusted { position } } if position == expected)
            );
        }
        verifier.distrust().replace([b"other".as_slice()]);
        assert!(verifier.allow_resumption(&name, &identity));
        assert_eq!(
            verifier.verify_now(&name, &entries).unwrap(),
            pki::leaf_key()
        );
    });
}

#[test]
fn root_loading() {
    isolated("root_loading", |dir| {
        let load = || PlatformVerifier::new(AwsLcBackend, NeverSpawn);
        let path = dir.join("a1b2c3d4.0");
        let root = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(matches!(load(), Err(LoadRootsError::NoRoots)));
        fs::write(
            &path,
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        let err = load().err().unwrap();
        assert!(matches!(&err, LoadRootsError::Pem { path: p, .. } if *p == path));
        assert!(err.source().unwrap().source().is_some());
        fs::write(dir.join("beadface.10"), root).unwrap();
        load().unwrap();
        let broken = dir.join("beadface.1");
        std::os::unix::fs::symlink(dir.join("missing"), &broken).unwrap();
        load().unwrap();
        fs::remove_file(dir.join("beadface.10")).unwrap();
        fs::remove_file(path).unwrap();
        fs::write(dir.join("nginx-selfsigned.crt"), common::pem(&pki::leaf())).unwrap();
        fs::write(dir.join("root.pem"), common::pem(&pki::root())).unwrap();
        assert!(matches!(load(), Err(LoadRootsError::NoRoots)));
    });
}

const LIMIT: Duration = Duration::from_secs(5);
struct PausedClock {
    started: mpsc::Sender<()>,
    resume: Mutex<Option<mpsc::Receiver<()>>>,
}
impl Clock for PausedClock {
    fn now(&self) -> UtcDateTime {
        // WebPkiVerifier reads its clock after taking the anchor snapshot.
        let resume = self.resume.lock().unwrap().take();
        if let Some(resume) = resume {
            self.started.send(()).unwrap();
            resume.recv_timeout(LIMIT).unwrap();
        }
        UtcDateTime::from_unix_timestamp(1_800_000_000).unwrap()
    }
}

#[test]
fn reload_during_verification() {
    isolated("reload_during_verification", |dir| {
        let (started, wait) = mpsc::channel();
        let (resume, paused) = mpsc::channel();
        let clock = PausedClock {
            started,
            resume: Mutex::new(Some(paused)),
        };
        let verifier = PlatformVerifier::from_parts(
            AwsLcBackend,
            NeverSpawn,
            clock,
            SpkiDistrustList::<MutexSynchronization>::default(),
            NoRevocationCheck,
        )
        .unwrap();
        let path = dir.join("a1b2c3d4.0");
        let root = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        assert!(matches!(verifier.reload(), Err(LoadRootsError::NoRoots)));
        let old = verifier.clone();
        let ongoing = std::thread::spawn(move || old.verify_now(&target(), &[entry(pki::leaf())]));
        wait.recv_timeout(LIMIT).unwrap();
        fs::write(
            &path,
            include_bytes!("../../kasen_handshake/testdata/docsrs/docsrs-com-chain.pem"),
        )
        .unwrap();
        verifier.reload().unwrap();
        let err = verifier
            .verify_now(&target(), &[entry(pki::leaf())])
            .unwrap_err();
        assert_eq!(err.alert(), Alert::UNKNOWN_CA);
        assert!(matches!(
            err,
            VerifyError::WebPki {
                source: ChainError::Path { .. }
            }
        ));
        resume.send(()).unwrap();
        let identity = ongoing.join().unwrap().unwrap();
        assert_eq!(identity, pki::leaf_key());
        assert!(!verifier.allow_resumption(&target(), &identity));
        fs::write(path, root).unwrap();
        verifier.reload().unwrap();
        assert!(verifier.allow_resumption(&target(), &identity));
        assert_eq!(
            verifier
                .verify_now(&target(), &[entry(pki::leaf())])
                .unwrap(),
            pki::leaf_key()
        );
    });
}

#[test]
fn explicit_file_with_mixed_sections() {
    common::isolated_file("explicit_file_with_mixed_sections", |dir| {
        let path = dir.join("root.pem");
        let valid = fs::read(&path).unwrap();
        let invalid = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        fs::write(&path, [invalid.as_slice(), &valid].concat()).unwrap();
        let (verifier, _) = verifier();
        assert_eq!(
            verifier
                .verify_now(&target(), &[entry(pki::leaf())])
                .unwrap(),
            pki::leaf_key()
        );
        fs::remove_file(&path).unwrap();
        assert!(
            matches!(verifier.reload(), Err(LoadRootsError::Read { path: p, .. }) if p == path)
        );
    });
}

#[derive(Debug, snafu::Snafu)]
#[snafu(display("test issuer revoked"))]
struct RevokedError;

impl CallsForAlert for RevokedError {
    fn alert(&self) -> Alert {
        Alert::CERTIFICATE_REVOKED
    }
}

struct RejectPath;
impl kasen_handshake::verify::Revocation for RejectPath {
    type Error = RevokedError;
    fn check(&self, _: &webpki::VerifiedPath<'_>) -> Result<(), Self::Error> {
        Err(RevokedError)
    }
}

#[test]
fn host_revocation_decides_on_linux() {
    use kasen_platform_verifier::RevocationUnknownPolicy;
    isolated("host_revocation_decides_on_linux", |_| {
        let (ordinary, clock) = verifier();
        let host = PlatformVerifier::from_parts(
            AwsLcBackend,
            NeverSpawn,
            clock,
            SpkiDistrustList::<MutexSynchronization>::default(),
            RejectPath,
        )
        .unwrap();
        let entries = [entry(pki::leaf())];
        for policy in [
            RevocationUnknownPolicy::Allow,
            RevocationUnknownPolicy::Reject,
        ] {
            let verifier = host.clone().with_revocation_unknown_policy(policy);
            let error = ready(verifier.verify(&target(), &entries)).unwrap_err();
            assert_eq!(error.alert(), Alert::CERTIFICATE_REVOKED);
            assert!(matches!(
                error,
                VerifyError::WebPki {
                    source: ChainError::Revocation {
                        source: RevokedError
                    }
                }
            ));
            ordinary
                .clone()
                .with_revocation_unknown_policy(policy)
                .verify_now(&target(), &entries)
                .unwrap();
        }
    });
}

#[test]
fn native_fixture_has_the_expected_identity_and_validity() {
    // Exercise the offline fixture even on builders without an OS trust API.
    isolated(
        "native_fixture_has_the_expected_identity_and_validity",
        |dir| {
            fs::write(
                dir.join("a1b2c3d4.0"),
                common::pem(include_bytes!("data/ca.der")),
            )
            .unwrap();
            let (verifier, clock) = verifier();
            let chain = [entry(include_bytes!("data/leaf.der").to_vec())];
            let server = ServerTarget::from_host_name("server.test").unwrap();
            verifier.verify_now(&server, &chain).unwrap();
            let error = verifier.verify_now(&target(), &chain).unwrap_err();
            assert!(matches!(
                error,
                VerifyError::WebPki {
                    source: ChainError::Name { .. }
                }
            ));
            clock.set(UtcDateTime::from_unix_timestamp(1_820_000_000).unwrap());
            let error = verifier.verify_now(&server, &chain).unwrap_err();
            assert_eq!(error.alert(), Alert::CERTIFICATE_EXPIRED);
        },
    );
}

#[test]
fn offline_signature_and_dns_san() {
    isolated("offline_signature_and_dns_san", |dir| {
        fs::write(
            dir.join("a1b2c3d4.0"),
            common::pem(include_bytes!("data/policy-ca.der")),
        )
        .unwrap();
        let (verifier, _) = verifier();
        let name = ServerTarget::from_host_name("server.test").unwrap();
        let verify = |der: &[u8]| verifier.verify_now(&name, &[entry(der.to_vec())]);
        verify(include_bytes!("data/p256.der")).unwrap();
        verify(include_bytes!("data/p384.der")).unwrap();
        verify(include_bytes!("data/rsa2048.der")).unwrap();
        let err = verify(include_bytes!("data/ecdsa-sha1.der")).unwrap_err();
        assert!(matches!(
            err,
            VerifyError::WebPki {
                source: ChainError::Path { .. }
            }
        ));
        for der in [
            include_bytes!("data/cn-only.der").as_slice(),
            include_bytes!("data/wrong-san.der"),
        ] {
            let err = verify(der).unwrap_err();
            assert!(matches!(
                err,
                VerifyError::WebPki {
                    source: ChainError::Name { .. }
                }
            ));
        }
    });
}
