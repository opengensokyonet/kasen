//! Public entry points with an unknown private issuer, without installing
//! roots or relying on the machine's public root set or network.
#![cfg(any(windows, target_os = "macos"))]
#[path = "common/fixture.rs"]
mod fixture;
#[path = "common/worker.rs"]
mod worker;

use fixture::{FixedTime, Schemes, entries, target};
use kasen_handshake::{
    alert::{AlertDescription, CallsForAlert},
    verify::{CertificateVerifier, NoRevocationCheck, SpkiDistrustList},
};
use kasen_platform_verifier::{PlatformVerifier, RevocationUnknownPolicy, VerifyError};
use nitori_sync::MutexSynchronization;

#[test]
fn peer_cannot_supply_its_own_trust_anchor() {
    let worker = worker::Thread::default();
    let verifier = PlatformVerifier::from_parts(
        Schemes,
        worker.clone(),
        FixedTime(1_800_000_000),
        SpkiDistrustList::<MutexSynchronization>::default(),
        NoRevocationCheck,
    )
    .unwrap()
    .with_network_fetch_allowed(false);
    verifier.reload().unwrap();
    let name = target();
    let chain = entries();
    for result in [
        verifier.verify_now(&name, &chain),
        worker::wait(verifier.verify(&name, &chain)),
    ] {
        let error = result.unwrap_err();
        assert!(
            matches!(error, VerifyError::UnknownIssuer { .. }),
            "{error:?}"
        );
        assert_eq!(error.alert(), AlertDescription::UNKNOWN_CA);
    }
    assert_eq!(worker.submitted(), 1);
    for policy in [
        RevocationUnknownPolicy::Allow,
        RevocationUnknownPolicy::Reject,
    ] {
        let verifier = verifier.clone().with_revocation_unknown_policy(policy);
        let error = worker::wait(verifier.verify(&name, &[])).unwrap_err();
        assert!(matches!(error, VerifyError::NoCertificate));
        assert_eq!(error.alert(), AlertDescription::DECODE_ERROR);
        assert_eq!(worker.submitted(), 1);
    }
}

#[cfg(target_os = "macos")]
#[test]
#[ignore = "requires openssl, Internet access and the live SSL.com revoked certificate"]
fn macos_rejects_confirmed_revocation_under_both_policies() {
    use bytes::Bytes;
    use kasen_handshake::{client::ServerTarget, message::certificate::CertificateEntry};
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    use std::process::Command;

    const HOST: &str = "revoked-rsa-dv.ssl.com";
    // Only collect the presented chain. Security.framework checks it below.
    let output = Command::new("openssl")
        .args(["s_client", "-showcerts", "-servername", HOST, "-connect"])
        .arg(format!("{HOST}:443"))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let chain: Vec<_> = CertificateDer::pem_slice_iter(&output.stdout)
        .map(|der| {
            CertificateEntry::new(Bytes::copy_from_slice(der.unwrap().as_ref()), vec![]).unwrap()
        })
        .collect();
    let target = ServerTarget::from_host_name(HOST).unwrap();
    let verifier = PlatformVerifier::new(Schemes, ()).unwrap();
    // Exercise the default before strict evaluation can populate the cache.
    for verifier in [
        verifier.clone(),
        verifier.with_revocation_unknown_policy(RevocationUnknownPolicy::Reject),
    ] {
        let err = verifier.verify_now(&target, &chain).unwrap_err();
        assert!(
            matches!(err, VerifyError::Revoked { code: -67820 }),
            "{err:?}"
        );
    }
}
