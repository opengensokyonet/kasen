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
