use crate::{RevocationUnknownPolicy, VerifyError};

#[cfg(target_os = "macos")]
use objc2_security::*;

// Test-only values from the pinned SDK bindings. The same mapping tests
// also run against the actual constants in the native CI jobs.
#[cfg(not(target_os = "macos"))]
use codes::*;
#[cfg(not(target_os = "macos"))]
#[allow(non_upper_case_globals)]
mod codes {
    pub(super) const kSecRevocationUseAnyAvailableMethod: usize = 3;
    pub(super) const kSecRevocationRequirePositiveResponse: usize = 8;
    pub(super) const kSecRevocationNetworkAccessDisabled: usize = 16;
    pub(super) const errSecAllocate: i32 = -108;
    pub(super) const errSecCertificateExpired: i32 = -67818;
    pub(super) const errSecCertificateNotValidYet: i32 = -67819;
    pub(super) const errSecCertificateRevoked: i32 = -67820;
    pub(super) const errSecCreateChainFailed: i32 = -25318;
    pub(super) const errSecHostNameMismatch: i32 = -67602;
    pub(super) const errSecIncompleteCertRevocationCheck: i32 = -67635;
    pub(super) const errSecInternalComponent: i32 = -2070;
    pub(super) const errSecInternalError: i32 = -67671;
    pub(super) const errSecInvalidExtendedKeyUsage: i32 = -67609;
    pub(super) const errSecInvalidKeyUsageForPolicy: i32 = -67608;
    pub(super) const errSecInvalidRoot: i32 = -67612;
    pub(super) const errSecMissingEntitlement: i32 = -34018;
    pub(super) const errSecNetworkFailure: i32 = -67636;
    pub(super) const errSecNotAvailable: i32 = -25291;
    pub(super) const errSecNotTrusted: i32 = -67843;
    pub(super) const errSecParam: i32 = -50;
    pub(super) const errSecSSLBadExtendedKeyUsage: i32 = -67629;
    pub(super) const errSecTrustNotAvailable: i32 = -25245;
}

pub(crate) fn revocation_flags(unknown: RevocationUnknownPolicy, network_allowed: bool) -> usize {
    let mut flags = kSecRevocationUseAnyAvailableMethod;
    if unknown == RevocationUnknownPolicy::Reject {
        flags |= kSecRevocationRequirePositiveResponse;
    }
    if !network_allowed {
        flags |= kSecRevocationNetworkAccessDisabled;
    }
    flags
}

#[test]
fn revocation_checks_are_independent_of_soft_fail_and_network_access() {
    use RevocationUnknownPolicy::{Allow, Reject};
    let methods = kSecRevocationUseAnyAvailableMethod;
    let strict = methods | kSecRevocationRequirePositiveResponse;
    let offline = kSecRevocationNetworkAccessDisabled;
    assert_eq!(revocation_flags(Allow, true), methods);
    assert_eq!(revocation_flags(Allow, false), methods | offline);
    assert_eq!(revocation_flags(Reject, true), strict);
    assert_eq!(revocation_flags(Reject, false), strict | offline);
}

// CFAbsoluteTime is seconds since 2001-01-01 UTC.
pub(crate) fn absolute_time(now: time::UtcDateTime) -> f64 {
    (now.unix_timestamp() - 978_307_200) as f64 + f64::from(now.nanosecond()) / 1e9
}

#[allow(non_upper_case_globals)]
pub(crate) fn evaluation_error(code: i32) -> VerifyError {
    let operation = "SecTrustEvaluateWithError";
    match code {
        errSecCertificateExpired | errSecCertificateNotValidYet => {
            VerifyError::OutsideValidity { code }
        }
        errSecNotTrusted | errSecInvalidRoot | errSecCreateChainFailed => {
            VerifyError::UnknownIssuer { code }
        }
        errSecIncompleteCertRevocationCheck => VerifyError::RevocationUnknown { code },
        errSecCertificateRevoked => VerifyError::Revoked { code },
        errSecInvalidKeyUsageForPolicy
        | errSecInvalidExtendedKeyUsage
        | errSecSSLBadExtendedKeyUsage => VerifyError::WrongUsage { code },
        errSecHostNameMismatch => VerifyError::Name { code },
        errSecInternalComponent
        | errSecInternalError
        | errSecParam
        | errSecAllocate
        | errSecNotAvailable
        | errSecTrustNotAvailable
        | errSecNetworkFailure
        | errSecMissingEntitlement => VerifyError::System { operation, code },
        _ => VerifyError::Policy { code },
    }
}

#[test]
fn seconds_relative_to_2001() {
    use time::UtcDateTime;
    assert_eq!(absolute_time(UtcDateTime::UNIX_EPOCH), -978_307_200.0);
    for (nanos, expected) in [
        (-250_000_000, -978_307_200.25),
        (978_307_200_000_000_000, 0.0),
        (978_307_201_500_000_000, 1.5),
    ] {
        assert_eq!(
            absolute_time(UtcDateTime::from_unix_timestamp_nanos(nanos).unwrap()),
            expected
        );
    }
}

#[test]
fn evaluation_failures() {
    macro_rules! check {
        ($kind:ident, $($raw:expr),+) => {
            for status in [$($raw),+] {
                assert!(matches!(evaluation_error(status), VerifyError::$kind { code, .. } if code == status));
            }
        };
    }
    check!(OutsideValidity, -67818, -67819);
    check!(UnknownIssuer, -67843, -67612, -25318);
    check!(Revoked, -67820);
    check!(RevocationUnknown, -67635);
    check!(WrongUsage, -67608, -67609, -67629);
    check!(Name, -67602);
    check!(
        System, -2070, -67671, -50, -108, -25291, -25245, -67636, -34018
    );
    check!(Policy, -67618);
}
