use crate::{ServerTarget, VerifyCertificateChainError, VerifyError, WebPkiSnafu, x509};
use snafu::ResultExt;

#[cfg(windows)]
use windows_sys::Win32::Foundation::*;

// Test-only values from the pinned SDK bindings. The same mapping tests
// also run against the actual constants in the native CI jobs.
#[cfg(not(windows))]
use codes::*;
#[cfg(not(windows))]
mod codes {
    pub(super) const CERT_E_CHAINING: i32 = 0x800B010Au32 as i32;
    pub(super) const CERT_E_CN_NO_MATCH: i32 = 0x800B010Fu32 as i32;
    pub(super) const CERT_E_EXPIRED: i32 = 0x800B0101u32 as i32;
    pub(super) const CERT_E_PURPOSE: i32 = 0x800B0106u32 as i32;
    pub(super) const CERT_E_REVOCATION_FAILURE: i32 = 0x800B010Eu32 as i32;
    pub(super) const CERT_E_REVOKED: i32 = 0x800B010Cu32 as i32;
    pub(super) const CERT_E_UNTRUSTEDCA: i32 = 0x800B0112u32 as i32;
    pub(super) const CERT_E_UNTRUSTEDROOT: i32 = 0x800B0109u32 as i32;
    pub(super) const CERT_E_UNTRUSTEDTESTROOT: i32 = 0x800B010Du32 as i32;
    pub(super) const CERT_E_WRONG_USAGE: i32 = 0x800B0110u32 as i32;
    pub(super) const CRYPT_E_NO_REVOCATION_CHECK: i32 = 0x80092012u32 as i32;
    pub(super) const CRYPT_E_REVOCATION_OFFLINE: i32 = 0x80092013u32 as i32;
    pub(super) const CRYPT_E_REVOKED: i32 = 0x80092010u32 as i32;
    pub(super) const E_FAIL: i32 = 0x80004005u32 as i32;
    pub(super) const E_INVALIDARG: i32 = 0x80070057u32 as i32;
    pub(super) const E_OUTOFMEMORY: i32 = 0x8007000Eu32 as i32;
    pub(super) const NTE_BAD_LEN: i32 = 0x80090004u32 as i32;
}

pub(crate) fn check_dns_name(target: &ServerTarget, leaf: &[u8]) -> Result<(), VerifyError> {
    kasen_handshake::verify::verify_server_name(target, leaf)
        .map_err(|source| VerifyCertificateChainError::Name { source })
        .context(WebPkiSnafu)
}

pub(crate) fn check_key(spki: &[u8], index: usize) -> Result<(), VerifyError> {
    match x509::key(spki).ok_or(VerifyError::ChainCertificateMalformed { index })? {
        x509::Key::Rsa { modulus_bits } if modulus_bits < 2048 => {
            Err(VerifyError::Policy { code: NTE_BAD_LEN })
        }
        _ => Ok(()),
    }
}

// FILETIME counts 100 ns intervals since 1601-01-01 UTC.
pub(crate) fn filetime(unix_nanos: i128) -> Result<u64, VerifyError> {
    unix_nanos
        .checked_add(11_644_473_600_000_000_000)
        .and_then(|n| u64::try_from(n.div_euclid(100)).ok())
        .ok_or(VerifyError::System {
            operation: "convert verification time to FILETIME",
            code: E_INVALIDARG,
        })
}

pub(crate) fn policy_error(code: i32) -> VerifyError {
    match code {
        CERT_E_EXPIRED => VerifyError::OutsideValidity { code },
        CERT_E_UNTRUSTEDROOT | CERT_E_UNTRUSTEDCA | CERT_E_UNTRUSTEDTESTROOT | CERT_E_CHAINING => {
            VerifyError::UnknownIssuer { code }
        }
        CERT_E_REVOKED | CRYPT_E_REVOKED => VerifyError::Revoked { code },
        CRYPT_E_REVOCATION_OFFLINE | CRYPT_E_NO_REVOCATION_CHECK | CERT_E_REVOCATION_FAILURE => {
            VerifyError::RevocationUnknown { code }
        }
        CERT_E_WRONG_USAGE | CERT_E_PURPOSE => VerifyError::WrongUsage { code },
        CERT_E_CN_NO_MATCH => VerifyError::Name { code },
        E_OUTOFMEMORY | E_INVALIDARG | E_FAIL => VerifyError::System {
            operation: "CertVerifyCertificateChainPolicy",
            code,
        },
        _ => VerifyError::Policy { code },
    }
}

#[test]
fn filetime_boundaries() {
    const OFFSET: i128 = 11_644_473_600_000_000_000;
    assert_eq!(filetime(0).unwrap(), 116_444_736_000_000_000);
    assert_eq!(
        filetime(1_800_000_000_000_000_199).unwrap(),
        134_444_736_000_000_001
    );
    assert_eq!(filetime(-OFFSET).unwrap(), 0);
    let last = i128::from(u64::MAX) * 100 - OFFSET;
    assert_eq!(filetime(last + 99).unwrap(), u64::MAX);
    for value in [-OFFSET - 1, last + 100, i128::MAX] {
        assert!(matches!(
            filetime(value),
            Err(VerifyError::System {
                code: E_INVALIDARG,
                ..
            })
        ));
    }
}

#[test]
fn ssl_policy_failures() {
    macro_rules! check {
        ($kind:ident, $($raw:expr),+) => {
            let codes: &[u32] = &[$($raw),+];
            for &raw in codes {
                let status = raw as i32;
                assert!(matches!(policy_error(status), VerifyError::$kind { code, .. } if code == status));
            }
        };
    }
    check!(OutsideValidity, 0x800B0101);
    check!(
        UnknownIssuer,
        0x800B0109,
        0x800B0112,
        0x800B010D,
        0x800B010A
    );
    check!(Revoked, 0x800B010C, 0x80092010);
    check!(RevocationUnknown, 0x80092013, 0x80092012, 0x800B010E);
    check!(Name, 0x800B010F);
    check!(WrongUsage, 0x800B0110, 0x800B0106);
    check!(System, 0x8007000E, 0x80070057, 0x80004005);
    check!(Policy, 0x800B0105, 0x80096004, 0x80090004);
}
