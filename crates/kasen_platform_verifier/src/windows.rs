//! CryptoAPI handles never leave the verifying thread.
use super::*;
use native::cryptoapi::{filetime, policy_error};
use std::{
    ptr::{self, NonNull},
    slice,
};
use time::UtcDateTime;
use windows_sys::Win32::{Foundation::*, Security::Cryptography::*};

struct Store(HCERTSTORE);
struct Certificate(NonNull<CERT_CONTEXT>);
struct Chain(NonNull<CERT_CHAIN_CONTEXT>);

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: this guard owns one successful CertOpenStore. Zero flags
        // allow any outstanding certificate references to drain normally.
        unsafe {
            CertCloseStore(self.0, 0);
        }
    }
}
impl Drop for Certificate {
    fn drop(&mut self) {
        // SAFETY: one reference returned by CertAddEncodedCertificateToStore,
        // never transferred or freed by the chain builder.
        unsafe {
            CertFreeCertificateContext(self.0.as_ptr());
        }
    }
}
impl Drop for Chain {
    fn drop(&mut self) {
        // SAFETY: the guard owns the successful CertGetCertificateChain result.
        unsafe {
            CertFreeCertificateChain(self.0.as_ptr());
        }
    }
}

fn failure(operation: &'static str) -> VerifyError {
    // SAFETY: called immediately after a failure on this thread.
    let code = unsafe { GetLastError() } as i32;
    VerifyError::System { operation, code }
}

impl Store {
    fn new() -> Result<Self, VerifyError> {
        // SAFETY: the memory provider requires no parameters, encoding or
        // cryptographic provider. The resulting store is initially empty.
        let store = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_MEMORY,
                0,
                0,
                CERT_STORE_CREATE_NEW_FLAG,
                ptr::null(),
            )
        };
        if store.is_null() {
            return Err(failure("CertOpenStore"));
        }
        Ok(Self(store))
    }

    fn add(&self, der: &Bytes, index: usize) -> Result<Certificate, VerifyError> {
        let len = u32::try_from(der.len())
            .ok()
            .and_then(NonZeroU32::new)
            .ok_or(VerifyError::Malformed { index })?;
        let mut context = ptr::null_mut();
        // SAFETY: self owns an open store. The nonempty slice is readable
        // for exactly len bytes, is copied by CryptoAPI and outlives the call.
        // The out pointer refers to a writable local.
        if unsafe {
            CertAddEncodedCertificateToStore(
                self.0,
                X509_ASN_ENCODING,
                der.as_ptr(),
                len.get(),
                CERT_STORE_ADD_ALWAYS,
                &mut context,
            )
        } == 0
        {
            let error = failure("CertAddEncodedCertificateToStore");
            return Err(match error {
                VerifyError::System {
                    code:
                        CRYPT_E_BAD_ENCODE
                        | CRYPT_E_ASN1_BADTAG
                        | CRYPT_E_ASN1_CORRUPT
                        | CRYPT_E_ASN1_LARGE
                        | CRYPT_E_ASN1_CONSTRAINT
                        | CRYPT_E_ASN1_OVERFLOW
                        | CRYPT_E_ASN1_BADPDU
                        | CRYPT_E_ASN1_CHOICE
                        | CRYPT_E_ASN1_RULE
                        | CRYPT_E_ASN1_UTF8
                        | CRYPT_E_ASN1_NOEOD
                        | CRYPT_E_INVALID_X500_STRING
                        | CRYPT_E_ASN1_EOD
                        | CRYPT_E_ASN1_ERROR,
                    ..
                } => VerifyError::Malformed { index },
                _ => error,
            });
        }
        NonNull::new(context)
            .map(Certificate)
            .ok_or(VerifyError::System {
                operation: "CertAddEncodedCertificateToStore",
                code: 0,
            })
    }

    fn chain(
        &self,
        leaf: &Certificate,
        leaf_key: x509::Key,
        now: UtcDateTime,
        policy: NativePolicy,
    ) -> Result<Chain, VerifyError> {
        let ticks = filetime(now.unix_timestamp_nanos())?;
        let time = FILETIME {
            dwLowDateTime: ticks as u32,
            dwHighDateTime: (ticks >> 32) as u32,
        };
        let mut usage = szOID_PKIX_KP_SERVER_AUTH.cast_mut();
        let mut strong = CERT_STRONG_SIGN_PARA {
            cbSize: size_of::<CERT_STRONG_SIGN_PARA>() as u32,
            dwInfoChoice: CERT_STRONG_SIGN_OID_INFO_CHOICE,
            Anonymous: CERT_STRONG_SIGN_PARA_0 {
                pszOID: szOID_CERT_STRONG_SIGN_OS_1.cast_mut(),
            },
        };
        let params = CERT_CHAIN_PARA {
            cbSize: size_of::<CERT_CHAIN_PARA>() as u32,
            RequestedUsage: CERT_USAGE_MATCH {
                dwType: USAGE_MATCH_TYPE_AND,
                Usage: CTL_USAGE {
                    cUsageIdentifier: 1,
                    rgpszUsageIdentifier: &mut usage,
                },
            },
            dwUrlRetrievalTimeout: policy.timeout_ms.get(),
            pStrongSignPara: &mut strong,
            // OS_1 knows RSA and ECDSA key sizes. For a validated 32-byte
            // Ed25519 SPKI skip only the leaf size check, never the signature.
            dwStrongSignFlags: match leaf_key {
                x509::Key::Ed25519 => CERT_CHAIN_STRONG_SIGN_DISABLE_END_CHECK_FLAG,
                _ => 0,
            },
            ..Default::default()
        };
        let mut flags = CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT
            | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT;
        if !policy.allowed {
            // URL retrieval and revocation have independent cache controls.
            flags |= CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL
                | CERT_CHAIN_REVOCATION_CHECK_CACHE_ONLY
                | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE;
        }
        #[cfg(test)]
        let engine = policy.test_anchor.map(ExclusiveEngine::new).transpose()?;
        #[cfg(test)]
        let handle = engine.as_ref().map_or(ptr::null_mut(), |e| e.handle);
        #[cfg(not(test))]
        let handle = ptr::null_mut();
        let mut result = ptr::null_mut();
        // SAFETY: the leaf and store remain live throughout the synchronous
        // call. The input-only usage array points at one static terminated
        // OID. pStrongSignPara borrows the sized local strong until return.
        // Its discriminator selects pszOID, a static NUL-terminated string.
        // CryptoAPI only reads these OIDs despite the mutable pointer types
        // and retains neither parameter structure. The time and writable
        // output slot are live locals. Chain owns the successful result.
        if unsafe {
            CertGetCertificateChain(
                handle,
                leaf.0.as_ptr(),
                &time,
                self.0,
                &params,
                flags,
                ptr::null(),
                &mut result,
            )
        } == 0
        {
            return Err(failure("CertGetCertificateChain"));
        }
        NonNull::new(result).map(Chain).ok_or(VerifyError::System {
            operation: "CertGetCertificateChain",
            code: 0,
        })
    }
}

impl Chain {
    fn check_ssl(
        &self,
        target: &ServerTarget,
        unknown: RevocationUnknownPolicy,
    ) -> Result<(), VerifyError> {
        let mut name: Vec<u16> = target.host_name().encode_utf16().chain([0]).collect();
        // windows-sys spells SSL_EXTRA_CERT_CHAIN_POLICY_PARA by its
        // underlying Windows SDK structure name.
        let mut ssl = HTTPSPolicyCallbackData {
            Anonymous: HTTPSPolicyCallbackData_0 {
                cbSize: size_of::<HTTPSPolicyCallbackData>() as u32,
            },
            dwAuthType: AUTHTYPE_SERVER,
            fdwChecks: 0,
            pwszServerName: name.as_mut_ptr(),
        };
        let params = CERT_CHAIN_POLICY_PARA {
            cbSize: size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: match unknown {
                RevocationUnknownPolicy::Allow => CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS,
                RevocationUnknownPolicy::Reject => 0,
            },
            pvExtraPolicyPara: ptr::from_mut(&mut ssl).cast(),
        };
        let mut status = CERT_CHAIN_POLICY_STATUS {
            cbSize: size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            ..Default::default()
        };
        // SAFETY: the SSL policy selects the matching extra parameter layout.
        // Both structures and the NUL-terminated DNS name (no embedded NUL)
        // live through the call. The status slot is writable and sized.
        if unsafe {
            CertVerifyCertificateChainPolicy(
                CERT_CHAIN_POLICY_SSL,
                self.0.as_ptr(),
                &params,
                &mut status,
            )
        } == 0
        {
            return Err(failure("CertVerifyCertificateChainPolicy"));
        }
        match status.dwError as i32 {
            0 => Ok(()),
            code => Err(policy_error(code)),
        }
    }

    fn path(&self) -> Result<Vec<&[u8]>, VerifyError> {
        let missing = || VerifyError::System {
            operation: "read CERT_CHAIN_CONTEXT",
            code: 0,
        };
        // SAFETY: self owns the context and all nested arrays until these
        // borrows end. CryptoAPI supplies cChain pointers, leaf chain first.
        let context = unsafe { self.0.as_ref() };
        if context.TrustStatus.dwErrorStatus & CERT_TRUST_HAS_WEAK_SIGNATURE != 0 {
            return Err(VerifyError::Policy {
                code: TRUST_E_CERT_SIGNATURE,
            });
        }
        if context.cChain == 0 || context.rgpChain.is_null() {
            return Err(missing());
        }
        // SAFETY: the array has at least one entry and the context remains live.
        let chain = unsafe { (*context.rgpChain).as_ref() }.ok_or_else(missing)?;
        if chain.cElement == 0 || chain.rgpElement.is_null() {
            return Err(missing());
        }
        let mut path = Vec::new();
        for i in 0..chain.cElement as usize {
            // SAFETY: i is within the cElement array. Its elements and
            // certificate contexts are immutable and owned by this chain.
            let cert = unsafe {
                (*chain.rgpElement.add(i))
                    .as_ref()
                    .and_then(|e| e.pCertContext.as_ref())
            }
            .ok_or_else(missing)?;
            let len = cert.cbCertEncoded as usize;
            if len == 0 || len > isize::MAX as usize || cert.pbCertEncoded.is_null() {
                return Err(missing());
            }
            // SAFETY: the certificate context describes one contiguous DER
            // buffer of cbCertEncoded bytes. The slice borrows self.
            path.push(unsafe { slice::from_raw_parts(cert.pbCertEncoded, len) });
        }
        Ok(path)
    }
}

pub(super) fn verify(
    target: &ServerTarget,
    certs: &[Bytes],
    now: UtcDateTime,
    policy: NativePolicy,
    distrust: &impl Distrust,
) -> Result<native::VerifiedPath, VerifyError> {
    let (first, rest) = certs.split_first().ok_or(VerifyError::NoCertificate)?;
    let store = Store::new()?;
    let leaf = store.add(first, 0)?;
    for (i, der) in rest.iter().enumerate() {
        store.add(der, i + 1)?;
    }
    let key = x509::spki(first)
        .and_then(x509::key)
        .ok_or(VerifyError::Malformed { index: 0 })?;
    let chain = store.chain(&leaf, key, now, policy)?;
    chain.check_ssl(target, policy.revocation_unknown)?;
    // The native SSL policy can fall back to the subject common name.
    native::cryptoapi::check_dns_name(target, first)?;
    native::check_path(chain.path()?, distrust)
}

// A private test engine avoids editing any user or machine trust store.
#[cfg(test)]
struct ExclusiveEngine {
    handle: HCERTCHAINENGINE,
    _roots: Store,
}

#[cfg(test)]
impl ExclusiveEngine {
    fn new(root: &'static [u8]) -> Result<Self, VerifyError> {
        let roots = Store::new()?;
        roots.add(&Bytes::from_static(root), 0)?;
        let config = CERT_CHAIN_ENGINE_CONFIG {
            cbSize: size_of::<CERT_CHAIN_ENGINE_CONFIG>() as u32,
            hExclusiveRoot: roots.0,
            ..Default::default()
        };
        let mut handle = ptr::null_mut();
        // SAFETY: config borrows an open memory store, retained by the
        // engine guard, and the output slot is initialized and writable.
        if unsafe { CertCreateCertificateChainEngine(&config, &mut handle) } == 0 {
            return Err(failure("CertCreateCertificateChainEngine"));
        }
        Ok(Self {
            handle,
            _roots: roots,
        })
    }
}

#[cfg(test)]
impl Drop for ExclusiveEngine {
    fn drop(&mut self) {
        // SAFETY: the guard owns one successful engine creation and the
        // exclusive root store remains open until after this call.
        unsafe {
            CertFreeCertificateChainEngine(self.handle);
        }
    }
}
