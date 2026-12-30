//! Security.framework trust evaluation, local to the calling thread.
use super::*;
use objc2_core_foundation::{
    CFArray, CFData, CFDate, CFError, CFRetained, CFString, kCFErrorDomainOSStatus,
};
use objc2_security::*;
use std::ptr::{self, NonNull};
use time::UtcDateTime;

fn status(operation: &'static str, code: i32) -> Result<(), VerifyError> {
    if code == errSecSuccess {
        Ok(())
    } else {
        Err(VerifyError::System { operation, code })
    }
}

fn evaluation_error(error: &CFError) -> VerifyError {
    let operation = "SecTrustEvaluateWithError";
    let Ok(code) = i32::try_from(error.code()) else {
        return VerifyError::System { operation, code: 0 };
    };
    // SAFETY: this immutable, process-lifetime constant belongs to CoreFoundation.
    let domain = unsafe { kCFErrorDomainOSStatus };
    if domain.is_none() || error.domain().as_deref() != domain {
        return VerifyError::System { operation, code };
    }
    native::security::evaluation_error(code)
}

pub(super) fn verify(
    target: &ServerTarget,
    certs: &[Bytes],
    now: UtcDateTime,
    policy: NativePolicy,
    distrust: &impl Distrust,
) -> Result<native::VerifiedPath, VerifyError> {
    if certs.is_empty() {
        return Err(VerifyError::NoCertificate);
    }
    let mut inputs = Vec::with_capacity(certs.len());
    for (index, der) in certs.iter().enumerate() {
        let data = CFData::from_bytes(der);
        // SAFETY: the immutable data owns a copy of a nonempty certificate.
        // Creation uses the default allocator and returns a retained object.
        let cert = unsafe { SecCertificate::with_data(None, &data) }
            .ok_or(VerifyError::Malformed { index })?;
        inputs.push(cert);
    }
    let certificates = CFArray::from_retained_objects(&inputs);
    let policies = server_policies(target, policy)?;
    let mut raw = ptr::null_mut();
    // SAFETY: certificates is a nonempty array of SecCertificate, leaf
    // first, policies holds only SecPolicy objects and the output slot is writable.
    let result = unsafe {
        SecTrust::create_with_certificates(&certificates, Some(&policies), NonNull::from(&mut raw))
    };
    status("SecTrustCreateWithCertificates", result)?;
    let raw = NonNull::new(raw).ok_or(VerifyError::System {
        operation: "SecTrustCreateWithCertificates",
        code: 0,
    })?;
    // SAFETY: successful Create transferred one owned trust reference.
    let trust = unsafe { CFRetained::from_raw(raw) };
    #[cfg(test)]
    if let Some(root) = policy.test_anchor {
        let data = CFData::from_bytes(root);
        // SAFETY: data holds the immutable DER fixture throughout creation.
        let anchor = unsafe { SecCertificate::with_data(None, &data) }.unwrap();
        let anchors = CFArray::from_retained_objects(&[anchor]);
        // SAFETY: the array contains only SecCertificate values and this
        // call changes the local trust object, never the system store.
        status("SecTrustSetAnchorCertificates", unsafe {
            trust.set_anchor_certificates(Some(anchors.as_ref()))
        })?;
    }
    if !policy.allowed {
        // SAFETY: this trust is live and accessible only on this thread.
        status("SecTrustSetNetworkFetchAllowed", unsafe {
            trust.set_network_fetch_allowed(false)
        })?;
    }
    let seconds = native::security::absolute_time(now);
    let date = CFDate::new(None, seconds).ok_or(VerifyError::System {
        operation: "CFDateCreate",
        code: 0,
    })?;
    // SAFETY: both objects are retained for the call and trust is not shared.
    status("SecTrustSetVerifyDate", unsafe {
        trust.set_verify_date(&date)
    })?;
    let mut error = ptr::null_mut();
    // SAFETY: trust is fully configured and error is a writable CFErrorRef slot.
    if !unsafe { trust.evaluate_with_error(&mut error) } {
        let error = NonNull::new(error).ok_or(VerifyError::System {
            operation: "SecTrustEvaluateWithError",
            code: 0,
        })?;
        // SAFETY: SecTrustEvaluateWithError transfers the error to its caller.
        let error = unsafe { CFRetained::from_raw(error) };
        return Err(evaluation_error(&error));
    }
    // SAFETY: evaluation succeeded and trust has not been mutated since.
    // This binding calls SecTrustCopyCertificateChain (macOS 12+).
    let chain = unsafe { trust.certificate_chain() }.ok_or(VerifyError::System {
        operation: "SecTrustCopyCertificateChain",
        code: 0,
    })?;
    // SAFETY: the returned immutable array contains only SecCertificateRefs.
    let chain = unsafe { CFRetained::cast_unchecked::<CFArray<SecCertificate>>(chain) };
    let data: Vec<_> = chain
        .iter()
        .map(|cert| {
            // SAFETY: each certificate is retained during SecCertificateCopyData.
            unsafe { cert.data() }
        })
        .collect();
    native::check_path(
        data.iter().map(|der| {
            // SAFETY: each CFData is immutable, owned by data and retained
            // throughout check_path. No mutable aliases leave this function.
            unsafe { der.as_bytes_unchecked() }
        }),
        distrust,
    )
}

fn server_policies(
    target: &ServerTarget,
    policy: NativePolicy,
) -> Result<CFRetained<CFArray<SecPolicy>>, VerifyError> {
    let name = CFString::from_str(target.host_name());
    // SAFETY: the host name is a live CFString and true requests server SSL.
    let ssl = unsafe { SecPolicy::new_ssl(true, Some(&name)) };
    let flags = native::security::revocation_flags(policy.revocation_unknown, policy.allowed);
    // SAFETY: flags select OCSP and CRLs with only documented modifiers.
    // The returned policy owns its Create reference, and the array retains it.
    let revocation = unsafe { SecPolicy::new_revocation(flags) }.ok_or(VerifyError::System {
        operation: "SecPolicyCreateRevocation",
        code: 0,
    })?;
    Ok(CFArray::from_retained_objects(&[ssl, revocation]))
}

#[test]
fn default_policy_attaches_revocation_to_ssl_even_offline() {
    let verifier = PlatformVerifier::new(crate::fixture::Schemes, ()).unwrap();
    let target = crate::fixture::target();
    for allowed in [true, false] {
        let policy = verifier.clone().with_network_fetch_allowed(allowed).policy;
        assert_eq!(policy.revocation_unknown, RevocationUnknownPolicy::Allow);
        assert_eq!(server_policies(&target, policy).unwrap().len(), 2);
    }
}
