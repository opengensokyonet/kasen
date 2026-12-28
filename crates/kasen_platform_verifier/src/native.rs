use super::*;
#[cfg(target_os = "macos")]
use crate::macos as os;
#[cfg(windows)]
use crate::windows as os;
use snafu::ResultExt;

#[cfg(any(windows, test))]
pub(super) mod cryptoapi;
#[cfg(any(target_os = "macos", test))]
pub(super) mod security;

/// The OS may omit an unused peer intermediate or supply a different one.
/// Check only its selected path, including the trust anchor.
pub(super) fn check_path<'a>(
    path: impl IntoIterator<Item = &'a [u8]>,
    distrust: &impl Distrust,
) -> Result<SubjectPublicKey, VerifyError> {
    let mut leaf = None;
    for (index, der) in path.into_iter().enumerate() {
        let key = x509::spki(der).ok_or(VerifyError::ChainCertificateMalformed { index })?;
        if distrust.contains(key) {
            return Err(VerifyError::Distrusted { index });
        }
        leaf.get_or_insert(key);
    }
    let key = leaf.ok_or(VerifyError::System {
        operation: "read verified path",
        code: 0,
    })?;
    SubjectPublicKey::from_spki(key).context(LeafKeySnafu)
}

fn offload<
    B: SpawnBlocking,
    F: FnOnce(&ServerTarget, &[Bytes]) -> Result<SubjectPublicKey, VerifyError> + Send + 'static,
>(
    blocking: &B,
    target: &ServerTarget,
    entries: &[CertificateEntry<Bytes>],
    verify: F,
) -> impl Future<Output = Result<SubjectPublicKey, VerifyError>> + Send + 'static + use<B, F> {
    let job = check_input(entries).map(|()| {
        let target = target.clone();
        let certs: Vec<_> = entries.iter().map(|entry| entry.data().clone()).collect();
        blocking.spawn_blocking(move || verify(&target, &certs))
    });
    async move { job?.await.context(JoinSnafu)? }
}

fn support(backend: &impl SignatureVerify) -> VerifierSupport {
    use nitori_crypto::SignatureScheme as S;
    // Restrict the offer to the native engines' common certificate
    // algorithms, intersected with the handshake backend.
    let schemes = [
        S::ECDSA_SECP256R1_SHA256,
        S::ECDSA_SECP384R1_SHA384,
        S::ECDSA_SECP521R1_SHA512,
        S::RSA_PSS_RSAE_SHA256,
        S::RSA_PSS_RSAE_SHA384,
        S::RSA_PSS_RSAE_SHA512,
        S::RSA_PKCS1_SHA256,
        S::RSA_PKCS1_SHA384,
        S::RSA_PKCS1_SHA512,
    ]
    .into_iter()
    .filter(|&scheme| backend.signature_scheme(scheme).is_some())
    .collect();
    VerifierSupport::new(schemes, false)
}

// Native tasks never carry a Linux revocation error. Widen the result only
// after joining, so the host's R::Error need not implement Send.
#[cfg(any(windows, target_os = "macos"))]
fn native_error<E: std::error::Error + CallsForAlert + 'static>(
    error: VerifyError,
) -> VerifyError<E> {
    match error {
        VerifyError::NoCertificate => VerifyError::NoCertificate,
        VerifyError::Malformed { index } => VerifyError::Malformed { index },
        VerifyError::ChainCertificateMalformed { index } => {
            VerifyError::ChainCertificateMalformed { index }
        }
        VerifyError::OutsideValidity { code } => VerifyError::OutsideValidity { code },
        VerifyError::UnknownIssuer { code } => VerifyError::UnknownIssuer { code },
        VerifyError::Revoked { code } => VerifyError::Revoked { code },
        VerifyError::RevocationUnknown { code } => VerifyError::RevocationUnknown { code },
        VerifyError::Name { code } => VerifyError::Name { code },
        VerifyError::WrongUsage { code } => VerifyError::WrongUsage { code },
        VerifyError::Policy { code } => VerifyError::Policy { code },
        VerifyError::Distrusted { index } => VerifyError::Distrusted { index },
        VerifyError::LeafKey { source } => VerifyError::LeafKey { source },
        VerifyError::System { operation, code } => VerifyError::System { operation, code },
        VerifyError::Join { source } => VerifyError::Join { source },
        VerifyError::WebPki { .. } => unreachable!("only the Linux verifier runs webpki"),
    }
}

#[cfg(any(windows, target_os = "macos"))]
impl<C: Hash + SignatureVerify + Sync, B, K: Clock, D: Distrust, R: Revocation>
    PlatformVerifier<C, B, K, D, R>
{
    /// Checks a leaf-first certificate list on the calling thread. May block
    /// during system trust evaluation and network retrieval.
    ///
    /// # Errors
    /// Returns [`VerifyError`] if the server cannot be authenticated.
    pub fn verify_now(
        &self,
        target: &ServerTarget,
        entries: &[CertificateEntry<Bytes>],
    ) -> Result<SubjectPublicKey, VerifyError<R::Error>> {
        check_input(entries)?;
        let certs: Vec<_> = entries.iter().map(|entry| entry.data().clone()).collect();
        os::verify(
            target,
            &certs,
            self.inner.clock.now(),
            self.policy,
            &*self.inner.distrust,
        )
        .map_err(native_error)
    }
}

#[cfg(any(windows, target_os = "macos"))]
impl<
    C: Hash + SignatureVerify + Sync,
    B: SpawnBlocking,
    K: Clock,
    D: Distrust + Send + Sync + 'static,
    R: Revocation,
> kasen_handshake::verify::CertificateVerifier for PlatformVerifier<C, B, K, D, R>
{
    type Error = VerifyError<R::Error>;
    type Verifying<'a>
        = impl Future<Output = Result<SubjectPublicKey, Self::Error>> + Send
    where
        Self: 'a;

    fn support(&self) -> VerifierSupport {
        support(&self.inner.backend)
    }

    fn verify<'a>(
        &'a self,
        target: &'a ServerTarget,
        entries: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        let distrust = Arc::clone(&self.inner.distrust);
        let policy = self.policy;
        let now = self.inner.clock.now();
        let task = offload(&self.blocking, target, entries, move |target, certs| {
            os::verify(target, certs, now, policy, &*distrust)
        });
        async move { task.await.map_err(native_error) }
    }
}

#[cfg(test)]
mod tests;
