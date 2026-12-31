use super::*;
#[cfg(target_os = "macos")]
use crate::macos as os;
#[cfg(windows)]
use crate::windows as os;
use kasen_handshake::verify::TrustGeneration;
use snafu::ResultExt;

// Only SPKIs cross the blocking job boundary. Hash them on return so
// the caller's backend need not move into the worker.
#[derive(Debug)]
pub(super) struct VerifiedPath {
    leaf: Bytes,
    issuers: Vec<Bytes>,
}

impl VerifiedPath {
    fn identity(
        self,
        generation: &TrustGeneration,
        backend: &impl Hash,
        distrust: &impl Distrust,
    ) -> Result<SubjectPublicKey, VerifyError> {
        generation
            .verified_key(backend, distrust, &self.leaf, &self.issuers)
            .context(LeafKeySnafu)
    }
}

#[cfg(any(windows, test))]
pub(super) mod cryptoapi;
#[cfg(any(target_os = "macos", test))]
pub(super) mod security;

/// The OS may omit an unused peer intermediate or supply a different one.
/// Check only its selected path, including the trust anchor.
pub(super) fn check_path<'a>(
    path: impl IntoIterator<Item = &'a [u8]>,
    distrust: &impl Distrust,
) -> Result<VerifiedPath, VerifyError> {
    let mut keys = Vec::new();
    for (index, der) in path.into_iter().enumerate() {
        let key = x509::spki(der).ok_or(VerifyError::ChainCertificateMalformed { index })?;
        #[cfg(windows)]
        cryptoapi::check_key(key, index)?;
        if distrust.contains(key) {
            return Err(VerifyError::Distrusted { index });
        }
        keys.push(Bytes::copy_from_slice(key));
    }
    let mut keys = keys.into_iter();
    let leaf = keys.next().ok_or(VerifyError::System {
        operation: "read verified path",
        code: 0,
    })?;
    Ok(VerifiedPath {
        leaf,
        issuers: keys.collect(),
    })
}

fn offload<
    B: SpawnBlocking,
    F: FnOnce(&ServerTarget, &[Bytes]) -> Result<VerifiedPath, VerifyError> + Send + 'static,
>(
    blocking: &B,
    target: &ServerTarget,
    entries: &[CertificateEntry<Bytes>],
    verify: F,
) -> impl Future<Output = Result<VerifiedPath, VerifyError>> + Send + 'static + use<B, F> {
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
        VerifyError::WebPki { source } => {
            use VerifyCertificateChainError as Chain;
            let source = match source {
                Chain::Name { source } => Chain::Name { source },
                Chain::NoCertificate => Chain::NoCertificate,
                Chain::EndEntity { source } => Chain::EndEntity { source },
                Chain::Path { source } => Chain::Path { source },
                Chain::Distrusted { position } => Chain::Distrusted { position },
                Chain::LeafKey { source } => Chain::LeafKey { source },
                Chain::Revocation { source } | Chain::Transparency { source } => match source {},
            };
            VerifyError::WebPki { source }
        }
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
        let generation = self.inner.generation.with(|current| current.clone());
        os::verify(
            target,
            &certs,
            self.inner.clock.now(),
            self.policy,
            &*self.inner.distrust,
        )
        .and_then(|path| path.identity(&generation, &self.inner.backend, &*self.inner.distrust))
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

    fn allow_resumption(&self, _: &ServerTarget, identity: &SubjectPublicKey) -> bool {
        let generation = self.inner.generation.with(|current| current.clone());
        generation.allows(identity, &self.inner.backend, &*self.inner.distrust)
    }

    fn verify<'a>(
        &'a self,
        target: &'a ServerTarget,
        entries: &'a [CertificateEntry<Bytes>],
    ) -> Self::Verifying<'a> {
        let generation = self.inner.generation.with(|current| current.clone());
        let backend = &self.inner.backend;
        let policy_keys = &*self.inner.distrust;
        let distrust = Arc::clone(&self.inner.distrust);
        let policy = self.policy;
        let now = self.inner.clock.now();
        let task = offload(&self.blocking, target, entries, move |target, certs| {
            os::verify(target, certs, now, policy, &*distrust)
        });
        async move {
            task.await
                .and_then(|path| path.identity(&generation, backend, policy_keys))
                .map_err(native_error)
        }
    }
}

#[cfg(test)]
mod tests;
