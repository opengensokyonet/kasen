//! OS-native TLS server certificate verification for `kasen_handshake`.
//!
//! **Early preview (`0.1.0-alpha.2`):** Experimental API that may change
//! before stability. Requires `std`, supports Linux, Windows, and macOS only
//! (other targets fail to compile), and requires nightly Rust on Windows and
//! macOS (`impl_trait_in_assoc_type`). Also re-exported as
//! `kasen::platform_verifier` from the [`kasen`](https://docs.rs/kasen)
//! umbrella crate when its `platform-verifier` feature is enabled.
//!
//! # Platform behavior
//!
//! - **Linux** (`#![forbid(unsafe_code)]`): reads a snapshot of the system CA
//!   files at construction. Verification runs in memory with
//!   `rustls-webpki`'s built-in distrust, without Certificate Transparency or
//!   revocation checking by default. A host can supply a [`Revocation`]
//!   implementation.
//! - **Windows** (Windows 10 version 2004 and later): uses CryptoAPI and the
//!   Microsoft root store, checking revocation except at the root. CT is not
//!   required by default.
//! - **macOS** (macOS 15 and later): uses `Security.framework`, including
//!   Apple's public CT policy and its exemptions for administrator and MDM
//!   roots.
//!
//! For a host-managed public root set with uniform CT enforcement, use
//! [`kasen_handshake::verify::WebPkiVerifier`] with a CT policy instead.
//!
//! # Trust lifecycle and blocking work
//!
//! All platforms accept DNS targets and check the selected path's SPKIs.
//! Before PSK resumption, the verifier checks those keys again; Linux also
//! checks that the selected anchor remains trusted. On Windows and macOS,
//! call [`PlatformVerifier::reload`] after changes to system trust to
//! invalidate tickets across all clones (there is no OS store monitor).
//!
//! On Windows and macOS the asynchronous interface offloads blocking calls
//! to the host via [`nitori_runtime::SpawnBlocking`]. Dropping its future
//! stops waiting without joining a running OS call; the host should bound
//! the blocking queue and concurrency.
//!
//! Both native platforms default to [`RevocationUnknownPolicy::Allow`].
//! Choosing [`RevocationUnknownPolicy::Reject`] with network access disabled
//! requires cached evidence of revocation status. Linux uses the injected
//! [`Revocation`] policy regardless of this setting.
//!
//! # Linux root discovery
//!
//! On Linux, setting either `SSL_CERT_FILE` or `SSL_CERT_DIR` selects only
//! the explicit sources. Directories are colon-separated and non-recursive.
//! Without overrides the system bundle takes precedence over directories.
//! Directory entries must have OpenSSL hash names such as `0123abcd.0`.
//! Only point these sources at trusted CA material. Unusable PEM sections
//! and vanished directory entries are skipped; other I/O errors fail the
//! load with [`LoadRootsError`].
//!
//! # Examples
//!
//! Constructing a verifier with custom network-fetch and revocation policies:
//!
//! ```
//! use kasen_platform_verifier::{
//!     LoadRootsError, PlatformVerifier, RevocationUnknownPolicy,
//! };
//! use nitori_crypto::{Hash, SignatureVerify};
//! use nitori_runtime::SpawnBlocking;
//! use std::num::NonZeroU32;
//!
//! fn verifier<C: Hash + SignatureVerify + Sync, B: SpawnBlocking>(
//!     backend: C,
//!     pool: B,
//! ) -> Result<PlatformVerifier<C, B>, LoadRootsError> {
//!     Ok(PlatformVerifier::new(backend, pool)?
//!         .with_network_fetch_allowed(false)
//!         .with_revocation_unknown_policy(RevocationUnknownPolicy::Allow)
//!         .with_url_retrieval_timeout_ms(const { NonZeroU32::new(5_000).unwrap() }))
//! }
//! ```
//!
//! Passing `PlatformVerifier` into `ClientHandshakeConfiguration` for a TLS 1.3
//! handshake (see `crates/kasen_platform_verifier/tests/handshake.rs` for a
//! full runnable handshake test):
//!
//! ```rust,ignore
//! use kasen_handshake::{
//!     client::{ServerTarget, handshake::ClientHandshakeConfiguration},
//!     clock::SystemClock,
//! };
//! use kasen_platform_verifier::PlatformVerifier;
//! use nitori_crypto_aws_lc::AwsLcBackend;
//!
//! let verifier = PlatformVerifier::new(AwsLcBackend, blocking_pool)?;
//! // After system CA updates, refresh roots and invalidate prior resumption tickets:
//! verifier.reload()?;
//!
//! let config = ClientHandshakeConfiguration {
//!     backend: AwsLcBackend,
//!     offering,
//!     tickets,
//!     verifier,
//!     clock: SystemClock,
//!     key_log: (),
//!     protocol_configuration: (),
//!     target: ServerTarget::from_host_name("example.com")?,
//!     application_protocols: None,
//!     settings: Default::default(),
//! };
//! ```

#![cfg_attr(any(windows, target_os = "macos"), feature(impl_trait_in_assoc_type))]
#![cfg_attr(target_os = "linux", forbid(unsafe_code))]

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
compile_error!("kasen_platform_verifier supports Linux, Windows and macOS only");

use bytes::Bytes;
use kasen_handshake::{
    alert::{AlertDescription, CallsForAlert},
    client::{ServerTarget, offering::VerifierSupport},
    clock::{Clock, SystemClock},
    message::certificate::CertificateEntry,
    verify::{
        Distrust, NoRevocationCheck, Revocation, RootsFromPemError, SpkiDistrustList,
        SubjectPublicKey, VerifyCertificateChainError, public_key::InvalidPublicKeyError,
    },
};
use nitori_crypto::{Hash, SignatureVerify};
use nitori_runtime::{SpawnBlocking, TaskJoinError};
use nitori_sync::MutexSynchronization;
#[cfg(any(windows, target_os = "macos"))]
use nitori_sync::SharedState as _;
use snafu::Snafu;
use std::{num::NonZeroU32, path::PathBuf, sync::Arc};

#[cfg(all(test, any(windows, target_os = "macos")))]
#[path = "../tests/common/fixture.rs"]
mod fixture;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
mod macos;
#[cfg(any(windows, target_os = "macos", test))]
mod native;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;
#[cfg(test)]
#[path = "../tests/common/worker.rs"]
mod worker;
mod x509;

/// A system CA snapshot could not be loaded.
#[derive(Debug, Snafu)]
pub enum LoadRootsError {
    /// Reading a file, directory or directory entry failed.
    #[snafu(display("cannot read system CA path {}", path.display()))]
    Read {
        /// The affected path.
        path: PathBuf,
        /// The file system failure.
        source: std::io::Error,
    },
    /// No usable roots were found and a PEM file failed to parse.
    #[snafu(display("invalid system CA file {}", path.display()))]
    Pem {
        /// The first rejected file.
        path: PathBuf,
        /// The certificate reader's failure.
        source: RootsFromPemError,
    },
    /// No system CA certificates were found.
    #[snafu(display("no system CA certificates found"))]
    NoRoots,
}

/// Failure to authenticate the server. `E` is the Linux revocation error.
/// Native codes preserve the bits of a Win32 error, HRESULT or OSStatus.
#[derive(Debug, Snafu)]
pub enum VerifyError<E: std::error::Error + CallsForAlert + 'static = !> {
    /// The peer sent an empty certificate list.
    #[snafu(display("server sent no certificate"))]
    NoCertificate,
    /// An entry in the peer-supplied list has invalid DER structure.
    #[snafu(display("malformed peer certificate at index {index}"))]
    Malformed {
        /// Zero-based index, leaf first.
        index: usize,
    },
    /// A certificate in the path returned by the OS could not be parsed.
    #[snafu(display("malformed verified path certificate at index {index}"))]
    ChainCertificateMalformed {
        /// Zero-based index in the OS-selected path, leaf first.
        index: usize,
    },
    /// Verification with the Linux root snapshot or the supplemental
    /// DNS name check on Windows failed.
    #[snafu(display("system CA verification failed"))]
    WebPki {
        /// The path, name, key or revocation failure.
        source: VerifyCertificateChainError<E, !>,
    },
    /// A certificate is expired or not yet valid.
    #[snafu(display("certificate outside validity period ({code})"))]
    OutsideValidity {
        /// Platform status.
        code: i32,
    },
    /// No trusted issuer.
    #[snafu(display("unknown certificate authority ({code})"))]
    UnknownIssuer {
        /// Platform status.
        code: i32,
    },
    /// A certificate was revoked.
    #[snafu(display("certificate revoked ({code})"))]
    Revoked {
        /// Platform status.
        code: i32,
    },
    /// The platform could not establish revocation status.
    #[snafu(display("certificate revocation status unknown ({code})"))]
    RevocationUnknown {
        /// Platform status.
        code: i32,
    },
    /// The server name did not match.
    #[snafu(display("certificate name mismatch ({code})"))]
    Name {
        /// Platform status.
        code: i32,
    },
    /// The certificate does not permit server authentication.
    #[snafu(display("certificate usage does not permit server authentication ({code})"))]
    WrongUsage {
        /// Platform status.
        code: i32,
    },
    /// The platform rejected the path under its SSL policy.
    #[snafu(display("certificate path rejected ({code})"))]
    Policy {
        /// Platform status.
        code: i32,
    },
    /// The host refused a public key in the selected path.
    #[snafu(display("distrusted key at index {index}"))]
    Distrusted {
        /// Zero-based position in the selected path, leaf first.
        index: usize,
    },
    /// The leaf key cannot be used for CertificateVerify.
    #[snafu(display("invalid end entity public key"))]
    LeafKey {
        /// The key reader's failure.
        source: InvalidPublicKeyError,
    },
    /// A system operation failed independently of certificate policy.
    #[snafu(display("{operation} failed ({code})"))]
    System {
        /// The failed operation.
        operation: &'static str,
        /// Native status, or zero for missing output.
        code: i32,
    },
    /// No result was delivered by the blocking pool.
    #[snafu(display("blocking verification task failed"))]
    Join {
        /// The runtime's failure.
        source: TaskJoinError,
    },
}

impl<E: std::error::Error + CallsForAlert + 'static> CallsForAlert for VerifyError<E> {
    fn alert(&self) -> AlertDescription {
        match self {
            Self::WebPki {
                source:
                    VerifyCertificateChainError::LeafKey {
                        source: InvalidPublicKeyError::Malformed { .. },
                    },
            }
            | Self::LeafKey {
                source: InvalidPublicKeyError::Malformed { .. },
            }
            | Self::ChainCertificateMalformed { .. }
            | Self::RevocationUnknown { .. }
            | Self::Malformed { .. }
            | Self::Name { .. }
            | Self::WrongUsage { .. }
            | Self::Policy { .. }
            | Self::Distrusted { .. } => AlertDescription::BAD_CERTIFICATE,
            Self::NoCertificate => AlertDescription::DECODE_ERROR,
            Self::WebPki { source } => source.alert(),
            Self::OutsideValidity { .. } => AlertDescription::CERTIFICATE_EXPIRED,
            Self::UnknownIssuer { .. } => AlertDescription::UNKNOWN_CA,
            Self::Revoked { .. } => AlertDescription::CERTIFICATE_REVOKED,
            Self::LeafKey { .. } => AlertDescription::UNSUPPORTED_CERTIFICATE,
            Self::System { .. } | Self::Join { .. } => AlertDescription::INTERNAL_ERROR,
        }
    }
}

/// Treatment of unknown revocation status on Windows and macOS.
/// Both policies reject revocation reported by the platform. With network
/// fetching disabled, the platform may lack evidence of a revocation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RevocationUnknownPolicy {
    /// Permit an otherwise valid path under the platform's soft-fail policy.
    #[default]
    Allow,
    /// Require a positive revocation response.
    Reject,
}

#[derive(Clone, Copy)]
struct NativePolicy {
    revocation_unknown: RevocationUnknownPolicy,
    #[cfg(all(test, any(windows, target_os = "macos")))]
    test_anchor: Option<&'static [u8]>,
    allowed: bool,
    timeout_ms: NonZeroU32,
}

/// Server authentication with system trust. Clones share the same root
/// snapshot updates and distrust policy. There is no implicit system I/O
/// through `Default`.
///
/// All platforms use the supplied clock, SPKI policy and backend signature
/// capabilities. Linux verifies signatures with that backend and uses the
/// host's [`Revocation`] implementation (default [`NoRevocationCheck`]).
/// Windows and macOS use native trust evaluation and the blocking pool,
/// network setting and [`RevocationUnknownPolicy`]. Only Windows uses the
/// explicit URL timeout. Only Linux reloads system roots.
pub struct PlatformVerifier<
    C,
    B,
    K = SystemClock,
    D = SpkiDistrustList<MutexSynchronization>,
    R = NoRevocationCheck,
> {
    blocking: B,
    policy: NativePolicy,
    inner: Arc<Inner<C, K, D, R>>,
}

#[cfg(target_os = "linux")]
type Inner<C, K, D, R> = kasen_handshake::verify::WebPkiVerifier<
    C,
    linux::Roots,
    D,
    R,
    kasen_handshake::verify::NoTransparencyCheck,
    K,
>;

#[cfg(not(target_os = "linux"))]
struct Inner<C, K, D, R> {
    backend: C,
    clock: K,
    distrust: Arc<D>,
    generation: std::sync::Mutex<kasen_handshake::verify::TrustGeneration>,
    _revocation: R,
}

impl<C, B: Clone, K, D, R> Clone for PlatformVerifier<C, B, K, D, R> {
    fn clone(&self) -> Self {
        Self {
            blocking: self.blocking.clone(),
            policy: self.policy,
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<C, B> PlatformVerifier<C, B> {
    /// Pass the handshake signature backend and a host blocking pool.
    /// Uses the system clock, an initially empty SPKI list and the platform's
    /// revocation policy. Pass `()` for synchronous use only.
    ///
    /// # Errors
    /// Returns [`LoadRootsError`] if Linux system roots cannot be loaded.
    pub fn new(backend: C, blocking: B) -> Result<Self, LoadRootsError> {
        Self::from_parts(
            backend,
            blocking,
            SystemClock,
            SpkiDistrustList::default(),
            NoRevocationCheck,
        )
    }
}

impl<C, B, K, D, R> PlatformVerifier<C, B, K, D, R> {
    /// Uses the supplied clock and SPKI policy on every platform. The
    /// revocation extension is used only on Linux. Windows and macOS use
    /// their native revocation policies.
    ///
    /// # Errors
    /// Returns [`LoadRootsError`] if Linux system roots cannot be loaded.
    pub fn from_parts(
        backend: C,
        blocking: B,
        clock: K,
        distrust: D,
        revocation: R,
    ) -> Result<Self, LoadRootsError>
    where
        K: Clock,
        D: Distrust,
        R: Revocation,
    {
        #[cfg(target_os = "linux")]
        let inner = Inner::new(
            backend,
            linux::Roots::load()?,
            distrust,
            revocation,
            kasen_handshake::verify::NoTransparencyCheck,
            clock,
        );
        #[cfg(not(target_os = "linux"))]
        let inner = Inner {
            backend,
            clock,
            distrust: Arc::new(distrust),
            generation: Default::default(),
            _revocation: revocation,
        };
        Ok(Self {
            blocking,
            policy: NativePolicy {
                revocation_unknown: RevocationUnknownPolicy::Allow,
                #[cfg(all(test, any(windows, target_os = "macos")))]
                test_anchor: None,
                allowed: true,
                timeout_ms: const { NonZeroU32::new(15_000).unwrap() },
            },
            inner: Arc::new(inner),
        })
    }

    /// Sets the Windows and macOS policy for unknown revocation status.
    /// With [`RevocationUnknownPolicy::Reject`] and network fetching disabled,
    /// a cold revocation cache can cause verification to fail. Linux delegates
    /// this decision to the supplied [`Revocation`] implementation.
    #[must_use = "use the returned verifier to apply the policy"]
    pub fn with_revocation_unknown_policy(mut self, policy: RevocationUnknownPolicy) -> Self {
        self.policy.revocation_unknown = policy;
        self
    }

    /// Allows OS network retrieval (the default) or restricts it to cached
    /// data. Linux verification never fetches certificates.
    #[must_use = "use the returned verifier to apply the policy"]
    pub fn with_network_fetch_allowed(mut self, allowed: bool) -> Self {
        self.policy.allowed = allowed;
        self
    }

    /// Sets the Windows URL retrieval timeout in milliseconds (default 15 s).
    /// macOS manages its own retrieval timeouts. Linux does no retrieval.
    #[must_use = "use the returned verifier to apply the policy"]
    pub fn with_url_retrieval_timeout_ms(mut self, timeout: NonZeroU32) -> Self {
        self.policy.timeout_ms = timeout;
        self
    }

    /// The shared refusal policy, for updating its data.
    pub fn distrust(&self) -> &D {
        #[cfg(target_os = "linux")]
        {
            self.inner.distrust()
        }
        #[cfg(not(target_os = "linux"))]
        {
            &self.inner.distrust
        }
    }

    /// Re-reads Linux roots before atomically publishing a replacement.
    /// In-progress verifications retain their snapshot. On Windows and
    /// macOS the OS owns the store. Call this after a trust change to
    /// invalidate all prior tickets, including tickets from verifications
    /// already in progress. The next full handshake consults the OS.
    ///
    /// # Errors
    /// On [`LoadRootsError`] the previous snapshot remains installed.
    pub fn reload(&self) -> Result<(), LoadRootsError> {
        #[cfg(target_os = "linux")]
        self.inner.anchors().reload()?;
        #[cfg(any(windows, target_os = "macos"))]
        self.inner
            .generation
            .with(|current| *current = Default::default());
        Ok(())
    }
}

fn check_input<E: std::error::Error + CallsForAlert + 'static>(
    entries: &[CertificateEntry<Bytes>],
) -> Result<(), VerifyError<E>> {
    if entries.is_empty() {
        return Err(VerifyError::NoCertificate);
    }
    for (index, entry) in entries.iter().enumerate() {
        x509::spki(entry.data()).ok_or(VerifyError::Malformed { index })?;
    }
    Ok(())
}
