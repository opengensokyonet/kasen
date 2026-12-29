//! The server's certificate messages, when it authenticates with a
//! certificate: CertificateRequest, Certificate and CertificateVerify, each
//! a method of the state before it.
//!
//! The states hold the key schedule, the record of the offer and the verified
//! key, so none of the three can be taken from another connection, and no
//! step can be left out: only [`AwaitingServerCertificateVerify`] leads to
//! the server's Finished.

use super::{UnsolicitedExtensionError, check_extensions, client_hello::Offered};
use crate::{
    alert::{AlertDescription, CallsForAlert},
    crypto::TlsCrypto,
    extension::BlockEntry,
    message::{
        HandshakeMessage,
        certificate::{
            CertificateEntry, CertificateFormat,
            codec::{ReadCertificateError, read_certificate},
        },
        certificate_request::{
            CertificateRequest,
            codec::{ReadCertificateRequestError, read_certificate_request},
        },
        certificate_verify::codec::read_certificate_verify,
    },
    schedule::{Authenticated, AwaitingCertificateAuthentication, CertificateVerifyError},
    verify::{CertificateVerifier, SubjectPublicKey, public_key::SchemeKeyMismatchError},
};
use bytes::Bytes;
use nitori_crypto::SignatureScheme;
use snafu::{ResultExt, Snafu};

/// A CertificateRequest may not be answered.
#[derive(Debug, Snafu)]
#[snafu(module(certificate_request_error), visibility(pub(crate)))]
pub enum CheckCertificateRequestError {
    /// The message is not a CertificateRequest.
    #[snafu(display("CertificateRequest read failed"))]
    Read {
        /// The failure.
        source: ReadCertificateRequestError,
    },
    /// The request has a certificate_request_context, which only
    /// post-handshake authentication uses (RFC 9846 §4.4.2).
    #[snafu(display("CertificateRequest has a certificate_request_context"))]
    CertificateRequestContext,
}

impl CheckCertificateRequestError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Read { source } => source.alert(),
            Self::CertificateRequestContext => AlertDescription::ILLEGAL_PARAMETER,
        }
    }
}

/// The server's Certificate does not authenticate it.
///
/// `V` is the failure of the certificate verifier.
#[derive(Debug, Snafu)]
#[snafu(module(server_certificate_error), visibility(pub(crate)))]
pub enum VerifyServerCertificateError<V> {
    /// The message is not a Certificate.
    #[snafu(display("Certificate read failed"))]
    Read {
        /// The failure.
        source: ReadCertificateError,
    },
    /// The certificate_request_context is not empty, as it is in server
    /// authentication (RFC 9846 §4.5.1).
    #[snafu(display("server Certificate has a certificate_request_context"))]
    CertificateRequestContext,
    /// The certificate_list is empty (RFC 9846 §4.5.1.3).
    #[snafu(display("server Certificate is empty"))]
    NoCertificate,
    /// An entry carries an extension the ClientHello did not offer
    /// (RFC 9846 §4.5.1).
    #[snafu(display("Certificate entry extension"))]
    Unsolicited {
        /// The extension.
        source: UnsolicitedExtensionError,
    },
    /// The certificate chain does not authenticate the server.
    #[snafu(display("server certificate rejected"))]
    Verify {
        /// The failure.
        source: V,
    },
}

impl<V: CallsForAlert> VerifyServerCertificateError<V> {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Read { source } => source.alert(),
            Self::CertificateRequestContext => AlertDescription::ILLEGAL_PARAMETER,
            Self::NoCertificate => AlertDescription::DECODE_ERROR,
            Self::Unsolicited { source } => source.alert(),
            Self::Verify { source } => source.alert(),
        }
    }
}

/// The server's CertificateVerify does not authenticate it with the key of
/// its verified certificate.
#[derive(Debug, Snafu)]
#[snafu(module(server_signature_error), visibility(pub(crate)))]
pub enum ServerSignatureError {
    /// The scheme was not offered in the ClientHello.
    #[snafu(display("CertificateVerify uses {scheme:?}, which was not offered"))]
    UnofferedScheme {
        /// The scheme.
        scheme: SignatureScheme,
    },
    /// The scheme does not fit the certificate's key.
    #[snafu(display("CertificateVerify scheme does not fit the key"))]
    SchemeKey {
        /// The failure.
        source: SchemeKeyMismatchError,
    },
    /// The message or its signature.
    #[snafu(display("CertificateVerify rejected"))]
    CertificateVerify {
        /// The failure.
        source: CertificateVerifyError,
    },
}

impl ServerSignatureError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::UnofferedScheme { .. } => AlertDescription::ILLEGAL_PARAMETER,
            Self::SchemeKey { source } => source.alert(),
            Self::CertificateVerify { source } => source.alert(),
        }
    }
}

/// What the certificate messages are checked with: the key schedule up to
/// here and what the ClientHello offered.
struct Expecting<C: TlsCrypto> {
    handshake: AwaitingCertificateAuthentication<C>,
    offered: Offered,
}

/// A client whose server authenticates with a certificate: the next message
/// is a CertificateRequest or the Certificate.
pub struct AwaitingServerCertificate<C: TlsCrypto> {
    expecting: Expecting<C>,
}

/// A client whose server has asked for its certificate: the next message is
/// the server's Certificate.
pub struct AwaitingServerCertificateAfterRequest<C: TlsCrypto> {
    expecting: Expecting<C>,
    request: CertificateRequest<Bytes>,
}

/// A client that has verified the server's certificate chain for the target
/// of its ClientHello: the next message is the CertificateVerify.
pub struct AwaitingServerCertificateVerify<C: TlsCrypto> {
    expecting: Expecting<C>,
    key: SubjectPublicKey,
    certificate_requested: bool,
}

/// A server that has authenticated with its certificate.
pub struct AuthenticatedServer<C: TlsCrypto> {
    /// The key schedule, which takes the server's Finished.
    pub handshake: Authenticated<C>,
    /// The key of the server's leaf certificate.
    pub identity: SubjectPublicKey,
    /// Whether the server asked for a certificate: the client then sends a
    /// Certificate, its certificate_request_context empty, before its
    /// Finished (RFC 9846 §4.5.1).
    pub certificate_requested: bool,
}

impl<C: TlsCrypto> AwaitingServerCertificate<C> {
    pub(super) fn new(handshake: AwaitingCertificateAuthentication<C>, offered: Offered) -> Self {
        Self {
            expecting: Expecting { handshake, offered },
        }
    }

    /// What the hello the server answered offered.
    pub fn offered(&self) -> &Offered {
        &self.expecting.offered
    }
}

impl<C: TlsCrypto + Clone> AwaitingServerCertificate<C> {
    /// Checks a CertificateRequest of the handshake, whose
    /// certificate_request_context is empty (RFC 9846 §4.4.2), and adds it to
    /// the transcript. A second one is not accepted.
    ///
    /// # Errors
    ///
    /// [`CheckCertificateRequestError`].
    pub fn certificate_request(
        self,
        message: &HandshakeMessage,
    ) -> Result<AwaitingServerCertificateAfterRequest<C>, CheckCertificateRequestError> {
        use certificate_request_error::*;
        let request =
            read_certificate_request(&mut message.encoded().clone()).context(ReadSnafu)?;
        if !request.certificate_request_context().is_empty() {
            return CertificateRequestContextSnafu.fail();
        }
        let Expecting { handshake, offered } = self.expecting;
        Ok(AwaitingServerCertificateAfterRequest {
            expecting: Expecting {
                handshake: handshake.add(message.encoded()),
                offered,
            },
            request,
        })
    }

    /// Checks the server's Certificate, when it sent no CertificateRequest,
    /// and adds it to the transcript: an empty certificate_request_context, at
    /// least one certificate, only offered extensions on the entries, and a
    /// chain `verifier` accepts for the target of the ClientHello.
    ///
    /// # Errors
    ///
    /// [`VerifyServerCertificateError`].
    pub fn certificate<V: CertificateVerifier>(
        self,
        verifier: &V,
        message: &HandshakeMessage,
    ) -> impl Future<
        Output = Result<AwaitingServerCertificateVerify<C>, VerifyServerCertificateError<V::Error>>,
    > {
        self.certificate_with_chain(verifier, message, |_| {})
    }

    /// As [`Self::certificate`], exposing the chain after verification.
    /// The peer is authenticated only after CertificateVerify and Finished.
    ///
    /// # Errors
    ///
    /// [`VerifyServerCertificateError`].
    pub fn certificate_with_chain<V: CertificateVerifier>(
        self,
        verifier: &V,
        message: &HandshakeMessage,
        chain: impl FnOnce(&[CertificateEntry<Bytes>]),
    ) -> impl Future<
        Output = Result<AwaitingServerCertificateVerify<C>, VerifyServerCertificateError<V::Error>>,
    > {
        verify_certificate(self.expecting, false, verifier, message, chain)
    }
}

impl<C: TlsCrypto + Clone> AwaitingServerCertificateAfterRequest<C> {
    /// The request, for choosing a certificate.
    pub fn request(&self) -> &CertificateRequest<Bytes> {
        &self.request
    }

    /// The server's Certificate, checked as by
    /// [`AwaitingServerCertificate::certificate`].
    ///
    /// # Errors
    ///
    /// [`VerifyServerCertificateError`].
    pub fn certificate<V: CertificateVerifier>(
        self,
        verifier: &V,
        message: &HandshakeMessage,
    ) -> impl Future<
        Output = Result<AwaitingServerCertificateVerify<C>, VerifyServerCertificateError<V::Error>>,
    > {
        self.certificate_with_chain(verifier, message, |_| {})
    }

    /// As [`AwaitingServerCertificate::certificate_with_chain`] after
    /// a CertificateRequest.
    ///
    /// # Errors
    ///
    /// [`VerifyServerCertificateError`].
    pub fn certificate_with_chain<V: CertificateVerifier>(
        self,
        verifier: &V,
        message: &HandshakeMessage,
        chain: impl FnOnce(&[CertificateEntry<Bytes>]),
    ) -> impl Future<
        Output = Result<AwaitingServerCertificateVerify<C>, VerifyServerCertificateError<V::Error>>,
    > {
        verify_certificate(self.expecting, true, verifier, message, chain)
    }
}

#[expect(
    clippy::manual_async_fn,
    reason = "an `async fn` would hold the key schedule twice"
)]
fn verify_certificate<C: TlsCrypto + Clone, V: CertificateVerifier>(
    expecting: Expecting<C>,
    certificate_requested: bool,
    verifier: &V,
    message: &HandshakeMessage,
    chain: impl FnOnce(&[CertificateEntry<Bytes>]),
) -> impl Future<
    Output = Result<AwaitingServerCertificateVerify<C>, VerifyServerCertificateError<V::Error>>,
> {
    // A block, not an `async fn`, which would hold the key schedule twice.
    async move {
        use server_certificate_error::*;
        let certificate = read_certificate(&mut message.encoded().clone(), CertificateFormat::X509)
            .context(ReadSnafu)?;
        if !certificate.certificate_request_context().is_empty() {
            return CertificateRequestContextSnafu.fail();
        }
        if certificate.certificates().entries().is_empty() {
            return NoCertificateSnafu.fail();
        }
        for entry in certificate.certificates().entries() {
            check_extensions(
                entry.extensions().iter().map(BlockEntry::extension_type),
                expecting.offered.extensions(),
                None,
            )
            .context(UnsolicitedSnafu)?;
        }
        let key = verifier
            .verify(
                expecting.offered.target(),
                certificate.certificates().entries(),
            )
            .await
            .map_err(|source| VerifyServerCertificateError::Verify { source })?;
        chain(certificate.certificates().entries());
        let Expecting { handshake, offered } = expecting;
        Ok(AwaitingServerCertificateVerify {
            expecting: Expecting {
                handshake: handshake.add(message.encoded()),
                offered,
            },
            key,
            certificate_requested,
        })
    }
}

impl<C: TlsCrypto + Clone> AwaitingServerCertificateVerify<C> {
    /// Checks the server's CertificateVerify over the transcript up to its
    /// Certificate with the verified key, and adds it: its scheme was offered
    /// and fits the key, and the signature verifies (RFC 9846 §4.5.2).
    ///
    /// # Errors
    ///
    /// [`ServerSignatureError`].
    pub fn certificate_verify(
        self,
        message: &HandshakeMessage,
    ) -> Result<AuthenticatedServer<C>, ServerSignatureError> {
        use server_signature_error::*;
        let Self {
            expecting: Expecting { handshake, offered },
            key,
            certificate_requested,
        } = self;
        let encoded = message.encoded().as_ref();
        let scheme = read_certificate_verify(&mut { encoded })
            .map_err(|source| CertificateVerifyError::Read { source })
            .context(CertificateVerifySnafu)?
            .algorithm();
        if !offered.signature_schemes().contains(&scheme) {
            return UnofferedSchemeSnafu { scheme }.fail();
        }
        key.check_certificate_verify_scheme(scheme)
            .context(SchemeKeySnafu)?;
        let handshake = handshake
            .verify_certificate_verify(message, key.key())
            .context(CertificateVerifySnafu)?;
        Ok(AuthenticatedServer {
            handshake,
            identity: key,
            certificate_requested,
        })
    }
}
