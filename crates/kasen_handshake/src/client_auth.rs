//! Handshake-time client authentication over TLS records (RFC 8446
//! §§4.3.2, 4.4.2, 4.4.3). The server's verifier owns client trust policy.
//! A verified chain authenticates the peer only after CertificateVerify
//! and Finished have both succeeded.

use crate::{
    alert::{AlertDescription as Alert, CallsForAlert},
    code_point::CodePointList,
    extension::{BlockEntry, ExtensionType},
    message::{
        HandshakeMessage,
        certificate::{
            CertificateFormat, InvalidCertificateEntryError, InvalidCertificateError,
            codec::{ReadCertificateError, read_certificate},
        },
        certificate_request::{
            CertificateRequest, CertificateRequestExtension as Extension,
            InvalidCertificateRequestError,
        },
        certificate_verify::codec::read_certificate_verify,
    },
    schedule::{CertificateVerifyContent, CertificateVerifyError},
    server::identity::CertifiedKey,
    vector::LengthOutOfRangeError,
    verify::{SubjectPublicKey, certificate_signature_allowed, public_key::SchemeKeyMismatchError},
};
use alloc::{boxed::Box, sync::Arc, vec, vec::Vec};
use bytes::Bytes;
use core::{error::Error, fmt, pin::Pin};
use nitori_crypto::{Signature, SignatureScheme, SignatureVerify, SigningKey};
use snafu::{ResultExt, Snafu};

/// A failure while requesting, presenting or verifying a client certificate.
#[derive(Debug, Snafu)]
#[snafu(module)]
pub enum ClientAuthError {
    /// The backend's scheme list cannot be sent.
    #[snafu(display("invalid client authentication signature scheme list"))]
    Schemes {
        /// The length constraint.
        source: LengthOutOfRangeError,
    },
    /// The request could not be encoded.
    #[snafu(display("cannot encode CertificateRequest"))]
    Request {
        /// The encoding failure.
        source: InvalidCertificateRequestError,
    },
    /// A local certificate could not be sent.
    #[snafu(display("cannot encode client certificate entry"))]
    Entry {
        /// The encoding failure.
        source: InvalidCertificateEntryError,
    },
    /// The local chain could not be sent.
    #[snafu(display("cannot encode client certificate chain"))]
    Chain {
        /// The encoding failure.
        source: InvalidCertificateError,
    },
    /// The client signing key failed.
    #[snafu(display("client CertificateVerify signing failed"))]
    Signing {
        /// The signing key's failure.
        source: Box<dyn Error + Send + Sync>,
    },
    /// The signature is too long.
    #[snafu(display("cannot encode client CertificateVerify"))]
    SignatureLength {
        /// The length constraint.
        source: LengthOutOfRangeError,
    },
    /// The client's Certificate could not be decoded.
    #[snafu(display("invalid client Certificate"))]
    Certificate {
        /// The decoding failure.
        source: ReadCertificateError,
    },
    /// Handshake-time authentication requires an empty request context.
    #[snafu(display("nonempty client certificate request context"))]
    Context,
    /// The client sent an extension the request did not solicit.
    #[snafu(display("unsolicited client certificate extension {extension:?}"))]
    Unsolicited {
        /// The extension.
        extension: ExtensionType,
    },
    /// The client returned an empty list despite mandatory authentication.
    #[snafu(display("client certificate required"))]
    Required,
    /// The verifier rejected the client's chain.
    #[snafu(display("client certificate verifier rejected chain with {description:?}"))]
    Rejected {
        /// Alert selected by the verifier.
        description: Alert,
    },
    /// The signature scheme does not fit the verified key.
    #[snafu(display("client CertificateVerify scheme does not fit the key"))]
    SchemeKey {
        /// The mismatch.
        source: SchemeKeyMismatchError,
    },
    /// The client's CertificateVerify was invalid.
    #[snafu(display("client CertificateVerify rejected"))]
    CertificateVerify {
        /// Decoding, scheme or signature failure.
        source: CertificateVerifyError,
    },
}

impl ClientAuthError {
    /// The fatal alert to send to the peer.
    pub fn alert(&self) -> Alert {
        match self {
            Self::Schemes { .. }
            | Self::Request { .. }
            | Self::Entry { .. }
            | Self::Chain { .. }
            | Self::Signing { .. }
            | Self::SignatureLength { .. } => Alert::INTERNAL_ERROR,
            Self::Certificate { source } => source.alert(),
            Self::Context => Alert::ILLEGAL_PARAMETER,
            Self::Unsolicited { .. } => Alert::UNSUPPORTED_EXTENSION,
            Self::Required => Alert::CERTIFICATE_REQUIRED,
            Self::Rejected {
                description: Alert::CLOSE_NOTIFY | Alert::USER_CANCELED,
            } => Alert::BAD_CERTIFICATE,
            Self::Rejected { description } => *description,
            Self::SchemeKey { source } => source.alert(),
            Self::CertificateVerify { source } => source.alert(),
        }
    }
}
impl CallsForAlert for ClientAuthError {
    fn alert(&self) -> Alert {
        self.alert()
    }
}

type Signing<'a> = Pin<Box<dyn Future<Output = Result<Signature, ClientAuthError>> + Send + 'a>>;
trait Credential: Send + Sync {
    fn certificates(&self) -> &[Bytes];
    fn schemes(&self) -> &[SignatureScheme];
    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Signing<'a>;
}
impl<K> Credential for CertifiedKey<K>
where
    K: SigningKey + Send + Sync + 'static,
    K::Error: Error + Send + Sync + 'static,
    for<'a> K::Signing<'a>: Send,
{
    fn certificates(&self) -> &[Bytes] {
        self.certificates()
    }
    fn schemes(&self) -> &[SignatureScheme] {
        self.key().schemes()
    }
    fn sign<'a>(&'a self, scheme: SignatureScheme, message: &'a [u8]) -> Signing<'a> {
        Box::pin(async move {
            self.key()
                .sign(scheme, message)
                .await
                .map_err(|source| ClientAuthError::Signing {
                    source: Box::new(source),
                })
        })
    }
}

/// One identity for a particular authenticated server. The caller must
/// authorize disclosing this chain to the configured target. The key is
/// shared through an Arc and its signing future is boxed only on demand,
/// keeping the choice of signer out of the record transport's type.
#[derive(Clone)]
pub struct ClientIdentity(Arc<dyn Credential>);

impl fmt::Debug for ClientIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientIdentity").finish_non_exhaustive()
    }
}

impl ClientIdentity {
    /// Present this chain and sign with the matching leaf key when requested.
    /// Supply the leaf followed by its intermediates. Omit the self-signed root CA.
    pub fn new<K>(identity: CertifiedKey<K>) -> Self
    where
        K: SigningKey + Send + Sync + 'static,
        K::Error: Error + Send + Sync + 'static,
        for<'a> K::Signing<'a>: Send,
    {
        Self(Arc::new(identity))
    }

    /// Select a signing scheme for a checked request. Send an empty
    /// Certificate on mismatch, including a certificate-signature mismatch.
    /// Every supplied certificate is checked, so include only the leaf and
    /// intermediates and omit the self-signed root CA.
    pub fn select(&self, request: &CertificateRequest<Bytes>) -> Option<SignatureScheme> {
        if !request.certificate_request_context().is_empty() {
            return None;
        }
        let offered = requested_schemes(request)?;
        let for_chain = request
            .extensions()
            .iter()
            .find_map(|entry| match entry {
                Extension::SignatureAlgorithmsCert(list) => Some(list.as_slice()),
                _ => None,
            })
            .unwrap_or(offered);
        let scheme = self.0.schemes().iter().copied().find(|scheme| {
            !crate::server::identity::NOT_FOR_CERTIFICATE_VERIFY.contains(&scheme.get())
                && offered.contains(scheme)
        })?;
        self.certificates()
            .iter()
            .all(|certificate| certificate_signature_allowed(certificate, for_chain))
            .then_some(scheme)
    }

    /// The local DER chain, leaf first.
    pub fn certificates(&self) -> &[Bytes] {
        self.0.certificates()
    }

    /// Sign the client's CertificateVerify transcript with the selected scheme.
    ///
    /// # Errors
    ///
    /// Returns the signing failure if the key cannot produce the signature.
    pub async fn sign(
        &self,
        scheme: SignatureScheme,
        content: &CertificateVerifyContent,
    ) -> Result<Signature, ClientAuthError> {
        self.0.sign(scheme, content.as_bytes()).await
    }
}

fn requested_schemes(request: &CertificateRequest<Bytes>) -> Option<&[SignatureScheme]> {
    request.extensions().iter().find_map(|entry| match entry {
        Extension::SignatureAlgorithms(list) => Some(list.as_slice()),
        _ => None,
    })
}

type Verify = dyn Fn(&[Bytes]) -> Result<SubjectPublicKey, Alert> + Send + Sync;

/// Server policy for a fresh client authentication on every connection.
/// The verifier must validate the DER chain for TLS client authentication,
/// including trust, validity, key usage and any application-specific identity
/// checks. Return the verified leaf's public key or a fatal certificate alert.
/// The callback is shared through an Arc so different policies have one
/// representation in record settings.
#[derive(Clone)]
pub struct ServerClientAuth {
    mandatory: bool,
    verify: Arc<Verify>,
}
impl fmt::Debug for ServerClientAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerClientAuth")
            .field("mandatory", &self.mandatory)
            .finish_non_exhaustive()
    }
}

impl ServerClientAuth {
    /// Require a nonempty verified chain.
    pub fn required(
        verify: impl Fn(&[Bytes]) -> Result<SubjectPublicKey, Alert> + Send + Sync + 'static,
    ) -> Self {
        Self {
            mandatory: true,
            verify: Arc::new(verify),
        }
    }

    /// Accept an empty chain. A presented chain must still verify.
    pub fn optional(
        verify: impl Fn(&[Bytes]) -> Result<SubjectPublicKey, Alert> + Send + Sync + 'static,
    ) -> Self {
        Self {
            mandatory: false,
            verify: Arc::new(verify),
        }
    }

    /// Request the schemes the backend can verify, with an empty context.
    ///
    /// # Errors
    ///
    /// Fails if the supported schemes cannot form a valid request.
    pub fn request(
        &self,
        backend: &impl SignatureVerify,
    ) -> Result<CertificateRequest<Bytes>, ClientAuthError> {
        let schemes = CodePointList::new(backend.signature_schemes().to_vec())
            .context(client_auth_error::SchemesSnafu)?;
        CertificateRequest::new(Bytes::new(), vec![Extension::SignatureAlgorithms(schemes)])
            .context(client_auth_error::RequestSnafu)
    }

    /// Check the response to the handshake-time request. An empty response
    /// is represented by None only when authentication is optional.
    ///
    /// # Errors
    ///
    /// Fails for an invalid response, a required but absent chain, or a
    /// chain that the configured verifier rejects.
    pub fn certificate(
        &self,
        message: &HandshakeMessage,
    ) -> Result<Option<VerifiedClientCertificate>, ClientAuthError> {
        let response = read_certificate(&mut message.encoded().clone(), CertificateFormat::X509)
            .context(client_auth_error::CertificateSnafu)?;
        if !response.certificate_request_context().is_empty() {
            return Err(ClientAuthError::Context);
        }
        let entries = response.certificates().entries();
        if entries.is_empty() {
            return if self.mandatory {
                Err(ClientAuthError::Required)
            } else {
                Ok(None)
            };
        }
        if let Some(extension) = entries.iter().flat_map(|entry| entry.extensions()).next() {
            return Err(ClientAuthError::Unsolicited {
                extension: extension.extension_type(),
            });
        }
        let chain: Vec<_> = entries.iter().map(|entry| entry.data().clone()).collect();
        let key = (self.verify)(&chain)
            .map_err(|description| ClientAuthError::Rejected { description })?;
        Ok(Some(VerifiedClientCertificate { chain, key }))
    }
}

/// A chain accepted by the verifier, still awaiting proof of key possession.
pub struct VerifiedClientCertificate {
    chain: Vec<Bytes>,
    key: SubjectPublicKey,
}

impl VerifiedClientCertificate {
    /// Check the client's signature against the requested schemes and the
    /// verified leaf key. The returned chain still requires a valid Finished.
    ///
    /// # Errors
    ///
    /// Fails if the message is malformed, the scheme was not offered or
    /// does not fit the key, or the signature is invalid.
    pub fn certificate_verify(
        self,
        backend: &impl SignatureVerify,
        request: &CertificateRequest<Bytes>,
        content: &CertificateVerifyContent,
        message: &HandshakeMessage,
    ) -> Result<Vec<Bytes>, ClientAuthError> {
        use client_auth_error::*;
        let verify = read_certificate_verify(&mut message.encoded().as_ref())
            .map_err(|source| CertificateVerifyError::Read { source })
            .context(CertificateVerifySnafu)?;
        let scheme = verify.algorithm();
        let supported = backend
            .signature_scheme(scheme)
            .filter(|_| requested_schemes(request).is_some_and(|offered| offered.contains(&scheme)))
            .ok_or(CertificateVerifyError::UnsupportedScheme { scheme })
            .context(CertificateVerifySnafu)?;
        self.key
            .check_certificate_verify_scheme(scheme)
            .context(SchemeKeySnafu)?;
        backend
            .verify(
                supported,
                self.key.key(),
                content.as_bytes(),
                verify.signature(),
            )
            .map_err(|source| CertificateVerifyError::Signature { source })
            .context(CertificateVerifySnafu)?;
        Ok(self.chain)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{concat, extension, message, vector};
    use core::future::{Ready, ready};
    use nitori_crypto::SchemeNotForKeyError;
    use nitori_crypto_aws_lc::AwsLcBackend;

    #[test]
    fn context_and_extensions_checked_before_optional_trust_policy() {
        let auth = ServerClientAuth::optional(|_| panic!("unexpected callback"));
        let entry = concat(&[&vector(3, &[1]), &vector(2, &extension(5, &[1]))]);
        let certificate = |context: &[u8], entries: &[u8]| {
            let body = concat(&[&vector(1, context), &vector(3, entries)]);
            HandshakeMessage::from_encoded(message(11, &body).into())
        };
        assert!(auth.certificate(&certificate(&[], &[])).unwrap().is_none());
        let Err(error) = auth.certificate(&certificate(&[1], &[])) else {
            panic!()
        };
        assert_eq!(error.alert(), Alert::ILLEGAL_PARAMETER);
        assert!(matches!(error, ClientAuthError::Context));
        let Err(error) = auth.certificate(&certificate(&[], &entry)) else {
            panic!()
        };
        assert_eq!(error.alert(), Alert::UNSUPPORTED_EXTENSION);
        assert!(
            matches!(error, ClientAuthError::Unsolicited { extension } if extension.get() == 5)
        );
    }

    #[test]
    fn mandatory_request_sends_only_the_supported_schemes() {
        let auth = ServerClientAuth::required(|_| panic!("unexpected callback"));
        let request = auth.request(&AwsLcBackend).unwrap();
        assert!(request.certificate_request_context().is_empty());
        let [Extension::SignatureAlgorithms(list)] = request.extensions() else {
            panic!()
        };
        assert_eq!(list.as_slice(), AwsLcBackend.signature_schemes());
        let empty = HandshakeMessage::from_encoded(message(11, &[0; 4]).into());
        let Err(error) = auth.certificate(&empty) else {
            panic!()
        };
        assert_eq!(error.alert(), Alert::CERTIFICATE_REQUIRED);
        assert!(matches!(error, ClientAuthError::Required));
    }

    struct Rsa;
    impl SigningKey for Rsa {
        type Error = SchemeNotForKeyError;
        type Signing<'a> = Ready<Result<Signature, Self::Error>>;
        fn schemes(&self) -> &[SignatureScheme] {
            &[
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ]
        }
        fn sign<'a>(&'a self, scheme: SignatureScheme, _: &'a [u8]) -> Self::Signing<'a> {
            ready(Err(SchemeNotForKeyError { scheme }))
        }
    }

    #[test]
    fn request_selects_legal_proof_and_chain_algorithms_independently() {
        let leaf = Bytes::from_static(include_bytes!("../testdata/docsrs/docsrs-com.der"));
        let identity = ClientIdentity::new(CertifiedKey::new(vec![leaf], Rsa).unwrap());
        let request = |schemes, certificates| {
            CertificateRequest::new(
                Bytes::new(),
                vec![
                    Extension::SignatureAlgorithms(CodePointList::new(schemes).unwrap()),
                    Extension::SignatureAlgorithmsCert(CodePointList::new(certificates).unwrap()),
                ],
            )
            .unwrap()
        };
        let pkcs = SignatureScheme::RSA_PKCS1_SHA256;
        let pss = SignatureScheme::RSA_PSS_RSAE_SHA256;
        assert_eq!(identity.select(&request(vec![pkcs], vec![pkcs])), None);
        assert_eq!(identity.select(&request(vec![pss], vec![pss])), None);
        assert_eq!(
            identity.select(&request(vec![pkcs, pss], vec![pkcs])),
            Some(pss)
        );
    }
}
