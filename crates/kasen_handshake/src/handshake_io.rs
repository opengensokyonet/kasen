//! Waiting for services and reporting failures in both handshake functions.

use crate::handshake::{HandshakeError, RunHandshakeError};

use crate::{
    message::{
        certificate::{
            Certificate, CertificateEntry, CertificateList, InvalidCertificateEntryError,
            InvalidCertificateError, codec::write_certificate,
        },
        certificate_verify::{CertificateVerify, codec::write_certificate_verify},
    },
    vector::LengthOutOfRangeError,
};
use alloc::vec::Vec;
use bytes::Bytes;
use nitori_crypto::{Signature, SignatureScheme};

pub(crate) fn encode_certificate<E>(
    certificates: &[Bytes],
    entry: impl FnOnce(InvalidCertificateEntryError) -> E,
    chain: impl FnOnce(InvalidCertificateError) -> E,
) -> Result<Bytes, E> {
    let entries = certificates
        .iter()
        .map(|certificate| CertificateEntry::new(certificate.clone(), Vec::new()))
        .collect::<Result<Vec<_>, _>>()
        .map_err(entry)?;
    let certificate =
        Certificate::new(Bytes::new(), CertificateList::X509(entries)).map_err(chain)?;
    Ok(encode(certificate.encoded_len(), |sink| {
        write_certificate(sink, &certificate);
    }))
}

pub(crate) fn encode_certificate_verify(
    scheme: SignatureScheme,
    signature: &Signature,
) -> Result<Bytes, LengthOutOfRangeError> {
    let verify = CertificateVerify::new(scheme, Bytes::copy_from_slice(signature.as_bytes()))?;
    Ok(encode(verify.encoded_len(), |sink| {
        write_certificate_verify(sink, &verify);
    }))
}

pub(crate) fn encode(len: usize, write: impl FnOnce(&mut Vec<u8>)) -> Bytes {
    let mut encoded = Vec::with_capacity(len);
    write(&mut encoded);
    Bytes::from(encoded)
}

pub(crate) fn alert<F, E>(source: F) -> HandshakeError<F, E> {
    HandshakeError::Alert { source }
}

pub(crate) fn transport<F, E>(source: E) -> HandshakeError<F, E> {
    HandshakeError::Transport { source }
}

/// Take a ready answer even on a close. Borrow the connection only while
/// polling for a close, and drop the service as soon as the wait ends.
macro_rules! unless_closed {
    ($io:ident, $connection:ident, $service:expr) => {{
        use core::{future::poll_fn, pin::pin, task::Poll};

        let mut service = pin!($service);
        poll_fn(|cx| match service.as_mut().poll(cx) {
            Poll::Ready(answer) => Poll::Ready(Ok(answer)),
            Poll::Pending => $io
                .with(|view| $connection::poll_closing(view.into_pin(), cx))
                .map(Err),
        })
        .await
        .map_err($crate::handshake_io::transport)?
    }};
}
pub(crate) use unless_closed;

/// Check for a prior close and report the failure on the same view.
macro_rules! finish_handshake {
    ($io:ident, $connection:ident, $completed:expr, $error:expr) => {{
        let error = $error.map(alloc::sync::Arc::new, |error| error);
        let closed = $io.with(|view| {
            let mut view = view.into_pin();
            let closed = $connection::closed(view.as_mut());
            if closed.is_none() {
                $connection::fail(view, &error);
            }
            closed
        });
        $crate::handshake_io::outcome($completed, closed, error)
    }};
}
pub(crate) use finish_handshake;

/// A prior close supersedes a local failure, but preserves the original
/// transport error. After completion the close itself ends the run normally.
pub(crate) fn outcome<R, F, E>(
    completed: bool,
    closed: Option<E>,
    error: HandshakeError<F, E>,
) -> Result<(), RunHandshakeError<R, F, E>> {
    let source = match (closed, error) {
        (Some(_), _) if completed => return Ok(()),
        (Some(source), HandshakeError::Alert { .. } | HandshakeError::ProtocolViolation { .. }) => {
            transport(source)
        }
        (_, error) => error,
    };
    Err(RunHandshakeError::Handshake { source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::ProtocolViolationError;

    #[test]
    fn a_prior_close_supersedes_a_violation_but_keeps_a_transport_error() {
        let violation = HandshakeError::ProtocolViolation {
            source: ProtocolViolationError::PostHandshakeCertificateRequest,
        };
        for (error, expected) in [(violation, "closed"), (transport("read"), "read")] {
            let Err(RunHandshakeError::Handshake { source }) =
                outcome::<(), (), _>(false, Some("closed"), error)
            else {
                panic!("expected a handshake failure");
            };
            assert_eq!(source.transport(), Some(&expected));
        }
    }
}
