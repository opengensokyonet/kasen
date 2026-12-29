use super::{
    UnsolicitedExtensionError,
    certificate::{
        CheckCertificateRequestError, ServerSignatureError, VerifyServerCertificateError,
    },
    encrypted_extensions::CheckEncryptedExtensionsError,
    server_hello::{
        CheckRetriedServerHelloError, HelloFieldError, RetryRequestError, ServerHelloError,
    },
};
use crate::{
    alert::AlertDescription, cipher_suite::CipherSuite, extension::ExtensionType,
    version::ProtocolVersion,
};
use nitori_crypto::{NamedGroup, SignatureScheme};

fn assert_alert<F>(error: F, alert: fn(&F) -> AlertDescription, expected: AlertDescription) {
    assert_eq!(alert(&error), expected);
}

/// Every failure a check decides by itself, with the alert it calls for;
/// the failures that wrap a source have the source's.
#[test]
fn each_failure_of_a_check_calls_for_its_alert() {
    use AlertDescription as A;
    let extension = ExtensionType::EARLY_DATA;
    let unsolicited = UnsolicitedExtensionError { extension };
    let group = NamedGroup::X25519;
    let suite = CipherSuite::TLS_AES_128_GCM_SHA256;

    assert_alert(unsolicited, |e| e.alert(), A::UNSUPPORTED_EXTENSION);
    for (version, alert) in [
        (None, A::PROTOCOL_VERSION),
        (Some(ProtocolVersion::TLS_1_2), A::ILLEGAL_PARAMETER),
    ] {
        assert_alert(HelloFieldError::Version { version }, |e| e.alert(), alert);
    }
    assert_alert(
        HelloFieldError::Unsolicited {
            source: unsolicited,
        },
        HelloFieldError::alert,
        A::UNSUPPORTED_EXTENSION,
    );
    for error in [
        HelloFieldError::SessionIdEcho,
        HelloFieldError::UnofferedSuite { suite },
    ] {
        assert_alert(error, HelloFieldError::alert, A::ILLEGAL_PARAMETER);
    }
    for error in [
        RetryRequestError::RetryGroup { group },
        RetryRequestError::RetryWithoutChange,
    ] {
        assert_alert(error, RetryRequestError::alert, A::ILLEGAL_PARAMETER);
    }
    assert_alert(
        ServerHelloError::MissingServerShare,
        ServerHelloError::alert,
        A::MISSING_EXTENSION,
    );
    for error in [
        ServerHelloError::UnsharedGroup { group },
        ServerHelloError::PskHash,
        ServerHelloError::PskWithoutServerShare,
    ] {
        assert_alert(error, ServerHelloError::alert, A::ILLEGAL_PARAMETER);
    }
    assert_alert(
        CheckRetriedServerHelloError::SecondRetry,
        CheckRetriedServerHelloError::alert,
        A::UNEXPECTED_MESSAGE,
    );
    assert_alert(
        CheckRetriedServerHelloError::RetrySuite { suite },
        CheckRetriedServerHelloError::alert,
        A::ILLEGAL_PARAMETER,
    );
    for (error, alert) in [
        (
            CheckEncryptedExtensionsError::Unsolicited {
                source: unsolicited,
            },
            A::UNSUPPORTED_EXTENSION,
        ),
        (
            CheckEncryptedExtensionsError::MissingTransportParameters,
            A::MISSING_EXTENSION,
        ),
        (
            CheckEncryptedExtensionsError::NoApplicationProtocol,
            A::NO_APPLICATION_PROTOCOL,
        ),
        (
            CheckEncryptedExtensionsError::UnofferedProtocol,
            A::ILLEGAL_PARAMETER,
        ),
        (
            CheckEncryptedExtensionsError::EarlyDataWithoutPsk,
            A::ILLEGAL_PARAMETER,
        ),
        (
            CheckEncryptedExtensionsError::EarlyDataCipherSuite { suite },
            A::ILLEGAL_PARAMETER,
        ),
        (
            CheckEncryptedExtensionsError::EarlyDataApplicationProtocol,
            A::ILLEGAL_PARAMETER,
        ),
    ] {
        assert_alert(error, CheckEncryptedExtensionsError::alert, alert);
    }
    assert_alert(
        CheckCertificateRequestError::CertificateRequestContext,
        CheckCertificateRequestError::alert,
        A::ILLEGAL_PARAMETER,
    );
    // The verifier's failure is never made here, so `!` stands for it.
    assert_alert(
        VerifyServerCertificateError::<!>::CertificateRequestContext,
        VerifyServerCertificateError::alert,
        A::ILLEGAL_PARAMETER,
    );
    assert_alert(
        VerifyServerCertificateError::<!>::NoCertificate,
        VerifyServerCertificateError::alert,
        A::DECODE_ERROR,
    );
    assert_alert(
        VerifyServerCertificateError::<!>::Unsolicited {
            source: unsolicited,
        },
        VerifyServerCertificateError::alert,
        A::UNSUPPORTED_EXTENSION,
    );
    assert_alert(
        ServerSignatureError::UnofferedScheme {
            scheme: SignatureScheme::ED25519,
        },
        ServerSignatureError::alert,
        A::ILLEGAL_PARAMETER,
    );
}

mod record;
