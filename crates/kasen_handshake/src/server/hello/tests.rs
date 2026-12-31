use super::{CheckedClientHello, ClientHelloError, ClientHelloRequirementError};
use crate::{
    alert::AlertDescription,
    cipher_suite::CipherSuite,
    profile::RecordProfile,
    server::{
        choice::{GroupPreference, PreferenceTable},
        layers::AcceptedHello,
        selection::{RetryError, Selection, SelectionError, SelectionOutcome},
        targets::SelectedTarget,
    },
    test_support::{VERSIONS, client_hello_body, extension, message, received_client_hello},
};
use alloc::vec;
use nitori_crypto::NamedGroup;
use nitori_crypto_aws_lc::AwsLcBackend;

fn hello(id: &[u8], extra: &[u8]) -> AcceptedHello {
    with_shares(id, &[0, 0], extra)
}

fn with_shares(id: &[u8], shares: &[u8], extra: &[u8]) -> AcceptedHello {
    let mut extensions = extension(43, VERSIONS);
    extensions.extend(extension(10, &[0, 2, 0, 29])); // X25519
    extensions.extend(extension(51, shares));
    extensions.extend(extension(13, &[0, 2, 8, 7])); // Ed25519
    extensions.extend(extension(16, &[0, 3, 2, b'h', b'2']));
    extensions.extend(extra);
    let body = client_hello_body(id, &[0x13, 0x01], &[0], &extensions);
    let (encoded, _) = received_client_hello(&message(1, &body));
    AcceptedHello::decode(encoded, ()).unwrap()
}

#[test]
fn records_allow_session_ids_and_need_no_quic_parameters() {
    for id in [&[][..], &[1], &[7; 32]] {
        let accepted = hello(id, &[]);
        let record = CheckedClientHello::<_, RecordProfile>::check_for(accepted.clone()).unwrap();
        assert_eq!(record.client_hello().legacy_session_id().as_bytes(), id);
        assert!(record.transport_parameters().is_empty());
        let error = CheckedClientHello::check(accepted).unwrap_err();
        if id.is_empty() {
            assert_eq!(error.alert(), Some(AlertDescription::MISSING_EXTENSION));
            assert!(matches!(
                error,
                ClientHelloError::Requirement {
                    source: ClientHelloRequirementError::MissingQuicTransportParameters
                }
            ));
        } else {
            assert_eq!(error.alert(), None);
            assert!(
                matches!(error, ClientHelloError::LegacySessionId { source } if source.session_id().as_bytes() == id)
            );
        }
    }
}

#[test]
fn records_ignore_quic_parameters_and_can_disable_alpn() {
    let accepted = hello(&[], &extension(57, b"parameters"));
    let record = CheckedClientHello::<_, RecordProfile>::check_for(accepted.clone()).unwrap();
    let quic = CheckedClientHello::check(accepted).unwrap();
    assert!(record.transport_parameters().is_empty());
    assert_eq!(quic.transport_parameters().as_ref(), b"parameters");
    let choices = PreferenceTable::new(
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![NamedGroup::X25519],
        GroupPreference::TableOrder,
    );
    let target = SelectedTarget {
        target: (),
        application_protocol: None,
    };
    assert!(matches!(
        Selection::check(&AwsLcBackend, record, target.clone(), &choices),
        Ok(SelectionOutcome::Retry(_))
    ));
    assert!(matches!(
        Selection::check(&AwsLcBackend, quic, target, &choices),
        Err(SelectionError::NoApplicationProtocol { .. })
    ));
}

#[test]
fn record_retry_checks_session_id_and_early_data_without_transport_callbacks() {
    let choices = PreferenceTable::new(
        vec![CipherSuite::TLS_AES_128_GCM_SHA256],
        vec![NamedGroup::X25519],
        GroupPreference::TableOrder,
    );
    let mut shares = vec![0, 36, 0, 29, 0, 32];
    shares.extend([7; 32]);
    for (id, extra, expected) in [
        (b"a", vec![], None),
        (b"b", vec![], Some(RetryError::SessionId)),
        (b"a", extension(42, &[]), Some(RetryError::EarlyData)),
    ] {
        let first = CheckedClientHello::<_, RecordProfile>::check_for(hello(b"a", &[])).unwrap();
        let target = SelectedTarget {
            target: (),
            application_protocol: None,
        };
        let SelectionOutcome::Retry(request) =
            Selection::check(&AwsLcBackend, first, target, &choices).unwrap()
        else {
            panic!("retry required")
        };
        let second = CheckedClientHello::check_for(with_shares(id, &shares, &extra)).unwrap();
        let error = request.check_retried(b"retry", second).err();
        assert_eq!(error, expected);
        if let Some(error) = error {
            assert_eq!(error.alert(), AlertDescription::ILLEGAL_PARAMETER);
        }
    }
}
