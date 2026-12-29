//! Local exchange backends can return shares that do not fit the wire format.

use super::*;
use common::random::WatchedRandomBackend;
use kasen_handshake::client::checks::client_hello::{ClientHelloInput, client_hello};
use kasen_handshake::vector::LengthOutOfRangeError;
use kasen_handshake::verify::CertificateVerifier as _;

fn assert_length(error: &(dyn core::error::Error + 'static), length: usize, max: usize) {
    let mut cause = error;
    while let Some(source) = cause.source() {
        cause = source;
    }
    let range = cause.downcast_ref::<LengthOutOfRangeError>().unwrap();
    assert_eq!((range.length(), range.max()), (length, max));
}

#[test]
fn client_reports_the_size_of_an_entry_or_the_combined_shares() {
    for (size, length, max) in [(65532, 65532, 65531), (32768, 65544, 65533)] {
        let backend = WatchedRandomBackend(Default::default(), Some(size));
        let endpoints = Endpoints::new();
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let verifier = verifier(&endpoints.clock);
        let prepared = offering(&[NamedGroup::X25519, NamedGroup::SECP256R1])
            .offer(&backend, &target, &verifier.support())
            .unwrap();
        assert_eq!(prepared.offer.key_share_groups().len(), 2);
        let input = ClientHelloInput {
            target,
            offer: prepared.offer,
            transport_parameters: OpaqueData::new(Bytes::new()).unwrap(),
            application_protocols: None,
            ticket: None,
            early_data: false,
        };
        let Err(error) = client_hello(backend, input, &endpoints.clock) else {
            panic!("oversized client shares accepted")
        };
        assert_eq!(error.alert(), AlertDescription::INTERNAL_ERROR);
        assert_length(&error, length, max);
    }
}
