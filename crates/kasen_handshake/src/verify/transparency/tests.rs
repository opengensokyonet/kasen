use super::{Leaf, SCT_LIST};
use crate::verify::der::{self, MalformedDerError, wrap};
use alloc::vec::Vec;

/// sha256WithRSAEncryption, with its NULL parameters.
const SHA256_RSA: &[u8] = &[
    0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b, 0x05, 0x00,
];

/// ecdsa-with-SHA256.
const SHA256_ECDSA: &[u8] = &[
    0x30, 0x0a, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02,
];

/// A signature of whole octets.
const SIGNATURE: &[u8] = &[der::BIT_STRING, 0x03, 0x00, 0x51, 0x67];

/// The version field of a v3 certificate.
const V3: &[u8] = &[0xa0, 0x03, der::INTEGER, 0x01, 0x02];

/// The parts of a certificate that the tests change.
struct Certificate<'a> {
    /// The version field, or nothing.
    version: &'a [u8],
    /// The contents of the serial number.
    serial: &'a [u8],
    /// The unique identifiers, or nothing.
    unique_ids: &'a [u8],
    /// Whether there are extensions: the SCT list.
    extensions: bool,
    /// The contents of the critical field of the SCT list, if it is
    /// there.
    critical: Option<&'a [u8]>,
    /// What follows the TBSCertificate.
    after_tbs: &'a [&'a [u8]],
}

impl Default for Certificate<'_> {
    fn default() -> Self {
        Self {
            version: V3,
            serial: &[0x01],
            unique_ids: &[],
            extensions: true,
            critical: None,
            after_tbs: &[SHA256_RSA, SIGNATURE],
        }
    }
}

impl Certificate<'_> {
    fn encode(&self) -> Vec<u8> {
        let validity = [
            wrap(der::UTC_TIME, b"260929000000Z"),
            wrap(der::UTC_TIME, b"261228000000Z"),
        ]
        .concat();
        let sct_list = [
            wrap(der::OBJECT_IDENTIFIER, SCT_LIST),
            self.critical
                .map_or_else(Vec::new, |critical| wrap(der::BOOLEAN, critical)),
            wrap(der::OCTET_STRING, &wrap(der::OCTET_STRING, b"scts")),
        ]
        .concat();
        let extensions = wrap(der::SEQUENCE, &wrap(der::SEQUENCE, &sct_list));
        let tbs = [
            self.version.to_vec(),
            wrap(der::INTEGER, self.serial),
            SHA256_RSA.to_vec(),
            // The issuer, not read.
            wrap(der::SEQUENCE, &[]),
            wrap(der::SEQUENCE, &validity),
            // The subject and its key, not read.
            wrap(der::SEQUENCE, &[]),
            wrap(der::SEQUENCE, &[]),
            self.unique_ids.to_vec(),
            if self.extensions {
                wrap(0xa3, &extensions)
            } else {
                Vec::new()
            },
        ]
        .concat();
        let parts = [wrap(der::SEQUENCE, &tbs), self.after_tbs.concat()].concat();
        wrap(der::SEQUENCE, &parts)
    }

    /// Whether the certificate is read, with its SCT list.
    fn is_read(&self) -> bool {
        match Leaf::parse(&self.encode()) {
            Ok(leaf) => {
                assert_eq!(leaf.timestamps, self.extensions.then_some(&b"scts"[..]));
                true
            }
            Err(MalformedDerError) => false,
        }
    }
}

#[test]
fn a_serial_number_is_read_in_its_shortest_form_only() {
    let is_read = |serial| {
        Certificate {
            serial,
            ..Certificate::default()
        }
        .is_read()
    };
    // Zero and negative numbers are DER, and in use (RFC 5280 §4.1.2.2).
    for serial in [&[0x01][..], &[0x00, 0x80], &[0x00], &[0x80]] {
        assert!(is_read(serial), "{serial:02x?}");
    }
    for serial in [&[][..], &[0x00, 0x01], &[0xff, 0x80]] {
        assert!(!is_read(serial), "{serial:02x?}");
    }
}

#[test]
fn the_critical_field_of_the_sct_list_is_a_boolean() {
    let is_read = |critical| {
        Certificate {
            critical: Some(critical),
            ..Certificate::default()
        }
        .is_read()
    };
    // FALSE is the default, which DER leaves out (X.690 §11.5), but
    // certificates have it.
    for critical in [&[0xff][..], &[0x00]] {
        assert!(is_read(critical), "{critical:02x?}");
    }
    for critical in [&[][..], &[0x01], &[0xff, 0xff]] {
        assert!(!is_read(critical), "{critical:02x?}");
    }
}

#[test]
fn the_signature_ends_a_certificate() {
    let is_read = |after_tbs| {
        Certificate {
            after_tbs,
            ..Certificate::default()
        }
        .is_read()
    };
    assert!(is_read(&[SHA256_RSA, SIGNATURE]));
    for after_tbs in [
        &[][..],
        &[SHA256_RSA],
        &[SIGNATURE],
        &[SIGNATURE, SHA256_RSA],
        &[SHA256_RSA, SIGNATURE, &[der::NULL, 0x00]],
        &[SHA256_RSA, SIGNATURE, &[0x00]],
        // Not a BIT STRING.
        &[SHA256_RSA, &[der::OCTET_STRING, 0x03, 0x00, 0x51, 0x67]],
    ] {
        assert!(!is_read(after_tbs), "{after_tbs:02x?}");
    }
    let mut followed = Certificate::default().encode();
    followed.push(0x00);
    assert_eq!(Leaf::parse(&followed).err(), Some(MalformedDerError));
}

#[test]
fn a_signature_is_whole_octets() {
    for signature in [
        &[der::BIT_STRING, 0x00][..],
        &[der::BIT_STRING, 0x03, 0x01, 0x51, 0x66],
        &[der::BIT_STRING, 0x03, 0x08, 0x51, 0x67],
    ] {
        let certificate = Certificate {
            after_tbs: &[SHA256_RSA, signature],
            ..Certificate::default()
        };
        assert!(!certificate.is_read(), "{signature:02x?}");
    }
}

#[test]
fn the_signature_algorithm_is_the_one_in_the_tbs_certificate() {
    let without_parameters = wrap(der::SEQUENCE, &SHA256_RSA[2..13]);
    for algorithm in [
        SHA256_ECDSA,
        &without_parameters,
        &wrap(der::SEQUENCE, &[]),
        &wrap(der::OCTET_STRING, &SHA256_RSA[2..]),
    ] {
        let certificate = Certificate {
            after_tbs: &[algorithm, SIGNATURE],
            ..Certificate::default()
        };
        assert!(!certificate.is_read(), "{algorithm:02x?}");
    }
}

#[test]
fn the_version_is_one_that_the_fields_allow() {
    const NO_VERSION: &[u8] = &[];
    const V1: &[u8] = &[0xa0, 0x03, der::INTEGER, 0x01, 0x00];
    const V2: &[u8] = &[0xa0, 0x03, der::INTEGER, 0x01, 0x01];
    const V4: &[u8] = &[0xa0, 0x03, der::INTEGER, 0x01, 0x03];
    const ISSUER_ID: &[u8] = &[0x81, 0x02, 0x00, 0x51];
    const SUBJECT_ID: &[u8] = &[0x82, 0x02, 0x00, 0x51];
    let is_read = |version, unique_ids, extensions| {
        Certificate {
            version,
            unique_ids,
            extensions,
            ..Certificate::default()
        }
        .is_read()
    };
    // The version from which on each set of fields is allowed (RFC 5280
    // §4.1.2.1).
    for (unique_ids, extensions, first) in [
        (&[][..], false, 1),
        (ISSUER_ID, false, 2),
        (SUBJECT_ID, false, 2),
        (&[], true, 3),
        (ISSUER_ID, true, 3),
    ] {
        for (number, version) in [(1, NO_VERSION), (2, V2), (3, V3)] {
            assert_eq!(
                is_read(version, unique_ids, extensions),
                number >= first,
                "v{number}, {unique_ids:02x?}, {extensions}"
            );
        }
    }
    for version in [
        // The default, which DER leaves out (X.690 §11.5).
        V1,
        V4,
        &[0xa0, 0x00],
        &[0xa0, 0x03, der::INTEGER, 0x01, 0xff],
        &[0xa0, 0x04, der::INTEGER, 0x02, 0x00, 0x02],
        &[0xa0, 0x04, der::INTEGER, 0x02, 0x01, 0x02],
        &[0xa0, 0x03, der::OCTET_STRING, 0x01, 0x02],
        &[0xa0, 0x05, der::INTEGER, 0x01, 0x02, der::NULL, 0x00],
    ] {
        for extensions in [false, true] {
            assert!(!is_read(version, &[], extensions), "{version:02x?}");
        }
    }
}
