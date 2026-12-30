//! Locate the exact SPKI encoding. The path verifier checks signatures,
//! names, validity, algorithms and extension semantics.

const SEQUENCE: u8 = 0x30;

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let [actual, first, rest @ ..] = self.0 else {
            return None;
        };
        if *actual != tag {
            return None;
        }
        let (len, rest) = match first {
            0..=127 => (usize::from(*first), rest),
            // TLS certificate entries have a 24-bit length. Reject indefinite,
            // oversized and non-minimal encodings.
            0x81..=0x83 => {
                let (bytes, rest) = rest.split_at_checked(usize::from(*first & 0x7f))?;
                let len = bytes.iter().fold(0usize, |n, b| (n << 8) | usize::from(*b));
                if bytes[0] == 0 || len < 128 {
                    return None;
                }
                (len, rest)
            }
            _ => return None,
        };
        let (value, rest) = rest.split_at_checked(len)?;
        self.0 = rest;
        Some(value)
    }

    fn done(self) -> Option<()> {
        self.0.is_empty().then_some(())
    }

    fn algorithm(&mut self) -> Option<()> {
        let mut fields = Reader(self.take(SEQUENCE)?);
        let oid = fields.take(6)?;
        if oid.is_empty() || oid.last()? & 0x80 != 0 {
            return None;
        }
        // AlgorithmIdentifier has at most one parameters element.
        if let Some(&tag) = fields.0.first() {
            if tag == 0 || tag & 0x1f == 0x1f {
                return None;
            }
            fields.take(tag)?;
        }
        fields.done()
    }

    fn bits(&mut self) -> Option<()> {
        matches!(self.take(3)?, [0, _, ..]).then_some(())
    }
}

pub(super) fn spki(der: &[u8]) -> Option<&[u8]> {
    let mut input = Reader(der);
    let mut cert = Reader(input.take(SEQUENCE)?);
    input.done()?;
    let mut tbs = Reader(cert.take(SEQUENCE)?);
    cert.algorithm()?;
    cert.bits()?;
    cert.done()?;

    let version = if tbs.0.first() == Some(&0xa0) {
        match tbs.take(0xa0)? {
            [2, 1, v @ 1..=2] => *v,
            _ => return None,
        }
    } else {
        0
    };
    if matches!(tbs.take(2)?, [] | [0, 0..=127, ..] | [255, 128..=255, ..]) {
        return None;
    }
    tbs.algorithm()?;
    // issuer, validity and subject
    for _ in 0..3 {
        tbs.take(SEQUENCE)?;
    }
    let start = tbs.0;
    let mut key = Reader(tbs.take(SEQUENCE)?);
    let encoded = &start[..start.len() - tbs.0.len()];
    key.algorithm()?;
    key.bits()?;
    key.done()?;
    if version >= 1 {
        for tag in [0x81, 0x82] {
            if tbs.0.first() == Some(&tag) {
                tbs.take(tag)?;
            }
        }
    }
    if version == 2 && !tbs.0.is_empty() {
        let mut extensions = Reader(tbs.take(0xa3)?);
        extensions.take(SEQUENCE)?;
        extensions.done()?;
    }
    tbs.done()?;
    Some(encoded)
}

// CryptoAPI's strong-signature policy has a 2047-bit RSA floor and no
// entry for fixed-size Ed25519 leaf keys.
#[cfg(any(windows, test))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Key {
    Rsa { modulus_bits: usize },
    Ed25519,
    Other,
}

#[cfg(any(windows, test))]
pub(super) fn key(spki: &[u8]) -> Option<Key> {
    let mut fields = Reader(Reader(spki).take(SEQUENCE)?);
    let algorithm = fields.take(SEQUENCE)?;
    let [0, bits @ ..] = fields.take(3)? else {
        return None;
    };
    fields.done()?;
    if algorithm == rustls_pki_types::alg_id::ED25519.as_ref() {
        return (bits.len() == 32).then_some(Key::Ed25519);
    }
    // rsaEncryption and id-RSASSA-PSS both encode an RSAPublicKey.
    let oid = Reader(algorithm).take(6)?;
    if !matches!(oid, [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1 | 10]) {
        return Some(Key::Other);
    }
    let mut bits = Reader(bits);
    let mut rsa = Reader(bits.take(SEQUENCE)?);
    bits.done()?;
    let modulus = match rsa.take(2)? {
        n @ [0, 128..=255, ..] => &n[1..],
        n @ [1..=127, ..] => n,
        _ => return None,
    };
    rsa.take(2)?;
    rsa.done()?;
    // Reader caps lengths at 24 bits, so the bit count fits in usize.
    Some(Key::Rsa {
        modulus_bits: modulus.len() * 8 - modulus.first()?.leading_zeros() as usize,
    })
}

#[cfg(test)]
mod tests;
