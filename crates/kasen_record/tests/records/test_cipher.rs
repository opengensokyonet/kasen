//! Generate selected record contents before rustls applies normal AEAD
//! protection, so that the receiver can exercise authenticated inputs.
use kasen_handshake::message::HandshakeType;
use rustls::{
    CipherSuiteCommon, ConnectionTrafficSecrets, ContentType, Tls13CipherSuite,
    crypto::{
        CryptoProvider,
        aws_lc_rs::{cipher_suite::TLS13_AES_128_GCM_SHA256, default_provider, kx_group},
        cipher::{
            AeadKey, Iv, MessageDecrypter, MessageEncrypter, OutboundOpaqueMessage,
            OutboundPlainMessage, Tls13AeadAlgorithm, UnsupportedOperationError,
        },
    },
};
use std::sync::Arc;

/// How to change the plaintext before encryption.
#[derive(Clone, Copy)]
pub enum Shape {
    /// Append the first byte of a KeyUpdate after Finished.
    FinishedSuffix,
    /// Use the first application byte as the content type for the remaining bytes.
    TypedPayload,
    /// Append one byte to the application data.
    ExtraByte,
}

struct TestCipher<T>(T, Shape);

impl MessageEncrypter for TestCipher<Box<dyn MessageEncrypter>> {
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, rustls::Error> {
        if matches!(self.1, Shape::TypedPayload | Shape::ExtraByte) {
            if msg.typ != ContentType::ApplicationData {
                return self.0.encrypt(msg, seq);
            }
            let mut bytes = msg.payload.to_vec();
            if matches!(self.1, Shape::ExtraByte) {
                bytes.push(42);
                return self.0.encrypt(
                    OutboundPlainMessage {
                        payload: bytes.as_slice().into(),
                        ..msg
                    },
                    seq,
                );
            }
            return self.0.encrypt(
                OutboundPlainMessage {
                    typ: ContentType::from(bytes[0]),
                    payload: bytes[1..].into(),
                    ..msg
                },
                seq,
            );
        }
        assert_eq!(msg.typ, ContentType::Handshake);
        let mut payload = msg.payload.to_vec();
        // The selected SHA-256 suite has a 32-byte Finished body.
        let end = payload.len() - (4 + 32);
        assert_eq!(
            &payload[end..end + 4],
            &[HandshakeType::FINISHED.get(), 0, 0, 32]
        );
        payload.push(HandshakeType::KEY_UPDATE.get());
        self.0.encrypt(
            OutboundPlainMessage {
                payload: payload.as_slice().into(),
                ..msg
            },
            seq,
        )
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        self.0.encrypted_payload_len(
            payload_len + usize::from(matches!(self.1, Shape::FinishedSuffix)),
        )
    }
}

impl Tls13AeadAlgorithm for TestCipher<&'static dyn Tls13AeadAlgorithm> {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(TestCipher(self.0.encrypter(key, iv), self.1))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        self.0.decrypter(key, iv)
    }

    fn key_len(&self) -> usize {
        self.0.key_len()
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        self.0.extract_keys(key, iv)
    }
}

/// A rustls provider that applies `shape` to outbound records.
pub fn provider(shape: Shape) -> Arc<CryptoProvider> {
    static BASE: &Tls13CipherSuite = TLS13_AES_128_GCM_SHA256.tls13().unwrap();
    static SUFFIX: Tls13CipherSuite = Tls13CipherSuite {
        common: CipherSuiteCommon { ..BASE.common },
        aead_alg: &TestCipher(BASE.aead_alg, Shape::FinishedSuffix),
        ..*BASE
    };
    static TYPED: Tls13CipherSuite = Tls13CipherSuite {
        common: CipherSuiteCommon { ..BASE.common },
        aead_alg: &TestCipher(BASE.aead_alg, Shape::TypedPayload),
        ..*BASE
    };
    static EXTRA: Tls13CipherSuite = Tls13CipherSuite {
        common: CipherSuiteCommon { ..BASE.common },
        aead_alg: &TestCipher(BASE.aead_alg, Shape::ExtraByte),
        ..*BASE
    };
    let suite = match shape {
        Shape::FinishedSuffix => &SUFFIX,
        Shape::TypedPayload => &TYPED,
        Shape::ExtraByte => &EXTRA,
    };
    Arc::new(CryptoProvider {
        cipher_suites: vec![suite.into()],
        kx_groups: vec![kx_group::X25519],
        ..default_provider()
    })
}
