use super::{
    Chain, HandshakeSecret, HandshakeTrafficSecrets, Mode, ResumptionPsk, TrafficSecret,
    ZeroRttReceiveTrafficSecret, ZeroRttSendTrafficSecret,
};
use crate::{
    crypto::TlsCrypto,
    extension::pre_shared_key::PskIndex,
    message::message_hash::{MessageHash, codec::write_message_hash},
    role::{Client, DirectionalValues, HandshakeRole, Server},
};
use core::marker::PhantomData;
use nitori_crypto::{
    Digest, Hash, HashAlgorithm, RunningHash, Secret, Supported, TagMismatchError,
};
use snafu::Snafu;

/// The start of the chain: the transcript before the Early Secret.
///
/// It holds no secret, so it can be cloned to fork the transcript, as a
/// client does to compute the binder of its first ClientHello while keeping
/// the transcript for a HelloRetryRequest.
pub(crate) struct Transcript<R, C: TlsCrypto> {
    chain: Chain<C>,
    role: PhantomData<R>,
}

impl<R, C: TlsCrypto + Clone> Clone for Transcript<R, C> {
    fn clone(&self) -> Self {
        Self {
            chain: self.chain.clone(),
            role: PhantomData,
        }
    }
}

impl<R: HandshakeRole, C: TlsCrypto + Clone> Transcript<R, C> {
    /// An empty transcript that hashes with `hash`, the hash of the selected
    /// cipher suite.
    pub(crate) fn new(backend: &C, hash: Supported<C, HashAlgorithm>) -> Self {
        Self {
            chain: Chain {
                backend: backend.clone(),
                hash,
                transcript: Hash::start(backend, hash),
            },
            role: PhantomData,
        }
    }

    /// Adds the bytes of a message, or of a part of one.
    pub(crate) fn add(mut self, message: &[u8]) -> Self {
        self.chain.add(message);
        self
    }

    /// Replaces the first ClientHello, which the transcript holds alone,
    /// with the message_hash message that stands for it, and adds the
    /// HelloRetryRequest (RFC 9846 §4.1).
    pub(crate) fn retry(mut self, hello_retry_request: &[u8]) -> Self {
        let message = MessageHash::new(self.chain.current());
        let mut buffer = [0; 4 + 48];
        // invariant: the buffer holds the longest hash, so it has room for
        // the message.
        write_message_hash(&mut &mut buffer[..], &message);
        let mut transcript = Hash::start(&self.chain.backend, self.chain.hash);
        transcript.update(&buffer[..message.encoded_len()]);
        transcript.update(hello_retry_request);
        self.chain.transcript = transcript;
        self
    }

    /// The Early Secret without a PSK: HKDF-Extract(0, 0) (RFC 9846 §7.1).
    pub(crate) fn early_secret(self) -> EarlySecret<R, C> {
        let zeros = self.chain.zeros();
        let early = self.chain.extract(zeros.as_bytes(), zeros.as_bytes());
        EarlySecret {
            chain: self.chain,
            early,
            role: PhantomData,
        }
    }

    /// The Early Secret of a resumption PSK, which this step consumes.
    ///
    /// The transcript holds the ClientHello up to its binders, which the
    /// binder covers; the rest of it is added to the value this returns.
    pub(crate) fn early_secret_with_psk(self, psk: ResumptionPsk) -> PskEarlySecret<R, C> {
        let zeros = self.chain.zeros();
        let early = self.chain.extract(zeros.as_bytes(), psk.0.as_bytes());
        PskEarlySecret {
            chain: self.chain,
            early,
            role: PhantomData,
        }
    }
}

/// The Early Secret without a PSK.
pub(crate) struct EarlySecret<R, C: TlsCrypto> {
    chain: Chain<C>,
    early: Secret,
    role: PhantomData<R>,
}

/// Derives the Handshake Secret from the Early Secret `early` and the
/// shared secret, after adding the ServerHello.
fn handshake<R: HandshakeRole, C: TlsCrypto>(
    mut chain: Chain<C>,
    early: &Secret,
    shared: Secret,
    server_hello: &[u8],
    mode: Mode,
) -> (HandshakeSecret<R, C>, HandshakeTrafficSecrets) {
    let derived = chain.derive_secret(early, b"derived", &chain.empty_hash());
    let handshake = chain.extract(derived.as_bytes(), shared.as_bytes());
    drop(shared);
    chain.add(server_hello);
    let hash = chain.current();
    let client = chain.derive_secret(&handshake, b"c hs traffic", &hash);
    let server = chain.derive_secret(&handshake, b"s hs traffic", &hash);
    let DirectionalValues { send, receive } =
        R::send_receive(chain.traffic(&client), chain.traffic(&server));
    (
        HandshakeSecret {
            chain,
            handshake,
            client,
            server,
            mode,
            role: PhantomData,
        },
        HandshakeTrafficSecrets { send, receive },
    )
}

impl<C: TlsCrypto + Clone> EarlySecret<Server, C> {
    /// Adds the ServerHello the server wrote and derives the Handshake Secret
    /// from the shared secret, which this step consumes. Outside the crate it
    /// is reached through
    /// [`ServerEarlySecret::server_hello`](crate::server::selection::ServerEarlySecret::server_hello).
    pub(crate) fn server_hello(
        self,
        shared: Secret,
        server_hello: &[u8],
    ) -> (HandshakeSecret<Server, C>, HandshakeTrafficSecrets) {
        handshake(
            self.chain,
            &self.early,
            shared,
            server_hello,
            Mode::Certificate,
        )
    }
}

impl<C: TlsCrypto + Clone> EarlySecret<Client, C> {
    /// Adds the ServerHello the client read and derives the Handshake Secret
    /// from the shared secret, which this step consumes.
    ///
    /// `selected` is the `pre_shared_key` of the ServerHello.
    ///
    /// # Errors
    ///
    /// [`UnofferedPskError`] if the ServerHello selects a PSK, since the client
    /// offered none.
    pub(crate) fn server_hello(
        self,
        shared: Secret,
        server_hello: &[u8],
        selected: Option<PskIndex>,
    ) -> Result<(HandshakeSecret<Client, C>, HandshakeTrafficSecrets), UnofferedPskError> {
        if let Some(index) = selected {
            return Err(UnofferedPskError { index });
        }
        Ok(handshake(
            self.chain,
            &self.early,
            shared,
            server_hello,
            Mode::Certificate,
        ))
    }
}

/// The Early Secret of a resumption PSK. Only this Early Secret has PSK
/// binders and 0-RTT.
pub(crate) struct PskEarlySecret<R, C: TlsCrypto> {
    chain: Chain<C>,
    early: Secret,
    role: PhantomData<R>,
}

impl<R: HandshakeRole, C: TlsCrypto + Clone> PskEarlySecret<R, C> {
    /// Adds the bytes of a message, or of a part of one: the binders and
    /// what follows them, once the binder is computed or checked.
    pub(crate) fn add(mut self, message: &[u8]) -> Self {
        self.chain.add(message);
        self
    }

    fn binder_key(&self) -> Secret {
        let chain = &self.chain;
        chain.derive_secret(&self.early, b"res binder", &chain.empty_hash())
    }

    /// client_early_traffic_secret, over the whole ClientHello.
    fn client_early_traffic(&self) -> TrafficSecret {
        let chain = &self.chain;
        let secret = chain.derive_secret(&self.early, b"c e traffic", &chain.current());
        chain.traffic(&secret)
    }
}

impl<C: TlsCrypto + Clone> PskEarlySecret<Client, C> {
    /// The binder of the PSK over the transcript so far, the ClientHello up
    /// to its binders (RFC 9846 §4.3.11.2).
    pub(crate) fn binder(&self) -> Digest {
        self.chain.verify_data(&self.binder_key())
    }

    /// The 0-RTT secret the client sends with, once the whole ClientHello is
    /// in the transcript.
    pub(crate) fn early_send(&self) -> ZeroRttSendTrafficSecret {
        ZeroRttSendTrafficSecret(self.client_early_traffic())
    }

    /// Adds the ServerHello the client read and derives the Handshake Secret
    /// from the shared secret, which this step consumes.
    ///
    /// `selected` is the `pre_shared_key` of the ServerHello: with the one
    /// PSK offered, the server authenticates with it; without, the server
    /// declined it and authenticates with a certificate, and the Handshake
    /// Secret comes from the Early Secret without a PSK.
    ///
    /// # Errors
    ///
    /// [`UnofferedPskError`] for an index other than 0, the one PSK offered.
    pub(crate) fn server_hello(
        self,
        shared: Secret,
        server_hello: &[u8],
        selected: Option<PskIndex>,
    ) -> Result<(HandshakeSecret<Client, C>, HandshakeTrafficSecrets), UnofferedPskError> {
        match selected {
            Some(index) if index != PskIndex::new(0) => Err(UnofferedPskError { index }),
            Some(_) => Ok(handshake(
                self.chain,
                &self.early,
                shared,
                server_hello,
                Mode::Psk,
            )),
            None => {
                drop(self.early);
                let zeros = self.chain.zeros();
                let early = self.chain.extract(zeros.as_bytes(), zeros.as_bytes());
                Ok(handshake(
                    self.chain,
                    &early,
                    shared,
                    server_hello,
                    Mode::Certificate,
                ))
            }
        }
    }
}

impl<C: TlsCrypto + Clone> PskEarlySecret<Server, C> {
    /// Checks the binder the client sent for the PSK over the transcript so
    /// far, the ClientHello up to its binders, in constant time
    /// (RFC 9846 §4.3.11).
    ///
    /// # Errors
    ///
    /// [`BinderMismatchError`] if it is not the binder.
    pub(crate) fn verify_binder(&self, binder: &[u8]) -> Result<(), BinderMismatchError> {
        self.chain
            .check_verify_data(&self.binder_key(), binder)
            .map_err(|TagMismatchError| BinderMismatchError)
    }

    /// The 0-RTT secret the server receives with, once the whole ClientHello
    /// is in the transcript. Outside the crate it comes only from
    /// [`VerifiedResumption::admit_early_data`](crate::server::resumption::VerifiedResumption::admit_early_data).
    pub(crate) fn early_receive(&self) -> ZeroRttReceiveTrafficSecret {
        ZeroRttReceiveTrafficSecret(self.client_early_traffic())
    }

    /// Adds the ServerHello the server wrote, which accepts the PSK, and
    /// derives the Handshake Secret from the shared secret, which this step
    /// consumes. Outside the crate it is reached through
    /// [`ServerEarlySecret::server_hello`](crate::server::selection::ServerEarlySecret::server_hello).
    pub(crate) fn server_hello(
        self,
        shared: Secret,
        server_hello: &[u8],
    ) -> (HandshakeSecret<Server, C>, HandshakeTrafficSecrets) {
        handshake(self.chain, &self.early, shared, server_hello, Mode::Psk)
    }
}

/// A binder the client sent is not the binder of its PSK.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("PSK binder does not match the ClientHello"))]
pub struct BinderMismatchError;

impl BinderMismatchError {
    /// The alert the failure calls for: decrypt_error (RFC 9846 §6.2).
    pub fn alert(&self) -> crate::alert::AlertDescription {
        crate::alert::AlertDescription::DECRYPT_ERROR
    }
}

/// The ServerHello selects a PSK the client did not offer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("server selected PSK {}, which was not offered", index.get()))]
pub struct UnofferedPskError {
    index: PskIndex,
}

impl UnofferedPskError {
    /// The index the server selected.
    pub const fn index(self) -> PskIndex {
        self.index
    }

    /// The alert the failure calls for: illegal_parameter
    /// (RFC 9846 §4.3.11).
    pub fn alert(&self) -> crate::alert::AlertDescription {
        crate::alert::AlertDescription::ILLEGAL_PARAMETER
    }
}
