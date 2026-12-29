//! The parameters a server settles on for a ClientHello, the second
//! ClientHello that follows a HelloRetryRequest, and the Early Secret its
//! ServerHello comes from.
//!
//! [`Selection::check`] takes a
//! [`CheckedClientHello`], the
//! selected target and the parameter choice. It gives a [`Selection`] when the
//! client shared a key of the chosen group, and a [`RetryRequest`] when the
//! server has to ask for one; only the second ClientHello turns a
//! [`RetryRequest`] into a [`Selection`].
//!
//! A [`Selection`] holds the transcript of the handshake. It becomes a
//! [`ServerEarlySecret`] either without a PSK, through
//! [`Selection::without_psk`], or through a
//! [verified resumption](crate::server::resumption). The server's side of
//! the key exchange and the Handshake Secret come from that value.

use crate::{
    alert::AlertDescription,
    cipher_suite::SupportedSuite,
    crypto::TlsCrypto,
    extension::{key_share::KeyShareEntry, pre_shared_key::PskIndex},
    profile::{QuicProfile, TransportProfile},
    role::Server,
    schedule::{EarlySecret, HandshakeSecret, HandshakeTrafficSecrets, PskEarlySecret, Transcript},
    server::{
        choice::{NoCommonParametersError, ParameterChoice},
        hello::CheckedClientHello,
        targets::SelectedTarget,
    },
};
use bytes::Bytes;
use nitori_crypto::{KeyExchange, KeyShare, NamedGroup, Secret, ServerShareError, Supported};
use snafu::{ResultExt, Snafu};

/// The suite, group and target of a handshake, all within what the
/// ClientHello offers, with the ClientHello that carries the client's share
/// of the group.
///
/// `C` is the backend, `T` the type of the target, `S` the state of the
/// layers and `R` the transport profile of the ClientHello.
pub struct Selection<C: TlsCrypto, T, S = (), R = QuicProfile> {
    // invariant: `hello` has a key share of `group`, and offers `suite`,
    // `group` and the application protocol of `selected`; `transcript`
    // hashes with the hash of `suite` and holds what precedes `hello`.
    hello: CheckedClientHello<S, R>,
    selected: SelectedTarget<T>,
    suite: SupportedSuite<C>,
    group: Supported<C, NamedGroup>,
    transcript: Transcript<Server, C>,
    retried: bool,
}

/// What [`Selection::check`] finds.
#[allow(clippy::large_enum_variant)]
pub enum SelectionOutcome<C: TlsCrypto, T, S = (), R = QuicProfile> {
    /// The handshake goes on with the ServerHello.
    Selected(Selection<C, T, S, R>),
    /// The client sent no key share of the chosen group: the server sends a
    /// HelloRetryRequest.
    Retry(RetryRequest<C, T, S, R>),
}

impl<C: TlsCrypto + Clone, T, S, R: TransportProfile> Selection<C, T, S, R> {
    /// Chooses the suite and group for `hello` with `choice`, and checks
    /// that the client offers them (RFC 9846 §4.2.1) and the application
    /// protocol of `selected` (RFC 7301 §3.2). QUIC requires a selection
    /// whenever the client offers any (RFC 9001 §8.1).
    ///
    /// # Errors
    ///
    /// [`SelectionError`].
    pub fn check<N: ParameterChoice<C, T>>(
        backend: &C,
        hello: CheckedClientHello<S, R>,
        selected: SelectedTarget<T>,
        choice: &N,
    ) -> Result<SelectionOutcome<C, T, S, R>, SelectionError> {
        use selection_error::*;
        NoApplicationProtocolError::check(&selected, &hello)?;
        if !selected.protocol_offered(hello.client_hello()) {
            return ProtocolNotOfferedSnafu.fail();
        }
        let offer = hello.offer();
        let chosen = choice
            .choose(backend, &offer, &selected)
            .context(NoCommonParametersSnafu)?;
        let (suite, group) = (chosen.suite(), chosen.group());
        if !offer.cipher_suites().contains(&suite.suite()) {
            return SuiteNotOfferedSnafu.fail();
        }
        if !offer.supported_groups().contains(&group.algorithm()) {
            return GroupNotOfferedSnafu.fail();
        }
        let shared = offer.has_key_share(group.algorithm());
        drop(offer);
        let transcript = Transcript::new(backend, suite.hash());
        Ok(if shared {
            SelectionOutcome::Selected(Self {
                hello,
                selected,
                suite,
                group,
                transcript,
                retried: false,
            })
        } else {
            let transcript = transcript.add(hello.encoded().encoded());
            SelectionOutcome::Retry(RetryRequest {
                hello,
                selected,
                suite,
                group,
                transcript,
            })
        })
    }

    /// Goes on without a PSK: the server authenticates with a certificate.
    pub fn without_psk(self) -> ServerEarlySecret<C, T, S, R> {
        let early = self.transcript_with_hello().early_secret();
        ServerEarlySecret {
            early: Early::Plain(early),
            selection: self,
        }
    }

    /// The transcript up to and including the ClientHello.
    fn transcript_with_hello(&self) -> Transcript<Server, C> {
        self.transcript.clone().add(self.hello.encoded().encoded())
    }

    /// The transcript that precedes the ClientHello.
    pub(crate) fn transcript(&self) -> &Transcript<Server, C> {
        &self.transcript
    }

    /// The Early Secret of the PSK at `index`, whose transcript holds the
    /// whole ClientHello.
    pub(crate) fn with_psk(
        self,
        early: PskEarlySecret<Server, C>,
        index: PskIndex,
    ) -> ServerEarlySecret<C, T, S, R> {
        ServerEarlySecret {
            early: Early::Psk { early, index },
            selection: self,
        }
    }
}

impl<C: TlsCrypto, T, S, R: TransportProfile> Selection<C, T, S, R> {
    /// The ClientHello the handshake continues with.
    ///
    /// The target was selected from the first ClientHello. After a
    /// HelloRetryRequest this is the second hello. Its selected parameters
    /// and legacy session ID are checked against the first hello, but its
    /// `server_name` may name something else.
    pub fn hello(&self) -> &CheckedClientHello<S, R> {
        &self.hello
    }

    /// The target and application protocol.
    pub fn selected(&self) -> &SelectedTarget<T> {
        &self.selected
    }

    /// The cipher suite.
    pub fn suite(&self) -> SupportedSuite<C> {
        self.suite
    }

    /// The key exchange group.
    pub fn group(&self) -> Supported<C, NamedGroup> {
        self.group
    }

    /// Whether the ClientHello is the second one, after a HelloRetryRequest.
    pub fn retried(&self) -> bool {
        self.retried
    }

    /// The client's share of the group.
    pub fn client_share(&self) -> &KeyShareEntry<Bytes> {
        self.hello
            .client_hello()
            .key_share()
            .and_then(|shares| shares.get(self.group.algorithm()))
            // invariant: a `Selection` is made only with a share of the group.
            .expect("a share of the chosen group")
    }
}

/// The Early Secret a server continues with, without a PSK or with that of
/// a verified resumption, together with the [`Selection`] it belongs to.
///
/// The server's side of the key exchange comes from here, so there is none
/// before the server has settled whether it resumes.
pub struct ServerEarlySecret<C: TlsCrypto, T, S = (), R = QuicProfile> {
    selection: Selection<C, T, S, R>,
    early: Early<C>,
}

/// The two Early Secrets of a server.
enum Early<C: TlsCrypto> {
    Plain(EarlySecret<Server, C>),
    Psk {
        early: PskEarlySecret<Server, C>,
        index: PskIndex,
    },
}

/// What [`ServerEarlySecret::server_hello`] gives: the Handshake Secret and
/// what the rest of the server's flight needs of the [`Selection`].
pub struct ServerHelloSecrets<C: TlsCrypto, T, S = (), R = QuicProfile> {
    /// The Handshake Secret.
    pub handshake: HandshakeSecret<Server, C>,
    /// The Handshake traffic secrets.
    pub traffic: HandshakeTrafficSecrets,
    /// The ClientHello the handshake continues with.
    pub hello: CheckedClientHello<S, R>,
    /// The target and application protocol.
    pub selected: SelectedTarget<T>,
    /// The cipher suite.
    pub suite: SupportedSuite<C>,
}

impl<C: TlsCrypto + Clone, T, S, R: TransportProfile> ServerEarlySecret<C, T, S, R> {
    /// The selection, for the ServerHello.
    pub fn selection(&self) -> &Selection<C, T, S, R> {
        &self.selection
    }

    /// The index of the accepted identity, for the `pre_shared_key` of the
    /// ServerHello; `None` without a PSK.
    pub fn psk_index(&self) -> Option<PskIndex> {
        match &self.early {
            Early::Plain(_) => None,
            Early::Psk { index, .. } => Some(*index),
        }
    }

    /// The server's side of the key exchange with the client share of the
    /// selection.
    ///
    /// # Errors
    ///
    /// [`ServerShareError`].
    pub fn agree_key(&self, backend: &C) -> Result<ServerKeyAgreement, ServerShareError> {
        let (share, shared) = KeyExchange::server_share(
            backend,
            self.selection.group,
            self.selection.client_share().key_exchange().as_ref(),
        )?;
        Ok(ServerKeyAgreement { share, shared })
    }

    /// Adds the ServerHello the server wrote and derives the Handshake
    /// Secret.
    pub fn server_hello(
        self,
        agreement: ServerKeyAgreement,
        server_hello: &[u8],
    ) -> ServerHelloSecrets<C, T, S, R> {
        let shared = agreement.into_shared();
        let (handshake, traffic) = match self.early {
            Early::Plain(early) => early.server_hello(shared, server_hello),
            Early::Psk { early, .. } => early.server_hello(shared, server_hello),
        };
        let Selection {
            hello,
            selected,
            suite,
            ..
        } = self.selection;
        ServerHelloSecrets {
            handshake,
            traffic,
            hello,
            selected,
            suite,
        }
    }
}

/// The server's share and the shared secret of a key exchange with the
/// client share of a [`Selection`], from [`ServerEarlySecret::agree_key`].
/// The Handshake Secret of a server is derived from it.
pub struct ServerKeyAgreement {
    share: KeyShare,
    shared: Secret,
}

impl ServerKeyAgreement {
    /// The share for the `key_share` of the ServerHello.
    pub fn server_share(&self) -> &KeyShare {
        &self.share
    }

    pub(crate) fn into_shared(self) -> Secret {
        self.shared
    }
}

/// A selection that waits for the client's share of the group: the server
/// sends a HelloRetryRequest with the suite and group of this value.
pub struct RetryRequest<C: TlsCrypto, T, S = (), R = QuicProfile> {
    hello: CheckedClientHello<S, R>,
    selected: SelectedTarget<T>,
    suite: SupportedSuite<C>,
    group: Supported<C, NamedGroup>,
    /// Holds the first ClientHello.
    transcript: Transcript<Server, C>,
}

impl<C: TlsCrypto + Clone, T, S, R: TransportProfile> RetryRequest<C, T, S, R> {
    /// The first ClientHello.
    pub fn hello(&self) -> &CheckedClientHello<S, R> {
        &self.hello
    }

    /// The target and application protocol, which hold for the rest of the
    /// handshake.
    pub fn selected(&self) -> &SelectedTarget<T> {
        &self.selected
    }

    /// The cipher suite.
    pub fn suite(&self) -> SupportedSuite<C> {
        self.suite
    }

    /// The group the client is asked to share a key of.
    pub fn group(&self) -> Supported<C, NamedGroup> {
        self.group
    }

    /// Checks the second ClientHello against this request: it still offers
    /// the suite, the group and the application protocol, and carries
    /// exactly one key share, of the group (RFC 9846 §4.2.2, §4.2.4).
    ///
    /// `hello_retry_request` is the message the server sent. The transcript
    /// of the selection holds the message_hash of the first ClientHello and
    /// that message (RFC 9846 §4.1).
    ///
    /// The session ID must be unchanged. On record streams a retried
    /// hello must omit early_data (RFC 8446 §4.1.2). The target stays
    /// the one selected from the first ClientHello.
    ///
    /// # Errors
    ///
    /// [`RetryError`].
    pub fn check_retried(
        self,
        hello_retry_request: &[u8],
        second: CheckedClientHello<S, R>,
    ) -> Result<Selection<C, T, S, R>, RetryError> {
        use retry_error::*;
        if self.hello.client_hello().legacy_session_id()
            != second.client_hello().legacy_session_id()
        {
            return SessionIdSnafu.fail();
        }
        if !R::QUIC && second.offers_early_data() {
            return EarlyDataSnafu.fail();
        }
        let offer = second.offer();
        if !offer.cipher_suites().contains(&self.suite.suite()) {
            return SuiteWithdrawnSnafu.fail();
        }
        if !offer.supported_groups().contains(&self.group.algorithm()) {
            return GroupWithdrawnSnafu.fail();
        }
        if offer.key_share_groups() != [self.group.algorithm()] {
            return KeyShareSnafu.fail();
        }
        drop(offer);
        NoApplicationProtocolError::check(&self.selected, &second)?;
        if !self.selected.protocol_offered(second.client_hello()) {
            return ProtocolWithdrawnSnafu.fail();
        }
        Ok(Selection {
            hello: second,
            selected: self.selected,
            suite: self.suite,
            group: self.group,
            transcript: self.transcript.retry(hello_retry_request),
            retried: true,
        })
    }
}

/// The client offers application protocols and the server selected none,
/// which QUIC does not allow (RFC 9001 §8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("no application protocol selected"))]
pub struct NoApplicationProtocolError;

impl NoApplicationProtocolError {
    fn check<T, S, R: TransportProfile>(
        selected: &SelectedTarget<T>,
        hello: &CheckedClientHello<S, R>,
    ) -> Result<(), Self> {
        let offered = hello
            .client_hello()
            .application_layer_protocol_negotiation()
            .is_some();
        if R::QUIC && offered && selected.application_protocol.is_none() {
            return Err(Self);
        }
        Ok(())
    }

    /// The alert the failure calls for.
    pub const fn alert(self) -> AlertDescription {
        AlertDescription::NO_APPLICATION_PROTOCOL
    }
}

/// Failures of [`Selection::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(selection_error))]
pub enum SelectionError {
    /// The ClientHello and the server have no suite or no group in common.
    #[snafu(display("no common parameters"))]
    NoCommonParameters {
        /// Which.
        source: NoCommonParametersError,
    },
    /// The parameter choice picked a suite the client did not offer.
    #[snafu(display("chosen suite outside the client's offer"))]
    SuiteNotOffered,
    /// The parameter choice picked a group the client did not offer.
    #[snafu(display("chosen group outside the client's offer"))]
    GroupNotOffered,
    /// The target selection picked no application protocol, and the client
    /// offers some.
    #[snafu(transparent)]
    NoApplicationProtocol {
        /// The failure.
        source: NoApplicationProtocolError,
    },
    /// The target selection picked an application protocol the client did
    /// not offer (RFC 7301 §3.2).
    #[snafu(display("application protocol outside the client's offer"))]
    ProtocolNotOffered,
}

impl SelectionError {
    /// The alert the failure calls for: internal_error when the server's own
    /// choice is outside the client's offer, and that of the source
    /// otherwise.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::NoCommonParameters { source } => source.alert(),
            Self::NoApplicationProtocol { source } => source.alert(),
            Self::SuiteNotOffered | Self::GroupNotOffered | Self::ProtocolNotOffered => {
                AlertDescription::INTERNAL_ERROR
            }
        }
    }
}

/// Failures of [`RetryRequest::check_retried`]: the second ClientHello
/// changes what a HelloRetryRequest does not ask it to (RFC 9846 §4.2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(retry_error))]
pub enum RetryError {
    /// The legacy session ID must match the first ClientHello.
    #[snafu(display("second ClientHello changed legacy_session_id"))]
    SessionId,
    /// A retry precludes early data on a TLS record stream.
    #[snafu(display("second ClientHello offered early data"))]
    EarlyData,
    /// The suite of the HelloRetryRequest is no longer offered.
    #[snafu(display("second ClientHello withdrew the chosen suite"))]
    SuiteWithdrawn,
    /// The group of the HelloRetryRequest is no longer offered.
    #[snafu(display("second ClientHello withdrew the requested group"))]
    GroupWithdrawn,
    /// Not exactly one key share, of the requested group.
    #[snafu(display("second ClientHello does not share the requested group"))]
    KeyShare,
    /// The first ClientHello offers no application protocols, and the second
    /// one does.
    #[snafu(transparent)]
    NoApplicationProtocol {
        /// The failure.
        source: NoApplicationProtocolError,
    },
    /// The selected application protocol is no longer offered.
    #[snafu(display("second ClientHello withdrew the selected application protocol"))]
    ProtocolWithdrawn,
}

impl RetryError {
    /// The alert the failure calls for.
    pub const fn alert(self) -> AlertDescription {
        match self {
            Self::NoApplicationProtocol { source } => source.alert(),
            Self::SessionId
            | Self::EarlyData
            | Self::SuiteWithdrawn
            | Self::GroupWithdrawn
            | Self::KeyShare
            | Self::ProtocolWithdrawn => AlertDescription::ILLEGAL_PARAMETER,
        }
    }
}
