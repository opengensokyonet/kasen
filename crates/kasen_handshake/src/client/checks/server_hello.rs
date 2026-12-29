//! The server's reply to a ClientHello: a ServerHello, or a
//! HelloRetryRequest, which shares its message type; and the second
//! ClientHello the request asks for.

use super::{
    UnsolicitedExtensionError, check_extensions,
    client_hello::{
        ClientHelloError, Kept, Offered, OfferedTicket, SentClientHello, SentPsk, bind,
        extension_types,
    },
};
use crate::{
    alert::AlertDescription,
    cipher_suite::{CipherSuite, SupportedSuite},
    client::ticket::StoredTicket,
    clock::Clock,
    crypto::TlsCrypto,
    extension::{BlockEntry, ExtensionType, alpn::ProtocolName, cookie::Cookie},
    message::encode,
    message::{
        HandshakeMessage, LegacySessionId,
        client_hello::codec::write_client_hello,
        server_hello::{
            HelloRetryRequest, HelloRetryRequestExtension, ServerHello, ServerHelloMessage,
            codec::{ReadServerHelloMessageError, read_server_hello_message},
        },
    },
    profile::{QuicProfile, TransportProfile},
    role::Client,
    schedule::{
        HandshakeSecret, HandshakeTrafficSecrets, PskEarlySecret, Transcript, UnofferedPskError,
    },
    verify::SubjectPublicKey,
    version::ProtocolVersion,
};
use alloc::vec;
use bytes::Bytes;
use nitori_crypto::{
    AeadAlgorithm, CompleteError, KeyExchange, NamedGroup, StartedExchange, Supported,
};
use snafu::{ResultExt, Snafu};
use time::UtcDateTime;

/// A field that a ServerHello and a HelloRetryRequest both state disagrees
/// with the ClientHello.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(hello_field_error), visibility(pub(crate)))]
pub enum HelloFieldError {
    /// The server did not select TLS 1.3 in `supported_versions`
    /// (RFC 9846 §4.2.3, §4.3.1).
    #[snafu(display("server selected {version:?}, not TLS 1.3"))]
    Version {
        /// The selected version, `None` without the extension.
        version: Option<ProtocolVersion>,
    },
    /// An extension the ClientHello did not offer.
    #[snafu(transparent)]
    Unsolicited {
        /// The extension.
        source: UnsolicitedExtensionError,
    },
    /// The server echoed another legacy_session_id (RFC 9846 §4.2.3).
    #[snafu(display("legacy_session_id_echo differs from the ClientHello"))]
    SessionIdEcho,
    /// The server selected a cipher suite the client did not offer
    /// (RFC 9846 §4.2.3).
    #[snafu(display("server selected {suite:?}, which was not offered"))]
    UnofferedSuite {
        /// The suite.
        suite: CipherSuite,
    },
}

/// A HelloRetryRequest the client cannot follow.
#[derive(Debug, Snafu)]
#[snafu(module(retry_request_error), visibility(pub(crate)))]
pub enum RetryRequestError {
    /// A field the request shares with a ServerHello.
    #[snafu(transparent)]
    Field {
        /// The failure.
        source: HelloFieldError,
    },
    /// The request asked for a group the client did not list, or one it
    /// already shared (RFC 9846 §4.3.8).
    #[snafu(display("HelloRetryRequest asked for {group:?}"))]
    RetryGroup {
        /// The group.
        group: NamedGroup,
    },
    /// No new share, no cookie, and neither early data nor a ticket to
    /// withdraw (RFC 9846 §4.2.4).
    #[snafu(display("HelloRetryRequest changes nothing"))]
    RetryWithoutChange,
}

/// A ServerHello that does not fit the ClientHello it answers.
#[derive(Debug, Snafu)]
#[snafu(module(server_hello_error), visibility(pub(crate)))]
pub enum ServerHelloError {
    /// A field the ServerHello shares with a HelloRetryRequest.
    #[snafu(transparent)]
    Field {
        /// The failure.
        source: HelloFieldError,
    },
    /// The ServerHello selects no PSK and has no key share, which (EC)DHE
    /// requires (RFC 9846 §9.2).
    #[snafu(display("ServerHello has no key share"))]
    MissingServerShare,
    /// The server's key share is of a group the client did not share
    /// (RFC 9846 §4.3.8).
    #[snafu(display("server share of {group:?}, which was not shared"))]
    UnsharedGroup {
        /// The group.
        group: NamedGroup,
    },
    /// The key exchange could not be completed.
    #[snafu(display("key exchange failed"))]
    KeyExchange {
        /// The failure.
        source: CompleteError,
    },
    /// The server selected a PSK the client did not offer
    /// (RFC 9846 §4.3.11).
    #[snafu(display("server selected an unoffered PSK"))]
    Psk {
        /// The failure.
        source: UnofferedPskError,
    },
    /// The server selected the PSK with a cipher suite of another hash
    /// (RFC 9846 §4.3.11).
    #[snafu(display("PSK selected with a suite of another hash"))]
    PskHash,
    /// The server selected the PSK without a key share. The client offers its
    /// PSKs with (EC)DHE only (RFC 9846 §4.3.11).
    #[snafu(display("PSK selected without a key share"))]
    PskWithoutServerShare,
}

/// The reply to the first ClientHello may not be used.
#[derive(Debug, Snafu)]
#[snafu(module(check_reply_error), visibility(pub(crate)))]
pub enum CheckReplyError {
    /// The message is neither a ServerHello nor a HelloRetryRequest.
    #[snafu(display("ServerHello read failed"))]
    Read {
        /// The failure.
        source: ReadServerHelloMessageError,
    },
    /// The ServerHello.
    #[snafu(transparent)]
    ServerHello {
        /// The failure.
        source: ServerHelloError,
    },
    /// The HelloRetryRequest.
    #[snafu(transparent)]
    HelloRetryRequest {
        /// The failure.
        source: RetryRequestError,
    },
}

/// The reply to the second ClientHello may not be used.
#[derive(Debug, Snafu)]
#[snafu(module(check_retried_error), visibility(pub(crate)))]
pub enum CheckRetriedServerHelloError {
    /// The message is neither a ServerHello nor a HelloRetryRequest.
    #[snafu(display("ServerHello read failed"))]
    Read {
        /// The failure.
        source: ReadServerHelloMessageError,
    },
    /// A second HelloRetryRequest (RFC 9846 §4.2.4).
    #[snafu(display("second HelloRetryRequest"))]
    SecondRetry,
    /// The ServerHello selected another cipher suite than the
    /// HelloRetryRequest (RFC 9846 §4.2.4).
    #[snafu(display("ServerHello suite {suite:?} differs from the HelloRetryRequest's"))]
    RetrySuite {
        /// The suite of the ServerHello.
        suite: CipherSuite,
    },
    /// The ServerHello.
    #[snafu(transparent)]
    ServerHello {
        /// The failure.
        source: ServerHelloError,
    },
}

/// What accepted 0-RTT must keep to.
pub(super) struct ZeroRttTicket {
    pub(super) suite: CipherSuite,
    pub(super) application_protocol: Option<ProtocolName<Bytes>>,
}

/// Whether the ClientHello the server answered offers 0-RTT.
pub(super) enum EarlyOffer {
    /// No ClientHello offered it.
    NotOffered,
    /// The ClientHello the server answered carries `early_data`.
    Offered(ZeroRttTicket),
    /// The first ClientHello offered it, and the second one, after a
    /// HelloRetryRequest, does not (RFC 9846 §4.3.10): the server rejected
    /// it, and an `early_data` in its EncryptedExtensions is unsolicited.
    Withdrawn,
}

/// What the ticket records of the server, once the server selects its PSK.
pub(super) struct Resumption {
    pub(super) identity: SubjectPublicKey,
    pub(super) authenticated_at: UtcDateTime,
}

impl Resumption {
    fn of(ticket: StoredTicket) -> Self {
        Self {
            identity: ticket.identity,
            authenticated_at: ticket.authenticated_at,
        }
    }
}

/// The AEAD of the cipher suite and the Handshake traffic secrets.
#[doc(alias = "HandshakeTrafficSecrets")]
pub struct ServerHelloRead {
    /// The AEAD of the cipher suite, for every later secret.
    pub aead: AeadAlgorithm,
    /// The Handshake traffic secrets.
    pub secrets: HandshakeTrafficSecrets,
}

/// The server's first reply, checked.
pub enum ServerReply<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    /// A ServerHello.
    ServerHello(AcceptedServerHello<C, P>),
    /// A HelloRetryRequest, which also rejects offered 0-RTT: the client
    /// stops sending it (RFC 9001 §4.6.2, §5.6).
    HelloRetryRequest(CheckedHelloRetryRequest<C, P>),
}

/// A checked ServerHello: the Handshake traffic secrets, and what checks
/// the server's next message.
pub struct AcceptedServerHello<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    /// The AEAD and the Handshake traffic secrets.
    pub keys: ServerHelloRead,
    /// What checks EncryptedExtensions.
    pub checked: CheckedServerHello<C, P>,
}

/// The handshake after a checked ServerHello. Only
/// [`check_encrypted_extensions`](Self::check_encrypted_extensions) leads on.
pub struct CheckedServerHello<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    pub(super) profile: core::marker::PhantomData<P>,
    pub(super) offered: Offered,
    pub(super) suite: SupportedSuite<C>,
    /// Of the ticket, exactly when the server selected its PSK.
    pub(super) resumption: Option<Resumption>,
    pub(super) early: EarlyOffer,
    pub(super) handshake: HandshakeSecret<Client, C>,
}

impl<C: TlsCrypto, P: TransportProfile> CheckedServerHello<C, P> {
    /// What the hello the server answered offered.
    pub fn offered(&self) -> &Offered {
        &self.offered
    }

    /// The cipher suite the server selected.
    pub fn suite(&self) -> &SupportedSuite<C> {
        &self.suite
    }
}

/// A checked HelloRetryRequest. Only
/// [`client_hello`](Self::client_hello) leads on.
pub struct CheckedHelloRetryRequest<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    kept: Kept<C, P>,
    /// The ticket of the first ClientHello.
    ticket: Option<OfferedTicket<C>>,
    suite: SupportedSuite<C>,
    change: RetryChange<C>,
    transcript: Transcript<Client, C>,
    early_offered: bool,
}

/// What a HelloRetryRequest changes in the ClientHello: at least one thing.
enum RetryChange<C: TlsCrypto> {
    /// A share of another group, and a cookie if the request has one.
    KeyShare {
        group: Supported<C, NamedGroup>,
        cookie: Option<Cookie<Bytes>>,
    },
    /// A cookie without a new share.
    Cookie(Cookie<Bytes>),
    /// Only the withdrawal of early data, or of a ticket of another hash.
    Withdraw,
}

/// The chain after the second ClientHello: the Early Secret of the offered
/// PSK, or, without one, the transcript.
enum RetryChain<C: TlsCrypto> {
    Psk {
        early_secret: PskEarlySecret<Client, C>,
        resumption: Resumption,
    },
    Plain(Transcript<Client, C>),
}

/// The second ClientHello, to be written.
pub struct RetryClientHelloToSend<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    /// The message, with its binder.
    pub encoded: Bytes,
    /// The record of the offer, which checks the server's reply.
    pub sent: SentRetryClientHello<C, P>,
}

/// A client that has made its second ClientHello. Only
/// [`check_server_hello`](Self::check_server_hello) leads on; it accepts no
/// further HelloRetryRequest.
pub struct SentRetryClientHello<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    kept: Kept<C, P>,
    chain: RetryChain<C>,
    retry_suite: CipherSuite,
    /// Whether the first ClientHello offered 0-RTT.
    early_withdrawn: bool,
}

impl<C: TlsCrypto, P: TransportProfile> SentRetryClientHello<C, P> {
    /// What the hello offered.
    pub fn offered(&self) -> &Offered {
        &self.kept.offered
    }
}

/// The suite of a hello field set that matches what was offered.
fn check_fields<C: TlsCrypto, P: TransportProfile>(
    kept: &Kept<C, P>,
    version: Option<ProtocolVersion>,
    extensions: impl IntoIterator<Item = ExtensionType>,
    allowed_extra: Option<ExtensionType>,
    echo: &LegacySessionId,
    suite: CipherSuite,
) -> Result<SupportedSuite<C>, HelloFieldError> {
    use hello_field_error::*;
    if version != Some(ProtocolVersion::TLS_1_3) {
        return VersionSnafu { version }.fail();
    }
    check_extensions(extensions, kept.offered.extensions(), allowed_extra)?;
    if echo != &P::session_id(kept.session_id) {
        return SessionIdEchoSnafu.fail();
    }
    kept.offer
        .suites()
        .iter()
        .find(|offered| offered.suite() == suite)
        .copied()
        .ok_or(HelloFieldError::UnofferedSuite { suite })
}

fn check_server_fields<C: TlsCrypto, P: TransportProfile>(
    kept: &Kept<C, P>,
    server_hello: &ServerHello<Bytes>,
) -> Result<SupportedSuite<C>, HelloFieldError> {
    check_fields(
        kept,
        server_hello.supported_versions(),
        server_hello
            .extensions()
            .iter()
            .map(BlockEntry::extension_type),
        None,
        server_hello.legacy_session_id_echo(),
        server_hello.cipher_suite(),
    )
}

/// How the client's transcript/early-secret chain feeds into the
/// ServerHello.
#[expect(
    clippy::large_enum_variant,
    reason = "an argument of `accept`, never stored"
)]
enum ServerHelloChain<C: TlsCrypto> {
    /// From the first ClientHello.
    First {
        hello: Bytes,
        psk: Option<SentPsk<C>>,
    },
    /// From the second ClientHello after a HelloRetryRequest.
    Second {
        chain: RetryChain<C>,
        early_withdrawn: bool,
    },
}

/// Completes the key exchange and derives the Handshake Secret.
fn accept<C: TlsCrypto + Clone, P: TransportProfile>(
    mut kept: Kept<C, P>,
    server_hello: &ServerHello<Bytes>,
    encoded: &[u8],
    suite: SupportedSuite<C>,
    chain: ServerHelloChain<C>,
) -> Result<AcceptedServerHello<C, P>, ServerHelloError> {
    use server_hello_error::*;
    let selected_psk = server_hello.pre_shared_key();
    let Some(server_share) = server_hello.key_share() else {
        return match selected_psk {
            Some(_) => PskWithoutServerShareSnafu.fail(),
            None => MissingServerShareSnafu.fail(),
        };
    };
    let position = kept
        .exchanges
        .iter()
        .position(|exchange| exchange.group() == server_share.group())
        .ok_or(ServerHelloError::UnsharedGroup {
            group: server_share.group(),
        })?;
    let shared = kept
        .exchanges
        .swap_remove(position)
        .complete(server_share.key_exchange().as_ref())
        .context(KeyExchangeSnafu)?;
    let (schedule, resumption, early) = match chain {
        ServerHelloChain::First { hello, psk } => match psk {
            Some(SentPsk {
                offered,
                early_secret,
                early_data,
            }) if offered.hash.algorithm() == suite.hash().algorithm() => {
                let early = early_offer(&offered, early_data);
                let schedule = early_secret.server_hello(shared, encoded, selected_psk);
                (schedule, Some(Resumption::of(offered.ticket)), early)
            }
            Some(_) if selected_psk.is_some() => return PskHashSnafu.fail(),
            psk => {
                // The offered PSK is not selected, and its hash is not the
                // suite's: the chain starts again from the hello.
                let early = psk.map_or(EarlyOffer::NotOffered, |psk| {
                    early_offer(&psk.offered, psk.early_data)
                });
                let schedule = Transcript::<Client, C>::new(&kept.backend, suite.hash())
                    .add(&hello)
                    .early_secret()
                    .server_hello(shared, encoded, selected_psk);
                (schedule, None, early)
            }
        },
        ServerHelloChain::Second {
            chain,
            early_withdrawn,
        } => {
            let early = if early_withdrawn {
                EarlyOffer::Withdrawn
            } else {
                EarlyOffer::NotOffered
            };
            match chain {
                RetryChain::Psk {
                    early_secret,
                    resumption,
                } => {
                    let schedule = early_secret.server_hello(shared, encoded, selected_psk);
                    (schedule, Some(resumption), early)
                }
                RetryChain::Plain(transcript) => {
                    let schedule =
                        transcript
                            .early_secret()
                            .server_hello(shared, encoded, selected_psk);
                    (schedule, None, early)
                }
            }
        }
    };
    let (handshake, secrets) = schedule.context(PskSnafu)?;
    // The schedule accepts only the one offered PSK as selected.
    let resumption = resumption.filter(|_| selected_psk.is_some());
    Ok(AcceptedServerHello {
        keys: ServerHelloRead {
            aead: suite.aead(),
            secrets,
        },
        checked: CheckedServerHello {
            profile: kept.profile,
            offered: kept.offered,
            suite,
            resumption,
            early,
            handshake,
        },
    })
}

/// The 0-RTT of a first ClientHello that offers `offered`.
fn early_offer<C>(offered: &OfferedTicket<C>, early_data: bool) -> EarlyOffer {
    if early_data {
        EarlyOffer::Offered(ZeroRttTicket {
            suite: offered.ticket.suite,
            application_protocol: offered.ticket.application_protocol.clone(),
        })
    } else {
        EarlyOffer::NotOffered
    }
}

impl<C: TlsCrypto + Clone, P: TransportProfile> SentClientHello<C, P> {
    /// Checks the server's reply to the first ClientHello.
    ///
    /// A ServerHello must select TLS 1.3, echo the offered session ID, carry
    /// only offered extensions, select an offered suite, share a group the
    /// client shared, and select only the offered PSK with a suite of its
    /// hash. A HelloRetryRequest must pass the same checks of the fields it
    /// shares with it, `cookie` being allowed unasked. It must ask for a
    /// group listed and not yet shared, carry a cookie or cause the client
    /// to withdraw `early_data` or a ticket whose hash is not the suite's.
    ///
    /// # Errors
    ///
    /// [`CheckReplyError`].
    pub fn check_reply(
        self,
        message: &HandshakeMessage,
    ) -> Result<ServerReply<C, P>, CheckReplyError> {
        use check_reply_error::*;
        let reply = read_server_hello_message(&mut message.encoded().clone()).context(ReadSnafu)?;
        let Self {
            kept,
            first_hello,
            psk,
        } = self;
        match reply {
            ServerHelloMessage::ServerHello(server_hello) => {
                let suite =
                    check_server_fields(&kept, &server_hello).map_err(ServerHelloError::from)?;
                let accepted = accept(
                    kept,
                    &server_hello,
                    message.encoded(),
                    suite,
                    ServerHelloChain::First {
                        hello: first_hello,
                        psk,
                    },
                )?;
                Ok(ServerReply::ServerHello(accepted))
            }
            ServerHelloMessage::HelloRetryRequest(retry) => {
                let checked = check_retry(kept, psk, &retry, &first_hello, message)?;
                Ok(ServerReply::HelloRetryRequest(checked))
            }
        }
    }
}

fn check_retry<C: TlsCrypto + Clone, P: TransportProfile>(
    mut kept: Kept<C, P>,
    psk: Option<SentPsk<C>>,
    retry: &HelloRetryRequest<Bytes>,
    first_hello: &[u8],
    message: &HandshakeMessage,
) -> Result<CheckedHelloRetryRequest<C, P>, RetryRequestError> {
    let version = retry
        .extensions()
        .iter()
        .find_map(|extension| match extension {
            HelloRetryRequestExtension::SupportedVersions(version) => Some(*version),
            _ => None,
        });
    let suite = check_fields(
        &kept,
        version,
        retry.extensions().iter().map(BlockEntry::extension_type),
        Some(ExtensionType::COOKIE),
        retry.legacy_session_id_echo(),
        retry.cipher_suite(),
    )?;
    let cookie = retry.cookie().map(|cookie| {
        // invariant: `cookie` was validated when `HelloRetryRequest` was decoded.
        Cookie::new(Bytes::copy_from_slice(cookie.cookie())).expect("a valid cookie")
    });
    let early_offered = psk.as_ref().is_some_and(|psk| psk.early_data);
    let ticket_leaves = psk
        .as_ref()
        .is_some_and(|psk| psk.offered.hash.algorithm() != suite.hash().algorithm());
    let change = match retry.key_share() {
        Some(group) => {
            let group = kept
                .offer
                .groups()
                .iter()
                .find(|offered| offered.algorithm() == group)
                .copied()
                .filter(|offered| !kept.offer.key_share_groups().contains(offered))
                .ok_or(RetryRequestError::RetryGroup { group })?;
            kept.exchanges.clear();
            RetryChange::KeyShare { group, cookie }
        }
        None => match cookie {
            Some(cookie) => RetryChange::Cookie(cookie),
            None if early_offered || ticket_leaves => RetryChange::Withdraw,
            None => return Err(RetryRequestError::RetryWithoutChange),
        },
    };
    let transcript = Transcript::<Client, C>::new(&kept.backend, suite.hash())
        .add(first_hello)
        .retry(message.encoded());
    Ok(CheckedHelloRetryRequest {
        kept,
        ticket: psk.map(|psk| psk.offered),
        suite,
        change,
        transcript,
        early_offered,
    })
}

impl<C: TlsCrypto + Clone, P: TransportProfile> CheckedHelloRetryRequest<C, P> {
    /// The cipher suite the server selected.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.suite.suite()
    }

    /// The group the server asked a key share of, if it asked for one.
    pub fn requested_group(&self) -> Option<Supported<C, NamedGroup>> {
        match self.change {
            RetryChange::KeyShare { group, .. } => Some(group),
            RetryChange::Cookie(_) | RetryChange::Withdraw => None,
        }
    }

    /// Whether the request carried a cookie.
    pub fn has_cookie(&self) -> bool {
        match &self.change {
            RetryChange::KeyShare { cookie, .. } => cookie.is_some(),
            RetryChange::Cookie(_) => true,
            RetryChange::Withdraw => false,
        }
    }

    /// Makes the second ClientHello. It keeps the original shares unless a
    /// new one was requested, echoes any cookie and omits `early_data`
    /// (RFC 9846 §4.3.10). It keeps the ticket only if its hash matches the
    /// selected suite, with a binder over the transcript including the request.
    ///
    /// # Errors
    ///
    /// [`ClientHelloError`].
    pub fn client_hello(
        self,
        clock: &impl Clock,
    ) -> Result<RetryClientHelloToSend<C, P>, ClientHelloError> {
        let Self {
            mut kept,
            ticket,
            suite,
            change,
            transcript,
            early_offered,
        } = self;
        let cookie = match change {
            RetryChange::KeyShare { group, cookie } => {
                kept.exchanges = vec![
                    KeyExchange::start(&kept.backend, group)
                        .context(super::client_hello::client_hello_error::KeyGenerationSnafu)?,
                ];
                cookie
            }
            RetryChange::Cookie(cookie) => Some(cookie),
            RetryChange::Withdraw => None,
        };
        // A PSK may leave the ClientHello only for its hash (RFC 9846 §4.2.2),
        // so a ticket that expired since the first one stays.
        let ticket = ticket.filter(|offered| offered.hash.algorithm() == suite.hash().algorithm());
        let psk = ticket.as_ref().map(|offered| (offered, false));
        let hello = kept.hello(cookie.as_ref(), psk, clock.now())?;
        kept.offered.set_extensions(extension_types(&hello));
        let (encoded, chain) = match ticket {
            Some(ticket) => {
                let bound = bind(&hello, transcript, &ticket.ticket.psk);
                let chain = RetryChain::Psk {
                    early_secret: bound.early_secret,
                    resumption: Resumption::of(ticket.ticket),
                };
                (bound.encoded, chain)
            }
            None => {
                let encoded = encode(hello.encoded_len(), |sink| write_client_hello(sink, &hello));
                let transcript = transcript.add(&encoded);
                (encoded, RetryChain::Plain(transcript))
            }
        };
        Ok(RetryClientHelloToSend {
            encoded,
            sent: SentRetryClientHello {
                kept,
                chain,
                retry_suite: suite.suite(),
                early_withdrawn: early_offered,
            },
        })
    }
}

impl<C: TlsCrypto + Clone, P: TransportProfile> SentRetryClientHello<C, P> {
    /// Checks the server's reply to the second ClientHello: a ServerHello,
    /// with the checks of [`SentClientHello::check_reply`] against this hello,
    /// and the suite of the HelloRetryRequest.
    ///
    /// # Errors
    ///
    /// [`CheckRetriedServerHelloError`].
    pub fn check_server_hello(
        self,
        message: &HandshakeMessage,
    ) -> Result<AcceptedServerHello<C, P>, CheckRetriedServerHelloError> {
        use check_retried_error::*;
        let reply = read_server_hello_message(&mut message.encoded().clone()).context(ReadSnafu)?;
        let ServerHelloMessage::ServerHello(server_hello) = reply else {
            return SecondRetrySnafu.fail();
        };
        let Self {
            kept,
            chain,
            retry_suite,
            early_withdrawn,
        } = self;
        let suite = check_server_fields(&kept, &server_hello).map_err(ServerHelloError::from)?;
        if retry_suite != suite.suite() {
            return RetrySuiteSnafu {
                suite: suite.suite(),
            }
            .fail();
        }
        Ok(accept(
            kept,
            &server_hello,
            message.encoded(),
            suite,
            ServerHelloChain::Second {
                chain,
                early_withdrawn,
            },
        )?)
    }
}

impl CheckReplyError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Read { source } => source.alert(),
            Self::ServerHello { source } => source.alert(),
            Self::HelloRetryRequest { source } => source.alert(),
        }
    }
}

impl CheckRetriedServerHelloError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            // The HelloRetryRequest settled TLS 1.3, which requires
            // supported_versions (RFC 9846 §4.2.4, §9.2).
            Self::Read {
                source: ReadServerHelloMessageError::SupportedVersionsAbsent,
            }
            | Self::ServerHello {
                source:
                    ServerHelloError::Field {
                        source: HelloFieldError::Version { version: None },
                    },
            } => AlertDescription::MISSING_EXTENSION,
            Self::Read { source } => source.alert(),
            Self::SecondRetry => AlertDescription::UNEXPECTED_MESSAGE,
            Self::RetrySuite { .. } => AlertDescription::ILLEGAL_PARAMETER,
            Self::ServerHello { source } => source.alert(),
        }
    }
}

impl HelloFieldError {
    /// The alert the failure calls for in a first ServerHello. Without
    /// `supported_versions` that is of an earlier version: protocol_version.
    /// In a HelloRetryRequest, and in the ServerHello after one, the extension
    /// is missing: the errors around this one give missing_extension.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Version { version: None } => AlertDescription::PROTOCOL_VERSION,
            Self::Unsolicited { source } => source.alert(),
            Self::Version { version: Some(_) }
            | Self::SessionIdEcho
            | Self::UnofferedSuite { .. } => AlertDescription::ILLEGAL_PARAMETER,
        }
    }
}

impl RetryRequestError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            // Its random marks a HelloRetryRequest as TLS 1.3, which requires
            // supported_versions (RFC 9846 §4.2.4, §9.2).
            Self::Field {
                source: HelloFieldError::Version { version: None },
            } => AlertDescription::MISSING_EXTENSION,
            Self::Field { source } => source.alert(),
            Self::RetryGroup { .. } | Self::RetryWithoutChange => {
                AlertDescription::ILLEGAL_PARAMETER
            }
        }
    }
}

impl ServerHelloError {
    /// The alert the failure calls for.
    pub fn alert(&self) -> AlertDescription {
        match self {
            Self::Field { source } => source.alert(),
            Self::KeyExchange { source } => key_exchange_alert(source),
            Self::Psk { source } => source.alert(),
            Self::MissingServerShare => AlertDescription::MISSING_EXTENSION,
            Self::UnsharedGroup { .. } | Self::PskHash | Self::PskWithoutServerShare => {
                AlertDescription::ILLEGAL_PARAMETER
            }
        }
    }
}

/// The alert of [`ServerHelloError::KeyExchange`].
fn key_exchange_alert(error: &CompleteError) -> AlertDescription {
    match error {
        CompleteError::InvalidPeerShare { .. } => AlertDescription::ILLEGAL_PARAMETER,
        CompleteError::Decapsulation { .. } => AlertDescription::INTERNAL_ERROR,
    }
}
