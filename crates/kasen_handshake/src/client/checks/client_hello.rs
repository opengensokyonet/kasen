//! The ClientHello: its assembly, its PSK binder, and the record of what it
//! offered, which the checks of the server's messages compare against.

use crate::{
    alert::AlertDescription,
    cipher_suite::SupportedSuite,
    client::{ServerTarget, offering::Offer, ticket::StoredTicket},
    clock::Clock,
    code_point::{ByteCodePointList, CodePointList},
    crypto::TlsCrypto,
    extension::pre_shared_key::InvalidOfferedPsksError,
    extension::{
        ExtensionType, InvalidExtensionBlockError, OpaqueData,
        alpn::{ProtocolName, ProtocolNameList},
        cookie::Cookie,
        key_share::{ClientShares, InvalidClientSharesError, KeyShareEntry},
        pre_shared_key::{OfferedPsks, PskBinderEntry, PskIdentity},
        psk_key_exchange_modes::PskKeyExchangeMode,
        server_name::ServerName,
    },
    message::encode,
    message::{
        HelloRandom,
        client_hello::{
            ClientHello, ClientHelloExtension, InvalidClientHelloError, codec::write_client_hello,
        },
    },
    profile::{QuicProfile, TransportProfile},
    role::Client,
    schedule::{PskEarlySecret, ResumptionPsk, Transcript, ZeroRttSendTrafficSecret},
    vector::LengthOutOfRangeError,
    version::ProtocolVersion,
};
use alloc::{collections::BTreeSet, vec, vec::Vec};
use bytes::Bytes;
use nitori_crypto::{
    AeadAlgorithm, HashAlgorithm, KeyExchange, KeyGenerationFailedError, Random, RandomError,
    Secret, SignatureScheme, StartedExchange, Supported,
};
use snafu::{ResultExt, Snafu};
use time::UtcDateTime;

/// What a ClientHello offered, without the backend's handles and the
/// secrets: what the checks of certificates compare against.
#[derive(Clone, Debug)]
pub struct Offered {
    target: ServerTarget,
    random: HelloRandom,
    signature_schemes: Vec<SignatureScheme>,
    application_protocols: Option<ProtocolNameList<Bytes>>,
    extensions: BTreeSet<ExtensionType>,
}

impl Offered {
    /// The server the hello names.
    pub fn target(&self) -> &ServerTarget {
        &self.target
    }

    /// The client_random, which names the connection in a key log.
    pub fn random(&self) -> &HelloRandom {
        &self.random
    }

    /// The schemes of `signature_algorithms`.
    pub fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.signature_schemes
    }

    /// The protocols of ALPN, if the hello offers it.
    pub fn application_protocols(&self) -> Option<&ProtocolNameList<Bytes>> {
        self.application_protocols.as_ref()
    }

    /// Whether the hello carries an extension of `extension`.
    pub fn has_extension(&self, extension: ExtensionType) -> bool {
        self.extensions.contains(&extension)
    }

    pub(super) fn extensions(&self) -> &BTreeSet<ExtensionType> {
        &self.extensions
    }

    pub(super) fn set_extensions(&mut self, extensions: BTreeSet<ExtensionType>) {
        self.extensions = extensions;
    }
}

/// What a client puts into its first ClientHello.
pub struct ClientHelloInput<C> {
    /// The server, for `server_name` and the certificate.
    pub target: ServerTarget,
    /// The suites, groups, key shares and signature schemes.
    pub offer: Offer<C>,
    /// The client's QUIC transport parameters.
    pub transport_parameters: OpaqueData<Bytes>,
    /// The ALPN protocols.
    pub application_protocols: Option<ProtocolNameList<Bytes>>,
    /// The ticket to resume with. It is offered only within its
    /// ticket_lifetime and when a suite of the offer has its hash.
    ///
    /// [`client_hello`] does not check the server it came from: the caller
    /// passes only a ticket of `target`, as
    /// [`ClientTicketStore::take`](crate::client::ticket::ClientTicketStore::take)
    /// returns. When building a hello directly, also check
    /// [`crate::verify::CertificateVerifier::allow_resumption`] before
    /// passing a ticket. The handshake functions do both checks.
    pub ticket: Option<StoredTicket>,
    /// Whether to offer 0-RTT when the ticket allows it.
    pub early_data: bool,
}

/// The ticket a ClientHello offers, with the hash of its suite.
pub(super) struct OfferedTicket<C> {
    pub(super) ticket: StoredTicket,
    pub(super) hash: Supported<C, HashAlgorithm>,
}

/// The PSK the first ClientHello offers.
pub(super) struct SentPsk<C: TlsCrypto> {
    pub(super) offered: OfferedTicket<C>,
    /// The Early Secret of the PSK, with the whole hello in its transcript.
    pub(super) early_secret: PskEarlySecret<Client, C>,
    /// Whether the hello offers 0-RTT.
    pub(super) early_data: bool,
}

/// What both ClientHellos of a connection keep.
pub(super) struct Kept<C: TlsCrypto, P: TransportProfile> {
    pub(super) backend: C,
    pub(super) offer: Offer<C>,
    pub(super) offered: Offered,
    pub(super) profile: core::marker::PhantomData<P>,
    pub(super) session_id: P::SessionId,
    transport_parameters: OpaqueData<Bytes>,
    pub(super) exchanges: Vec<<C as KeyExchange>::Started>,
}

/// What sending 0-RTT needs, when the first ClientHello offers it: the secret
/// to send it with, and what the ticket remembers of the server.
#[doc(alias = "ZeroRttSendTrafficSecret")]
pub struct EarlyDataOffered {
    /// The AEAD of the ticket's cipher suite.
    pub aead: AeadAlgorithm,
    /// The 0-RTT secret.
    pub secret: ZeroRttSendTrafficSecret,
    /// The server's transport parameters of the ticket's connection, which
    /// 0-RTT keeps to (RFC 9000 §7.4.1). For records, read the byte
    /// allowance with [`crate::profile::RecordProfile::ticket_limit`].
    pub transport_parameters: Bytes,
    /// The application protocol of the ticket's connection.
    pub application_protocol: Option<ProtocolName<Bytes>>,
}

/// The first ClientHello, to be written.
pub struct ClientHelloToSend<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    /// The message, with its binder.
    pub encoded: Bytes,
    /// What sending 0-RTT needs, when the hello offers it.
    pub early_data: Option<EarlyDataOffered>,
    /// The record of the offer, which checks the server's reply.
    pub sent: SentClientHello<C, P>,
}

/// A client that has made its first ClientHello: what it offered, its key
/// exchanges and the start of the key schedule. Only
/// [`check_reply`](Self::check_reply) leads on.
pub struct SentClientHello<C: TlsCrypto, P: TransportProfile = QuicProfile> {
    pub(super) kept: Kept<C, P>,
    pub(super) first_hello: Bytes,
    pub(super) psk: Option<SentPsk<C>>,
}

impl<C: TlsCrypto, P: TransportProfile> SentClientHello<C, P> {
    /// What the hello offered.
    pub fn offered(&self) -> &Offered {
        &self.kept.offered
    }

    /// The suites, groups, key shares and schemes of the hello.
    pub fn offer(&self) -> &Offer<C> {
        &self.kept.offer
    }

    /// The ticket the hello offers as its PSK.
    pub fn ticket(&self) -> Option<&StoredTicket> {
        self.psk.as_ref().map(|psk| &psk.offered.ticket)
    }
}

/// Failures of making a ClientHello.
#[derive(Debug, Snafu)]
#[snafu(module(client_hello_error), visibility(pub(crate)))]
pub enum ClientHelloError {
    /// A key share could not be generated.
    #[snafu(display("key share generation failed"))]
    KeyGeneration {
        /// The failure.
        source: KeyGenerationFailedError,
    },
    /// The backend gave no random bytes.
    #[snafu(display("random generation failed"))]
    Random {
        /// The failure.
        source: RandomError,
    },
    /// The ticket cannot be offered as a PSK identity.
    #[snafu(display("ticket cannot be offered"))]
    TicketIdentity {
        /// The failure.
        source: LengthOutOfRangeError,
    },
    /// The PSK of the ticket does not fit `pre_shared_key`.
    #[snafu(display("pre_shared_key too long"))]
    OfferedPsks {
        /// The failure.
        source: InvalidOfferedPsksError,
    },
    /// The ClientHello does not fit its extension block.
    #[snafu(display("ClientHello invalid"))]
    ClientHello {
        /// The failure.
        source: InvalidClientHelloError,
    },
}

impl ClientHelloError {
    // A component of the extension block failed its own length check.
    // Preserve that field's range, including its length prefixes.
    fn extension_length(source: LengthOutOfRangeError) -> Self {
        Self::ClientHello {
            source: InvalidClientHelloError::Extensions {
                source: InvalidExtensionBlockError::Length { source },
            },
        }
    }

    fn too_long_with_ticket(&self) -> bool {
        let source = match self {
            Self::TicketIdentity { source }
            | Self::OfferedPsks {
                source: InvalidOfferedPsksError::Length { source },
            }
            | Self::ClientHello {
                source:
                    InvalidClientHelloError::Extensions {
                        source: InvalidExtensionBlockError::Length { source },
                    },
            } => source,
            _ => return false,
        };
        source.length() > source.max()
    }

    /// The alert the failure calls for.
    pub const fn alert(&self) -> AlertDescription {
        AlertDescription::INTERNAL_ERROR
    }
}

/// Makes the first ClientHello of `input`: the key shares, the random, the
/// extensions, the binder of the ticket, and whether 0-RTT is offered.
///
/// A ticket past its ticket_lifetime, which is 7 days at most, counts as
/// none (RFC 9846 §4.3.11.1, §4.7.1). If the ticket would make the first
/// hello too long, the client offers neither a PSK nor early data.
///
/// 0-RTT is offered when `input.early_data`, the ticket allows it, the
/// ticket's application protocol is offered again and its suite is offered
/// (RFC 9846 §4.3.10).
///
/// # Errors
///
/// [`ClientHelloError`].
pub fn client_hello<C: TlsCrypto + Clone>(
    backend: C,
    input: ClientHelloInput<C>,
    clock: &impl Clock,
) -> Result<ClientHelloToSend<C>, ClientHelloError> {
    client_hello_for(QuicProfile, backend, input, clock, ())
}

/// Makes the first ClientHello under the given transport profile.
/// QUIC always sends an empty legacy session ID. TLS records use
/// `session_id`, ignore QUIC transport parameters and require a positive
/// ticket byte allowance before offering early data.
///
/// # Errors
///
/// [`ClientHelloError`], as for [`client_hello`].
pub fn client_hello_for<P: TransportProfile, C: TlsCrypto + Clone>(
    _: P,
    backend: C,
    input: ClientHelloInput<C>,
    clock: &impl Clock,
    session_id: P::SessionId,
) -> Result<ClientHelloToSend<C, P>, ClientHelloError> {
    use client_hello_error::*;
    let ClientHelloInput {
        target,
        offer,
        transport_parameters,
        application_protocols,
        ticket,
        early_data,
    } = input;
    let exchanges = offer
        .key_share_groups()
        .iter()
        .map(|&group| KeyExchange::start(&backend, group))
        .collect::<Result<Vec<_>, _>>()
        .context(KeyGenerationSnafu)?;
    let random = HelloRandom(Random::random(&backend).context(RandomSnafu)?);
    // One time decides whether the ticket has expired and gives its age.
    let now = clock.now();
    let ticket = ticket.filter(|ticket| !ticket.expired(now));
    let mut ticket = ticket.and_then(|ticket| {
        let hash = offer
            .suites()
            .iter()
            .find(|suite| Some(suite.hash().algorithm()) == ticket.suite.hash())?
            .hash();
        Some(OfferedTicket { ticket, hash })
    });
    let zero_rtt_suite = ticket.as_ref().and_then(|offered| {
        let ticket = &offered.ticket;
        if !early_data
            || !ticket.early_data
            || (!P::QUIC
                && crate::profile::RecordProfile::ticket_limit(&ticket.transport_parameters)
                    .is_none())
        {
            return None;
        }
        let protocol_offered = match (&ticket.application_protocol, &application_protocols) {
            (None, None) => true,
            (Some(protocol), Some(protocols)) => protocols
                .names()
                .iter()
                .any(|name| name.name().as_ref() == protocol.name().as_ref()),
            _ => false,
        };
        protocol_offered
            .then(|| {
                offer
                    .suites()
                    .iter()
                    .find(|suite| suite.suite() == ticket.suite)
                    .copied()
            })
            .flatten()
    });
    let offered = Offered {
        target,
        random,
        signature_schemes: offer
            .signature_schemes()
            .iter()
            .map(Supported::algorithm)
            .collect(),
        application_protocols,
        extensions: BTreeSet::new(),
    };
    let mut kept = Kept {
        backend,
        offer,
        offered,
        profile: core::marker::PhantomData,
        session_id,
        transport_parameters,
        exchanges,
    };
    let psk = ticket
        .as_ref()
        .map(|offered| (offered, zero_rtt_suite.is_some()));
    // Only the first hello can freely omit the PSK (RFC 9846 §4.2.2).
    // Reuse the same exchanges and random, and bind only the final offer.
    let hello = match kept.hello(None, psk, now) {
        Err(error) if ticket.is_some() && error.too_long_with_ticket() => {
            ticket = None;
            kept.hello(None, None, now)?
        }
        result => result?,
    };
    kept.offered.extensions = extension_types(&hello);
    let (encoded, psk, early_data) = match ticket {
        Some(offered) => {
            let transcript = Transcript::<Client, C>::new(&kept.backend, offered.hash);
            let bound = bind(&hello, transcript, &offered.ticket.psk);
            let early_data = zero_rtt_suite.map(|suite| EarlyDataOffered {
                aead: suite.aead(),
                secret: bound.early_secret.early_send(),
                transport_parameters: offered.ticket.transport_parameters.clone(),
                application_protocol: offered.ticket.application_protocol.clone(),
            });
            let psk = SentPsk {
                offered,
                early_secret: bound.early_secret,
                early_data: early_data.is_some(),
            };
            (bound.encoded, Some(psk), early_data)
        }
        None => (
            encode(hello.encoded_len(), |sink| write_client_hello(sink, &hello)),
            None,
            None,
        ),
    };
    Ok(ClientHelloToSend {
        encoded: encoded.clone(),
        early_data,
        sent: SentClientHello {
            kept,
            first_hello: encoded,
            psk,
        },
    })
}

/// The extensions common to a full handshake and a resumption attempt.
fn base_extensions<P: TransportProfile, C>(
    offer: &Offer<C>,
    target: &ServerTarget,
    protocols: Option<&ProtocolNameList<Bytes>>,
    shares: ClientShares<Bytes>,
    transport_parameters: &OpaqueData<Bytes>,
    cookie: Option<&Cookie<Bytes>>,
) -> Vec<ClientHelloExtension<Bytes>> {
    use ClientHelloExtension as X;
    let groups = CodePointList::new(offer.groups().iter().map(Supported::algorithm).collect())
        // invariant: `Offer` checks the length of its lists.
        .expect("the groups of an offer");
    let schemes = CodePointList::new(
        offer
            .signature_schemes()
            .iter()
            .map(Supported::algorithm)
            .collect(),
    )
    // invariant: `Offer` checks the length of its lists.
    .expect("the signature schemes of an offer");
    let mut extensions = vec![
        // invariant: a DNS name is at most 253 bytes.
        X::ServerName(
            ServerName::new(Bytes::copy_from_slice(target.host_name().as_bytes()))
                .expect("a DNS name"),
        ),
        X::SupportedVersions(
            // invariant: one version fits.
            CodePointList::new(vec![ProtocolVersion::TLS_1_3]).expect("one version"),
        ),
        X::SupportedGroups(groups),
        X::SignatureAlgorithms(schemes),
    ];
    if let Some(protocols) = protocols {
        extensions.push(X::ApplicationLayerProtocolNegotiation(protocols.clone()));
    }
    if offer.signed_certificate_timestamps() {
        extensions.push(X::SignedCertificateTimestamp);
    }
    extensions.push(X::KeyShare(shares));
    if P::QUIC {
        extensions.push(X::QuicTransportParameters(transport_parameters.clone()));
    }
    if let Some(cookie) = cookie {
        extensions.push(X::Cookie(cookie.clone()));
    }
    // Every hello names psk_dhe_ke: the mode restricts the tickets the
    // server sends too, and a server may send none without it (RFC 9846
    // §4.3.9).
    extensions.push(X::PskKeyExchangeModes(
        // invariant: one mode fits.
        ByteCodePointList::new(vec![PskKeyExchangeMode::PSK_DHE_KE]).expect("one mode"),
    ));
    extensions
}

impl<C: TlsCrypto, P: TransportProfile> Kept<C, P> {
    /// The ClientHello with the key shares held, the `cookie` of a
    /// HelloRetryRequest, and, for `psk`, the identity of its ticket with a
    /// binder of zeros, as long as its hash, for the caller to fill in, and
    /// 0-RTT when its flag is set.
    pub(super) fn hello(
        &self,
        cookie: Option<&Cookie<Bytes>>,
        psk: Option<(&OfferedTicket<C>, bool)>,
        now: UtcDateTime,
    ) -> Result<ClientHello<Bytes>, ClientHelloError> {
        use ClientHelloExtension as X;
        use client_hello_error::*;
        let suites = CodePointList::new(
            self.offer
                .suites()
                .iter()
                .map(SupportedSuite::suite)
                .collect(),
        )
        // invariant: `Offer` checks the length of its lists.
        .expect("the suites of an offer");
        let shares = self
            .exchanges
            .iter()
            .map(|exchange| {
                KeyShareEntry::new(
                    exchange.group(),
                    Bytes::copy_from_slice(exchange.share().as_bytes()),
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(ClientHelloError::extension_length)?;
        let shares = ClientShares::new(shares).map_err(|error| match error {
            InvalidClientSharesError::Length { source } => {
                ClientHelloError::extension_length(source)
            }
            // Offer already rejects duplicate groups. The backend did not
            // generate a share for each requested group.
            InvalidClientSharesError::DuplicateGroup { source } => {
                ClientHelloError::KeyGeneration {
                    source: KeyGenerationFailedError {
                        group: source.group(),
                    },
                }
            }
        })?;
        let mut extensions = base_extensions::<P, C>(
            &self.offer,
            &self.offered.target,
            self.offered.application_protocols.as_ref(),
            shares,
            &self.transport_parameters,
            cookie,
        );
        if let Some((OfferedTicket { ticket, hash }, early_data)) = psk {
            if early_data {
                extensions.push(X::EarlyData);
            }
            let age = ticket.obfuscated_ticket_age(now);
            let identity =
                PskIdentity::new(ticket.ticket.clone(), age).context(TicketIdentitySnafu)?;
            let binder = PskBinderEntry::new(Bytes::from(vec![0; hash.algorithm().output_len()]))
                // invariant: a hash is 32 to 255 bytes.
                .expect("a binder as long as a hash");
            let offered =
                OfferedPsks::new(vec![identity], vec![binder]).context(OfferedPsksSnafu)?;
            extensions.push(X::PreSharedKey(offered));
        }
        ClientHello::new(
            ProtocolVersion::TLS_1_2,
            self.offered.random,
            P::session_id(self.session_id),
            suites,
            extensions,
        )
        .context(ClientHelloSnafu)
    }
}

/// The extension types that `hello` offers on the wire.
pub(super) fn extension_types(hello: &ClientHello<Bytes>) -> BTreeSet<ExtensionType> {
    hello
        .extensions()
        .iter()
        .map(ClientHelloExtension::extension_type)
        .collect()
}

/// A ClientHello with its binder filled in.
pub(super) struct BoundClientHello<C: TlsCrypto> {
    /// The encoding.
    pub(super) encoded: Bytes,
    /// The Early Secret of the PSK, with the whole hello in its transcript.
    pub(super) early_secret: PskEarlySecret<Client, C>,
}

/// Encodes `hello`, which [`Kept::hello`] made with a PSK, and fills in the
/// binder of `psk` over `transcript` with the hello up to its binders
/// (RFC 9846 §4.3.11.2). After a HelloRetryRequest, `transcript` holds the
/// first ClientHello and the request.
pub(super) fn bind<C: TlsCrypto + Clone>(
    hello: &ClientHello<Bytes>,
    transcript: Transcript<Client, C>,
    psk: &ResumptionPsk,
) -> BoundClientHello<C> {
    let mut encoded = encode(hello.encoded_len(), |sink| write_client_hello(sink, hello)).to_vec();
    // invariant: callers give a hello with binders.
    let covered = encoded.len() - hello.binders_len().expect("binders");
    let early = transcript
        .add(&encoded[..covered])
        .early_secret_with_psk(copy_psk(psk));
    let binder = early.binder();
    let end = encoded.len();
    let binder = binder.as_bytes();
    encoded[end - binder.len()..].copy_from_slice(binder);
    let early_secret = early.add(&encoded[covered..]);
    BoundClientHello {
        encoded: Bytes::from(encoded),
        early_secret,
    }
}

/// A copy of a PSK, which the chain consumes.
fn copy_psk(psk: &ResumptionPsk) -> ResumptionPsk {
    // invariant: the bytes come from a `Secret`.
    ResumptionPsk::new(Secret::new(psk.secret().as_bytes()).expect("a PSK fits a secret"))
}

/// The protocol name `name`, copied out of the message it came in.
pub(super) fn owned_protocol(name: &[u8]) -> ProtocolName<Bytes> {
    // invariant: the name was validated as a `ProtocolName` when read.
    ProtocolName::new(Bytes::copy_from_slice(name)).expect("a valid protocol name")
}
