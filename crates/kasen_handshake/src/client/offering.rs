//! What a client offers in its ClientHello.
//!
//! Before it writes a ClientHello, a client decides which cipher suites to
//! offer and in which order, which groups to list in `supported_groups`,
//! which of them carry a key share, which signature schemes to list and
//! whether to ask for SCTs. An [`Offering`] decides; [`PreferenceOffering`]
//! decides by fixed preference orders and remembers the group each server
//! asked for with a HelloRetryRequest.
//!
//! [`Offering::offer`] returns a [`PreparedOffer`]. The handshake reports
//! the group requested by a HelloRetryRequest through [`OfferAttempt`]
//! after it authenticates the server's Finished.

use crate::{
    cipher_suite::{CipherSuite, SupportedSuite},
    client::ServerTarget,
    code_point::CodePointList,
    extension::key_share::{DuplicateGroupError, DuplicateGroupSnafu},
    vector::LengthOutOfRangeError,
};
use alloc::{vec, vec::Vec};
use core::{fmt, hash::BuildHasher};
use hashbrown::HashMap;
use nitori_crypto::{Hash, KeyExchange, NamedGroup, SignatureScheme, SignatureVerify, Supported};
use nitori_sync::{SharedState as _, Synchronization};
use snafu::{OptionExt, ResultExt, Snafu, ensure};

/// What a certificate verifier accepts, which the ClientHello states.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VerifierSupport {
    signature_schemes: Vec<SignatureScheme>,
    signed_certificate_timestamps: bool,
}

impl VerifierSupport {
    /// A verifier that accepts `signature_schemes`, most preferred first,
    /// and wants SCTs from the server in the handshake when
    /// `signed_certificate_timestamps`.
    pub fn new(
        signature_schemes: Vec<SignatureScheme>,
        signed_certificate_timestamps: bool,
    ) -> Self {
        Self {
            signature_schemes,
            signed_certificate_timestamps,
        }
    }

    /// The signature schemes, most preferred first.
    pub fn signature_schemes(&self) -> &[SignatureScheme] {
        &self.signature_schemes
    }

    /// Whether the verifier wants SCTs from the server in the handshake.
    pub fn signed_certificate_timestamps(&self) -> bool {
        self.signed_certificate_timestamps
    }
}

/// What one ClientHello offers, every item supported by the backend `C`.
///
/// The groups with a key share are among the listed groups, in their order.
pub struct Offer<C> {
    suites: Vec<SupportedSuite<C>>,
    groups: Vec<Supported<C, NamedGroup>>,
    key_share_groups: Vec<Supported<C, NamedGroup>>,
    signature_schemes: Vec<Supported<C, SignatureScheme>>,
    signed_certificate_timestamps: bool,
}

impl<C> Offer<C> {
    /// The offer of `suites`, `groups` with key shares for
    /// `key_share_groups`, and `signature_schemes`, each most preferred
    /// first, asking for SCTs when `signed_certificate_timestamps`.
    ///
    /// # Errors
    ///
    /// [`InvalidOfferError`] when a list a ClientHello cannot send empty is
    /// empty, a list is too long for the ClientHello, a group is listed twice,
    /// a key share is not of a listed group or not the only one of its group,
    /// or the key shares are not in the order of the groups.
    pub fn new(
        suites: Vec<SupportedSuite<C>>,
        groups: Vec<Supported<C, NamedGroup>>,
        key_share_groups: Vec<Supported<C, NamedGroup>>,
        signature_schemes: Vec<Supported<C, SignatureScheme>>,
        signed_certificate_timestamps: bool,
    ) -> Result<Self, InvalidOfferError> {
        use invalid_offer::*;
        ensure!(!suites.is_empty(), NoSuiteSnafu);
        ensure!(!groups.is_empty(), NoGroupSnafu);
        ensure!(!signature_schemes.is_empty(), NoSignatureSchemeSnafu);
        CodePointList::<CipherSuite>::check_count(suites.len()).context(TooManySuitesSnafu)?;
        CodePointList::<NamedGroup>::check_count(groups.len()).context(TooManyGroupsSnafu)?;
        CodePointList::<SignatureScheme>::check_count(signature_schemes.len())
            .context(TooManySignatureSchemesSnafu)?;
        for (index, group) in groups.iter().enumerate() {
            ensure!(
                !groups[..index].contains(group),
                DuplicateOfferedGroupSnafu {
                    group: group.algorithm()
                }
            );
        }
        let mut previous = None;
        for (index, share) in key_share_groups.iter().enumerate() {
            let group = share.algorithm();
            let position = groups
                .iter()
                .position(|offered| offered == share)
                .context(KeyShareGroupNotOfferedSnafu { group })?;
            ensure!(
                !key_share_groups[..index].contains(share),
                DuplicateGroupSnafu { group }
            );
            ensure!(previous < Some(position), KeyShareOrderSnafu { group });
            previous = Some(position);
        }
        Ok(Self {
            suites,
            groups,
            key_share_groups,
            signature_schemes,
            signed_certificate_timestamps,
        })
    }

    /// The cipher suites, most preferred first.
    pub fn suites(&self) -> &[SupportedSuite<C>] {
        &self.suites
    }

    /// The groups of `supported_groups`, most preferred first.
    pub fn groups(&self) -> &[Supported<C, NamedGroup>] {
        &self.groups
    }

    /// The groups that carry a key share, a subset of
    /// [`groups`](Self::groups) in the same order.
    pub fn key_share_groups(&self) -> &[Supported<C, NamedGroup>] {
        &self.key_share_groups
    }

    /// The schemes of `signature_algorithms`, most preferred first.
    pub fn signature_schemes(&self) -> &[Supported<C, SignatureScheme>] {
        &self.signature_schemes
    }

    /// Whether the ClientHello asks for SCTs with
    /// `signed_certificate_timestamp`.
    pub fn signed_certificate_timestamps(&self) -> bool {
        self.signed_certificate_timestamps
    }
}

impl<C> core::fmt::Debug for Offer<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Offer")
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("key_share_groups", &self.key_share_groups)
            .field("signature_schemes", &self.signature_schemes)
            .field(
                "signed_certificate_timestamps",
                &self.signed_certificate_timestamps,
            )
            .finish()
    }
}

/// A list of groups to offer has one more than once (RFC 9846 §4.3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("key exchange group {group:?} is listed more than once"))]
pub struct DuplicateOfferedGroupError {
    /// The group.
    pub group: NamedGroup,
}

/// A key share is of a group that is not among those to offer
/// (RFC 9846 §4.3.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("key share group {group:?} is not among the listed groups"))]
pub struct KeyShareGroupNotOfferedError {
    /// The group.
    pub group: NamedGroup,
}

/// Failures of [`Offer::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(module(invalid_offer), visibility(pub(crate)))]
pub enum InvalidOfferError {
    /// No cipher suite: `cipher_suites` cannot be empty (RFC 9846 §4.2.2).
    #[snafu(display("offer has no cipher suite"))]
    NoSuite,
    /// No group: `supported_groups` cannot be empty (RFC 9846 §4.3.7).
    #[snafu(display("offer has no key exchange group"))]
    NoGroup,
    /// No signature scheme: `signature_algorithms` cannot be empty
    /// (RFC 9846 §4.3.3).
    #[snafu(display("offer has no signature scheme"))]
    NoSignatureScheme,
    /// The cipher suites do not fit `cipher_suites`.
    #[snafu(display("offer has too many cipher suites"))]
    TooManySuites {
        /// The length of the list in bytes.
        source: LengthOutOfRangeError,
    },
    /// The groups do not fit `supported_groups`.
    #[snafu(display("offer has too many key exchange groups"))]
    TooManyGroups {
        /// The length of the list in bytes.
        source: LengthOutOfRangeError,
    },
    /// The signature schemes do not fit `signature_algorithms`.
    #[snafu(display("offer has too many signature schemes"))]
    TooManySignatureSchemes {
        /// The length of the list in bytes.
        source: LengthOutOfRangeError,
    },
    /// A group is listed more than once (RFC 9846 §4.3.7).
    #[snafu(transparent)]
    DuplicateGroup {
        /// The failure, with the group.
        source: DuplicateOfferedGroupError,
    },
    /// A key share is of a group the offer does not list
    /// (RFC 9846 §4.3.8).
    #[snafu(transparent)]
    KeyShareNotListed {
        /// The failure, with the group.
        source: KeyShareGroupNotOfferedError,
    },
    /// Two key shares are of one group (RFC 9846 §4.3.8).
    #[snafu(transparent)]
    DuplicateKeyShare {
        /// The failure, with the group.
        source: DuplicateGroupError,
    },
    /// The key shares are not in the order of the offered groups
    /// (RFC 9846 §4.3.8).
    #[snafu(display("key share of {group:?} after one of a less preferred group"))]
    KeyShareOrder {
        /// The group of the first key share out of order.
        group: NamedGroup,
    },
}

/// One ClientHello offer and the means to report an authenticated retry.
pub struct PreparedOffer<C, A> {
    /// The parameters to offer in the ClientHello.
    pub offer: Offer<C>,
    /// Receives the group requested by a HelloRetryRequest for this offer.
    pub attempt: A,
}

impl<C, A: fmt::Debug> fmt::Debug for PreparedOffer<C, A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedOffer")
            .field("offer", &self.offer)
            .field("attempt", &self.attempt)
            .finish()
    }
}

/// How a client decides what its ClientHello offers.
///
/// The decision may use what the backend and the verifier support, the
/// target, and what the implementation remembers of earlier handshakes with
/// the target, such as the group the server asked for. State across
/// connections belongs to the implementation, which shares it internally;
/// the handshake holds only the value.
pub trait Offering<C> {
    /// The interaction one offer begins.
    type Attempt: OfferAttempt<C>;

    /// What to offer to `target` on `backend`, with a verifier that accepts
    /// `verifier`.
    ///
    /// # Errors
    ///
    /// [`InvalidOfferError`] when what the implementation, the backend and the
    /// verifier leave to offer is no valid [`Offer`], such as none at all.
    fn offer(
        &self,
        backend: &C,
        target: &ServerTarget,
        verifier: &VerifierSupport,
    ) -> Result<PreparedOffer<C, Self::Attempt>, InvalidOfferError>;
}

/// The outcome of one offer.
///
/// Dropping the value means no HelloRetryRequest asked for a group, or that
/// the handshake failed before the server's Finished authenticated it, so any
/// remembered retry group is not updated.
pub trait OfferAttempt<C> {
    /// The server asked for a key share of `group` with a
    /// HelloRetryRequest, and the handshake authenticated the server's
    /// Finished.
    fn retried(self, group: Supported<C, NamedGroup>);
}

/// Offers by fixed preference orders, and remembers per target the group a
/// HelloRetryRequest asked for.
///
/// It offers the suites, groups and signature schemes of its tables that
/// the backend supports, the last restricted to those the verifier
/// accepts. Key shares go to the remembered group of the target, or to the
/// configured key share groups that the backend supports, or, when none
/// is, to the first offered group. Clones share the memory, which holds at
/// most [`PreferenceOffering::MEMORY_CAPACITY`] targets.
///
/// The memory is shared state of the family `Y`, its targets hashed by `S`.
pub struct PreferenceOffering<Y: Synchronization, S> {
    suites: Vec<CipherSuite>,
    groups: Vec<NamedGroup>,
    key_share_groups: Vec<NamedGroup>,
    retried: Y::SharedState<HashMap<ServerTarget, NamedGroup, S>>,
}

impl<Y: Synchronization, S> Clone for PreferenceOffering<Y, S> {
    fn clone(&self) -> Self {
        Self {
            suites: self.suites.clone(),
            groups: self.groups.clone(),
            key_share_groups: self.key_share_groups.clone(),
            retried: self.retried.clone(),
        }
    }
}

impl<Y: Synchronization, S> fmt::Debug for PreferenceOffering<Y, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreferenceOffering")
            .field("suites", &self.suites)
            .field("groups", &self.groups)
            .field("key_share_groups", &self.key_share_groups)
            .finish_non_exhaustive()
    }
}

impl<Y: Synchronization, S> PreferenceOffering<Y, S> {
    /// The most targets whose retried group the memory holds; past it, a
    /// new target replaces an arbitrary one.
    pub const MEMORY_CAPACITY: usize = 1024;
}

impl<Y: Synchronization, S: BuildHasher + Default> PreferenceOffering<Y, S> {
    /// Offers `suites` and `groups`, most preferred first, with key shares
    /// for `key_share_groups`, in the order of `groups` whatever theirs is.
    ///
    /// # Errors
    ///
    /// [`InvalidPreferenceOfferingError`] when `groups` lists a group more than
    /// once, or lacks one of `key_share_groups`, whether or not a backend
    /// supports it.
    pub fn new(
        suites: Vec<CipherSuite>,
        groups: Vec<NamedGroup>,
        key_share_groups: Vec<NamedGroup>,
    ) -> Result<Self, InvalidPreferenceOfferingError> {
        for (index, &group) in groups.iter().enumerate() {
            ensure!(
                !groups[..index].contains(&group),
                DuplicateOfferedGroupSnafu { group }
            );
        }
        for &group in &key_share_groups {
            ensure!(
                groups.contains(&group),
                KeyShareGroupNotOfferedSnafu { group }
            );
        }
        Ok(Self {
            suites,
            groups,
            key_share_groups,
            retried: Y::share(HashMap::default()),
        })
    }
}

impl<Y: Synchronization, S: BuildHasher> PreferenceOffering<Y, S> {
    fn remembered(&self, target: &ServerTarget) -> Option<NamedGroup> {
        self.retried.with(|memory| memory.get(target).copied())
    }
}

/// Failures of [`PreferenceOffering::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
pub enum InvalidPreferenceOfferingError {
    /// A group is listed more than once, which no offer may do
    /// (RFC 9846 §4.3.7).
    #[snafu(transparent)]
    DuplicateGroup {
        /// The failure, with the group.
        source: DuplicateOfferedGroupError,
    },
    /// A key share group is not among the groups.
    #[snafu(transparent)]
    KeyShareNotListed {
        /// The failure, with the group.
        source: KeyShareGroupNotOfferedError,
    },
}

impl<C, Y, S> Offering<C> for PreferenceOffering<Y, S>
where
    C: Hash + KeyExchange + SignatureVerify,
    Y: Synchronization,
    S: BuildHasher,
{
    type Attempt = PreferenceAttempt<Y, S>;

    fn offer(
        &self,
        backend: &C,
        target: &ServerTarget,
        verifier: &VerifierSupport,
    ) -> Result<PreparedOffer<C, Self::Attempt>, InvalidOfferError> {
        let suites = self
            .suites
            .iter()
            .filter_map(|&suite| SupportedSuite::new(backend, suite))
            .collect();
        let groups: Vec<_> = self
            .groups
            .iter()
            .filter_map(|&group| backend.named_group(group))
            .collect();
        let remembered = self
            .remembered(target)
            .and_then(|group| groups.iter().find(|offered| offered.algorithm() == group));
        let key_share_groups = match remembered {
            Some(&group) => vec![group],
            None => {
                let configured: Vec<_> = groups
                    .iter()
                    .filter(|group| self.key_share_groups.contains(&group.algorithm()))
                    .copied()
                    .collect();
                if configured.is_empty() {
                    groups.first().copied().into_iter().collect()
                } else {
                    configured
                }
            }
        };
        let signature_schemes = verifier
            .signature_schemes()
            .iter()
            .filter_map(|&scheme| backend.signature_scheme(scheme))
            .collect();
        let offer = Offer::new(
            suites,
            groups,
            key_share_groups,
            signature_schemes,
            verifier.signed_certificate_timestamps(),
        )?;
        let attempt = PreferenceAttempt {
            retried: self.retried.clone(),
            target: target.clone(),
        };
        Ok(PreparedOffer { offer, attempt })
    }
}

/// One offer of a [`PreferenceOffering`]: a HelloRetryRequest it reports
/// becomes the target's remembered group.
pub struct PreferenceAttempt<Y: Synchronization, S> {
    retried: Y::SharedState<HashMap<ServerTarget, NamedGroup, S>>,
    target: ServerTarget,
}

impl<Y: Synchronization, S> fmt::Debug for PreferenceAttempt<Y, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreferenceAttempt")
            .field("target", &self.target)
            .finish_non_exhaustive()
    }
}

impl<C, Y: Synchronization, S: BuildHasher> OfferAttempt<C> for PreferenceAttempt<Y, S> {
    fn retried(self, group: Supported<C, NamedGroup>) {
        let Self { retried, target } = self;
        retried.with(|memory| {
            if memory.len() >= PreferenceOffering::<Y, S>::MEMORY_CAPACITY
                && !memory.contains_key(&target)
                && let Some(evicted) = memory.keys().next().cloned()
            {
                memory.remove(&evicted);
            }
            memory.insert(target, group.algorithm());
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DuplicateOfferedGroupError, InvalidOfferError, KeyShareGroupNotOfferedError, Offer,
        OfferAttempt, Offering, PreferenceOffering, PreparedOffer, VerifierSupport,
    };
    use crate::{
        cipher_suite::{CipherSuite, SupportedSuite},
        client::ServerTarget,
        extension::key_share::DuplicateGroupSnafu,
    };
    use alloc::{vec, vec::Vec};
    use nitori_crypto::{KeyExchange, NamedGroup, SignatureScheme, SignatureVerify};
    use nitori_crypto_aws_lc::AwsLcBackend;
    use nitori_sync::RefCellSynchronization;
    use std::hash::RandomState;

    type Preferences = PreferenceOffering<RefCellSynchronization, RandomState>;

    fn offering() -> Preferences {
        Preferences::new(
            vec![
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_AES_128_CCM_SHA256,
                CipherSuite::TLS_CHACHA20_POLY1305_SHA256,
            ],
            vec![
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::new(0x9999),
                NamedGroup::SECP256R1,
            ],
            vec![NamedGroup::X25519],
        )
        .unwrap()
    }

    fn verifier() -> VerifierSupport {
        VerifierSupport::new(
            vec![
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::new(0x0201),
                SignatureScheme::RSA_PSS_RSAE_SHA256,
            ],
            false,
        )
    }

    fn algorithms<C, A: Copy>(items: &[nitori_crypto::Supported<C, A>]) -> Vec<A> {
        items.iter().map(|item| item.algorithm()).collect()
    }

    #[test]
    fn prepared_offer_debug_does_not_require_a_debug_backend() {
        struct Backend;
        fn assert_debug<T: core::fmt::Debug>() {}

        assert_debug::<PreparedOffer<Backend, ()>>();
    }

    #[test]
    fn the_offer_holds_what_the_backend_supports() {
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let offer =
            Offering::<AwsLcBackend>::offer(&offering(), &AwsLcBackend, &target, &verifier())
                .unwrap()
                .offer;
        let suites: Vec<_> = offer.suites().iter().map(SupportedSuite::suite).collect();
        assert_eq!(
            suites,
            [
                CipherSuite::TLS_AES_128_GCM_SHA256,
                CipherSuite::TLS_CHACHA20_POLY1305_SHA256
            ]
        );
        assert_eq!(
            algorithms(offer.groups()),
            [
                NamedGroup::X25519MLKEM768,
                NamedGroup::X25519,
                NamedGroup::SECP256R1
            ]
        );
        assert_eq!(algorithms(offer.key_share_groups()), [NamedGroup::X25519]);
        assert_eq!(
            algorithms(offer.signature_schemes()),
            [
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::RSA_PSS_RSAE_SHA256
            ]
        );
        assert!(!offer.signed_certificate_timestamps());
    }

    #[test]
    fn a_retry_moves_the_key_share_for_that_target() {
        let offering = offering();
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let other = ServerTarget::from_host_name("example.net").unwrap();
        let backend = AwsLcBackend;
        let PreparedOffer { attempt, .. } = offering.offer(&backend, &target, &verifier()).unwrap();
        attempt.retried(backend.named_group(NamedGroup::SECP256R1).unwrap());
        let PreparedOffer { offer, attempt } =
            offering.offer(&backend, &target, &verifier()).unwrap();
        assert_eq!(
            algorithms(offer.key_share_groups()),
            [NamedGroup::SECP256R1]
        );
        // No retry this time: the memory stays.
        drop::<super::PreferenceAttempt<RefCellSynchronization, RandomState>>(attempt);
        let offer = offering
            .clone()
            .offer(&backend, &target, &verifier())
            .unwrap()
            .offer;
        assert_eq!(
            algorithms(offer.key_share_groups()),
            [NamedGroup::SECP256R1]
        );
        let offer = offering.offer(&backend, &other, &verifier()).unwrap().offer;
        assert_eq!(algorithms(offer.key_share_groups()), [NamedGroup::X25519]);
    }

    #[test]
    fn key_shares_are_of_listed_groups() {
        assert_eq!(
            Preferences::new(
                vec![],
                vec![NamedGroup::X25519],
                vec![NamedGroup::SECP256R1]
            )
            .unwrap_err(),
            KeyShareGroupNotOfferedError {
                group: NamedGroup::SECP256R1
            }
            .into()
        );
        let backend = AwsLcBackend;
        let suite = SupportedSuite::new(&backend, CipherSuite::TLS_AES_128_GCM_SHA256).unwrap();
        let x25519 = backend.named_group(NamedGroup::X25519).unwrap();
        let p256 = backend.named_group(NamedGroup::SECP256R1).unwrap();
        let scheme = backend.signature_scheme(SignatureScheme::ED25519).unwrap();
        assert_eq!(
            Offer::new(vec![suite], vec![x25519], vec![p256], vec![scheme], false).unwrap_err(),
            KeyShareGroupNotOfferedError {
                group: NamedGroup::SECP256R1
            }
            .into()
        );
        assert_eq!(
            Offer::new(
                vec![suite],
                vec![x25519],
                vec![x25519, x25519],
                vec![scheme],
                false
            )
            .unwrap_err(),
            DuplicateGroupSnafu {
                group: NamedGroup::X25519
            }
            .build()
            .into()
        );
        assert_eq!(
            Offer::new(vec![], vec![x25519], vec![], vec![scheme], false).unwrap_err(),
            InvalidOfferError::NoSuite
        );
        assert_eq!(
            Offer::new(vec![suite], vec![x25519], vec![], vec![], false).unwrap_err(),
            InvalidOfferError::NoSignatureScheme
        );
        assert!(Offer::new(vec![suite], vec![x25519, p256], vec![], vec![scheme], true).is_ok());
        let error = Offer::new(
            vec![suite],
            vec![x25519],
            vec![],
            vec![scheme; 32_767],
            false,
        )
        .unwrap_err();
        let InvalidOfferError::TooManySignatureSchemes { source } = error else {
            panic!("{error:?}");
        };
        assert_eq!((source.length(), source.max()), (65_534, 65_532));
    }

    // RFC 9846 §4.3.7. The order of the key shares is told by the groups', so
    // the repeated group is reported first.
    #[test]
    fn a_group_is_offered_once() {
        let backend = AwsLcBackend;
        let suite = SupportedSuite::new(&backend, CipherSuite::TLS_AES_128_GCM_SHA256).unwrap();
        let scheme = backend.signature_scheme(SignatureScheme::ED25519).unwrap();
        let [x25519, p256] = [NamedGroup::X25519, NamedGroup::SECP256R1]
            .map(|group| backend.named_group(group).unwrap());
        for shares in [&[][..], &[x25519], &[p256, x25519]] {
            let offer = Offer::new(
                vec![suite],
                vec![x25519, p256, x25519],
                shares.to_vec(),
                vec![scheme],
                false,
            );
            assert_eq!(
                offer.unwrap_err(),
                DuplicateOfferedGroupError {
                    group: NamedGroup::X25519
                }
                .into()
            );
        }
    }

    // RFC 9846 §4.3.8: the key shares may leave groups out, the most preferred
    // one too, but not change their order.
    #[test]
    fn key_shares_are_in_the_order_of_the_offered_groups() {
        let backend = AwsLcBackend;
        let suite = SupportedSuite::new(&backend, CipherSuite::TLS_AES_128_GCM_SHA256).unwrap();
        let scheme = backend.signature_scheme(SignatureScheme::ED25519).unwrap();
        let [x25519, p256, p384] = [
            NamedGroup::X25519,
            NamedGroup::SECP256R1,
            NamedGroup::SECP384R1,
        ]
        .map(|group| backend.named_group(group).unwrap());
        let offer = |shares: &[_]| {
            Offer::new(
                vec![suite],
                vec![x25519, p256, p384],
                shares.to_vec(),
                vec![scheme],
                false,
            )
        };
        for shares in [
            &[x25519, p256, p384][..],
            &[x25519, p384],
            &[p256, p384],
            &[p384],
            &[],
        ] {
            assert_eq!(offer(shares).unwrap().key_share_groups(), shares);
        }
        for (shares, group) in [
            (&[p256, x25519][..], NamedGroup::X25519),
            (&[x25519, p384, p256], NamedGroup::SECP256R1),
        ] {
            assert_eq!(
                offer(shares).unwrap_err(),
                InvalidOfferError::KeyShareOrder { group }
            );
        }
    }

    #[test]
    fn without_a_supported_key_share_group_the_first_group_carries_one() {
        let offering = Preferences::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![NamedGroup::SECP384R1, NamedGroup::new(0x9999)],
            vec![NamedGroup::new(0x9999)],
        )
        .unwrap();
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let offer = offering
            .offer(&AwsLcBackend, &target, &verifier())
            .unwrap()
            .offer;
        assert_eq!(
            algorithms(offer.key_share_groups()),
            [NamedGroup::SECP384R1]
        );
    }

    #[test]
    fn preferred_groups_order_the_key_shares() {
        let [x25519, p256] = [NamedGroup::X25519, NamedGroup::SECP256R1];
        let offering = Preferences::new(
            vec![CipherSuite::TLS_AES_128_GCM_SHA256],
            vec![x25519, p256],
            vec![p256, x25519, p256],
        )
        .unwrap();
        let target = ServerTarget::from_host_name("example.com").unwrap();
        let offer = offering
            .offer(&AwsLcBackend, &target, &verifier())
            .unwrap()
            .offer;
        assert_eq!(algorithms(offer.key_share_groups()), [x25519, p256]);
    }

    #[test]
    fn a_group_is_configured_once_even_when_no_backend_supports_it() {
        for group in [NamedGroup::X25519, NamedGroup::new(0x9999)] {
            assert_eq!(
                Preferences::new(
                    vec![CipherSuite::TLS_AES_128_GCM_SHA256],
                    vec![group, NamedGroup::SECP256R1, group],
                    vec![NamedGroup::SECP256R1],
                )
                .unwrap_err(),
                DuplicateOfferedGroupError { group }.into()
            );
        }
    }
}
