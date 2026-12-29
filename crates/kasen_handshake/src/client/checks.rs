//! The security checks of a client's handshake, as separate items.
//!
//! A handshake function, [`client::handshake`](fn@crate::client::handshake)
//! or one written outside this crate, sends and receives the messages; the
//! items here decide whether what was received may be used. Each takes what
//! an earlier one returned: the states have private fields and only the
//! checks construct them, so what a step needs cannot be had without running
//! the check.
//!
//! ```text
//! client_hello ─▶ SentClientHello ── check_reply ─┬▶ AcceptedServerHello
//!                                                 └▶ CheckedHelloRetryRequest
//!       CheckedHelloRetryRequest ── client_hello ─▶ SentRetryClientHello
//!       SentRetryClientHello ── check_server_hello ─▶ AcceptedServerHello
//! CheckedServerHello ── check_encrypted_extensions ─▶ CheckedEncryptedExtensions
//! CheckedEncryptedExtensions ── into_parts ─▶ ServerAuthentication
//!   Certificate: AwaitingServerCertificate
//!                 ├─ certificate_request ─▶ AwaitingServerCertificateAfterRequest
//!                 └─────────┬─ certificate ─▶ AwaitingServerCertificateVerify
//!                           └─ certificate_verify ─▶ AuthenticatedServer
//!   Resumed: Authenticated
//! check_post_handshake_message ─▶ CheckedNewSessionTicket
//! ```
//!
//! None of them reads or writes the connection; the ones that wait, the
//! certificate checks, only borrow the verifier. The server's Finished is
//! checked by the key schedule
//! ([`Authenticated::server_finished`](crate::schedule::Authenticated::server_finished)).
//! The steps of the key schedule these checks are built on are the crate's
//! own, so a handshake outside the crate reaches the server's authentication
//! through them alone.
//!
//! What the types do not hold a handshake function to, and what goes wrong
//! without it:
//!
//! - read only the messages expected next, with
//!   [`read_expected_handshake_message`](crate::message::codec::read_expected_handshake_message):
//!   others fail later, with another alert;
//! - give [`client_hello`](client_hello::client_hello) a ticket of the same
//!   target and resumption scope only;
//! - stop 0-RTT at a HelloRetryRequest and when EncryptedExtensions reject it;
//! - give the connection the server's transport parameters;
//! - hand over the keys of a level before moving to it, and move to 1-RTT
//!   after the handshake, which is when the connection finds bytes left at the
//!   level before (RFC 9001 §4.1.3);
//! - keep the time of authentication of a resumed session in its new tickets,
//!   as [`TicketOrigin`](new_session_ticket::TicketOrigin) takes it.

use crate::{alert::AlertDescription, extension::ExtensionType};
use alloc::collections::BTreeSet;
use snafu::Snafu;

pub mod certificate;
pub mod client_hello;
pub mod encrypted_extensions;
pub mod new_session_ticket;
pub mod server_hello;

#[cfg(test)]
mod tests;

/// A server message carries an extension the corresponding ClientHello did
/// not offer (RFC 9846 §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Snafu)]
#[snafu(display("unsolicited {extension:?}"))]
pub struct UnsolicitedExtensionError {
    extension: ExtensionType,
}

impl UnsolicitedExtensionError {
    /// The extension type.
    pub const fn extension(self) -> ExtensionType {
        self.extension
    }

    /// The alert the failure calls for.
    pub const fn alert(self) -> AlertDescription {
        AlertDescription::UNSUPPORTED_EXTENSION
    }
}

/// Checks that every extension of `extensions` is among `offered`, or equals
/// `allowed_extra`.
fn check_extensions(
    extensions: impl IntoIterator<Item = ExtensionType>,
    offered: &BTreeSet<ExtensionType>,
    allowed_extra: Option<ExtensionType>,
) -> Result<(), UnsolicitedExtensionError> {
    for extension in extensions {
        if !offered.contains(&extension) && allowed_extra != Some(extension) {
            return Err(UnsolicitedExtensionError { extension });
        }
    }
    Ok(())
}

/// Programs that must not compile: what the types keep a handshake function
/// from skipping.
///
/// The server's reply has not been checked, so there is nothing to check
/// EncryptedExtensions with:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::client_hello::SentClientHello, crypto::TlsCrypto, message::HandshakeMessage,
/// };
///
/// fn skip_server_hello<C: TlsCrypto + Clone>(sent: SentClientHello<C>, m: &HandshakeMessage) {
///     let _ = sent.check_encrypted_extensions(m);
/// }
/// ```
///
/// The key schedule after a ServerHello is private to the checked value, so
/// there is no authentication without the check of EncryptedExtensions:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::server_hello::CheckedServerHello, crypto::TlsCrypto,
/// };
///
/// fn skip_encrypted_extensions<C: TlsCrypto + Clone>(hello: CheckedServerHello<C>) {
///     let _ = hello.authentication();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use kasen_handshake::{
///     client::checks::server_hello::CheckedServerHello, crypto::TlsCrypto,
/// };
///
/// fn take_the_schedule<C: TlsCrypto>(hello: CheckedServerHello<C>) {
///     let _ = hello.handshake;
/// }
/// ```
///
/// The certificate branch has no key schedule to take: neither the server's
/// Finished nor its CertificateVerify can be reached before the certificate
/// is verified:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::certificate::AwaitingServerCertificate, crypto::TlsCrypto,
///     message::HandshakeMessage,
/// };
///
/// fn skip_the_certificate<C: TlsCrypto + Clone>(
///     awaiting: AwaitingServerCertificate<C>,
///     m: &HandshakeMessage,
/// ) {
///     let _ = awaiting.certificate_verify(m);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::certificate::AwaitingServerCertificate, crypto::TlsCrypto,
///     message::HandshakeMessage,
/// };
///
/// fn skip_authentication<C: TlsCrypto + Clone>(
///     awaiting: AwaitingServerCertificate<C>,
///     m: &HandshakeMessage,
/// ) {
///     let _ = awaiting.server_finished(m);
/// }
/// ```
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::certificate::AwaitingServerCertificateVerify, crypto::TlsCrypto,
///     message::HandshakeMessage,
/// };
///
/// fn skip_certificate_verify<C: TlsCrypto + Clone>(
///     awaiting: AwaitingServerCertificateVerify<C>,
///     m: &HandshakeMessage,
/// ) {
///     let _ = awaiting.server_finished(m);
/// }
/// ```
///
/// A CertificateRequest cannot be put into the transcript without its check,
/// and is taken once:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::certificate::AwaitingServerCertificate, crypto::TlsCrypto,
///     message::HandshakeMessage,
/// };
///
/// fn unchecked_request<C: TlsCrypto + Clone>(
///     awaiting: AwaitingServerCertificate<C>,
///     m: &HandshakeMessage,
/// ) {
///     let _ = awaiting.add(m.encoded());
/// }
/// ```
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::certificate::AwaitingServerCertificateAfterRequest, crypto::TlsCrypto,
///     message::HandshakeMessage,
/// };
///
/// fn a_second_request<C: TlsCrypto + Clone>(
///     awaiting: AwaitingServerCertificateAfterRequest<C>,
///     m: &HandshakeMessage,
/// ) {
///     let _ = awaiting.certificate_request(m);
/// }
/// ```
///
/// The key, the offer and the key schedule stay in the state, so those of
/// another connection cannot be put in their place:
///
/// ```compile_fail,E0616
/// use kasen_handshake::{
///     client::checks::certificate::AwaitingServerCertificateVerify, crypto::TlsCrypto,
/// };
///
/// fn take_the_key<C: TlsCrypto>(awaiting: AwaitingServerCertificateVerify<C>) {
///     let _ = awaiting.key;
/// }
/// ```
///
/// The second ClientHello comes only from a checked HelloRetryRequest:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::client_hello::SentClientHello, clock::Clock, crypto::TlsCrypto,
/// };
///
/// fn retry_unasked<C: TlsCrypto + Clone>(sent: SentClientHello<C>, clock: &impl Clock) {
///     let _ = sent.client_hello(clock);
/// }
/// ```
///
/// After the second ClientHello, a HelloRetryRequest cannot be followed: the
/// reply is only checked as a ServerHello, and its value has no retry:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     client::checks::server_hello::SentRetryClientHello, crypto::TlsCrypto,
///     message::HandshakeMessage,
/// };
///
/// fn retry_twice<C: TlsCrypto + Clone>(sent: SentRetryClientHello<C>, m: &HandshakeMessage) {
///     let _ = sent.check_reply(m);
/// }
/// ```
///
/// A reply is checked once:
///
/// ```compile_fail,E0382
/// use kasen_handshake::{
///     client::checks::client_hello::SentClientHello, crypto::TlsCrypto, message::HandshakeMessage,
/// };
///
/// fn twice<C: TlsCrypto + Clone>(sent: SentClientHello<C>, a: &HandshakeMessage) {
///     let _ = sent.check_reply(a);
///     let _ = sent.check_reply(a);
/// }
/// ```
///
/// A ticket to store from a message comes only from the check of that
/// message:
///
/// ```compile_fail,E0451
/// use kasen_handshake::{
///     client::checks::new_session_ticket::CheckedNewSessionTicket,
///     message::new_session_ticket::NewSessionTicket,
/// };
///
/// fn unchecked(ticket: NewSessionTicket<bytes::Bytes>) -> CheckedNewSessionTicket {
///     CheckedNewSessionTicket { ticket, early_data: None }
/// }
/// ```
///
/// The same operations in order compile:
///
/// ```
/// use kasen_handshake::{
///     client::checks::{
///         certificate::AuthenticatedServer,
///         client_hello::SentClientHello,
///         encrypted_extensions::ServerAuthentication,
///         server_hello::ServerReply,
///     },
///     clock::Clock,
///     crypto::TlsCrypto,
///     message::HandshakeMessage,
///     verify::CertificateVerifier,
/// };
///
/// async fn in_order<C: TlsCrypto + Clone, V: CertificateVerifier>(
///     sent: SentClientHello<C>,
///     verifier: &V,
///     clock: &impl Clock,
///     messages: [&HandshakeMessage; 7],
/// ) {
///     let [reply, second, extensions, request, certificate, verify, finished] = messages;
///     let accepted = match sent.check_reply(reply) {
///         Ok(ServerReply::ServerHello(accepted)) => accepted,
///         Ok(ServerReply::HelloRetryRequest(retry)) => {
///             let Ok(hello) = retry.client_hello(clock) else { return };
///             let Ok(accepted) = hello.sent.check_server_hello(second) else { return };
///             accepted
///         }
///         Err(_) => return,
///     };
///     let Ok(checked) = accepted.checked.check_encrypted_extensions(extensions) else { return };
///     let authenticated = match checked.into_parts().authentication {
///         ServerAuthentication::Certificate(awaiting) => {
///             let Ok(requested) = awaiting.certificate_request(request) else { return };
///             let Ok(awaiting) = requested.certificate(verifier, certificate).await else {
///                 return;
///             };
///             let Ok(AuthenticatedServer { handshake, .. }) = awaiting.certificate_verify(verify)
///             else {
///                 return;
///             };
///             handshake
///         }
///         ServerAuthentication::Resumed { handshake, .. } => handshake,
///     };
///     let _ = authenticated.server_finished(finished);
/// }
/// ```
#[cfg(doctest)]
pub struct CompileFail;
