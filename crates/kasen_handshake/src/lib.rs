#![cfg_attr(not(test), no_std)]
#![doc = include_str!("../README.md")]
#![feature(impl_trait_in_assoc_type)]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![warn(
    clippy::std_instead_of_core,
    clippy::std_instead_of_alloc,
    clippy::alloc_instead_of_core
)]

extern crate alloc;
#[cfg(all(feature = "std", not(test)))]
extern crate std;

pub mod alert;
pub mod cipher_suite;
pub mod client;
pub mod client_auth;
pub mod clock;
pub mod code_point;
pub mod crypto;
pub mod crypto_stream;
pub mod extension;
pub mod handshake;
mod handshake_io;
pub mod key_log;
pub mod message;
pub mod profile;
pub mod resumption;
pub mod role;
pub mod schedule;
pub mod server;
mod source;
#[cfg(test)]
mod test_support;
pub mod vector;
pub mod verify;
pub mod version;
mod width;

/// Programs that must not compile: the orders the chain of
/// [`schedule`] excludes, and the steps of it that stay in the crate.
///
/// A server writes its Finished before it reads the client's, so its
/// Handshake Secret has no `client_finished`:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     crypto::TlsCrypto, message::HandshakeMessage, role::Server, schedule::HandshakeSecret,
/// };
///
/// fn verify_first<C: TlsCrypto + Clone>(
///     handshake: HandshakeSecret<Server, C>,
///     finished: &HandshakeMessage,
/// ) {
///     let _ = handshake.client_finished(finished);
/// }
/// ```
///
/// Without the Handshake Secret there are no 1-RTT secrets, so a server's
/// Early Secret has no `server_finished`:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{crypto::TlsCrypto, server::selection::ServerEarlySecret};
///
/// fn skip_the_server_hello<C: TlsCrypto + Clone>(early: ServerEarlySecret<C, ()>) {
///     let _ = early.server_finished();
/// }
/// ```
///
/// A server that accepted the PSK sends no CertificateVerify, so a client
/// whose server has authenticated has no `verify_certificate_verify`:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{crypto::TlsCrypto, message::HandshakeMessage, schedule::Authenticated};
///
/// fn verify_resumed<C: TlsCrypto + Clone>(
///     resumed: Authenticated<C>,
///     certificate_verify: &HandshakeMessage,
/// ) {
///     let _ = resumed.verify_certificate_verify(certificate_verify, &[]);
/// }
/// ```
///
/// A client reads the server's Finished only once the server has
/// authenticated, so its Handshake Secret has no `server_finished`:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{
///     crypto::TlsCrypto, message::HandshakeMessage, role::Client, schedule::HandshakeSecret,
/// };
///
/// fn skip_authentication<C: TlsCrypto + Clone>(
///     handshake: HandshakeSecret<Client, C>,
///     finished: &HandshakeMessage,
/// ) {
///     let _ = handshake.server_finished(finished);
/// }
/// ```
///
/// A client writes its Finished only after it has verified the server's:
///
/// ```compile_fail,E0599
/// use kasen_handshake::{crypto::TlsCrypto, schedule::Authenticated};
///
/// fn write_first<C: TlsCrypto + Clone>(authenticated: Authenticated<C>) {
///     let _ = authenticated.client_finished();
/// }
/// ```
///
/// A step consumes the secret before it:
///
/// ```compile_fail,E0382
/// use kasen_handshake::{
///     crypto::TlsCrypto,
///     server::selection::{ServerEarlySecret, ServerKeyAgreement},
/// };
///
/// fn twice<C: TlsCrypto + Clone>(early: ServerEarlySecret<C, ()>, a: ServerKeyAgreement, b: ServerKeyAgreement) {
///     let _ = early.server_hello(a, &[]);
///     let _ = early.server_hello(b, &[]);
/// }
/// ```
///
/// The same programs in the order of the protocol compile:
///
/// ```
/// use kasen_handshake::{
///     crypto::TlsCrypto,
///     message::HandshakeMessage,
///     schedule::Authenticated,
///     server::selection::{ServerEarlySecret, ServerKeyAgreement},
/// };
///
/// fn server<C: TlsCrypto + Clone>(early: ServerEarlySecret<C, ()>, agreement: ServerKeyAgreement, finished: &HandshakeMessage) {
///     let (master, _, _) = early.server_hello(agreement, &[]).handshake.server_finished();
///     let _ = master.client_finished(finished);
/// }
///
/// fn client<C: TlsCrypto + Clone>(authenticated: Authenticated<C>, finished: &HandshakeMessage) {
///     if let Ok(verified) = authenticated.server_finished(finished) {
///         let _ = verified.main.client_finished();
///     }
/// }
/// ```
///
/// The transcript and the Early Secrets, which take any bytes, are the
/// crate's own:
///
/// ```compile_fail,E0603
/// use kasen_handshake::schedule::Transcript;
/// ```
///
/// ```compile_fail,E0603
/// use kasen_handshake::schedule::EarlySecret;
/// ```
///
/// and so are a client's steps from its Handshake Secret to the server's
/// authentication, which take any certificate key:
///
/// ```compile_fail,E0624
/// use kasen_handshake::{crypto::TlsCrypto, role::Client, schedule::HandshakeSecret};
///
/// fn unchecked<C: TlsCrypto + Clone>(handshake: HandshakeSecret<Client, C>) {
///     let _ = handshake.authentication();
/// }
/// ```
///
/// ```compile_fail,E0603
/// use kasen_handshake::schedule::Authentication;
/// ```
///
/// ```compile_fail,E0603
/// use kasen_handshake::schedule::AwaitingCertificateAuthentication;
/// ```
#[cfg(doctest)]
pub struct CompileFail;
