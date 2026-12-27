//! The two roles of a handshake, as type parameters.
//!
//! The transcript and key schedule of [`schedule`](crate::schedule) serve
//! both roles with one chain of types, parameterized by a role that is
//! [`Server`] or [`Client`]. The steps where the roles differ, the order of
//! the Finished messages, PSK binders and the direction of 0-RTT, are
//! methods of one role only.

use crate::schedule::TrafficSecret;

/// One value for each direction of traffic, relative to the local role.
///
/// ```
/// use kasen_handshake::role::{Client, DirectionalValues, HandshakeRole, Server};
///
/// fn directions<R: HandshakeRole>() -> DirectionalValues<&'static str> {
///     R::send_receive("client", "server")
/// }
///
/// assert_eq!(directions::<Client>().send, "client");
/// assert_eq!(directions::<Client>().receive, "server");
/// assert_eq!(directions::<Server>().send, "server");
/// assert_eq!(directions::<Server>().receive, "client");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DirectionalValues<T> {
    /// The value for traffic sent by this endpoint.
    pub send: T,
    /// The value for traffic received by this endpoint.
    pub receive: T,
}

mod sealed {
    use super::DirectionalValues;

    pub trait Sealed {
        /// Assigns the client and server values to this role's traffic directions.
        fn send_receive<T>(client: T, server: T) -> DirectionalValues<T>;
    }
}

/// A role of a handshake: implemented by [`Server`] and [`Client`] alone.
pub trait HandshakeRole: sealed::Sealed + 'static {
    /// What the role holds back from the Main Secret step until the
    /// handshake completes.
    ///
    /// A server must not process 1-RTT packets before the handshake completes
    /// (RFC 9001 §5.7), so it holds the client's 1-RTT traffic secret until
    /// it has verified the client's Finished. A client has both directions
    /// once it has verified the server's Finished, and holds nothing.
    type Withheld;
}

/// The server role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Server;

/// The client role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Client;

impl sealed::Sealed for Server {
    fn send_receive<T>(client: T, server: T) -> DirectionalValues<T> {
        DirectionalValues {
            send: server,
            receive: client,
        }
    }
}

impl sealed::Sealed for Client {
    fn send_receive<T>(client: T, server: T) -> DirectionalValues<T> {
        DirectionalValues {
            send: client,
            receive: server,
        }
    }
}

impl HandshakeRole for Server {
    type Withheld = TrafficSecret;
}

impl HandshakeRole for Client {
    type Withheld = ();
}
