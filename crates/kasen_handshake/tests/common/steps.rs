//! The steps of each role's handshake run one after another as one call,
//! as a connection runs them, yielding what each step returns.

use kasen_handshake::{
    client::engine::{
        ClientHandshakeCapability, ClientHandshakeSteps, ClientTransport, EarlyDataOffered,
        EncryptedExtensionsRead, ServerFinishedRead, ServerHelloRead, ServerHelloReadOutcome,
    },
    crypto::TlsCrypto,
    engine::HandshakeError,
    message::MessageLimits,
    schedule::OneRttSendTrafficSecret,
    server::engine::{
        FirstClientHello, ServerHandshakeCapability, ServerHandshakeCompleted,
        ServerHandshakeSteps, ServerHelloWriteOutcome, ServerHelloWritten, ServerTransport,
        read_first_client_hello,
    },
};
use nitori_call::{LentAccess, call};

/// What a server's steps return, in this order.
pub enum ServerEvent<C: TlsCrypto, T> {
    /// [`ServerHandshakeSteps::write_server_hello`] or
    /// [`ServerHandshakeSteps::write_retried_server_hello`].
    ServerHelloWritten(ServerHelloWritten<T>),
    /// [`ServerHandshakeSteps::write_server_finished`].
    ServerFinishedWritten(OneRttSendTrafficSecret),
    /// [`ServerHandshakeSteps::read_client_finished`].
    Completed(ServerHandshakeCompleted<C, T>),
}

/// What a client's steps return, in this order.
pub enum ClientEvent<C: TlsCrypto> {
    /// [`ClientHandshakeSteps::write_client_hello`], when it offers 0-RTT.
    EarlyDataOffered(EarlyDataOffered),
    /// [`ClientHandshakeSteps::read_server_hello`] or
    /// [`ClientHandshakeSteps::read_retried_server_hello`].
    ServerHelloRead(ServerHelloRead),
    /// [`ClientHandshakeSteps::read_encrypted_extensions`].
    EncryptedExtensionsRead(EncryptedExtensionsRead),
    /// [`ClientHandshakeSteps::read_server_finished`].
    ServerFinishedRead(ServerFinishedRead<C>),
}

/// The failures of a server's steps.
pub type ServerFailed<E, W> = HandshakeError<
    <E as ServerHandshakeSteps>::AlertError,
    <W as ServerTransport<<E as ServerHandshakeSteps>::Target>>::Error,
>;

/// The failures of a client's steps.
pub type ClientFailed<E, W> =
    HandshakeError<<E as ClientHandshakeSteps>::AlertError, <W as ClientTransport>::Error>;

/// Reads the first ClientHello within `limits` and runs the steps of the
/// server's handshake `tls`.
#[call(yields = ServerEvent<<E as ServerHandshakeSteps>::Crypto, <E as ServerHandshakeSteps>::Target>)]
pub async fn server_steps<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
    limits: MessageLimits,
) -> Result<(), ServerFailed<E, W>>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    let first = read_first_client_hello(host, limits)
        .await
        .map_err(|error| error.map(Into::into, W::convert_read_error))?;
    let (written, state) = match tls.write_server_hello(first, host).await? {
        ServerHelloWriteOutcome::HelloRetryRequest(_retry, state) => {
            let state = E::read_retried_client_hello(state, host).await?;
            E::write_retried_server_hello(state, host).await?
        }
        ServerHelloWriteOutcome::ServerHello(written, state) => (written, state),
    };
    yield ServerEvent::ServerHelloWritten(written);
    let (send, state) = E::write_server_finished(state, host).await?;
    yield ServerEvent::ServerFinishedWritten(send);
    let (completed, mut state) = E::read_client_finished(state, host).await?;
    yield ServerEvent::Completed(completed);
    while let Some((_, next)) = E::write_next_ticket(state, host).await? {
        state = next;
    }
    Ok(())
}

/// Runs the steps of the server's handshake `tls` from `first`, a first
/// ClientHello read before the engine was built.
#[call(yields = ServerEvent<<E as ServerHandshakeSteps>::Crypto, <E as ServerHandshakeSteps>::Target>)]
pub async fn server_steps_from<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
    first: FirstClientHello,
) -> Result<(), ServerFailed<E, W>>
where
    E: ServerHandshakeSteps,
    W: ServerHandshakeCapability<<E as ServerHandshakeSteps>::Target>,
{
    let (written, state) = match tls.write_server_hello(first, host).await? {
        ServerHelloWriteOutcome::HelloRetryRequest(_retry, state) => {
            let state = E::read_retried_client_hello(state, host).await?;
            E::write_retried_server_hello(state, host).await?
        }
        ServerHelloWriteOutcome::ServerHello(written, state) => (written, state),
    };
    yield ServerEvent::ServerHelloWritten(written);
    let (send, state) = E::write_server_finished(state, host).await?;
    yield ServerEvent::ServerFinishedWritten(send);
    let (completed, mut state) = E::read_client_finished(state, host).await?;
    yield ServerEvent::Completed(completed);
    while let Some((_, next)) = E::write_next_ticket(state, host).await? {
        state = next;
    }
    Ok(())
}

/// Runs the steps of the client's handshake `tls`; it ends only when it
/// fails.
#[call(yields = ClientEvent<<E as ClientHandshakeSteps>::Crypto>)]
pub async fn client_steps<W, E>(
    host: &mut impl LentAccess<Family = W>,
    tls: E,
) -> Result<!, ClientFailed<E, W>>
where
    E: ClientHandshakeSteps,
    W: ClientHandshakeCapability,
{
    let (offered, state) = tls.write_client_hello(host).await?;
    if let Some(offered) = offered {
        yield ClientEvent::EarlyDataOffered(offered);
    }
    let (read, state) = match E::read_server_hello(state, host).await? {
        ServerHelloReadOutcome::HelloRetryRequest(_retry, state) => {
            let state = E::write_retry_client_hello(state, host).await?;
            E::read_retried_server_hello(state, host).await?
        }
        ServerHelloReadOutcome::ServerHello(read, state) => (read, state),
    };
    yield ClientEvent::ServerHelloRead(read);
    let (ee, state) = E::read_encrypted_extensions(state, host).await?;
    yield ClientEvent::EncryptedExtensionsRead(ee);
    let (finished, state) = E::read_server_finished(state, host).await?;
    yield ClientEvent::ServerFinishedRead(finished);
    let state = E::write_client_finished(state, host).await?;
    E::read_tickets(state, host).await
}
