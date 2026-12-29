# kasen_handshake

TLS 1.3 handshake messages, extensions, key schedule and handshakes for
QUIC and TLS record streams.

The default [`profile::QuicProfile`] implements TLS 1.3 ([RFC 9846]) as QUIC version 1 uses it
([RFC 9001]): handshake messages travel in CRYPTO frames, without the
TLS record layer, and the handshake hands traffic secrets to QUIC packet
protection.

[`profile::RecordProfile`] selects the record transport rules. The
`kasen_record` crate supplies record framing, protection, alerts and the
authenticated application stream. Client certificate authentication and
byte-limited early data are opt-in. The two transports need distinct
resumption scopes.

It builds without the standard library, with `alloc`. The default `std`
feature adds `clock::SystemClock`, which reads the system's clock, and turns
on the `std` features of `nitori_call`, `nitori_io` and `nitori_sync`. The
repository checks it on `x86_64-unknown-none`, a target without the standard
library that has 64-bit atomics.

## Modules

- [`message`]: handshake messages, collected whole from the byte stream
  of an encryption level, with a reader and a writer for each type.
- [`extension`]: the extensions of those messages.
- [`schedule`]: the transcript and the key schedule as one chain of
  values, for the [`role`] of a server and of a client, over a backend
  with the capabilities of [`crypto::TlsCrypto`].
- [`code_point`]: code point lists, such as cipher suites and groups.
- [`cipher_suite`], [`version`], [`alert`]: cipher suites, protocol
  versions and alert descriptions.
- [`vector`]: failures shared by the length-prefixed fields.
- [`clock`]: the current time, as a capability.
- [`key_log`]: the secrets of a handshake, for debugging tools, as a
  capability that logs nothing by default.
- [`client_auth`] provides client identities and server policies for
  handshake-time client authentication over TLS records.
- [`verify`]: verification of a server's certificate chain, with
  rustls-webpki and Certificate Transparency.
- [`server`], [`client`]: the capabilities each role's handshake
  consults, such as the choice of parameters and what a ClientHello
  offers, with implementations for plain Web connections; each role's
  handshake as one function, [`server::handshake`](fn@server::handshake)
  and [`client::handshake`](fn@client::handshake); and the checks each makes.
- [`handshake`]: what the two functions share: what they ask of the host,
  and how a handshake ends and fails.
- [`crypto_stream`]: the CRYPTO streams a handshake reads and writes at
  the current encryption level.
- [`resumption`]: what partitions session tickets.

## Messages

The code points are the cipher suites with their hash and AEAD, the
extension types, the handshake types, the alert descriptions and the
protocol versions. The handshake messages, each with its extensions, are
ClientHello, ServerHello and HelloRetryRequest, EncryptedExtensions,
CertificateRequest, Certificate with X.509 certificates or a raw public key,
CertificateVerify, Finished, EndOfEarlyData, NewSessionTicket, KeyUpdate, and the message_hash message of
the transcript.

A whole handshake message is collected from the bytes of an encryption level,
under a limit for each message type; collecting it is a `nitori_call`
operation. The contents of each message, once
[`message::codec::read_handshake_message`] has collected it whole from its
CRYPTO stream, are read and written by synchronous functions in the `codec`
module of their type. The readers run on the bytes of a whole message, a
[`bytes::Buf`] that splits with [`nitori_bytes::SplitTo`] such as `&[u8]` or
`Bytes`, and their variable-length fields are pieces of those bytes, without
copying. The writers encode the decoded fields into a [`bytes::BufMut`].
`encoded_len` methods compute lengths without writing. A recognized extension
in a message that may not carry it is rejected, and unknown extensions are
kept. Each read failure answers the TLS alert it calls for through `alert`.

For the original bytes, including the handshake header, use
[`message::HandshakeMessage::encoded`]. Writing a decoded message reproduces
those bytes only when decoding preserved every field unchanged. In a
ClientHello, the reader skips unknown name types in the `server_name` (SNI)
extension. The writer includes only the host name and omits the extension
if there was none. In a NewSessionTicket, the reader caps `ticket_lifetime`
at seven days and the writer uses that capped value.

## Key schedule

The transcript and key schedule form one chain of values that move, with the
role of a server or a client as a type parameter. Each step consumes the one
before: the Handshake traffic secrets need the ServerHello, the 1-RTT secrets
need the server's Finished, and a client reads the server's Finished only after
the server has authenticated with a certificate or with the PSK it accepted.

The chain begins inside the crate: the transcript, the Early Secrets and a
client's steps up to the server's authentication take any bytes, so a
handshake outside the crate reaches the chain only through the checks, from a
server's Handshake Secret and from a client's authenticated server on.

The chain derives, over a backend with the capabilities of `nitori_crypto`:

- the traffic secrets for QUIC packet protection, each with the hash of its
  suite;
- the Finished messages and PSK binders;
- the 0-RTT secrets;
- the exporter and the PSKs of tickets.

## Handshake functions

[`server::handshake`](fn@server::handshake) runs a server's handshake to the
last session ticket it issues, and [`client::handshake`](fn@client::handshake) a
client's, which goes on to keep the tickets it receives until the connection
closes. Each takes the connection, lent on every poll, and a configuration of
the backend, the role's capabilities and the host's observers. The connection
gets the keys of a level before the handshake moves to it, each once the
messages that must precede it are written or checked.

Before anything is read or written, the function checks what the host set up:
whether the receive windows hold the longest message the limits allow, whether
the first ClientHello can still be had, and whether there is something to
offer. A mistake gives the connection and the configuration back. Every later
failure closes the connection, unless it has closed already. A server holds back
the client's 1-RTT secret until it has verified the client's Finished, and
admits 0-RTT only when the handshake, the connection and its ticket policy all
agree.

While a function waits for a service outside the connection, such as a
signature or the verification of a certificate, it also waits for the
connection to close, and then ends without the answer, dropping the service's
future. A function of the application's own waits for `poll_closing` of the
connection beside its services in the same way.

The functions are written with public items alone: the messages, the checks in
[`server::hello`], [`server::selection`], [`server::resumption`] and
[`client::checks`], and the key schedule those lead to. A handshake that needs
another order is a function of the application's own over the same items.

Over records, [`client::handshake::record_handshake_with_auth`] presents
a configured client identity only after verifying the server's Finished.
[`server::handshake::record_handshake_with_auth`] requests either optional
or mandatory authentication. The caller verifies the client chain and
returns its leaf key. The handshake verifies possession of the key and
the client's Finished before returning the chain. Configuring a client
identity or server client authentication policy disables PSK resumption on
that side because tickets do not bind client identities.

The functions do not yet open encrypted ClientHello layers.

## Shared state

The ready-made capabilities that connections share through `&self`, such as
the ticket stores of both roles, the memory of retried groups, the trust
anchors, the distrusted keys, the CT log list and the manual clock, name no
lock: each keeps its state in the wrapper of a `nitori_sync::Synchronization`
family that the host chooses, `RefCellSynchronization` on one thread or, with
the `std` feature, `MutexSynchronization`. Those that keep a hash table also
take its hasher as a type parameter, `S: BuildHasher + Default`; none of their
keys is chosen by the peer.

[RFC 9846]: https://www.rfc-editor.org/rfc/rfc9846.html
[RFC 9001]: https://www.rfc-editor.org/rfc/rfc9001.html
