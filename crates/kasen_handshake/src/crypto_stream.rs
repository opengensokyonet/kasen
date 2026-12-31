//! The CRYPTO byte streams a handshake reads and writes, those of one
//! encryption level at a time.
//!
//! A connection gives a handshake [`CryptoInput`], the CRYPTO bytes the peer
//! sent, and [`CryptoOutput`], the CRYPTO bytes to send. Both are at a
//! current [`CryptoLevel`], and each moves to the next level on its own
//! (RFC 9001 §4.1.3).
//!
//! `#[capability]` generates `{Trait}Ext` and `{Trait}ViewExt` for each of
//! the two traits, with the methods the trait documents.

use core::pin::Pin;
use nitori_call::capability;
use nitori_io::{Read, Write};

/// An encryption level that carries CRYPTO frames: Initial, Handshake or
/// 1-RTT. 0-RTT packets carry none (RFC 9000 §12.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CryptoLevel {
    /// Initial.
    Initial,
    /// Handshake.
    Handshake,
    /// 1-RTT.
    OneRtt,
}

/// The CRYPTO bytes a handshake receives: those of the current
/// level, read with [`Read`]. CRYPTO bytes carry no metadata.
///
/// Reading waits for bytes that have not arrived. When the connection gets a
/// reason to close, a waiting read is woken, and from then on reads fail with
/// the connection's error. A level begins as [`CryptoLevel::Initial`] and
/// moves forward with [`CryptoInput::move_input_to`].
#[capability]
pub trait CryptoInput: Read<Metadata = ()> {
    /// A failure to move to a level.
    type LevelError;

    /// Moves to `level`: later reads return its bytes.
    ///
    /// # Errors
    ///
    /// As the implementation documents; RFC 9001 §4.1.3 makes it an error
    /// when bytes of the level being left remain unread.
    fn move_input_to<'v>(
        view: Pin<&mut Self::ReceiverView<'v>>,
        level: CryptoLevel,
    ) -> Result<(), Self::LevelError>
    where
        Self: 'v;
}

/// The CRYPTO bytes a handshake sends: those of the current level,
/// written with [`Write`] and the options `()`. Writes report nothing.
///
/// A level begins as [`CryptoLevel::Initial`] and moves forward with
/// [`CryptoOutput::move_output_to`]; what was written before stays at its
/// level.
#[capability]
pub trait CryptoOutput: Write<(), Report = ()> {
    /// Moves to `level`: later writes go to it.
    fn move_output_to<'v>(view: Pin<&mut Self::ReceiverView<'v>>, level: CryptoLevel)
    where
        Self: 'v;
}
