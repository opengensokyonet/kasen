//! The handshake functions compiled outside the crate: their files, taken
//! from `src`, build here against the public items alone, and pass the tests
//! of `handshake_functions.rs`.
#![feature(impl_trait_in_assoc_type, yield_expr)]

extern crate alloc;

mod common;

// The files name the crate's public items by `crate::` paths.
use kasen_handshake::*;

/// Client handshake functions compiled against the public API.
#[path = "../src/client/handshake/function.rs"]
pub mod client_function;
#[path = "../src/handshake_io.rs"]
mod handshake_io;
/// Server handshake function compiled against the public API.
#[path = "../src/server/handshake/function.rs"]
pub mod server_function;

/// The functions under test.
mod under_test {
    pub use crate::{client_function::handshake as client, server_function::handshake as server};
}

#[path = "handshake_functions/calls.rs"]
mod calls;

#[path = "rustls_peers/suite.rs"]
mod rustls_peers;
#[macro_use]
#[path = "handshakes/suite.rs"]
mod suite;

// After the macros of `suite`, which these use.
#[path = "handshake_functions/closing.rs"]
mod closing;
#[path = "handshake_functions/configuration.rs"]
mod configuration;
#[path = "handshake_functions/waiting.rs"]
mod waiting;
