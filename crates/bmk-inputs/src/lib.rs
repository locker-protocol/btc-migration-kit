//! What a scan reads (requirement A1 and part of A3): output descriptors,
//! extended public keys, address lists, Bitcoin Core `listdescriptors` exports,
//! and two kinds of off-chain disclosure the user declares (an extended public
//! key given to a third party, a published BIP 137 signed message).
//!
//! Everything here works on text the caller has already read. Nothing here
//! accepts secrets: input that carries private key material, or what looks
//! like a recovery phrase where public data is expected, is refused before
//! parsing (see [`secrets`]). Error messages are fixed texts that name the
//! input and at most a position in it; they never repeat the input, nor the
//! message of a parser, which may quote it.

#![forbid(unsafe_code)]

pub mod addresses;
pub mod coldcard;
pub mod coldcard_multisig;
pub mod descriptors;
pub mod disclosure;
pub mod secrets;
pub mod xpub;

use core::fmt;

/// An input that cannot be used. `input` says which one (for example
/// `descriptor 2` or `address file line 7`); the input's own text is never
/// repeated, since it may be a mistyped secret.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InputError {
    /// Which input.
    pub input: String,
    /// What is wrong.
    pub message: String,
}

impl InputError {
    /// Builds an error.
    pub fn new(input: impl Into<String>, message: impl Into<String>) -> Self {
        InputError { input: input.into(), message: message.into() }
    }
}

impl fmt::Display for InputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.input, self.message)
    }
}

impl std::error::Error for InputError {}
