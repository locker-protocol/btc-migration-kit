//! Output public key exposure classification, as specified by BIP 362.
//!
//! This crate implements BIP 362 version 0.8.1 ("Output Public Key Exposure
//! Classification", bitcoin/bips pull request 2294). It assigns every unspent
//! output one of four levels with respect to an adversary holding a
//! cryptographically relevant quantum computer:
//!
//! * `EXPOSED_AT_REST`: a public key the output depends on is on the chain;
//! * `EXPOSED_ON_SPEND`: the output commits only to a hash, and the derived
//!   condition was checked against every confirmed transaction and is not met;
//! * `NOT_EXPOSED`: reserved for output types whose consensus rules require a
//!   post-quantum signature on every path. No output type known today
//!   qualifies, so this crate never assigns it;
//! * `UNDETERMINED`: the data do not establish another level (fail-closed).
//!
//! A level describes only what the chain shows. `EXPOSED_ON_SPEND` means "no
//! exposure found on chain up to the tip of the facts"; it is not evidence that
//! a key was never disclosed elsewhere.
//!
//! The crate performs no I/O and opens no network connection. Chain facts reach
//! the classifier through the [`facts::ChainFacts`] trait. The offline
//! implementation in [`facts_json`] parses a JSON facts document that the caller
//! has already read into memory.

#![forbid(unsafe_code)]

pub mod classify;
pub mod extract;
pub mod facts;
pub mod facts_json;
pub mod hashes;
pub mod index;
pub mod keys;
pub mod leaf;
pub mod level;
pub mod script;
pub mod vectors;

pub use classify::{classify, Classification, DerivedVia, Evidence};
pub use facts::{ChainFacts, ChainTip, Disclosure, History, Lookup, Sighting, SpendCount, TxRef, Utxo};
pub use index::EvidenceIndex;
pub use level::{Action, Level};
pub use script::{recognize, ScriptType};

/// The version of the BIP 362 draft this crate implements, as a string literal,
/// so that fixed texts naming it can be built with `concat!` from this one
/// source.
#[macro_export]
macro_rules! bip362_version {
    () => {
        "0.8.1"
    };
}

/// Version of the BIP 362 draft this crate implements.
pub const BIP362_VERSION: &str = bip362_version!();

/// Commit of bitcoin/bips pull request 2294 whose `bip-0362.md` this crate follows.
pub const BIP362_TEXT_COMMIT: &str = "89b9ef8ea23564372654097ddc5e0618172a7a8d";

/// Version of BIP 360 (P2MR) whose output form and control block rules this crate uses.
pub const BIP360_VERSION: &str = "0.13.0";
