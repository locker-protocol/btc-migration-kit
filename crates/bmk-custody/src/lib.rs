//! The custodian mode of the migration kit (lot M4, study of 2026-12-08, section 4.7).
//!
//! * [`policy`] (E1): the custodian's rules in a JSON file (`custody-policy/1`): network, limits per
//!   transaction and per batch, fee rate and fee caps, the hours a plan may run, the destinations
//!   allowed, and the approvers with their quorums. The file counts only once a quorum of its own
//!   approvers has signed its SHA-256.
//! * [`approval`]: BIP 340 signatures by approvers over a policy or a plan, with domain separation,
//!   and the quorum check.
//! * [`engine`]: a plan held to a policy, check by check, at a given time.
//! * [`log`] (E2): an append-only log of JSON lines, each carrying the SHA-256 of the line before it
//!   and the digest of the policy in force, with checkpoints signed by approvers; its verification
//!   redoes the chain. The word is "alteration detectable", not "unalterable": whoever holds the
//!   file can rewrite it whole, and only the checkpoints signed by others, or a head published
//!   elsewhere, show it.
//! * [`export`] (E4): one batch for reporting, as JSON and CSV, exposure before and after, tied to
//!   the head of the log.
//!
//! The library performs no I/O. JSON rather than the TOML of the study: the kit already reads JSON
//! with one parser, and a policy file is not worth a second one in a tool meant to be audited.

#![forbid(unsafe_code)]

pub mod approval;
pub mod engine;
pub mod export;
pub mod log;
pub mod policy;

use bitcoin::hashes::{sha256, Hash};

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

/// The BIP 340 tagged hash `SHA256(SHA256(tag) || SHA256(tag) || data)`.
pub fn tagged_hash(tag: &[u8], data: &[u8]) -> [u8; 32] {
    let t = sha256(tag);
    let mut buf = Vec::with_capacity(64 + data.len());
    buf.extend_from_slice(&t);
    buf.extend_from_slice(&t);
    buf.extend_from_slice(data);
    sha256(&buf)
}
