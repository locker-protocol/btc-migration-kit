//! Evidence extraction from one confirmed transaction (BIP 362, "Terminology":
//! published keys, revealed scripts and revealed leaves).
//!
//! Extraction never executes scripts and never checks signatures. The caller
//! gives only transactions confirmed in the best chain, with the
//! `scriptPubKey` of every output they spend. Conventions where BIP 362 leaves
//! a choice open follow its reference implementation:
//!
//! * valid SEC keys count in output pushes, `scriptSig` pushes, whole witness
//!   elements, and pushes of revealed scripts and leaves;
//! * valid P2TR output keys and control block internal keys count as x-only
//!   keys, and so does every 32-byte push of a revealed leaf and every 32-byte
//!   witness argument of a P2TR or P2MR script-path spend;
//! * a 32-byte item anywhere else (a P2WPKH witness, a `scriptSig` push, a
//!   non-P2TR output) is not read as a key.

use std::collections::BTreeSet;

use bitcoin::{Script, Transaction};

use crate::hashes::{hash160, sha256};
use crate::keys::{key_x, sec_key_x, xonly_key_x, XCoord};
use crate::leaf::{RevealedLeaf, MAX_PATH_LEN};
use crate::script::{decode, pushed_item, pushes, recognize, ScriptType};

/// Evidence one confirmed transaction contributes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Extracted {
    /// x-coordinates of keys published directly (outputs, `scriptSig`, witness),
    /// not counting the keys inside revealed scripts and leaves.
    pub direct_keys: BTreeSet<XCoord>,
    /// Revealed redeem scripts and witness scripts.
    pub revealed_scripts: BTreeSet<Vec<u8>>,
    /// Revealed leaves, in input order.
    pub revealed_leaves: Vec<RevealedLeaf>,
}

impl Extracted {
    /// Every published x-coordinate: direct keys, plus the keys inside revealed
    /// scripts and revealed leaves.
    pub fn all_published_keys(&self) -> BTreeSet<XCoord> {
        let mut keys = self.direct_keys.clone();
        for script in &self.revealed_scripts {
            keys.extend(keys_in_revealed_script(script));
        }
        for leaf in &self.revealed_leaves {
            keys.extend(keys_in_revealed_leaf(leaf));
        }
        keys
    }
}

/// Why a transaction cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtractError {
    /// The number of prevout scripts differs from the number of inputs.
    PrevoutCount {
        /// Inputs in the transaction.
        inputs: usize,
        /// Prevout scripts given.
        prevouts: usize,
    },
    /// A non-coinbase input has no prevout script.
    MissingPrevout(usize),
}

impl core::fmt::Display for ExtractError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ExtractError::PrevoutCount { inputs, prevouts } => {
                write!(f, "{prevouts} prevout scripts given for {inputs} inputs")
            }
            ExtractError::MissingPrevout(i) => write!(f, "input {i} spends an output whose script is not given"),
        }
    }
}

impl std::error::Error for ExtractError {}

/// Keys a revealed redeem script or witness script publishes: the script
/// itself if it is an SEC key, and every SEC key it pushes.
pub fn keys_in_revealed_script(script: &[u8]) -> Vec<XCoord> {
    let mut out = Vec::new();
    out.extend(sec_key_x(script));
    out.extend(pushes(script).filter_map(sec_key_x));
    out
}

/// Keys a revealed leaf publishes: the leaf script itself if it is an SEC key,
/// and every SEC or x-only key it pushes.
pub fn keys_in_revealed_leaf(leaf: &RevealedLeaf) -> Vec<XCoord> {
    let mut out = Vec::new();
    out.extend(sec_key_x(leaf.script()));
    out.extend(pushes(leaf.script()).filter_map(|p| key_x(p, true)));
    out
}

/// The redeem script (and, for P2SH-P2WSH, the witness script) an input
/// spending a P2SH output with `script_hash` reveals.
///
/// Among the pushed items of the `scriptSig`, the last whose `HASH160` equals
/// the script hash is the revealed redeem script. When it is `0x0020` followed
/// by a 32-byte program, the last witness item is the revealed witness script
/// if its `SHA256` equals that program.
pub fn revealed_by_p2sh_spend(script_hash: &[u8; 20], script_sig: &[u8], witness: &[&[u8]]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let decoded = decode(script_sig);
    let redeem = decoded.instructions.iter().rev().filter_map(pushed_item).find(|item| hash160(item) == *script_hash);
    if let Some(redeem) = redeem {
        let nested = match recognize(&redeem) {
            ScriptType::P2wsh { script_sha256 } => Some(script_sha256),
            _ => None,
        };
        out.push(redeem);
        if let Some(program) = nested {
            out.extend(revealed_by_p2wsh_spend(&program, witness));
        }
    }
    out
}

/// The witness script an input spending a P2WSH output with `program` reveals:
/// the last witness item, if its `SHA256` equals the program.
pub fn revealed_by_p2wsh_spend(program: &[u8; 32], witness: &[&[u8]]) -> Option<Vec<u8>> {
    witness.last().filter(|item| sha256(item) == *program).map(|item| item.to_vec())
}

/// Which kind of script-path spend.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScriptPath {
    /// BIP 341 (control block `33 + 32m` bytes).
    Taproot,
    /// BIP 360 (control block `1 + 32m` bytes, lowest bit of the first byte set).
    MerkleRoot,
}

/// What a script-path spend reveals.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ScriptPathReveal {
    /// The revealed leaf.
    pub leaf: RevealedLeaf,
    /// The control block internal key, for P2TR, if it is a valid x-only key.
    pub internal_key: Option<XCoord>,
    /// Valid x-only keys among the 32-byte witness arguments.
    pub argument_keys: Vec<XCoord>,
}

/// The leaf a P2TR or P2MR script-path spend reveals, following BIP 362: an
/// annex (last item starting with `0x50`, when there are at least two items)
/// is set aside; with fewer than two items left nothing is revealed; else the
/// second-to-last item is the leaf script and the last the control block,
/// which must meet the length (and for P2MR first-byte) rule.
pub fn revealed_by_script_path(kind: ScriptPath, witness: &[&[u8]]) -> Option<ScriptPathReveal> {
    let mut stack = witness;
    if stack.len() >= 2 && stack[stack.len() - 1].first() == Some(&0x50) {
        stack = &stack[..stack.len() - 1];
    }
    if stack.len() < 2 {
        return None;
    }
    let control = stack[stack.len() - 1];
    let script = stack[stack.len() - 2];
    let base = match kind {
        ScriptPath::Taproot => 33,
        ScriptPath::MerkleRoot => 1,
    };
    if control.len() < base || !(control.len() - base).is_multiple_of(32) {
        return None;
    }
    if (control.len() - base) / 32 > MAX_PATH_LEN {
        return None;
    }
    if kind == ScriptPath::MerkleRoot && control[0] & 1 == 0 {
        return None;
    }
    let internal_key = match kind {
        ScriptPath::Taproot => xonly_key_x(&control[1..33]),
        ScriptPath::MerkleRoot => None,
    };
    let path = control[base..]
        .chunks_exact(32)
        .map(|chunk| {
            let mut h = [0u8; 32];
            h.copy_from_slice(chunk);
            h
        })
        .collect();
    let leaf = RevealedLeaf::new(control[0] & 0xfe, script.to_vec(), path).ok()?;
    let argument_keys = stack[..stack.len() - 2].iter().filter_map(|e| xonly_key_x(e)).collect();
    Some(ScriptPathReveal { leaf, internal_key, argument_keys })
}

/// Extracts the published keys, revealed scripts and revealed leaves of one
/// confirmed transaction. `prevout_scripts[i]` is the `scriptPubKey` spent by
/// input `i`; it may be `None` only for a coinbase input.
pub fn extract(tx: &Transaction, prevout_scripts: &[Option<&Script>]) -> Result<Extracted, ExtractError> {
    if prevout_scripts.len() != tx.input.len() {
        return Err(ExtractError::PrevoutCount { inputs: tx.input.len(), prevouts: prevout_scripts.len() });
    }
    let mut out = Extracted::default();
    for output in &tx.output {
        let spk = output.script_pubkey.as_bytes();
        out.direct_keys.extend(pushes(spk).filter_map(sec_key_x));
        if let ScriptType::P2tr { output_key } = recognize(spk) {
            out.direct_keys.extend(xonly_key_x(&output_key));
        }
    }
    for (index, (input, prevout)) in tx.input.iter().zip(prevout_scripts).enumerate() {
        let script_sig = input.script_sig.as_bytes();
        out.direct_keys.extend(pushes(script_sig).filter_map(sec_key_x));
        let witness: Vec<&[u8]> = input.witness.iter().collect();
        out.direct_keys.extend(witness.iter().filter_map(|e| sec_key_x(e)));
        if input.previous_output.is_null() {
            continue;
        }
        let prevout = prevout.ok_or(ExtractError::MissingPrevout(index))?;
        match recognize(prevout.as_bytes()) {
            ScriptType::P2sh { script_hash } => {
                out.revealed_scripts.extend(revealed_by_p2sh_spend(&script_hash, script_sig, &witness));
            }
            ScriptType::P2wsh { script_sha256 } => {
                out.revealed_scripts.extend(revealed_by_p2wsh_spend(&script_sha256, &witness));
            }
            ScriptType::P2tr { .. } => {
                if let Some(reveal) = revealed_by_script_path(ScriptPath::Taproot, &witness) {
                    out.direct_keys.extend(reveal.internal_key);
                    out.direct_keys.extend(reveal.argument_keys);
                    out.revealed_leaves.push(reveal.leaf);
                }
            }
            ScriptType::P2mr { .. } => {
                if let Some(reveal) = revealed_by_script_path(ScriptPath::MerkleRoot, &witness) {
                    out.direct_keys.extend(reveal.argument_keys);
                    out.revealed_leaves.push(reveal.leaf);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}
