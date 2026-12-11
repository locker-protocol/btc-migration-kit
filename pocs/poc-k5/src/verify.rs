//! A minimal P2MR input verifier: the Script Validation steps of BIP 360 0.13.0,
//! then, for a tapscript leaf of the form `<32-byte key> OP_CHECKSIG`, at any depth,
//! zero included, the BIP 340 signature over the BIP 342 message. Any other tapscript
//! is reported as not executed: this is no script interpreter.

use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{Transaction, TxOut};

use crate::p2mr::{root_from_control, tapleaf_hash, MAX_DEPTH, TAPSCRIPT};

/// Why an input fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// The spent output is not `OP_2 <32 bytes>`.
    NotP2mr,
    /// No witness at all.
    EmptyWitness,
    /// Fewer than two witness elements (annex set aside).
    TooFewElements,
    /// Exactly two elements, the last one an annex.
    AnnexWithTwoElements,
    /// Control block not `1 + 32m` bytes with `m <= 128`.
    ControlBlockSize,
    /// Low bit of the control byte not set.
    ControlByte,
    /// The leaf and path do not give the witness program.
    ProgramMismatch,
    /// An undefined hash type, or SIGHASH_SINGLE without its output.
    HashType,
    /// The signature does not verify.
    Signature,
    /// A `<key> OP_CHECKSIG` leaf spent with no witness argument: the stack is empty.
    MissingSignature,
    /// The tapscript leaf does not decode (BIP 342) before any OP_SUCCESSx.
    Undecodable,
}

impl Failure {
    /// The class of an `expected.error` text of `p2mr_spending.json`.
    pub fn from_vector_error(text: &str) -> Option<Failure> {
        Some(match text {
            "empty witness" => Failure::EmptyWitness,
            "fewer than two witness elements" => Failure::TooFewElements,
            "annex with fewer than two remaining witness elements" => Failure::AnnexWithTwoElements,
            "invalid control block size" => Failure::ControlBlockSize,
            "invalid control byte" => Failure::ControlByte,
            "witness program mismatch" => Failure::ProgramMismatch,
            "invalid hash type" => Failure::HashType,
            "invalid signature" => Failure::Signature,
            "missing signature" => Failure::MissingSignature,
            _ => return None,
        })
    }
}

/// What the verifier concluded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Valid; the text says by which rule.
    Valid(&'static str),
    /// Invalid.
    Invalid(Failure),
    /// The commitment holds but the leaf script is not one this verifier executes.
    NotExecuted,
}

/// Verifies input `index` of `tx`; `prevouts` holds the output spent by every input.
pub fn verify_input(tx: &Transaction, index: usize, prevouts: &[TxOut]) -> Outcome {
    let spk = prevouts[index].script_pubkey.as_bytes();
    if spk.len() != 34 || spk[0] != 0x52 || spk[1] != 0x20 {
        return Outcome::Invalid(Failure::NotP2mr);
    }
    let program = &spk[2..];
    let mut stack: Vec<&[u8]> = tx.input[index].witness.iter().collect();
    if stack.is_empty() {
        return Outcome::Invalid(Failure::EmptyWitness);
    }
    let is_annex = |s: &[&[u8]]| s.last().and_then(|e| e.first()) == Some(&0x50);
    if stack.len() == 2 && is_annex(&stack) {
        return Outcome::Invalid(Failure::AnnexWithTwoElements);
    }
    let annex = if stack.len() >= 3 && is_annex(&stack) { stack.pop() } else { None };
    if stack.len() < 2 {
        return Outcome::Invalid(Failure::TooFewElements);
    }
    let control = stack.pop().expect("two elements");
    let script = stack.pop().expect("two elements");
    if control.is_empty() || (control.len() - 1) % 32 != 0 || (control.len() - 1) / 32 > MAX_DEPTH {
        return Outcome::Invalid(Failure::ControlBlockSize);
    }
    if control[0] & 1 == 0 {
        return Outcome::Invalid(Failure::ControlByte);
    }
    let version = control[0] & 0xfe;
    let leaf_hash = tapleaf_hash(version, script);
    if root_from_control(leaf_hash, control) != program {
        return Outcome::Invalid(Failure::ProgramMismatch);
    }
    if version != TAPSCRIPT {
        return Outcome::Valid("unknown leaf version: the script is not executed");
    }
    // BIP 342: an OP_SUCCESSx anywhere in a decodable prefix makes the leaf succeed
    // unexecuted; a script that fails to decode before one fails.
    let decoded = bmk_core::script::decode(script);
    if decoded.instructions.iter().any(|i| i.data.is_none() && is_op_success(i.opcode)) {
        return Outcome::Valid("OP_SUCCESSx in the leaf: it succeeds without being executed");
    }
    if !decoded.complete {
        return Outcome::Invalid(Failure::Undecodable);
    }
    // `<32-byte key> OP_CHECKSIG` with exactly one argument, the signature.
    if script.len() != 34 || script[0] != 0x20 || script[33] != 0xac {
        return Outcome::NotExecuted;
    }
    match stack.len() {
        0 => return Outcome::Invalid(Failure::MissingSignature),
        1 => {}
        _ => return Outcome::NotExecuted,
    }
    let sig = stack[0];
    let hash_type = match sig.len() {
        64 => TapSighashType::Default,
        65 if sig[64] != 0x00 => match TapSighashType::from_consensus_u8(sig[64]) {
            Ok(t) => t,
            Err(_) => return Outcome::Invalid(Failure::HashType),
        },
        65 => return Outcome::Invalid(Failure::HashType),
        _ => return Outcome::Invalid(Failure::Signature),
    };
    let annex = match annex.map(Annex::new) {
        Some(Ok(a)) => Some(a),
        Some(Err(_)) => return Outcome::Invalid(Failure::TooFewElements),
        None => None,
    };
    let mut cache = SighashCache::new(tx);
    let leaf = TapLeafHash::from_byte_array(leaf_hash);
    let sighash =
        match cache.taproot_signature_hash(index, &Prevouts::All(prevouts), annex, Some((leaf, 0xFFFF_FFFF)), hash_type) {
            Ok(h) => h,
            Err(_) => return Outcome::Invalid(Failure::HashType),
        };
    let (Ok(key), Ok(signature)) =
        (XOnlyPublicKey::from_slice(&script[1..33]), schnorr::Signature::from_slice(&sig[..64]))
    else {
        return Outcome::Invalid(Failure::Signature);
    };
    let msg = Message::from_digest(sighash.to_byte_array());
    match Secp256k1::verification_only().verify_schnorr(&signature, &msg, &key) {
        Ok(()) => Outcome::Valid("tapscript leaf <key> OP_CHECKSIG: signature verified"),
        Err(_) => Outcome::Invalid(Failure::Signature),
    }
}

/// The OP_SUCCESSx opcodes of BIP 342.
fn is_op_success(op: u8) -> bool {
    matches!(op, 80 | 98 | 126..=129 | 131..=134 | 137..=138 | 141..=142 | 149..=153 | 187..=254)
}
