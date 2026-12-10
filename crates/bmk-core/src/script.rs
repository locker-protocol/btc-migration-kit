//! Script decoding and output type recognition (BIP 362, "Classification by
//! Output Type").
//!
//! Conventions where BIP 362 leaves a choice open follow its reference
//! implementation, so that both give the same level for the same bytes:
//!
//! * script decoding stops at the first incomplete push;
//! * a P2PK output is one push of 33 or 65 bytes followed by `OP_CHECKSIG`,
//!   with no other byte, whatever the push opcode;
//! * a bare multisig output is a small integer `m`, exactly `n` pushes of 33 or
//!   65 bytes, a small integer `n` and `OP_CHECKMULTISIG`, with `m <= n <= 16`;
//! * a witness program is a version opcode (`OP_0`, `OP_1` to `OP_16`) followed
//!   by one direct push of 2 to 40 bytes that ends the script (BIP 141);
//! * any script that starts with `OP_RETURN`, or that matches no form above, is
//!   not recognized.

use serde::{Deserialize, Serialize};

const OP_0: u8 = 0x00;
const OP_PUSHDATA1: u8 = 0x4c;
const OP_PUSHDATA2: u8 = 0x4d;
const OP_PUSHDATA4: u8 = 0x4e;
const OP_1NEGATE: u8 = 0x4f;
const OP_1: u8 = 0x51;
const OP_16: u8 = 0x60;
const OP_RETURN: u8 = 0x6a;
const OP_DUP: u8 = 0x76;
const OP_EQUAL: u8 = 0x87;
const OP_EQUALVERIFY: u8 = 0x88;
const OP_HASH160: u8 = 0xa9;
const OP_CHECKSIG: u8 = 0xac;
const OP_CHECKMULTISIG: u8 = 0xae;

/// One decoded script instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Instruction<'a> {
    /// The opcode byte (for a push, the push opcode itself).
    pub opcode: u8,
    /// The pushed bytes, for push opcodes (`0x00` to `0x4e`).
    pub data: Option<&'a [u8]>,
}

/// The result of decoding a script.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decoded<'a> {
    /// The instructions decoded before the end of the script or the first incomplete push.
    pub instructions: Vec<Instruction<'a>>,
    /// Whether every byte of the script was decoded.
    pub complete: bool,
}

/// Decodes `script` into instructions, stopping at the first incomplete push.
pub fn decode(script: &[u8]) -> Decoded<'_> {
    let mut instructions = Vec::new();
    let mut pos = 0usize;
    while pos < script.len() {
        let opcode = script[pos];
        pos += 1;
        if opcode > OP_PUSHDATA4 {
            instructions.push(Instruction { opcode, data: None });
            continue;
        }
        let size = match opcode {
            OP_PUSHDATA1 | OP_PUSHDATA2 | OP_PUSHDATA4 => {
                let width = match opcode {
                    OP_PUSHDATA1 => 1,
                    OP_PUSHDATA2 => 2,
                    _ => 4,
                };
                if script.len() - pos < width {
                    return Decoded { instructions, complete: false };
                }
                let mut le = [0u8; 8];
                le[..width].copy_from_slice(&script[pos..pos + width]);
                pos += width;
                u64::from_le_bytes(le)
            }
            n => u64::from(n),
        };
        let remaining = (script.len() - pos) as u64;
        if size > remaining {
            return Decoded { instructions, complete: false };
        }
        let size = size as usize;
        instructions.push(Instruction { opcode, data: Some(&script[pos..pos + size]) });
        pos += size;
    }
    Decoded { instructions, complete: true }
}

/// The data pushes of `script`, up to the first incomplete push.
pub fn pushes(script: &[u8]) -> impl Iterator<Item = &[u8]> {
    decode(script).instructions.into_iter().filter_map(|i| i.data)
}

/// The value of a small-integer opcode (`OP_0` is 0, `OP_1` to `OP_16` are 1 to 16).
pub fn small_int(opcode: u8) -> Option<u8> {
    match opcode {
        OP_0 => Some(0),
        OP_1..=OP_16 => Some(opcode - OP_1 + 1),
        _ => None,
    }
}

/// The item a `scriptSig` instruction contributes to the P2SH redeem script
/// search of BIP 362: data pushes, `OP_0` (empty), `OP_1NEGATE` (`0x81`) and
/// `OP_1` to `OP_16` (`0x01` to `0x10`). Other opcodes contribute nothing.
pub fn pushed_item(instruction: &Instruction<'_>) -> Option<Vec<u8>> {
    match (instruction.data, instruction.opcode) {
        (Some(data), _) => Some(data.to_vec()),
        (None, OP_1NEGATE) => Some(vec![0x81]),
        (None, op @ OP_1..=OP_16) => Some(vec![op - OP_1 + 1]),
        _ => None,
    }
}

/// The output types BIP 362 classifies, and the commitment each carries.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ScriptType {
    /// Pay to public key: one key, in full.
    P2pk {
        /// The pushed key bytes (33 or 65, valid or not).
        key: Vec<u8>,
    },
    /// Bare multisig: `n` keys, in full.
    P2ms {
        /// Signatures required.
        required: u8,
        /// The pushed key bytes (33 or 65 each, valid or not).
        keys: Vec<Vec<u8>>,
    },
    /// Pay to public key hash.
    P2pkh {
        /// `HASH160` of the key.
        key_hash: [u8; 20],
    },
    /// Pay to script hash.
    P2sh {
        /// `HASH160` of the redeem script.
        script_hash: [u8; 20],
    },
    /// Witness version 0, 20-byte program.
    P2wpkh {
        /// `HASH160` of the key.
        key_hash: [u8; 20],
    },
    /// Witness version 0, 32-byte program.
    P2wsh {
        /// `SHA256` of the witness script.
        script_sha256: [u8; 32],
    },
    /// Witness version 1, 32-byte program.
    P2tr {
        /// The x-only output key (valid or not).
        output_key: [u8; 32],
    },
    /// Witness version 2, 32-byte program (BIP 360), recognized whether or not
    /// BIP 360 is active (BIP 362, "Limitations").
    P2mr {
        /// The script tree Merkle root.
        merkle_root: [u8; 32],
    },
    /// Any other witness version or program length.
    WitnessUnknown {
        /// Witness version (0 to 16).
        version: u8,
        /// Program length in bytes.
        program_len: usize,
    },
    /// Non-standard, unparsable or `OP_RETURN` script.
    NonStandard,
}

impl ScriptType {
    /// Short name used in reports.
    pub fn name(&self) -> &'static str {
        match self {
            ScriptType::P2pk { .. } => "p2pk",
            ScriptType::P2ms { .. } => "p2ms",
            ScriptType::P2pkh { .. } => "p2pkh",
            ScriptType::P2sh { .. } => "p2sh",
            ScriptType::P2wpkh { .. } => "p2wpkh",
            ScriptType::P2wsh { .. } => "p2wsh",
            ScriptType::P2tr { .. } => "p2tr",
            ScriptType::P2mr { .. } => "p2mr",
            ScriptType::WitnessUnknown { .. } => "witness_unknown",
            ScriptType::NonStandard => "nonstandard",
        }
    }

    /// Whether the level of this type depends on which transactions have been
    /// confirmed (P2PKH, P2WPKH, P2SH, P2WSH and P2MR).
    pub fn is_hash_committed(&self) -> bool {
        matches!(
            self,
            ScriptType::P2pkh { .. }
                | ScriptType::P2sh { .. }
                | ScriptType::P2wpkh { .. }
                | ScriptType::P2wsh { .. }
                | ScriptType::P2mr { .. }
        )
    }
}

/// Names of the script types, as they appear in reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScriptTypeName {
    /// Pay to public key.
    P2pk,
    /// Bare multisig.
    P2ms,
    /// Pay to public key hash.
    P2pkh,
    /// Pay to script hash.
    P2sh,
    /// Witness v0 key hash.
    P2wpkh,
    /// Witness v0 script hash.
    P2wsh,
    /// Taproot.
    P2tr,
    /// Pay to Merkle root (BIP 360).
    P2mr,
    /// Other witness versions or program lengths.
    WitnessUnknown,
    /// Non-standard scripts.
    Nonstandard,
}

impl From<&ScriptType> for ScriptTypeName {
    fn from(t: &ScriptType) -> Self {
        match t {
            ScriptType::P2pk { .. } => ScriptTypeName::P2pk,
            ScriptType::P2ms { .. } => ScriptTypeName::P2ms,
            ScriptType::P2pkh { .. } => ScriptTypeName::P2pkh,
            ScriptType::P2sh { .. } => ScriptTypeName::P2sh,
            ScriptType::P2wpkh { .. } => ScriptTypeName::P2wpkh,
            ScriptType::P2wsh { .. } => ScriptTypeName::P2wsh,
            ScriptType::P2tr { .. } => ScriptTypeName::P2tr,
            ScriptType::P2mr { .. } => ScriptTypeName::P2mr,
            ScriptType::WitnessUnknown { .. } => ScriptTypeName::WitnessUnknown,
            ScriptType::NonStandard => ScriptTypeName::Nonstandard,
        }
    }
}

/// The witness version and program of `script`, if it is a witness program.
pub fn witness_program(script: &[u8]) -> Option<(u8, &[u8])> {
    if !(4..=42).contains(&script.len()) {
        return None;
    }
    let version = small_int(script[0])?;
    if usize::from(script[1]) != script.len() - 2 {
        return None;
    }
    Some((version, &script[2..]))
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    out
}

/// Recognizes the output type of `script_pubkey`.
pub fn recognize(script_pubkey: &[u8]) -> ScriptType {
    let s = script_pubkey;
    if s.first() == Some(&OP_RETURN) {
        return ScriptType::NonStandard;
    }
    if let Some((version, program)) = witness_program(s) {
        return match (version, program.len()) {
            (0, 20) => ScriptType::P2wpkh { key_hash: array(program) },
            (0, 32) => ScriptType::P2wsh { script_sha256: array(program) },
            (1, 32) => ScriptType::P2tr { output_key: array(program) },
            (2, 32) => ScriptType::P2mr { merkle_root: array(program) },
            (version, program_len) => ScriptType::WitnessUnknown { version, program_len },
        };
    }
    if s.len() == 25
        && s[0] == OP_DUP
        && s[1] == OP_HASH160
        && s[2] == 0x14
        && s[23] == OP_EQUALVERIFY
        && s[24] == OP_CHECKSIG
    {
        return ScriptType::P2pkh { key_hash: array(&s[3..23]) };
    }
    if s.len() == 23 && s[0] == OP_HASH160 && s[1] == 0x14 && s[22] == OP_EQUAL {
        return ScriptType::P2sh { script_hash: array(&s[2..22]) };
    }
    let decoded = decode(s);
    if !decoded.complete {
        return ScriptType::NonStandard;
    }
    let ins = &decoded.instructions;
    if ins.len() == 2 && ins[1].opcode == OP_CHECKSIG {
        if let Some(key) = ins[0].data {
            if key.len() == 33 || key.len() == 65 {
                return ScriptType::P2pk { key: key.to_vec() };
            }
        }
    }
    if ins.len() >= 3 && ins[ins.len() - 1].opcode == OP_CHECKMULTISIG {
        let m = small_int(ins[0].opcode);
        let n = small_int(ins[ins.len() - 2].opcode);
        let key_items = &ins[1..ins.len() - 2];
        if let (Some(m), Some(n)) = (m, n) {
            let keys: Option<Vec<Vec<u8>>> = key_items
                .iter()
                .map(|i| i.data.filter(|d| d.len() == 33 || d.len() == 65).map(<[u8]>::to_vec))
                .collect();
            if let Some(keys) = keys {
                if m <= n && usize::from(n) == keys.len() {
                    return ScriptType::P2ms { required: m, keys };
                }
            }
        }
    }
    ScriptType::NonStandard
}
