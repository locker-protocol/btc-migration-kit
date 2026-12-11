//! Level assignment (BIP 362, "Exposure Levels", "Conservative Assignment",
//! "Classification by Output Type" and "Classification Under Partial History").
//!
//! The rules, in the order they are applied:
//!
//! 1. An output whose type is not recognized is `UNDETERMINED`.
//! 2. P2PK, bare multisig and P2TR outputs are classified from their
//!    `scriptPubKey` alone (structural condition): `EXPOSED_AT_REST` if it
//!    contains a valid public key, `UNDETERMINED` otherwise.
//! 3. P2PKH, P2WPKH, P2SH, P2WSH and P2MR outputs are `EXPOSED_AT_REST` when
//!    the derived condition holds, or (except for P2MR) when the aggregate count
//!    of confirmed spends of the same `scriptPubKey` is positive.
//! 4. Otherwise they are `EXPOSED_ON_SPEND` only if the derived condition was
//!    checked against every confirmed transaction up to the tip; else
//!    `UNDETERMINED` (fail-closed rule).
//!
//! `NOT_EXPOSED` is never assigned: no output type listed in BIP 362 requires a
//! post-quantum signature on every spending path. Under the consensus rules this
//! version implements (BIP 360 0.13.0, whose leaves verify only BIP 340
//! signatures), no leaf can require a post-quantum signature either, so every
//! revealed leaf discloses the P2MR outputs it matches.

use bitcoin::Script;

use crate::facts::{ChainFacts, Lookup, Sighting, TxRef};
use crate::hashes::{hash160, p2sh_p2wpkh_hash};
use crate::keys::{sec_key_x, six_encodings, xonly_key_x, XCoord};
use crate::level::{Action, Level};
use crate::script::{recognize, ScriptType};

/// Which derived commitment matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DerivedVia {
    /// P2PKH or P2WPKH key hash equals `HASH160(e)` of a published key.
    PublishedKeyHash,
    /// P2SH script hash equals `HASH160(0x0014 || HASH160(e))` (P2SH-P2WPKH).
    P2shP2wpkh,
    /// P2SH script hash equals `HASH160(S)` of a revealed script.
    RevealedScriptHash,
    /// P2SH script hash equals `HASH160(0x0020 || SHA256(S))` (P2SH-P2WSH).
    P2shP2wsh,
    /// P2WSH program equals `SHA256(S)` of a revealed script.
    RevealedWitnessScript,
    /// P2MR root equals the leaf hash or a branch hash of a revealed leaf and path.
    RevealedLeafPath,
}

impl DerivedVia {
    /// Name used in reports.
    pub fn as_str(self) -> &'static str {
        match self {
            DerivedVia::PublishedKeyHash => "published_key_hash",
            DerivedVia::P2shP2wpkh => "p2sh_p2wpkh_wrapped_key_hash",
            DerivedVia::RevealedScriptHash => "revealed_script_hash160",
            DerivedVia::P2shP2wsh => "p2sh_p2wsh_wrapped_script",
            DerivedVia::RevealedWitnessScript => "revealed_script_sha256",
            DerivedVia::RevealedLeafPath => "revealed_leaf_merkle_path",
        }
    }
}

/// Why an output has its level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    /// The `scriptPubKey` contains a valid public key (structural condition).
    StructuralPublicKey {
        /// Number of valid public keys in the `scriptPubKey`.
        valid_keys: usize,
    },
    /// A P2PK, bare multisig or P2TR `scriptPubKey` contains no valid public key.
    NoValidPublicKey,
    /// The output type is not recognized.
    UnrecognizedScript,
    /// A positive count of confirmed spends of the same `scriptPubKey`.
    OwnSpendCount {
        /// The count.
        count: u64,
        /// The first spend, when known.
        first_spend: Option<TxRef>,
    },
    /// The derived condition holds.
    Derived {
        /// Which commitment matched.
        via: DerivedVia,
        /// What matched, and where.
        sighting: Sighting,
    },
    /// The derived condition was checked against every confirmed transaction up
    /// to the tip and is not met: no exposure found on chain.
    DerivedConditionNotMet {
        /// Height of the tip the check covers.
        tip_height: u32,
    },
    /// The history examined is partial, and nothing in it establishes a level.
    PartialHistory {
        /// The aggregate spend count, if known (never sufficient for P2MR).
        spend_count: Option<u64>,
    },
}

/// The level of one output and what established it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Classification {
    /// The recognized output type.
    pub script_type: ScriptType,
    /// The BIP 362 level.
    pub level: Level,
    /// The evidence that established the level.
    pub evidence: Vec<Evidence>,
    /// Set for a witness version 2, 32-byte output while BIP 360 is not active:
    /// such an output can be spent by anyone. The flag never changes the level.
    pub p2mr_pre_activation: bool,
}

impl Classification {
    /// The Appendix A action key of the level.
    pub fn action(&self) -> Action {
        self.level.action()
    }
}

/// The derived-condition questions to ask about a hash-committed output.
pub fn derived_lookups(script_type: &ScriptType) -> Vec<(DerivedVia, Lookup)> {
    match script_type {
        ScriptType::P2pkh { key_hash } | ScriptType::P2wpkh { key_hash } => {
            vec![(DerivedVia::PublishedKeyHash, Lookup::KeyHash(*key_hash))]
        }
        ScriptType::P2sh { script_hash } => vec![
            (DerivedVia::RevealedScriptHash, Lookup::ScriptHash(*script_hash)),
            (DerivedVia::P2shP2wsh, Lookup::WrappedScriptHash(*script_hash)),
            (DerivedVia::P2shP2wpkh, Lookup::WrappedKeyHash(*script_hash)),
        ],
        ScriptType::P2wsh { script_sha256 } => {
            vec![(DerivedVia::RevealedWitnessScript, Lookup::ScriptSha256(*script_sha256))]
        }
        ScriptType::P2mr { merkle_root } => {
            vec![(DerivedVia::RevealedLeafPath, Lookup::TapNode(*merkle_root))]
        }
        _ => Vec::new(),
    }
}

fn structural(keys: &[&[u8]], xonly: bool) -> (Level, Vec<Evidence>) {
    let valid_keys =
        keys.iter().filter(|k| if xonly { xonly_key_x(k).is_some() } else { sec_key_x(k).is_some() }).count();
    if valid_keys > 0 {
        (Level::ExposedAtRest, vec![Evidence::StructuralPublicKey { valid_keys }])
    } else {
        (Level::Undetermined, vec![Evidence::NoValidPublicKey])
    }
}

fn hash_committed(script_type: &ScriptType, script_pubkey: &Script, facts: &dyn ChainFacts) -> (Level, Vec<Evidence>) {
    let mut evidence = Vec::new();
    let spend_count = facts.spend_count(script_pubkey);
    // A positive count establishes EXPOSED_AT_REST for P2PKH, P2WPKH, P2SH and
    // P2WSH, never for P2MR (BIP 362, "Classification Under Partial History").
    let count_suffices = !matches!(script_type, ScriptType::P2mr { .. });
    if let Some(count) = spend_count.filter(|c| count_suffices && c.count > 0) {
        evidence.push(Evidence::OwnSpendCount { count: count.count, first_spend: count.first_spend });
    }
    for (via, query) in derived_lookups(script_type) {
        if let Some(sighting) = facts.lookup(&query) {
            evidence.push(Evidence::Derived { via, sighting });
        }
    }
    if !evidence.is_empty() {
        return (Level::ExposedAtRest, evidence);
    }
    if facts.history_complete(script_pubkey) {
        (Level::ExposedOnSpend, vec![Evidence::DerivedConditionNotMet { tip_height: facts.tip().height }])
    } else {
        (Level::Undetermined, vec![Evidence::PartialHistory { spend_count: spend_count.map(|c| c.count) }])
    }
}

/// Classifies an output with `script_pubkey` under the facts.
pub fn classify(script_pubkey: &Script, facts: &dyn ChainFacts) -> Classification {
    let script_type = recognize(script_pubkey.as_bytes());
    let p2mr_pre_activation = matches!(script_type, ScriptType::P2mr { .. }) && !facts.bip360_active();
    let (level, evidence) = match &script_type {
        ScriptType::P2pk { key } => structural(&[key.as_slice()], false),
        ScriptType::P2ms { keys, .. } => {
            let keys: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
            structural(&keys, false)
        }
        ScriptType::P2tr { output_key } => structural(&[output_key.as_slice()], true),
        ScriptType::WitnessUnknown { .. } | ScriptType::NonStandard => {
            (Level::Undetermined, vec![Evidence::UnrecognizedScript])
        }
        _ => hash_committed(&script_type, script_pubkey, facts),
    };
    Classification { script_type, level, evidence, p2mr_pre_activation }
}

/// Whether `script_pubkey` commits to the public key with x-coordinate `x` in a
/// way its bytes show: the key itself (P2PK, bare multisig, P2TR output key),
/// or the hash of one of its six encodings (P2PKH, P2WPKH, P2SH-P2WPKH).
///
/// This is used for off-chain disclosure, which BIP 362 keeps outside the
/// levels. A key inside an unrevealed script cannot be seen from the
/// `scriptPubKey`; callers that know the script's keys (from a descriptor)
/// check them directly.
pub fn script_commits_to_key(script_pubkey: &Script, x: &XCoord) -> bool {
    let Some(encodings) = six_encodings(x) else {
        return false;
    };
    let key_hashes: Vec<[u8; 20]> = encodings.iter().map(|(_, bytes)| hash160(bytes)).collect();
    match recognize(script_pubkey.as_bytes()) {
        ScriptType::P2pk { key } => sec_key_x(&key).as_ref() == Some(x),
        ScriptType::P2ms { keys, .. } => keys.iter().any(|k| sec_key_x(k).as_ref() == Some(x)),
        ScriptType::P2tr { output_key } => &output_key == x,
        ScriptType::P2pkh { key_hash } | ScriptType::P2wpkh { key_hash } => key_hashes.contains(&key_hash),
        ScriptType::P2sh { script_hash } => key_hashes.iter().any(|kh| p2sh_p2wpkh_hash(kh) == script_hash),
        _ => false,
    }
}
