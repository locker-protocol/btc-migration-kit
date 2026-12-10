//! The JSON report (requirement A4, JSON part), format `exposure-report/1`.
//! Its schema is `schema/exposure-report-1.schema.json`.
//!
//! The report gives, for each unspent output, its level, the Appendix A action
//! key of that level, the evidence that established the level, and attributes
//! that never change it. It carries totals per level (count and value), the
//! tip the facts were read at, and the tool version. It computes no score.

use std::collections::BTreeMap;

use bmk_core::script::ScriptTypeName;
use bmk_core::{Action, Level};
use serde::Serialize;

/// Value of the `format` member.
pub const REPORT_FORMAT: &str = "exposure-report/1";

/// The fixed statement every report carries. The BIP 362 version it names
/// comes from the same source as [`bmk_core::BIP362_VERSION`].
pub const NOTICE: &str = concat!(
    "Levels follow BIP 362 version ",
    bmk_core::bip362_version!(),
    " and describe only what the chain facts show up to the tip given in this report. EXPOSED_ON_SPEND means that no \
     exposure was found on chain; it is not evidence that a key was never disclosed elsewhere, for example in an \
     unconfirmed or replaced transaction, on a fork, or through an extended public key given to a third party. \
     UNDETERMINED means that the data establish no other level. Attributes never change a level. No score is computed."
);

/// The tool that wrote the report.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct ToolInfo {
    /// Tool name.
    pub name: String,
    /// Tool version.
    pub version: String,
}

/// The standards the levels follow.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct StandardInfo {
    /// BIP 362 draft version.
    pub bip362: String,
    /// Commit of bitcoin/bips pull request 2294 the implementation follows.
    pub bip362_text_commit: String,
    /// BIP 360 draft version used for P2MR.
    pub bip360: String,
}

/// A block, by height and hash.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct TipReport {
    /// Height.
    pub height: u32,
    /// Hash.
    pub hash: String,
}

/// Entry counts of the facts document.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsCountsReport {
    /// Unspent outputs listed.
    pub utxos: u64,
    /// Script entries listed.
    pub scripts: u64,
    /// Published key entries listed.
    pub published_keys: u64,
    /// Published key entries ignored as not valid points.
    pub ignored_published_keys: u64,
    /// Revealed script entries listed.
    pub revealed_scripts: u64,
    /// Revealed leaf entries listed.
    pub revealed_leaves: u64,
    /// Raw transactions listed.
    pub transactions: u64,
    /// Records of a chain-wide index listed.
    pub indexed_commitments: u64,
}

/// What the report was computed from.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct FactsReport {
    /// Facts document format.
    pub format: String,
    /// SHA-256 of the facts document bytes.
    pub sha256: String,
    /// The tip the facts were read at.
    pub tip: TipReport,
    /// `complete` or `partial`.
    pub history: String,
    /// Whether BIP 360 is active at the tip.
    pub bip360_active: bool,
    /// The facts' own description of their source.
    pub source: Option<String>,
    /// Entry counts.
    pub counts: FactsCountsReport,
    /// Where the facts come from, as the facts document says (absent when it does not).
    pub provenance: Option<ProvenanceReport>,
}

/// One scan input.
/// The facts' `provenance` member, copied.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct ProvenanceReport {
    /// `light`, `full` or `tables`.
    pub mode: String,
    /// The kind of server asked.
    pub server_kind: String,
    /// Its address, or the tables' directory.
    pub server: String,
    /// What it says it runs.
    pub software: Option<String>,
    /// Whether it is on another machine.
    pub remote: bool,
    /// Scripts it was asked about.
    pub scripts_asked: u64,
    /// Of those, neighbour scripts.
    pub neighbour_scripts_asked: u64,
    /// Listed transactions checked by a Merkle proof.
    pub merkle_proofs_checked: u64,
    /// History entries left out because they were not confirmed.
    pub unconfirmed_ignored: u64,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct InputReport {
    /// `descriptor`, `descriptor_file`, `xpub` or `address_list`.
    pub kind: String,
    /// The label the scan gave it (`descriptor 1`, ...), never a file path.
    pub label: String,
    /// SHA-256 of the file, for file inputs.
    pub file_sha256: Option<String>,
    /// BIP 380 checksums of the descriptors scanned.
    pub descriptor_checksums: Vec<String>,
    /// Key fingerprints: master fingerprints of key origins, and for an
    /// extended public key input the key's own fingerprint.
    pub key_fingerprints: Vec<String>,
    /// Scripts derived or listed.
    pub scripts: u64,
    /// Scripts that hold at least one unspent output.
    pub scripts_with_unspent_outputs: u64,
}

/// A declared off-chain disclosure.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeclarationReport {
    /// `extended_public_key` or `signed_message`.
    pub via: String,
    /// The fingerprint of the declared key, or the address of the message.
    pub reference: String,
    /// Outputs it marks.
    pub outputs: u64,
}

/// Count and value of a set of outputs.
#[derive(Clone, Copy, Debug, Default, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct Totals {
    /// Number of outputs.
    pub outputs: u64,
    /// Total value in satoshis.
    pub value_sats: u64,
}

/// Count, value and action of the outputs at one level.
#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct LevelTotals {
    /// Number of outputs.
    pub outputs: u64,
    /// Total value in satoshis.
    pub value_sats: u64,
    /// The Appendix A action key of the level.
    pub action: Action,
}

/// Totals.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct Summary {
    /// Per level, all four always present.
    pub by_level: BTreeMap<String, LevelTotals>,
    /// All reported outputs.
    pub total: Totals,
    /// Outputs with an off-chain disclosure attribute.
    pub out_of_band_disclosure: Totals,
    /// Outputs flagged as witness version 2 before BIP 360 activation.
    pub p2mr_pre_activation: Totals,
}

/// The evidence that established a level.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "rule", rename_all = "snake_case")]
#[non_exhaustive]
pub enum EvidenceReport {
    /// The `scriptPubKey` contains a valid public key; `txid` and `height` are
    /// those of the transaction that created the output.
    StructuralPublicKey {
        /// Valid public keys in the `scriptPubKey`.
        valid_keys: u64,
        /// Creating transaction.
        txid: String,
        /// Its height.
        height: u32,
    },
    /// A P2PK, bare multisig or P2TR `scriptPubKey` without a valid public key.
    NoValidPublicKey,
    /// An output type this version does not recognize.
    UnrecognizedScript,
    /// Confirmed spends of outputs with the same `scriptPubKey`.
    OwnSpendCount {
        /// The count.
        count: u64,
        /// The first spend as the facts name it, or else the earliest spend
        /// among the transactions they list; `null` when they name none.
        txid: Option<String>,
        /// Its height.
        height: Option<u32>,
    },
    /// The hash a P2PKH, P2WPKH or P2SH output commits to matches a published key.
    DerivedPublishedKey {
        /// Which commitment matched.
        via: String,
        /// x-coordinate of the published key.
        public_key_x: String,
        /// The encoding whose hash matched.
        encoding: String,
        /// Publishing transaction, if known.
        txid: Option<String>,
        /// Its height.
        height: Option<u32>,
    },
    /// The hash a P2SH or P2WSH output commits to matches a revealed script.
    DerivedRevealedScript {
        /// Which commitment matched.
        via: String,
        /// SHA-256 of the revealed script.
        script_sha256: String,
        /// Revealing transaction, if known.
        txid: Option<String>,
        /// Its height.
        height: Option<u32>,
    },
    /// The derived condition holds: a chain-wide index holds the commitment.
    DerivedIndexRecord {
        /// Which commitment matched.
        via: String,
        /// The index table that holds it.
        table: String,
        /// The height the index was built at.
        index_height: u32,
    },
    /// A P2MR root matches a revealed leaf and Merkle path.
    DerivedRevealedLeaf {
        /// Which commitment matched.
        via: String,
        /// The leaf hash.
        leaf_hash: String,
        /// The leaf version.
        leaf_version: u8,
        /// Path steps from the leaf to the matching hash.
        depth: u8,
        /// Revealing transaction, if known.
        txid: Option<String>,
        /// Its height.
        height: Option<u32>,
    },
    /// No exposure found on chain: the derived condition was checked against
    /// every confirmed transaction up to the tip and is not met.
    DerivedConditionNotMet {
        /// Tip height the check covers.
        tip_height: u32,
    },
    /// The history examined is partial and establishes no level.
    PartialHistory {
        /// The aggregate spend count, if known.
        spend_count: Option<u64>,
    },
}

/// An attribute of an output. Attributes never change the level.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[non_exhaustive]
pub enum AttributeReport {
    /// A witness version 2, 32-byte output while BIP 360 is not active.
    P2mrPreActivation {
        /// What the flag means.
        note: String,
    },
    /// A disclosure the user declared, not derived from the chain.
    OutOfBandDisclosure {
        /// Always `false`.
        chain_derived: bool,
        /// `extended_public_key` or `signed_message`.
        via: String,
        /// Fingerprint of the declared key, or address of the signed message.
        reference: String,
        /// Advice for such an output, whatever its level.
        advice: Action,
    },
}

/// Which input produced an output's script.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct SourceReport {
    /// Index into `inputs`.
    pub input: u64,
    /// Derivation index, for ranged descriptors.
    pub derivation_index: Option<u32>,
}

/// One unspent output.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct OutputReport {
    /// `<txid>:<vout>`.
    pub outpoint: String,
    /// Height of the creating transaction.
    pub height: u32,
    /// Value in satoshis.
    pub value_sats: u64,
    /// The `scriptPubKey`, hex.
    pub script_pubkey: String,
    /// Its address, when it has one.
    pub address: Option<String>,
    /// The recognized output type.
    pub script_type: ScriptTypeName,
    /// The BIP 362 level.
    pub level: Level,
    /// The Appendix A action key of the level.
    pub action: Action,
    /// The evidence that established the level.
    pub evidence: Vec<EvidenceReport>,
    /// Attributes, which never change the level.
    pub attributes: Vec<AttributeReport>,
    /// Which input produced the script.
    pub source: SourceReport,
}

/// The report.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
#[non_exhaustive]
pub struct Report {
    /// `exposure-report/1`.
    pub format: String,
    /// The tool.
    pub tool: ToolInfo,
    /// The standards followed.
    pub standard: StandardInfo,
    /// What the levels mean.
    pub notice: String,
    /// The network.
    pub network: String,
    /// The facts.
    pub facts: FactsReport,
    /// The inputs.
    pub inputs: Vec<InputReport>,
    /// The declared off-chain disclosures.
    pub declarations: Vec<DeclarationReport>,
    /// Totals.
    pub summary: Summary,
    /// The unspent outputs, ordered by outpoint.
    pub outputs: Vec<OutputReport>,
    /// Warnings.
    pub warnings: Vec<String>,
    /// SHA-256 of the canonical JSON of the report without this member.
    pub digest: String,
}

impl Report {
    /// The report as a JSON value, digest included.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a report always serializes")
    }

    /// The report as indented JSON, with a final newline.
    pub fn to_json_pretty(&self) -> String {
        let mut s = serde_json::to_string_pretty(self).expect("a report always serializes");
        s.push('\n');
        s
    }
}

/// The name a level has as a key of `summary.by_level`.
pub fn level_key(level: Level) -> String {
    level.as_str().to_string()
}
