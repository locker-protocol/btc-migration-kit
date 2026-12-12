//! The migration planner (milestone 2, B1 to B5 of the study of 2026-12-08).
//!
//! It decides, from the classified unspent outputs of a wallet:
//!
//! * **what moves, and in what order** (B1): outputs at `EXPOSED_AT_REST` first, then
//!   `UNDETERMINED`, scripts by value, largest first. Every output of a selected `scriptPubKey`
//!   moves in the same transaction, and change never returns to an exposed script (BIP 362,
//!   Appendix A). Outputs at `EXPOSED_ON_SPEND` stay: moving them to another hash-committed output
//!   gains nothing against an attacker who recovers keys from public keys, and costs a fee. Small
//!   outputs (at most [`SMALL_OUTPUT_SATS`]) stay unless asked, since one may carry an inscription
//!   or a rune that a consolidation would burn into the fee;
//! * **where to** (B1): fresh, hash-committed destinations derived from a descriptor, one per
//!   migrated script. A `tr()` destination is refused, since a Taproot output shows its key as soon
//!   as it is paid. No descriptor of this version expresses a witness version 2 output, which
//!   anyone could spend on the main network until BIP 360 activates;
//! * **at what fee** (B2): an upper bound of the weight once signed, from the descriptors (miniscript
//!   `max_weight_to_satisfy`), at the chosen rate, under a cap;
//! * **what it links** (B3): an alert when one transaction spends outputs of several clusters (BIP
//!   329 labels; an output without a label belongs to no known cluster), and a mode with one
//!   transaction per cluster;
//! * **what is fixed before signing** (B4, B5): each unsigned transaction, its txid when every input
//!   is segwit (a P2SH-wrapped input counted with its scriptSig), its weight, fee and rate, and a
//!   digest of the whole plan.
//!
//! The planner sees public data only and signs nothing. Checking that a destination is fresh needs
//! the chain facts: the caller gives the first fresh index.

pub mod after;
mod weight;

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::transaction::Version;
use bitcoin::{Amount, FeeRate, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Weight, Witness};
use bmk_core::Level;
use miniscript::descriptor::{DefiniteDescriptorKey, DescriptorType};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// Outputs of at most this many sats stay out of a plan unless asked: an inscription or a rune
/// usually sits on an output of 330 or 546 sats, and wallets that track them hold back anything of
/// 1,000 sats or less when their indexer does not answer.
pub const SMALL_OUTPUT_SATS: u64 = 1_000;

/// Every input replaceable (BIP 125), no relative lock time.
pub const SEQUENCE: Sequence = Sequence::ENABLE_RBF_NO_LOCKTIME;

/// An unspent output of the wallet, with its BIP 362 level.
#[derive(Clone, Debug)]
pub struct Candidate {
    /// The outpoint.
    pub outpoint: OutPoint,
    /// Its value.
    pub value: Amount,
    /// Its `scriptPubKey`.
    pub script_pubkey: ScriptBuf,
    /// Its level.
    pub level: Level,
    /// The descriptor, at its derivation index, that produces the script: without it the input
    /// cannot be signed nor its weight bounded, and the output stays.
    pub descriptor: Option<Descriptor<DefiniteDescriptorKey>>,
    /// Its cluster: the BIP 329 label of its address or output, when the wallet exported labels.
    pub cluster: Option<String>,
}

/// Where the migrated coins go.
#[derive(Clone, Debug)]
pub struct Destination {
    /// A ranged descriptor of a hash-committed type (`wpkh`, `sh(wpkh)`, `wsh`, `sh(wsh)`, `pkh`).
    pub descriptor: Descriptor<DescriptorPublicKey>,
    /// The first index whose script has never been used and whose keys were never published:
    /// established by the caller from chain facts with a complete history.
    pub first_fresh_index: u32,
}

/// How the transactions are cut.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grouping {
    /// One transaction for every moving output.
    OneTransaction,
    /// One transaction per cluster (outputs without a label form their own cluster).
    OnePerCluster,
}

/// The plan's options.
#[derive(Clone, Debug)]
pub struct Options {
    /// The fee rate.
    pub fee_rate: FeeRate,
    /// The most a single transaction may pay.
    pub max_fee: Amount,
    /// How the transactions are cut.
    pub grouping: Grouping,
    /// Whether outputs of at most [`SMALL_OUTPUT_SATS`] move too.
    pub include_small: bool,
}

/// Why an output stays.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeptReason {
    /// `EXPOSED_ON_SPEND`: it moves when it is spent, to a post-quantum output once one exists.
    ExposedOnSpend,
    /// `NOT_EXPOSED`.
    NotExposed,
    /// At most [`SMALL_OUTPUT_SATS`]: it may carry an inscription or a rune.
    Small,
    /// No descriptor derives it: nothing could sign it.
    NoDescriptor,
}

/// An output that stays where it is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// The outpoint.
    pub outpoint: OutPoint,
    /// Why.
    pub reason: KeptReason,
}

/// An input of a planned transaction.
#[derive(Clone, Debug)]
pub struct PlannedInput {
    /// The candidate it spends.
    pub candidate: Candidate,
    /// The upper bound of its satisfaction weight.
    pub satisfaction_weight: Weight,
}

/// An output of a planned transaction: a fresh destination.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedOutput {
    /// The destination index.
    pub index: u32,
    /// The script.
    pub script_pubkey: ScriptBuf,
    /// The amount.
    pub value: Amount,
    /// The migrated script whose outputs it receives.
    pub from_script: ScriptBuf,
}

/// One transaction of the plan.
#[derive(Clone, Debug)]
pub struct PlannedTransaction {
    /// The inputs, in the order of the transaction.
    pub inputs: Vec<PlannedInput>,
    /// The outputs, in the order of the transaction.
    pub outputs: Vec<PlannedOutput>,
    /// The unsigned transaction.
    pub unsigned_tx: Transaction,
    /// The upper bound of its weight once signed.
    pub weight: Weight,
    /// The fee.
    pub fee: Amount,
    /// The txid, known before signing when every input is segwit (native, or wrapped in P2SH: its
    /// scriptSig is the push of its redeem script); `None` when an input is legacy.
    pub txid: Option<Txid>,
    /// The clusters it spends together.
    pub clusters: BTreeSet<String>,
}

/// Something the person should know before signing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// A transaction spends outputs of several clusters together, which links them on the chain.
    LinksClusters {
        /// The transaction's position in the plan.
        transaction: usize,
        /// The clusters.
        clusters: Vec<String>,
    },
}

/// The plan.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The transactions, in the order they should be signed and broadcast.
    pub transactions: Vec<PlannedTransaction>,
    /// The outputs that stay.
    pub kept: Vec<Kept>,
    /// The warnings.
    pub warnings: Vec<Warning>,
}

/// Why no plan could be made.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PlanError {
    /// No output moves.
    NothingToMove,
    /// A `tr()` destination: a Taproot output shows its key as soon as it is paid.
    DestinationExposedOnReceipt,
    /// A destination that commits to a key, not to a hash (`pk()`, bare multisig).
    DestinationNotHashCommitted,
    /// A destination descriptor that is not ranged: every migrated script needs its own address.
    DestinationNotRanged,
    /// A destination index that cannot be derived.
    Derivation(String),
    /// A candidate whose satisfaction weight cannot be bounded.
    Unsatisfiable(OutPoint),
    /// The fee of a transaction is above the cap.
    FeeOverCap {
        /// The transaction's position in the plan.
        transaction: usize,
        /// Its fee.
        fee: Amount,
        /// The cap.
        cap: Amount,
    },
    /// After the fee, an output would be below the dust threshold.
    Dust {
        /// The transaction's position in the plan.
        transaction: usize,
        /// The output's value after the fee.
        value: Amount,
    },
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NothingToMove => write!(f, "nothing to move: no output is exposed at rest or undetermined"),
            Self::DestinationExposedOnReceipt => {
                write!(f, "a tr() destination is refused: a Taproot output shows its key as soon as it is paid")
            }
            Self::DestinationNotHashCommitted => {
                write!(f, "the destination must commit to a hash (wpkh, sh(wpkh), wsh, sh(wsh) or pkh)")
            }
            Self::DestinationNotRanged => write!(f, "the destination descriptor must be ranged (end in /*)"),
            Self::Derivation(e) => write!(f, "destination: {e}"),
            Self::Unsatisfiable(o) => write!(f, "{o}: its descriptor gives no bound of its signed weight"),
            Self::FeeOverCap { transaction, fee, cap } => {
                write!(
                    f,
                    "transaction {transaction}: a fee of {} sats is above the cap of {} sats",
                    fee.to_sat(),
                    cap.to_sat()
                )
            }
            Self::Dust { transaction, value } => write!(
                f,
                "transaction {transaction}: an output of {} sats after the fee is below the dust threshold",
                value.to_sat()
            ),
        }
    }
}

impl std::error::Error for PlanError {}

/// A migrated script and every one of its moving outputs.
type ScriptGroup<'a> = (ScriptBuf, Vec<&'a Candidate>);

fn rank(level: Level) -> Option<u8> {
    match level {
        Level::ExposedAtRest => Some(0),
        Level::Undetermined => Some(1),
        Level::ExposedOnSpend | Level::NotExposed => None,
    }
}

fn check_destination(dest: &Destination) -> Result<(), PlanError> {
    match dest.descriptor.desc_type() {
        DescriptorType::Tr => return Err(PlanError::DestinationExposedOnReceipt),
        DescriptorType::Bare => return Err(PlanError::DestinationNotHashCommitted),
        _ => {}
    }
    if !dest.descriptor.has_wildcard() {
        return Err(PlanError::DestinationNotRanged);
    }
    derive(dest, dest.first_fresh_index).map(|_| ())
}

fn derive(dest: &Destination, index: u32) -> Result<ScriptBuf, PlanError> {
    Ok(dest
        .descriptor
        .at_derivation_index(index)
        .map_err(|e| PlanError::Derivation(format!("index {index}: {e}")))?
        .script_pubkey())
}

/// Makes the plan.
pub fn plan(candidates: &[Candidate], dest: &Destination, options: &Options) -> Result<Plan, PlanError> {
    check_destination(dest)?;
    let mut kept = Vec::new();
    // Scripts to move, each with every one of its outputs.
    let mut scripts: BTreeMap<ScriptBuf, Vec<&Candidate>> = BTreeMap::new();
    for c in candidates {
        let reason = match c.level {
            Level::ExposedOnSpend => Some(KeptReason::ExposedOnSpend),
            Level::NotExposed => Some(KeptReason::NotExposed),
            _ if c.descriptor.is_none() => Some(KeptReason::NoDescriptor),
            _ if !options.include_small && c.value.to_sat() <= SMALL_OUTPUT_SATS => Some(KeptReason::Small),
            _ => None,
        };
        match reason {
            Some(reason) => kept.push(Kept { outpoint: c.outpoint, reason }),
            None => scripts.entry(c.script_pubkey.clone()).or_default().push(c),
        }
    }
    // An output kept for being small stays on its script; the other outputs of that script still
    // move together.
    if scripts.is_empty() {
        return Err(PlanError::NothingToMove);
    }
    let mut ordered: Vec<ScriptGroup<'_>> = scripts.into_iter().collect();
    for (_, outs) in &mut ordered {
        outs.sort_by_key(|c| (core::cmp::Reverse(c.value), c.outpoint));
    }
    ordered.sort_by_key(|(script, outs)| {
        let level = outs.iter().filter_map(|c| rank(c.level)).min().unwrap_or(u8::MAX);
        let total: u64 = outs.iter().map(|c| c.value.to_sat()).sum();
        (level, core::cmp::Reverse(total), script.clone())
    });

    // Cut into transactions.
    let mut groups: Vec<Vec<ScriptGroup<'_>>> = Vec::new();
    match options.grouping {
        Grouping::OneTransaction => groups.push(ordered),
        Grouping::OnePerCluster => {
            let mut by_cluster: Vec<(Option<String>, Vec<ScriptGroup<'_>>)> = Vec::new();
            for (script, outs) in ordered {
                let cluster = outs.iter().find_map(|c| c.cluster.clone());
                match by_cluster.iter_mut().find(|(k, _)| *k == cluster && cluster.is_some()) {
                    Some((_, v)) => v.push((script, outs)),
                    None => by_cluster.push((cluster, vec![(script, outs)])),
                }
            }
            groups.extend(by_cluster.into_iter().map(|(_, v)| v));
        }
    }

    let mut next_index = dest.first_fresh_index;
    let mut transactions = Vec::new();
    let mut warnings = Vec::new();
    for (t, group) in groups.into_iter().enumerate() {
        let planned = plan_transaction(t, group, dest, &mut next_index, options)?;
        if planned.clusters.len() > 1 {
            warnings
                .push(Warning::LinksClusters { transaction: t, clusters: planned.clusters.iter().cloned().collect() });
        }
        transactions.push(planned);
    }
    Ok(Plan { transactions, kept, warnings })
}

fn plan_transaction(
    t: usize,
    group: Vec<ScriptGroup<'_>>,
    dest: &Destination,
    next_index: &mut u32,
    options: &Options,
) -> Result<PlannedTransaction, PlanError> {
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut clusters = BTreeSet::new();
    for (script, outs) in group {
        let mut total = Amount::ZERO;
        for c in outs {
            let descriptor = c.descriptor.as_ref().expect("candidates without a descriptor are kept");
            let satisfaction_weight =
                descriptor.max_weight_to_satisfy().map_err(|_| PlanError::Unsatisfiable(c.outpoint))?;
            total += c.value;
            if let Some(k) = &c.cluster {
                clusters.insert(k.clone());
            }
            inputs.push(PlannedInput { candidate: c.clone(), satisfaction_weight });
        }
        let index = *next_index;
        *next_index += 1;
        outputs.push(PlannedOutput { index, script_pubkey: derive(dest, index)?, value: total, from_script: script });
    }
    let unsigned = |outputs: &[PlannedOutput]| Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs
            .iter()
            .map(|i| TxIn {
                previous_output: i.candidate.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: SEQUENCE,
                witness: Witness::new(),
            })
            .collect(),
        output: outputs.iter().map(|o| TxOut { value: o.value, script_pubkey: o.script_pubkey.clone() }).collect(),
    };
    let segwit = |i: &PlannedInput| weight::is_segwit(i.candidate.descriptor.as_ref().expect("planned"));
    let all_segwit = inputs.iter().all(segwit);
    let any_segwit = inputs.iter().any(segwit);
    let weight = weight::signed_weight(&unsigned(&outputs), inputs.iter().map(|i| i.satisfaction_weight), any_segwit);
    let fee = options.fee_rate.fee_wu(weight).ok_or(PlanError::FeeOverCap {
        transaction: t,
        fee: Amount::MAX,
        cap: options.max_fee,
    })?;
    if fee > options.max_fee {
        return Err(PlanError::FeeOverCap { transaction: t, fee, cap: options.max_fee });
    }
    // The fee comes from the largest output.
    let largest =
        (0..outputs.len()).max_by_key(|&i| (outputs[i].value, core::cmp::Reverse(i))).expect("one output at least");
    let after =
        outputs[largest].value.checked_sub(fee).ok_or(PlanError::Dust { transaction: t, value: Amount::ZERO })?;
    outputs[largest].value = after;
    for o in &outputs {
        if o.value < o.script_pubkey.minimal_non_dust() {
            return Err(PlanError::Dust { transaction: t, value: o.value });
        }
    }
    let unsigned_tx = unsigned(&outputs);
    // Signing fills a segwit input's witness only, but a P2SH-wrapped one's scriptSig is the push of
    // its redeem script, known before signing: the txid counts it. A legacy input's scriptSig holds
    // its signature, so its transaction's txid is known only once signed.
    let txid = all_segwit.then(|| {
        let mut shape = unsigned_tx.clone();
        for (txin, i) in shape.input.iter_mut().zip(&inputs) {
            txin.script_sig = i.candidate.descriptor.as_ref().expect("planned").unsigned_script_sig();
        }
        shape.compute_txid()
    });
    Ok(PlannedTransaction { inputs, outputs, unsigned_tx, weight, fee, txid, clusters })
}

impl Plan {
    /// The plan as JSON, with the SHA-256 of its canonical form (keys sorted, no spaces) as `digest`.
    pub fn to_value(&self) -> Value {
        self.to_value_with(Value::Null)
    }

    /// The plan as JSON with a `context` member (what it was made from: the report's digest, the
    /// destination, the options), covered by the digest. A null context is left out.
    pub fn to_value_with(&self, context: Value) -> Value {
        let transactions: Vec<Value> = self
            .transactions
            .iter()
            .map(|t| {
                json!({
                    "txid": t.txid.map(|id| id.to_string()),
                    "unsigned_tx": bitcoin::consensus::encode::serialize_hex(&t.unsigned_tx),
                    "weight_max": t.weight.to_wu(),
                    "vsize_max": t.weight.to_vbytes_ceil(),
                    "fee_sats": t.fee.to_sat(),
                    "inputs": t.inputs.iter().map(|i| json!({
                        "outpoint": i.candidate.outpoint.to_string(),
                        "value_sats": i.candidate.value.to_sat(),
                        "script_pubkey": i.candidate.script_pubkey.to_hex_string(),
                        "level": i.candidate.level.as_str(),
                        "descriptor": i.candidate.descriptor.as_ref().map(ToString::to_string),
                        "cluster": i.candidate.cluster,
                        "satisfaction_weight_max": i.satisfaction_weight.to_wu(),
                    })).collect::<Vec<_>>(),
                    "outputs": t.outputs.iter().map(|o| json!({
                        "index": o.index,
                        "script_pubkey": o.script_pubkey.to_hex_string(),
                        "value_sats": o.value.to_sat(),
                        "from_script": o.from_script.to_hex_string(),
                    })).collect::<Vec<_>>(),
                    "clusters": t.clusters,
                })
            })
            .collect();
        let kept: Vec<Value> = self
            .kept
            .iter()
            .map(|k| {
                let reason = match k.reason {
                    KeptReason::ExposedOnSpend => "exposed_on_spend",
                    KeptReason::NotExposed => "not_exposed",
                    KeptReason::Small => "small",
                    KeptReason::NoDescriptor => "no_descriptor",
                };
                json!({ "outpoint": k.outpoint.to_string(), "reason": reason })
            })
            .collect();
        let warnings: Vec<Value> = self
            .warnings
            .iter()
            .map(|w| match w {
                Warning::LinksClusters { transaction, clusters } => {
                    json!({ "links_clusters": { "transaction": transaction, "clusters": clusters } })
                }
            })
            .collect();
        let mut value = json!({
            "format": "migration-plan/1",
            "transactions": transactions,
            "kept": kept,
            "warnings": warnings,
        });
        if !context.is_null() {
            value["context"] = context;
        }
        let digest = sha256::Hash::hash(canonical(&value).as_bytes()).to_string();
        value["digest"] = Value::String(digest);
        value
    }
}

/// Whether a plan's JSON still has the digest of its content: the SHA-256 of its canonical form
/// without the `digest` member. A plan changed after it was made fails.
pub fn digest_holds(plan: &Value) -> bool {
    let Some(stated) = plan.get("digest").and_then(Value::as_str) else { return false };
    let mut content = plan.clone();
    if let Some(m) = content.as_object_mut() {
        m.remove("digest");
    }
    sha256::Hash::hash(canonical(&content).as_bytes()).to_string() == stated
}

/// JSON with object keys sorted and no white space.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}
