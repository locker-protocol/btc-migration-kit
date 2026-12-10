//! Runners for the BIP 362 test vectors.
//!
//! Two sources are read, both as text the caller supplies:
//!
//! * the vectors written in `bip-0362.md` itself (11 script vectors and 13
//!   history conditions) and the four rows of its Appendix A (level and action
//!   key), copied into this repository under the BIP's licence as
//!   `vectors/bip362-0.8.1-text.json`;
//! * the reference implementation's `test_vectors.json` (schema version 1: 14
//!   script, 20 history, 75 classification and 36 extraction vectors), which is
//!   not copied here and is read from a path the user gives. At the commit
//!   checked (`148e96180470a113fe326ba62279c3f39c648874`) the reference
//!   implementation's `bip-0362.md` says "Version: 0.8.0"; its author moved it
//!   to 0.8.1 (commit `735bb6f`) without changing a rule or a vector, as the
//!   0.8.1 changelog reads "no test vector changes". Both implementations apply
//!   the spend-count rule: a positive count of confirmed spends establishes
//!   `EXPOSED_AT_REST` for P2PKH, P2WPKH, P2SH and P2WSH, whether or not the
//!   spend published a key.
//!
//! The runners perform no I/O.

use std::collections::BTreeSet;
use std::str::FromStr;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Network, Script, ScriptBuf, Transaction};
use serde_json::Value;

use crate::classify::classify;
use crate::extract::extract;
use crate::facts::{ChainFacts, ChainTip, History, Lookup, Sighting, SpendCount, Utxo};
use crate::index::EvidenceIndex;
use crate::leaf::RevealedLeaf;
use crate::level::Level;

/// Facts made of one vector's evidence: the aggregate count and the
/// completeness flag apply to whatever script is classified, as in the
/// reference implementation's `ChainEvidence`.
struct VectorFacts {
    index: EvidenceIndex,
    own_spend_count: Option<u64>,
    complete: bool,
    bip360_active: bool,
}

impl ChainFacts for VectorFacts {
    fn network(&self) -> Network {
        Network::Bitcoin
    }
    fn tip(&self) -> ChainTip {
        self.index.tip()
    }
    fn bip360_active(&self) -> bool {
        self.bip360_active
    }
    fn history_complete(&self, _script_pubkey: &Script) -> bool {
        self.complete
    }
    fn spend_count(&self, _script_pubkey: &Script) -> Option<SpendCount> {
        self.own_spend_count.map(|count| SpendCount { count, first_spend: None })
    }
    fn lookup(&self, query: &Lookup) -> Option<Sighting> {
        self.index.lookup(query)
    }
    fn unspent_outputs(&self, _script_pubkey: &Script) -> Vec<Utxo> {
        Vec::new()
    }
    fn script_used(&self, _script_pubkey: &Script) -> bool {
        false
    }
}

fn empty_index(history: History, bip360_active: bool) -> EvidenceIndex {
    let tip = ChainTip { height: 0, hash: BlockHash::all_zeros() };
    EvidenceIndex::new(Network::Bitcoin, tip, history, bip360_active)
}

/// Outcome of a vector run.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct VectorRun {
    /// Script vectors run.
    pub script: usize,
    /// History vectors run.
    pub history: usize,
    /// Classification vectors run.
    pub classification: usize,
    /// Extraction vectors run.
    pub extraction: usize,
    /// Additional classification targets checked inside vectors.
    pub targets: usize,
    /// Rows of BIP 362 Appendix A (level and action key) checked.
    pub appendix_a: usize,
    /// Identifiers of the vectors of the BIP document (`script-NN`, `history-NN`) met along the way.
    pub document_ids: BTreeSet<String>,
    /// One line per failed check.
    pub failures: Vec<String>,
}

impl VectorRun {
    /// Total number of vectors run.
    pub fn total(&self) -> usize {
        self.script + self.history + self.classification + self.extraction
    }
}

fn field<'a>(v: &'a Value, name: &str, id: &str) -> Result<&'a Value, String> {
    v.get(name).ok_or_else(|| format!("{id}: missing field {name}"))
}

fn str_field<'a>(v: &'a Value, name: &str, id: &str) -> Result<&'a str, String> {
    field(v, name, id)?.as_str().ok_or_else(|| format!("{id}: field {name} is not a string"))
}

fn hex_field(v: &Value, name: &str, id: &str) -> Result<Vec<u8>, String> {
    Vec::<u8>::from_hex(str_field(v, name, id)?).map_err(|_| format!("{id}: field {name} is not hex"))
}

fn level_field(v: &Value, name: &str, id: &str) -> Result<Level, String> {
    Level::from_str(str_field(v, name, id)?).map_err(|_| format!("{id}: field {name} is not a level"))
}

fn array<'a>(v: &'a Value, name: &str, id: &str) -> Result<&'a Vec<Value>, String> {
    field(v, name, id)?.as_array().ok_or_else(|| format!("{id}: field {name} is not an array"))
}

fn leaf_from(v: &Value, id: &str) -> Result<RevealedLeaf, String> {
    let version = field(v, "version", id)?
        .as_u64()
        .and_then(|n| u8::try_from(n).ok())
        .ok_or_else(|| format!("{id}: leaf version"))?;
    let script = hex_field(v, "script", id)?;
    let path = array(v, "path", id)?
        .iter()
        .map(|h| h.as_str().and_then(|s| <[u8; 32]>::from_hex(s).ok()).ok_or_else(|| format!("{id}: Merkle path hash")))
        .collect::<Result<Vec<_>, _>>()?;
    RevealedLeaf::new(version, script, path).map_err(|e| format!("{id}: {e}"))
}

fn facts_from_evidence(e: &Value, id: &str) -> Result<VectorFacts, String> {
    let complete = field(e, "complete", id)?.as_bool().ok_or_else(|| format!("{id}: complete"))?;
    let bip360_active = field(e, "bip360_active", id)?.as_bool().ok_or_else(|| format!("{id}: bip360_active"))?;
    let own_spend_count = match field(e, "own_spend_count", id)? {
        Value::Null => None,
        n => Some(n.as_u64().ok_or_else(|| format!("{id}: own_spend_count"))?),
    };
    let history = if complete { History::Complete } else { History::Partial };
    let mut index = empty_index(history, bip360_active);
    for k in array(e, "published_keys", id)? {
        let bytes = Vec::<u8>::from_hex(k.as_str().unwrap_or("")).map_err(|_| format!("{id}: published key"))?;
        index.publish_key(&bytes, true, None);
    }
    for s in array(e, "revealed_scripts", id)? {
        let bytes = Vec::<u8>::from_hex(s.as_str().unwrap_or("")).map_err(|_| format!("{id}: revealed script"))?;
        index.reveal_script(&bytes, None);
    }
    for l in array(e, "revealed_leaves", id)? {
        index.reveal_leaf(&leaf_from(l, id)?, None);
    }
    Ok(VectorFacts { index, own_spend_count, complete, bip360_active })
}

fn check_level(run: &mut VectorRun, id: &str, script: &[u8], facts: &VectorFacts, expected: Level) -> Level {
    let got = classify(Script::from_bytes(script), facts).level;
    if got != expected {
        run.failures.push(format!("{id}: script {} expected {expected}, got {got}", script.to_lower_hex_string()));
    }
    got
}

fn run_targets(run: &mut VectorRun, id: &str, v: &Value, facts: &VectorFacts) -> Result<(), String> {
    if let Some(targets) = v.get("classifications") {
        let targets = targets.as_array().ok_or_else(|| format!("{id}: classifications"))?;
        for t in targets {
            let script = hex_field(t, "script_pubkey", id)?;
            let expected = level_field(t, "expected", id)?;
            check_level(run, &format!("{id} target"), &script, facts, expected);
            if let Some(bip) = t.get("bip").and_then(Value::as_str) {
                run.document_ids.insert(bip.to_string());
            }
            run.targets += 1;
        }
    }
    Ok(())
}

fn run_evidence_vector(run: &mut VectorRun, v: &Value) -> Result<(), String> {
    let id = str_field(v, "id", "vector")?.to_string();
    let script = hex_field(v, "script_pubkey", &id)?;
    let expected = level_field(v, "expected", &id)?;
    let facts = facts_from_evidence(field(v, "evidence", &id)?, &id)?;
    check_level(run, &id, &script, &facts, expected);
    if let Some(flag) = v.get("expected_p2mr_pre_activation") {
        let flag = flag.as_bool().ok_or_else(|| format!("{id}: expected_p2mr_pre_activation"))?;
        let got = classify(Script::from_bytes(&script), &facts).p2mr_pre_activation;
        if got != flag {
            run.failures.push(format!("{id}: pre-activation flag expected {flag}, got {got}"));
        }
    }
    if let Some(bip) = v.get("bip").and_then(Value::as_str) {
        run.document_ids.insert(bip.to_string());
    }
    run_targets(run, &id, v, &facts)
}

fn run_extraction_vector(run: &mut VectorRun, v: &Value) -> Result<(), String> {
    let id = str_field(v, "id", "extraction vector")?.to_string();
    let tx_bytes = hex_field(v, "tx", &id)?;
    let tx: Transaction = deserialize(&tx_bytes).map_err(|e| format!("{id}: transaction: {e}"))?;
    let prevouts = array(v, "prevout_scripts", &id)?
        .iter()
        .map(|p| match p {
            Value::Null => Ok(None),
            Value::String(s) => Vec::<u8>::from_hex(s).map(|b| Some(ScriptBuf::from_bytes(b))).map_err(|_| ()),
            _ => Err(()),
        })
        .collect::<Result<Vec<_>, ()>>()
        .map_err(|_| format!("{id}: prevout_scripts"))?;
    let refs: Vec<Option<&Script>> = prevouts.iter().map(|p| p.as_deref()).collect();
    let bip360_active = field(v, "bip360_active", &id)?.as_bool().ok_or_else(|| format!("{id}: bip360_active"))?;
    let extracted = match extract(&tx, &refs) {
        Ok(e) => e,
        Err(e) => {
            run.failures.push(format!("{id}: extraction failed: {e}"));
            return Ok(());
        }
    };
    let expected = field(v, "expected_evidence", &id)?;
    let expected_keys: BTreeSet<String> =
        array(expected, "published_keys", &id)?.iter().filter_map(|k| k.as_str().map(str::to_string)).collect();
    let got_keys: BTreeSet<String> = extracted.all_published_keys().iter().map(|x| x.to_lower_hex_string()).collect();
    if got_keys != expected_keys {
        run.failures.push(format!("{id}: published keys differ: expected {expected_keys:?}, got {got_keys:?}"));
    }
    let expected_scripts: BTreeSet<String> =
        array(expected, "revealed_scripts", &id)?.iter().filter_map(|s| s.as_str().map(str::to_string)).collect();
    let got_scripts: BTreeSet<String> = extracted.revealed_scripts.iter().map(|s| s.to_lower_hex_string()).collect();
    if got_scripts != expected_scripts {
        run.failures.push(format!("{id}: revealed scripts differ"));
    }
    let expected_leaves =
        array(expected, "revealed_leaves", &id)?.iter().map(|l| leaf_from(l, &id)).collect::<Result<Vec<_>, _>>()?;
    if extracted.revealed_leaves != expected_leaves {
        run.failures.push(format!("{id}: revealed leaves differ"));
    }
    let complete = v.get("classification_complete").and_then(Value::as_bool).unwrap_or(false);
    let mut index = empty_index(if complete { History::Complete } else { History::Partial }, bip360_active);
    index.add_extracted(&extracted, None);
    let facts = VectorFacts { index, own_spend_count: None, complete, bip360_active };
    run_targets(run, &id, v, &facts)
}

/// Runs the reference implementation's `test_vectors.json` (schema version 1).
pub fn run_reference_vectors(json: &str) -> Result<VectorRun, String> {
    let root: Value = serde_json::from_str(json).map_err(|e| format!("not JSON: {e}"))?;
    if root.get("schema_version").and_then(Value::as_u64) != Some(1) {
        return Err("expected schema_version 1".to_string());
    }
    let mut run = VectorRun::default();
    for v in array(&root, "script_vectors", "root")? {
        run_evidence_vector(&mut run, v)?;
        run.script += 1;
    }
    for v in array(&root, "history_vectors", "root")? {
        run_evidence_vector(&mut run, v)?;
        run.history += 1;
    }
    for v in array(&root, "classification_vectors", "root")? {
        run_evidence_vector(&mut run, v)?;
        run.classification += 1;
    }
    for v in array(&root, "extraction_vectors", "root")? {
        run_extraction_vector(&mut run, v)?;
        run.extraction += 1;
    }
    if let Some(actions) = root.get("appendix_a_actions").and_then(Value::as_object) {
        for (level, action) in actions {
            check_appendix_row(&mut run, level, action.as_str().unwrap_or(""));
        }
        if actions.len() != Level::ALL.len() {
            run.failures.push(format!("appendix_a_actions has {} rows, not {}", actions.len(), Level::ALL.len()));
        }
    } else {
        run.failures.push("appendix_a_actions missing".to_string());
    }
    Ok(run)
}

/// Checks one row of BIP 362 Appendix A against [`Level::action`].
fn check_appendix_row(run: &mut VectorRun, level: &str, action: &str) {
    let ok = Level::from_str(level).map(|l| l.action().as_str() == action).unwrap_or(false);
    if !ok {
        run.failures.push(format!("appendix A: the action key for {level} differs"));
    }
    run.appendix_a += 1;
}

/// A history condition of the BIP document's table, which carries no data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HistoryCondition {
    /// `history-NN`.
    pub id: String,
    /// The condition, as written in the BIP.
    pub condition: String,
    /// The required level.
    pub expected: Level,
}

/// Runs the script vectors and the Appendix A rows of the BIP document (copied
/// in `vectors/bip362-0.8.1-text.json`) and returns its history conditions,
/// which the caller realizes as scenarios. Each script vector is classified
/// with no derived disclosure and complete history, as the BIP states. The
/// file must name the BIP 362 version this crate implements.
pub fn run_text_vectors(json: &str) -> Result<(VectorRun, Vec<HistoryCondition>), String> {
    let root: Value = serde_json::from_str(json).map_err(|e| format!("not JSON: {e}"))?;
    let mut run = VectorRun::default();
    let version = str_field(&root, "bip362_version", "root")?;
    if version != crate::BIP362_VERSION {
        run.failures
            .push(format!("the vectors are of BIP 362 {version}, this crate implements {}", crate::BIP362_VERSION));
    }
    let rows = array(&root, "appendix_a", "root")?;
    for row in rows {
        check_appendix_row(&mut run, str_field(row, "level", "appendix_a")?, str_field(row, "action", "appendix_a")?);
    }
    let named: BTreeSet<&str> = rows.iter().filter_map(|r| r.get("level").and_then(Value::as_str)).collect();
    if rows.len() != Level::ALL.len() || Level::ALL.iter().any(|l| !named.contains(l.as_str())) {
        run.failures.push("appendix_a does not give exactly one row per level".to_string());
    }
    for v in array(&root, "script_vectors", "root")? {
        let id = str_field(v, "id", "script vector")?.to_string();
        let script = hex_field(v, "script_pubkey", &id)?;
        let expected = level_field(v, "expected", &id)?;
        let facts = VectorFacts {
            index: empty_index(History::Complete, false),
            own_spend_count: Some(0),
            complete: true,
            bip360_active: false,
        };
        check_level(&mut run, &id, &script, &facts, expected);
        run.document_ids.insert(id);
        run.script += 1;
    }
    let mut conditions = Vec::new();
    for v in array(&root, "history_vectors", "root")? {
        let id = str_field(v, "id", "history vector")?.to_string();
        conditions.push(HistoryCondition {
            condition: str_field(v, "condition", &id)?.to_string(),
            expected: level_field(v, "expected", &id)?,
            id,
        });
    }
    Ok((run, conditions))
}
