//! The migration commands of milestone 2. `bmk plan` reads the exposure report of a wallet, the
//! chain facts it was computed from and the wallet's public descriptors, and writes the migration
//! plan (bmk-plan): what moves, in what order, to which fresh destinations, at what fee.
//!
//! Every check of freshness reads the facts the report was computed from: a destination must be one
//! the same scan derived (so the facts cover its window), the facts must hold the complete history,
//! and each destination index the plan takes must have no history and no published key.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;
use std::path::PathBuf;
use std::str::FromStr as _;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::FromHex as _;
use bitcoin::{Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction};
use bmk_core::facts_json::parse_network;
use bmk_core::Level;
use bmk_inputs::descriptors::{parse_descriptor, SingleForm};
use bmk_plan::{plan, Candidate, Destination, Grouping, Options};
use clap::Args;
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{json, Value};

use crate::{
    fail, input_error, read_text, shown, Failure, EXIT_FACTS, EXIT_INPUT, EXIT_OUTPUT, EXIT_USAGE, MAX_FACTS_BYTES,
    MAX_LIST_BYTES,
};

/// How far the destination's history is searched for its last used index.
const SEARCH: u32 = 1_000;

#[derive(Args)]
pub(crate) struct PlanArgs {
    /// The JSON report `bmk scan` wrote for the wallet (its digest is checked).
    #[arg(long, value_name = "PATH")]
    report: PathBuf,
    /// The chain facts that report was computed from; a complete history proves a destination fresh.
    #[arg(long, value_name = "PATH")]
    facts: PathBuf,
    /// Network: bitcoin, testnet, testnet4, signet or regtest.
    #[arg(long, value_name = "NETWORK")]
    network: String,
    /// A public descriptor of the wallet, as given to `bmk scan` (repeatable).
    #[arg(long = "descriptor", value_name = "DESCRIPTOR")]
    descriptors: Vec<String>,
    /// The destination: a ranged, hash-committed descriptor (wpkh, sh(wpkh), wsh, sh(wsh), pkh) that
    /// the same scan derived. tr() is refused.
    #[arg(long, value_name = "DESCRIPTOR")]
    destination: String,
    /// The fee rate, in sat/vB.
    #[arg(long, value_name = "SAT_PER_VB")]
    fee_rate: u64,
    /// The most one transaction may pay, in sats.
    #[arg(long, value_name = "SATS")]
    max_fee: u64,
    /// One transaction per BIP 329 cluster, instead of one for every output.
    #[arg(long)]
    per_cluster: bool,
    /// Move outputs of 1,000 sats or less too (they may carry an inscription or a rune).
    #[arg(long)]
    include_small: bool,
    /// BIP 329 labels (JSON lines): the label of an address or of an output is its cluster.
    #[arg(long, value_name = "PATH")]
    labels: Option<PathBuf>,
    /// Where to write the plan (JSON).
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

fn json_of(path: &std::path::Path, limit: u64, what: &str, code: u8) -> Result<Value, Failure> {
    let (text, _) = read_text(path, limit, what, code)?;
    serde_json::from_str(&text)
        .map_err(|e| fail(code, format!("the {what} is not JSON (line {}, column {})", e.line(), e.column())))
}

/// The checksums of the descriptors the report's scan derived.
fn scanned_checksums(report: &Value) -> BTreeSet<String> {
    report["inputs"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|i| i["descriptor_checksums"].as_array().into_iter().flatten())
        .filter_map(|c| c.as_str().map(str::to_string))
        .collect()
}

/// The single miniscript descriptors of a descriptor argument, after checking the report scanned it.
fn scanned_singles(
    text: &str,
    network: Network,
    label: &str,
    scanned: &BTreeSet<String>,
) -> Result<Vec<Descriptor<DescriptorPublicKey>>, Failure> {
    let parsed = parse_descriptor(text, network, label).map_err(input_error)?;
    if !scanned.contains(&parsed.checksum) {
        return Err(fail(
            EXIT_INPUT,
            format!("{label} (checksum {}) is not one the report's scan derived", parsed.checksum),
        ));
    }
    Ok(parsed
        .singles
        .into_iter()
        .filter_map(|s| match s.form {
            SingleForm::Miniscript(d) => Some(d),
            _ => None,
        })
        .collect())
}

/// Scripts with any history in the facts, and the x-coordinates of the keys they list as published.
struct Seen {
    scripts: BTreeSet<ScriptBuf>,
    published_x: BTreeSet<[u8; 32]>,
}

fn seen_in(facts: &Value) -> Result<Seen, Failure> {
    let bad = |what: &str| fail(EXIT_FACTS, format!("facts refused: {what}"));
    let mut scripts = BTreeSet::new();
    for member in ["scripts", "utxos"] {
        for e in facts[member].as_array().into_iter().flatten() {
            let hex = e["script_pubkey"].as_str().ok_or_else(|| bad("a script without script_pubkey"))?;
            scripts
                .insert(ScriptBuf::from_bytes(Vec::<u8>::from_hex(hex).map_err(|_| bad("a script that is not hex"))?));
        }
    }
    for t in facts["transactions"].as_array().into_iter().flatten() {
        let raw = Vec::<u8>::from_hex(t["hex"].as_str().unwrap_or_default())
            .map_err(|_| bad("a transaction that is not hex"))?;
        let tx: Transaction = deserialize(&raw).map_err(|_| bad("a transaction that does not decode"))?;
        scripts.extend(tx.output.into_iter().map(|o| o.script_pubkey));
        for p in t["prevout_scripts"].as_array().into_iter().flatten().filter_map(Value::as_str) {
            scripts.insert(ScriptBuf::from_bytes(Vec::<u8>::from_hex(p).map_err(|_| bad("a script that is not hex"))?));
        }
    }
    let mut published_x = BTreeSet::new();
    for k in facts["published_keys"].as_array().into_iter().flatten() {
        let raw =
            Vec::<u8>::from_hex(k["key"].as_str().unwrap_or_default()).map_err(|_| bad("a key that is not hex"))?;
        let x = match raw.len() {
            32 => &raw[..],
            33 | 65 => &raw[1..33],
            _ => continue,
        };
        published_x.insert(x.try_into().expect("32 bytes"));
    }
    Ok(Seen { scripts, published_x })
}

/// The x-coordinates of the keys `d` uses at `index`.
fn xcoords_at(d: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<Vec<[u8; 32]>, Failure> {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let definite =
        d.at_derivation_index(index).map_err(|e| fail(EXIT_INPUT, format!("destination index {index}: {e}")))?;
    let mut out = Vec::new();
    definite.for_each_key(|k| {
        out.push(k.derive_public_key(&secp).inner.x_only_public_key().0.serialize());
        true
    });
    Ok(out)
}

fn script_at(d: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<ScriptBuf, Failure> {
    Ok(d.at_derivation_index(index).map_err(|e| fail(EXIT_INPUT, format!("index {index}: {e}")))?.script_pubkey())
}

/// The clusters of BIP 329 labels: by address and by outpoint.
/// Labels by address and by outpoint.
type Labels = (BTreeMap<String, String>, BTreeMap<String, String>);

fn clusters(text: &str) -> Result<Labels, Failure> {
    let (mut by_address, mut by_output) = (BTreeMap::new(), BTreeMap::new());
    for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
        let v: Value =
            serde_json::from_str(line).map_err(|_| fail(EXIT_INPUT, format!("labels: line {} is not JSON", n + 1)))?;
        let (Some(kind), Some(reference), Some(label)) = (v["type"].as_str(), v["ref"].as_str(), v["label"].as_str())
        else {
            continue;
        };
        match kind {
            "addr" => by_address.insert(reference.to_string(), label.to_string()),
            "output" => by_output.insert(reference.to_string(), label.to_string()),
            _ => None,
        };
    }
    Ok((by_address, by_output))
}

pub(crate) fn run_plan(args: PlanArgs) -> Result<(), Failure> {
    let network = parse_network(&args.network)
        .ok_or_else(|| fail(EXIT_USAGE, "--network must be bitcoin, testnet, testnet4, signet or regtest"))?;
    if args.fee_rate == 0 {
        return Err(fail(EXIT_USAGE, "--fee-rate must be at least 1 sat/vB"));
    }
    let report = json_of(&args.report, MAX_FACTS_BYTES, "report", EXIT_INPUT)?;
    if bmk_scan::canonical::report_digest(&report) != report["digest"].as_str().unwrap_or_default() {
        return Err(fail(EXIT_INPUT, "report refused: its digest is not the SHA-256 of its content"));
    }
    let facts = json_of(&args.facts, MAX_FACTS_BYTES, "facts file", EXIT_FACTS)?;
    if facts["history"].as_str() != Some("complete") {
        return Err(fail(EXIT_FACTS, "facts refused: a fresh destination can only be proven from a complete history"));
    }

    let scanned = scanned_checksums(&report);
    let mut wallet = Vec::new();
    for (i, text) in args.descriptors.iter().enumerate() {
        wallet.extend(scanned_singles(text, network, &format!("descriptor {}", i + 1), &scanned)?);
    }
    let destination_singles = scanned_singles(&args.destination, network, "destination", &scanned)?;
    let destination = match destination_singles.as_slice() {
        [d] if d.has_wildcard() => d.clone(),
        _ => return Err(fail(EXIT_INPUT, "the destination must be one ranged descriptor with one derivation path")),
    };
    if destination.desc_type() == DescriptorType::Tr {
        return Err(fail(EXIT_INPUT, bmk_plan::PlanError::DestinationExposedOnReceipt.to_string()));
    }

    let (by_address, by_output) = match &args.labels {
        Some(path) => clusters(&read_text(path, MAX_LIST_BYTES, "labels file", EXIT_INPUT)?.0)?,
        None => Default::default(),
    };
    let mut candidates = Vec::new();
    for o in report["outputs"].as_array().into_iter().flatten() {
        let bad = || fail(EXIT_INPUT, "report refused: an output it lists cannot be read");
        let outpoint = OutPoint::from_str(o["outpoint"].as_str().ok_or_else(bad)?).map_err(|_| bad())?;
        let script_pubkey = ScriptBuf::from_bytes(
            Vec::<u8>::from_hex(o["script_pubkey"].as_str().ok_or_else(bad)?).map_err(|_| bad())?,
        );
        let level: Level = serde_json::from_value(o["level"].clone()).map_err(|_| bad())?;
        let index = o["source"]["derivation_index"].as_u64().map(|i| i as u32);
        let descriptor = wallet.iter().find_map(|d| {
            let definite = d.at_derivation_index(if d.has_wildcard() { index? } else { 0 }).ok()?;
            (definite.script_pubkey() == script_pubkey).then_some(definite)
        });
        let address = o["address"].as_str().unwrap_or_default();
        let cluster = by_output.get(&outpoint.to_string()).or_else(|| by_address.get(address)).cloned();
        candidates.push(Candidate {
            outpoint,
            value: Amount::from_sat(o["value_sats"].as_u64().ok_or_else(bad)?),
            script_pubkey,
            level,
            descriptor,
            cluster,
        });
    }

    let seen = seen_in(&facts)?;
    let mut last_used = None;
    for i in 0..SEARCH {
        if seen.scripts.contains(&script_at(&destination, i)?) {
            last_used = Some(i);
        }
    }
    let first_fresh_index = last_used.map_or(0, |u| u + 1);
    let options = Options {
        fee_rate: FeeRate::from_sat_per_vb(args.fee_rate).ok_or_else(|| fail(EXIT_USAGE, "--fee-rate is too large"))?,
        max_fee: Amount::from_sat(args.max_fee),
        grouping: if args.per_cluster { Grouping::OnePerCluster } else { Grouping::OneTransaction },
        include_small: args.include_small,
    };
    let planned = plan(&candidates, &Destination { descriptor: destination.clone(), first_fresh_index }, &options)
        .map_err(|e| fail(EXIT_INPUT, format!("no plan: {e}")))?;
    for t in &planned.transactions {
        for o in &t.outputs {
            let published = xcoords_at(&destination, o.index)?.iter().any(|x| seen.published_x.contains(x));
            if seen.scripts.contains(&o.script_pubkey) || published {
                return Err(fail(
                    EXIT_INPUT,
                    format!("destination index {} is not fresh: the facts show it used or its key published", o.index),
                ));
            }
        }
    }

    let context = json!({
        "network": network.to_string(),
        "report_digest": report["digest"],
        "destination": destination.to_string(),
        "first_fresh_index": first_fresh_index,
        "fee_rate_sat_vb": args.fee_rate,
        "max_fee_sats": args.max_fee,
    });
    let value = planned.to_value_with(context);
    let mut text = serde_json::to_string_pretty(&value).expect("a plan always serializes");
    text.push('\n');
    std::fs::write(&args.out, text)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the plan to {}: {e}", shown(&args.out))))?;
    let mut err = std::io::stderr();
    let moving: usize = planned.transactions.iter().map(|t| t.inputs.len()).sum();
    let _ = writeln!(
        err,
        "plan: {} transaction(s), {moving} output(s) moving, {} kept; digest {}",
        planned.transactions.len(),
        planned.kept.len(),
        value["digest"].as_str().unwrap_or_default()
    );
    for w in &planned.warnings {
        let bmk_plan::Warning::LinksClusters { transaction, clusters } = w;
        let _ = writeln!(err, "warning: transaction {transaction} links the clusters {}", clusters.join(", "));
    }
    Ok(())
}

/// A check before broadcast (`bmk finalize`) or after it (`bmk after`) failed.
pub(crate) const EXIT_CHECKS: u8 = 7;

/// One transaction of a plan file, as the later commands need it.
struct PlannedTx {
    unsigned: bitcoin::Transaction,
    inputs: Vec<(OutPoint, bitcoin::TxOut, Descriptor<miniscript::descriptor::DefiniteDescriptorKey>)>,
    output_indexes: Vec<u32>,
    fee: Amount,
}

/// A plan file: its JSON, its transactions, its destination and its cap.
struct PlanFile {
    value: Value,
    txs: Vec<PlannedTx>,
    destination: Descriptor<DescriptorPublicKey>,
    max_fee: Amount,
}

fn read_plan(path: &std::path::Path) -> Result<PlanFile, Failure> {
    let value = json_of(path, MAX_FACTS_BYTES, "plan", EXIT_INPUT)?;
    let bad = |what: &str| fail(EXIT_INPUT, format!("plan refused: {what}"));
    if value["format"] != "migration-plan/1" {
        return Err(bad("not a migration-plan/1 file"));
    }
    if !bmk_plan::digest_holds(&value) {
        return Err(bad("its digest is not the SHA-256 of its content: it was changed after it was made"));
    }
    let destination =
        Descriptor::<DescriptorPublicKey>::from_str(value["context"]["destination"].as_str().unwrap_or_default())
            .map_err(|_| bad("no destination in its context (made by bmk plan?)"))?;
    let max_fee =
        Amount::from_sat(value["context"]["max_fee_sats"].as_u64().ok_or_else(|| bad("no fee cap in its context"))?);
    let mut txs = Vec::new();
    for t in value["transactions"].as_array().into_iter().flatten() {
        let unsigned: bitcoin::Transaction =
            bitcoin::consensus::encode::deserialize_hex(t["unsigned_tx"].as_str().unwrap_or_default())
                .map_err(|_| bad("an unsigned transaction that does not decode"))?;
        let mut inputs = Vec::new();
        for (n, i) in t["inputs"].as_array().into_iter().flatten().enumerate() {
            let outpoint =
                OutPoint::from_str(i["outpoint"].as_str().unwrap_or_default()).map_err(|_| bad("an outpoint"))?;
            if unsigned.input.get(n).map(|x| x.previous_output) != Some(outpoint) {
                return Err(bad("its inputs are not those of its unsigned transaction"));
            }
            let prevout = bitcoin::TxOut {
                value: Amount::from_sat(i["value_sats"].as_u64().ok_or_else(|| bad("an input value"))?),
                script_pubkey: ScriptBuf::from_bytes(
                    Vec::<u8>::from_hex(i["script_pubkey"].as_str().unwrap_or_default())
                        .map_err(|_| bad("an input script"))?,
                ),
            };
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(i["descriptor"].as_str().unwrap_or_default())
                .ok()
                .and_then(|d| d.at_derivation_index(0).ok())
                .ok_or_else(|| bad("an input without its descriptor"))?;
            if descriptor.script_pubkey() != prevout.script_pubkey {
                return Err(bad("an input whose descriptor does not give its script"));
            }
            inputs.push((outpoint, prevout, descriptor));
        }
        let output_indexes = t["outputs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|o| o["index"].as_u64().map(|i| i as u32))
            .collect();
        let fee = Amount::from_sat(t["fee_sats"].as_u64().ok_or_else(|| bad("a transaction without its fee"))?);
        txs.push(PlannedTx { unsigned, inputs, output_indexes, fee });
    }
    Ok(PlanFile { value, txs, destination, max_fee })
}

/// The custodian mode (lot M4): a policy the plan must hold to, approved by its quorum, before
/// anything is written; and the audit log the steps are appended to.
#[derive(Args)]
pub(crate) struct CustodyArgs {
    /// A custodian's policy (custody-policy/1): the plan must hold to it, the policy and the plan
    /// each approved by their quorum, before anything is written.
    #[arg(long, value_name = "PATH")]
    policy: Option<PathBuf>,
    /// The approvals of the policy and of the plan (lines written by bmk-custody approve).
    #[arg(long, value_name = "PATH")]
    approvals: Option<PathBuf>,
    /// The custodian's audit log: each check and each step is appended to it.
    #[arg(long, value_name = "PATH")]
    log: Option<PathBuf>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Appends an event to the custodian's log, if one was given.
fn custody_log(c: &CustodyArgs, policy: &bmk_custody::policy::Policy, event: Value) -> Result<(), Failure> {
    let Some(path) = &c.log else { return Ok(()) };
    let current = match std::fs::metadata(path) {
        Ok(_) => read_text(path, MAX_FACTS_BYTES, "log", EXIT_INPUT)?.0,
        Err(_) => String::new(),
    };
    let line = bmk_custody::log::next_line(&current, now(), &policy.digest, &event).map_err(|e| fail(EXIT_INPUT, e))?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot open the log {}: {e}", shown(path))))?;
    writeln!(f, "{line}").map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the log {}: {e}", shown(path))))
}

/// Holds the plan to the custodian's policy, when one is given: every check, the policy's quorum
/// and the plan's. Refused, nothing is written (the refusal is logged).
fn custody_gate(c: &CustodyArgs, plan: &Value, step: &str) -> Result<Option<bmk_custody::policy::Policy>, Failure> {
    let Some(policy_path) = &c.policy else {
        if c.approvals.is_some() || c.log.is_some() {
            return Err(fail(EXIT_USAGE, "--approvals and --log go with --policy"));
        }
        return Ok(None);
    };
    let approvals_path = c.approvals.as_ref().ok_or_else(|| fail(EXIT_USAGE, "--policy needs --approvals"))?;
    let bytes = crate::read_limited(policy_path, MAX_LIST_BYTES, "policy", EXIT_INPUT)?;
    let policy = bmk_custody::policy::parse(&bytes).map_err(|e| fail(EXIT_INPUT, e))?;
    let approvals =
        bmk_custody::approval::parse_file(&read_text(approvals_path, MAX_LIST_BYTES, "approvals file", EXIT_INPUT)?.0)
            .map_err(|e| fail(EXIT_INPUT, e))?;
    let e = bmk_custody::engine::evaluate(&policy, &approvals, plan, now()).map_err(|e| fail(EXIT_INPUT, e))?;
    let mut err = std::io::stderr();
    for k in e.checks.iter().filter(|k| !k.ok) {
        let _ = writeln!(err, "FAIL {}: {}", k.name, k.detail);
    }
    for (what, q) in [("policy", &e.policy_quorum), ("plan", &e.plan_quorum)] {
        let _ = writeln!(
            err,
            "{} {what} approved by {} of {} needed: {}",
            if q.met() { "ok  " } else { "FAIL" },
            q.approved_by.len(),
            q.needed,
            q.approved_by.join(", ")
        );
    }
    custody_log(
        c,
        &policy,
        json!({
            "kind": "plan-checked",
            "step": step,
            "plan": e.plan_digest,
            "ok": e.ok(),
            "approved_by": e.plan_quorum.approved_by,
            "failed": e.checks.iter().filter(|k| !k.ok).map(|k| k.name).collect::<Vec<_>>(),
        }),
    )?;
    if !e.ok() {
        return Err(fail(
            EXIT_CHECKS,
            format!("the plan is not allowed by the custodian's policy: nothing written ({step})"),
        ));
    }
    Ok(Some(policy))
}

#[derive(Args)]
pub(crate) struct PsbtArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// The full previous transactions of the plan's inputs, one hex transaction per line (from the
    /// person's node: `bitcoin-cli getrawtransaction TXID`). Every input but a Taproot one needs
    /// its own: a signer proves the amount of a segwit v0 input only with it.
    #[arg(long = "prev-txs", value_name = "PATH")]
    prev_txs: Option<PathBuf>,
    /// The signer: coldcard-q, coldcard-mk4, keystone-3-pro, passport, jade, seedsigner, krux,
    /// sparrow or bitcoin-core. It decides the PSBT version and the QR code written.
    #[arg(long, value_name = "NAME")]
    signer: String,
    /// The directory to write tx-N.psbt (binary), tx-N.psbt.txt (base64) and the QR parts in.
    #[arg(long = "out-dir", value_name = "PATH")]
    out_dir: PathBuf,
    #[command(flatten)]
    custody: CustodyArgs,
}

pub(crate) fn run_psbt(args: PsbtArgs) -> Result<(), Failure> {
    use miniscript::psbt::{PsbtInputExt as _, PsbtOutputExt as _};
    let plan = read_plan(&args.plan)?;
    let custody = custody_gate(&args.custody, &plan.value, "psbt")?;
    let signer = bmk_psbt::Signer::from_name(&args.signer).ok_or_else(|| {
        let names: Vec<&str> = bmk_psbt::Signer::ALL.iter().map(|s| s.name()).collect();
        fail(EXIT_USAGE, format!("--signer must be one of: {}", names.join(", ")))
    })?;
    let mut prevs: BTreeMap<bitcoin::Txid, bitcoin::Transaction> = BTreeMap::new();
    if let Some(path) = &args.prev_txs {
        let (text, _) = read_text(path, MAX_FACTS_BYTES, "previous transactions file", EXIT_INPUT)?;
        for (n, line) in text.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate() {
            let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(line)
                .map_err(|_| fail(EXIT_INPUT, format!("previous transactions: line {} is not a transaction", n + 1)))?;
            prevs.insert(tx.compute_txid(), tx);
        }
    }
    std::fs::create_dir_all(&args.out_dir)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot create {}: {e}", shown(&args.out_dir))))?;
    let write = |name: String, bytes: &[u8]| {
        let path = args.out_dir.join(&name);
        std::fs::write(&path, bytes).map_err(|e| fail(EXIT_OUTPUT, format!("cannot write {}: {e}", shown(&path))))
    };
    for (n, t) in plan.txs.iter().enumerate() {
        let mut psbt = bitcoin::psbt::Psbt::from_unsigned_tx(t.unsigned.clone())
            .map_err(|e| fail(EXIT_INPUT, format!("plan refused: transaction {n}: {e}")))?;
        for (i, (outpoint, prevout, descriptor)) in t.inputs.iter().enumerate() {
            let input = &mut psbt.inputs[i];
            // BIP 174: the spent output alone is for segwit inputs; a legacy input carries its full
            // previous transaction only, which is required below.
            if descriptor.desc_type().segwit_version().is_some() {
                input.witness_utxo = Some(prevout.clone());
            }
            match prevs.get(&outpoint.txid) {
                Some(prev) if prev.output.get(outpoint.vout as usize) == Some(prevout) => input.non_witness_utxo = Some(prev.clone()),
                Some(_) => {
                    return Err(fail(EXIT_INPUT, format!("transaction {n}, input {i}: its previous transaction does not hold the plan's amount and script")))
                }
                None if descriptor.desc_type() == DescriptorType::Tr => {}
                None => {
                    return Err(fail(EXIT_INPUT, format!("transaction {n}, input {i}: its full previous transaction {} is needed (--prev-txs)", outpoint.txid)))
                }
            }
            input
                .update_with_descriptor_unchecked(descriptor)
                .map_err(|e| fail(EXIT_INPUT, format!("transaction {n}, input {i}: {e}")))?;
        }
        for (o, index) in t.output_indexes.iter().enumerate() {
            let definite = plan
                .destination
                .at_derivation_index(*index)
                .map_err(|e| fail(EXIT_INPUT, format!("destination index {index}: {e}")))?;
            psbt.outputs[o]
                .update_with_descriptor_unchecked(&definite)
                .map_err(|e| fail(EXIT_INPUT, format!("transaction {n}, output {o}: {e}")))?;
        }
        let written =
            bmk_psbt::for_signer(&psbt.serialize(), signer, false).map_err(|e| fail(EXIT_INPUT, e.to_string()))?;
        write(format!("tx-{n}.psbt"), &written.bytes)?;
        write(format!("tx-{n}.psbt.txt"), format!("{}\n", bmk_transport::to_base64(&written.bytes)).as_bytes())?;
        let parts = match signer.qr() {
            bmk_psbt::QrPreference::UrCryptoPsbt => Some((
                "ur",
                bmk_transport::ur_encode(&written.bytes, bmk_transport::UrType::CryptoPsbt, 120, 0)
                    .map_err(|e| fail(EXIT_INPUT, e.to_string()))?,
            )),
            bmk_psbt::QrPreference::Bbqr => Some((
                "bbqr",
                bmk_transport::bbqr_encode(&written.bytes, bmk_transport::BbqrEncoding::Zlib, 12)
                    .map_err(|e| fail(EXIT_INPUT, e.to_string()))?,
            )),
            bmk_psbt::QrPreference::FileOnly => None,
        };
        if let Some((kind, parts)) = parts {
            write(format!("tx-{n}.{kind}.txt"), format!("{}\n", parts.join("\n")).as_bytes())?;
        }
        let _ = writeln!(
            std::io::stderr(),
            "tx-{n}: {} input(s), PSBT version 0 for {}, {} bytes",
            t.inputs.len(),
            signer.name(),
            written.bytes.len()
        );
    }
    if let Some(policy) = &custody {
        custody_log(
            &args.custody,
            policy,
            json!({ "kind": "psbts-written", "plan": plan.value["digest"], "signer": signer.name(), "transactions": plan.txs.len() }),
        )?;
    }
    Ok(())
}

/// A signer's answer, from a file: binary, base64 or hex, or the parts of a UR or BBQr code one per
/// line; always given back as a version 0 PSBT.
fn read_answer(path: &std::path::Path) -> Result<bitcoin::psbt::Psbt, Failure> {
    let bytes = crate::read_limited(path, MAX_FACTS_BYTES, "answer", EXIT_INPUT)?;
    let refused = |e: String| fail(EXIT_INPUT, format!("answer {} refused: {e}", shown(path)));
    let text = String::from_utf8_lossy(&bytes);
    let first = text.trim_start().get(..3).unwrap_or_default().to_ascii_lowercase();
    let psbt = if first.starts_with("ur:") {
        let mut d = bmk_transport::UrDecoder::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            d.receive(line).map_err(|e| refused(e.to_string()))?;
        }
        d.message().map_err(|e| refused(e.to_string()))?.ok_or_else(|| refused("the UR parts are incomplete".into()))?
    } else if first.starts_with("b$") {
        let mut d = bmk_transport::BbqrDecoder::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            d.receive(line).map_err(|e| refused(e.to_string()))?;
        }
        d.message().ok_or_else(|| refused("the BBQr parts are incomplete".into()))?.to_vec()
    } else {
        bmk_transport::read_psbt(&bytes).map_err(|e| refused(e.to_string()))?
    };
    let v0 = bmk_psbt::convert(&psbt, bmk_psbt::PsbtVersion::V0, false).map_err(|e| refused(e.to_string()))?;
    bitcoin::psbt::Psbt::deserialize(&v0.bytes).map_err(|e| refused(e.to_string()))
}

#[derive(Args)]
pub(crate) struct FinalizeArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// Which transaction of the plan (tx-N).
    #[arg(long, value_name = "N", default_value_t = 0)]
    transaction: usize,
    /// The PSBT `bmk psbt` wrote for it (tx-N.psbt).
    #[arg(long, value_name = "PATH")]
    psbt: PathBuf,
    /// A signer's answer (repeatable, one per cosigner): a PSBT file, base64 or hex, or UR or BBQr
    /// parts one per line.
    #[arg(long = "answer", value_name = "PATH")]
    answers: Vec<PathBuf>,
    /// Where to write the finalized transaction (hex), for `testmempoolaccept` then broadcast.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    #[command(flatten)]
    custody: CustodyArgs,
}

pub(crate) fn run_finalize(args: FinalizeArgs) -> Result<(), Failure> {
    let plan = read_plan(&args.plan)?;
    let t = plan
        .txs
        .get(args.transaction)
        .ok_or_else(|| fail(EXIT_USAGE, format!("the plan has no transaction {}", args.transaction)))?;
    if args.answers.is_empty() {
        return Err(fail(EXIT_USAGE, "give at least one --answer"));
    }
    let custody = custody_gate(&args.custody, &plan.value, "finalize")?;
    let ours = read_answer(&args.psbt)?;
    let answers = args.answers.iter().map(|a| read_answer(a)).collect::<Result<Vec<_>, _>>()?;
    let expected = bmk_finalize::Expected {
        unsigned_tx: t.unsigned.clone(),
        inputs: t
            .inputs
            .iter()
            .map(|(_, prevout, descriptor)| bmk_finalize::ExpectedInput {
                prevout: prevout.clone(),
                descriptor: descriptor.clone(),
            })
            .collect(),
        fee: t.fee,
        max_fee: plan.max_fee,
    };
    let mut err = std::io::stderr();
    match bmk_finalize::finalize(&ours, &answers, &expected) {
        Ok(done) => {
            let hex = format!("{}\n", bitcoin::consensus::encode::serialize_hex(&done.tx));
            std::fs::write(&args.out, hex)
                .map_err(|e| fail(EXIT_OUTPUT, format!("cannot write {}: {e}", shown(&args.out))))?;
            let _ = writeln!(
                err,
                "finalized: txid {}, {} checks held, {} signature(s) kept",
                done.tx.compute_txid(),
                done.checks.len(),
                done.signed.len()
            );
            if let Some(policy) = &custody {
                custody_log(
                    &args.custody,
                    policy,
                    json!({
                        "kind": "finalized",
                        "plan": plan.value["digest"],
                        "transaction": args.transaction,
                        "txid": done.tx.compute_txid().to_string(),
                    }),
                )?;
            }
            for note in &done.ignored {
                let _ = writeln!(err, "ignored: {note}");
            }
            let _ = writeln!(err, "next: bitcoin-cli testmempoolaccept, then sendrawtransaction, on your own node");
            Ok(())
        }
        Err(e) => Err(fail(EXIT_CHECKS, format!("not finalized: {e}"))),
    }
}

#[derive(Args)]
pub(crate) struct AfterArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// The report `bmk scan` wrote before the migration (the one the plan was made from).
    #[arg(long, value_name = "PATH")]
    before: PathBuf,
    /// A report `bmk scan` wrote after the migration's transactions confirmed.
    #[arg(long, value_name = "PATH")]
    after: PathBuf,
    /// The confirmations each planned output needs.
    #[arg(long = "min-confirmations", value_name = "N", default_value_t = 6)]
    min_confirmations: u64,
}

pub(crate) fn run_after(args: AfterArgs) -> Result<(), Failure> {
    let plan = read_plan(&args.plan)?;
    let before = json_of(&args.before, MAX_FACTS_BYTES, "report before", EXIT_INPUT)?;
    let after = json_of(&args.after, MAX_FACTS_BYTES, "report after", EXIT_INPUT)?;
    for (r, what) in [(&before, "report before"), (&after, "report after")] {
        if bmk_scan::canonical::report_digest(r) != r["digest"].as_str().unwrap_or_default() {
            return Err(fail(EXIT_INPUT, format!("{what} refused: its digest is not the SHA-256 of its content")));
        }
    }
    if plan.value["context"]["report_digest"] != before["digest"] {
        return Err(fail(EXIT_INPUT, "report before refused: the plan was not made from it"));
    }
    let v = bmk_plan::after::verify_value(&plan.value, &before, &after, args.min_confirmations);
    let mut err = std::io::stderr();
    for c in &v.checks {
        let _ = writeln!(err, "{} {}: {}", if c.ok { "ok  " } else { "FAIL" }, c.name, c.detail);
    }
    for l in &v.levels {
        let _ = writeln!(
            err,
            "{}: {} output(s), {} sats before; {} output(s), {} sats after",
            l.level, l.before.0, l.before.1, l.after.0, l.after.1
        );
    }
    for d in &v.deposits_on_migrated_scripts {
        let _ = writeln!(err, "ALERT: {d} was paid to a script the plan migrated: its key is exposed, move it too");
    }
    if v.ok() {
        Ok(())
    } else {
        Err(fail(EXIT_CHECKS, "the migration is not complete or a migrated script received coins"))
    }
}
