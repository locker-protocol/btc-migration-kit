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
