//! The migration of milestone 2 on values in memory: the plan (`bmk plan`), the PSBTs for a
//! signer (`bmk psbt`), a signer's answer read in any of its forms, the finalization held to the
//! plan (`bmk finalize`) and the check after the migration (`bmk after`).
//!
//! Every check of freshness reads the facts the report was computed from: a destination must be one
//! the same scan derived (so the facts cover its window), the facts must hold the complete history,
//! and each destination index the plan takes must have no history and no published key.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::FromHex as _;
use bitcoin::{Amount, FeeRate, Network, OutPoint, ScriptBuf, Transaction};
use bmk_core::facts_json::parse_network;
use bmk_core::Level;
use bmk_inputs::descriptors::{parse_descriptor, SingleForm};
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey as _};
use serde_json::{json, Value};

use crate::{fail, input_error, Failure, EXIT_CHECKS, EXIT_FACTS, EXIT_INPUT, EXIT_USAGE};

/// How far the destination's history is searched for its last used index.
const SEARCH: u32 = 1_000;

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

pub fn clusters(text: &str) -> Result<Labels, Failure> {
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

/// What `bmk plan` reads: the report and the facts it was computed from (as values), the wallet's
/// descriptors, the destination, the options, and the text of a BIP 329 labels file.
pub struct PlanRequest<'a> {
    pub network: &'a str,
    pub report: &'a Value,
    pub facts: &'a Value,
    pub descriptors: &'a [String],
    pub destination: &'a str,
    pub fee_rate: u64,
    pub max_fee: u64,
    pub per_cluster: bool,
    pub include_small: bool,
    pub labels: Option<&'a str>,
}

/// A plan and what `bmk plan` says of it.
pub struct PlanResult {
    pub value: Value,
    pub transactions: usize,
    pub moving: usize,
    pub kept: usize,
    /// "transaction N links the clusters a, b".
    pub warnings: Vec<String>,
}

/// Checks what needs no input file: the network and the fee rate.
pub fn precheck_plan(network: &str, fee_rate: u64) -> Result<Network, Failure> {
    let network = parse_network(network)
        .ok_or_else(|| fail(EXIT_USAGE, "--network must be bitcoin, testnet, testnet4, signet or regtest"))?;
    if fee_rate == 0 {
        return Err(fail(EXIT_USAGE, "--fee-rate must be at least 1 sat/vB"));
    }
    Ok(network)
}

/// Makes the plan (`bmk plan`).
pub fn plan(r: &PlanRequest) -> Result<PlanResult, Failure> {
    let network = precheck_plan(r.network, r.fee_rate)?;
    let report = r.report;
    if bmk_scan::canonical::report_digest(report) != report["digest"].as_str().unwrap_or_default() {
        return Err(fail(EXIT_INPUT, "report refused: its digest is not the SHA-256 of its content"));
    }
    let facts = r.facts;
    if facts["history"].as_str() != Some("complete") {
        return Err(fail(EXIT_FACTS, "facts refused: a fresh destination can only be proven from a complete history"));
    }

    let scanned = scanned_checksums(report);
    let mut wallet = Vec::new();
    for (i, text) in r.descriptors.iter().enumerate() {
        wallet.extend(scanned_singles(text, network, &format!("descriptor {}", i + 1), &scanned)?);
    }
    let destination_singles = scanned_singles(r.destination, network, "destination", &scanned)?;
    let destination = match destination_singles.as_slice() {
        [d] if d.has_wildcard() => d.clone(),
        _ => return Err(fail(EXIT_INPUT, "the destination must be one ranged descriptor with one derivation path")),
    };
    if destination.desc_type() == DescriptorType::Tr {
        return Err(fail(EXIT_INPUT, bmk_plan::PlanError::DestinationExposedOnReceipt.to_string()));
    }

    let (by_address, by_output) = match r.labels {
        Some(text) => clusters(text)?,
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

    let seen = seen_in(facts)?;
    let mut last_used = None;
    for i in 0..SEARCH {
        if seen.scripts.contains(&script_at(&destination, i)?) {
            last_used = Some(i);
        }
    }
    let first_fresh_index = last_used.map_or(0, |u| u + 1);
    let options = Options {
        fee_rate: FeeRate::from_sat_per_vb(r.fee_rate).ok_or_else(|| fail(EXIT_USAGE, "--fee-rate is too large"))?,
        max_fee: Amount::from_sat(r.max_fee),
        grouping: if r.per_cluster { Grouping::OnePerCluster } else { Grouping::OneTransaction },
        include_small: r.include_small,
    };
    let planned =
        bmk_plan::plan(&candidates, &Destination { descriptor: destination.clone(), first_fresh_index }, &options)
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
        "fee_rate_sat_vb": r.fee_rate,
        "max_fee_sats": r.max_fee,
    });
    let value = planned.to_value_with(context);
    let moving: usize = planned.transactions.iter().map(|t| t.inputs.len()).sum();
    let warnings = planned
        .warnings
        .iter()
        .map(|w| {
            let bmk_plan::Warning::LinksClusters { transaction, clusters } = w;
            format!("transaction {transaction} links the clusters {}", clusters.join(", "))
        })
        .collect();
    Ok(PlanResult { value, transactions: planned.transactions.len(), moving, kept: planned.kept.len(), warnings })
}

/// One transaction of a plan file, as the later commands need it.
pub struct PlannedTx {
    pub unsigned: bitcoin::Transaction,
    pub inputs: Vec<(OutPoint, bitcoin::TxOut, Descriptor<miniscript::descriptor::DefiniteDescriptorKey>)>,
    pub output_indexes: Vec<u32>,
    pub fee: Amount,
}

/// A plan file: its JSON, its transactions, its destination and its cap.
pub struct PlanFile {
    pub value: Value,
    pub txs: Vec<PlannedTx>,
    pub destination: Descriptor<DescriptorPublicKey>,
    pub max_fee: Amount,
}

/// Reads a plan's JSON (`migration-plan/1`): its digest checked, every transaction decoded, every
/// input's descriptor giving its script.
pub fn read_plan(value: Value) -> Result<PlanFile, Failure> {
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

/// One PSBT `bmk psbt` writes: its bytes and the QR parts its signer reads.
pub struct WrittenPsbt {
    pub bytes: Vec<u8>,
    /// `("ur", parts)` or `("bbqr", parts)`; none when the signer reads a file only.
    pub qr: Option<(&'static str, Vec<String>)>,
    pub inputs: usize,
}

/// The signer of a name, or the usage error `bmk` gives.
pub fn signer(name: &str) -> Result<bmk_psbt::Signer, Failure> {
    bmk_psbt::Signer::from_name(name).ok_or_else(|| {
        let names: Vec<&str> = bmk_psbt::Signer::ALL.iter().map(|s| s.name()).collect();
        fail(EXIT_USAGE, format!("--signer must be one of: {}", names.join(", ")))
    })
}

/// The PSBT of each transaction of a plan for a signer (`bmk psbt`); `prev_txs` is the text of the
/// previous transactions file (one hex transaction per line).
pub fn psbts(plan: &PlanFile, prev_txs: Option<&str>, signer: bmk_psbt::Signer) -> Result<Vec<WrittenPsbt>, Failure> {
    use miniscript::psbt::{PsbtInputExt as _, PsbtOutputExt as _};
    let mut prevs: BTreeMap<bitcoin::Txid, bitcoin::Transaction> = BTreeMap::new();
    if let Some(text) = prev_txs {
        for (n, line) in text.lines().map(str::trim).filter(|l| !l.is_empty()).enumerate() {
            let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(line)
                .map_err(|_| fail(EXIT_INPUT, format!("previous transactions: line {} is not a transaction", n + 1)))?;
            prevs.insert(tx.compute_txid(), tx);
        }
    }
    let mut out = Vec::new();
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
        let qr = match signer.qr() {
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
        out.push(WrittenPsbt { bytes: written.bytes, qr, inputs: t.inputs.len() });
    }
    Ok(out)
}

/// A signer's answer: binary, base64 or hex, or the parts of a UR or BBQr code one per line;
/// always given back as a version 0 PSBT. The error names no path.
pub fn answer(bytes: &[u8]) -> Result<bitcoin::psbt::Psbt, String> {
    let text = String::from_utf8_lossy(bytes);
    let first = text.trim_start().get(..3).unwrap_or_default().to_ascii_lowercase();
    let psbt = if first.starts_with("ur:") {
        let mut d = bmk_transport::UrDecoder::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            d.receive(line).map_err(|e| e.to_string())?;
        }
        d.message().map_err(|e| e.to_string())?.ok_or_else(|| "the UR parts are incomplete".to_string())?
    } else if first.starts_with("b$") {
        let mut d = bmk_transport::BbqrDecoder::new();
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            d.receive(line).map_err(|e| e.to_string())?;
        }
        d.message().ok_or_else(|| "the BBQr parts are incomplete".to_string())?.to_vec()
    } else {
        bmk_transport::read_psbt(bytes).map_err(|e| e.to_string())?
    };
    let v0 = bmk_psbt::convert(&psbt, bmk_psbt::PsbtVersion::V0, false).map_err(|e| e.to_string())?;
    bitcoin::psbt::Psbt::deserialize(&v0.bytes).map_err(|e| e.to_string())
}

/// Verifies the signers' answers for transaction `n` of the plan and holds the finalized
/// transaction to it (`bmk finalize`).
pub fn finalize(
    plan: &PlanFile,
    n: usize,
    ours: &bitcoin::psbt::Psbt,
    answers: &[bitcoin::psbt::Psbt],
) -> Result<bmk_finalize::Finalized, Failure> {
    let t = plan.txs.get(n).ok_or_else(|| fail(EXIT_USAGE, format!("the plan has no transaction {n}")))?;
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
    bmk_finalize::finalize(ours, answers, &expected).map_err(|e| fail(EXIT_CHECKS, format!("not finalized: {e}")))
}

/// The check after the migration (`bmk after`), from the reports before and after it.
pub fn after(
    plan: &PlanFile,
    before: &Value,
    after: &Value,
    min_confirmations: u64,
) -> Result<bmk_plan::after::After, Failure> {
    for (r, what) in [(before, "report before"), (after, "report after")] {
        if bmk_scan::canonical::report_digest(r) != r["digest"].as_str().unwrap_or_default() {
            return Err(fail(EXIT_INPUT, format!("{what} refused: its digest is not the SHA-256 of its content")));
        }
    }
    if plan.value["context"]["report_digest"] != before["digest"] {
        return Err(fail(EXIT_INPUT, "report before refused: the plan was not made from it"));
    }
    Ok(bmk_plan::after::verify_value(&plan.value, before, after, min_confirmations))
}
