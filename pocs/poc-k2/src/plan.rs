//! `k2 plan`: a minimal migration plan from an exposure report.
//!
//! * Order (study 4.4, B1): `EXPOSED_AT_REST`, then `UNDETERMINED`, scripts by
//!   value, largest first. Every output of a selected `scriptPubKey` is spent
//!   in the same transaction (BIP 362, Appendix A).
//! * `EXPOSED_ON_SPEND` outputs are kept: moving them to another hash-committed
//!   output changes nothing against an attacker who recovers keys from public
//!   keys, and costs a fee. They move when spent.
//! * Destinations: fresh P2WPKH scripts of the destination descriptor, one per
//!   migrated script. "Fresh" needs facts with complete history: the script is
//!   inside the scanned gap window, has no history in the facts, and its key is
//!   not among the keys the facts list as published. Anything but `wpkh()` is
//!   refused as a destination (P2TR is exposed on receipt).
//! * Inputs: P2WPKH and P2TR key path (no script tree) only, in this prototype.
//! * One transaction, version 2, every input replaceable (BIP 125); its txid is
//!   fixed by the plan, since every input is segwit.

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::transaction::Version;
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file, SingleForm};
use miniscript::descriptor::DescriptorType;
use miniscript::{Descriptor, DescriptorPublicKey, ForEachKey};
use serde_json::{json, Value};

use crate::util::{
    arr_of, btc, digest_of, read_bytes, read_json, read_text, sha256_hex, str_of, u64_of, write_json, Args,
};

/// The dust threshold of a P2WPKH output at the default relay rule.
pub const DUST_P2WPKH: u64 = 294;
/// Replaceable (BIP 125), no relative lock time.
pub const SEQUENCE: u32 = 0xffff_fffd;
/// How far the destination search looks for the last used index.
const SEARCH: u32 = 1000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InKind {
    Wpkh,
    TrKey,
}

impl InKind {
    pub fn of(d: &Descriptor<DescriptorPublicKey>) -> Option<InKind> {
        match d.desc_type() {
            DescriptorType::Wpkh => Some(InKind::Wpkh),
            DescriptorType::Tr => match d {
                Descriptor::Tr(t) if t.tap_tree().is_none() => Some(InKind::TrKey),
                _ => None,
            },
            _ => None,
        }
    }
    /// Weight units of the input once signed (upper bound: a 72-byte DER signature).
    fn weight(self) -> u64 {
        match self {
            InKind::Wpkh => 41 * 4 + 109,
            InKind::TrKey => 41 * 4 + 67,
        }
    }
}

struct Candidate {
    outpoint: OutPoint,
    height: u64,
    value: u64,
    spk: ScriptBuf,
    level: String,
    action: String,
    script_type: String,
    address: String,
    /// The descriptor (public form, with checksum) and index that derive the script.
    source: Option<(Descriptor<DescriptorPublicKey>, u32)>,
}

fn level_rank(level: &str) -> u8 {
    match level {
        "EXPOSED_AT_REST" => 0,
        "UNDETERMINED" => 1,
        _ => 2,
    }
}

fn singles_of(text: &str) -> Result<Vec<Descriptor<DescriptorPublicKey>>, String> {
    let parsed = parse_descriptor_file(text, Network::Regtest, "descriptor file").map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for p in parsed {
        for s in p.singles {
            if let SingleForm::Miniscript(d) = s.form {
                out.push(d);
            }
        }
    }
    Ok(out)
}

pub fn script_at(d: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<ScriptBuf, String> {
    Ok(d.at_derivation_index(index).map_err(|e| format!("cannot derive index {index}: {e}"))?.script_pubkey())
}

/// x-coordinates of the keys a descriptor uses at `index`.
fn xcoords_at(d: &Descriptor<DescriptorPublicKey>, index: u32) -> Result<Vec<[u8; 32]>, String> {
    let definite = d.at_derivation_index(index).map_err(|e| e.to_string())?;
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let mut out = Vec::new();
    definite.for_each_key(|k| {
        let pk = k.derive_public_key(&secp);
        let mut x = [0u8; 32];
        x.copy_from_slice(&pk.inner.serialize()[1..33]);
        out.push(x);
        true
    });
    Ok(out)
}

/// Scripts and published key x-coordinates the facts know of.
struct FactsSeen {
    complete: bool,
    scripts: BTreeSet<ScriptBuf>,
    published_x: BTreeSet<[u8; 32]>,
}

fn facts_seen(facts: &Value) -> Result<FactsSeen, String> {
    let complete = facts.get("history").and_then(Value::as_str) == Some("complete");
    let mut scripts = BTreeSet::new();
    let mut hexes: Vec<String> = Vec::new();
    for k in ["scripts", "utxos"] {
        for e in facts.get(k).and_then(Value::as_array).into_iter().flatten() {
            hexes.push(str_of(e, "script_pubkey", "facts")?.to_string());
        }
    }
    for t in facts.get("transactions").and_then(Value::as_array).into_iter().flatten() {
        let raw = Vec::<u8>::from_hex(str_of(t, "hex", "facts transaction")?).map_err(|_| "facts: bad tx hex")?;
        let tx: Transaction = deserialize(&raw).map_err(|e| format!("facts transaction: {e}"))?;
        for o in &tx.output {
            scripts.insert(o.script_pubkey.clone());
        }
        for p in t.get("prevout_scripts").and_then(Value::as_array).into_iter().flatten() {
            if let Some(h) = p.as_str() {
                hexes.push(h.to_string());
            }
        }
    }
    for h in hexes {
        scripts.insert(ScriptBuf::from_bytes(Vec::<u8>::from_hex(&h).map_err(|_| "facts: bad script hex")?));
    }
    let mut published_x = BTreeSet::new();
    for k in facts.get("published_keys").and_then(Value::as_array).into_iter().flatten() {
        let raw = Vec::<u8>::from_hex(str_of(k, "key", "facts published key")?).map_err(|_| "facts: bad key hex")?;
        let x = match raw.len() {
            32 => &raw[..],
            33 | 65 => &raw[1..33],
            _ => continue,
        };
        let mut a = [0u8; 32];
        a.copy_from_slice(x);
        published_x.insert(a);
    }
    Ok(FactsSeen { complete, scripts, published_x })
}

pub fn run(a: &Args) -> Result<(), String> {
    let report = read_json(a.get("report")?)?;
    if report.get("format").and_then(Value::as_str) != Some("exposure-report/1") {
        return Err("the report is not an exposure-report/1 document".to_string());
    }
    if report.get("network").and_then(Value::as_str) != Some("regtest") {
        return Err("this prototype plans on regtest only".to_string());
    }
    let facts_bytes = read_bytes(a.get("facts")?)?;
    let facts_sha = sha256_hex(&facts_bytes);
    let rfacts = report.get("facts").ok_or("the report has no facts section")?;
    if str_of(rfacts, "sha256", "report facts")? != facts_sha {
        return Err("the facts file is not the one the report was computed from".to_string());
    }
    let facts: Value = serde_json::from_slice(&facts_bytes).map_err(|e| format!("facts: {e}"))?;
    let seen = facts_seen(&facts)?;
    let singles = singles_of(&read_text(a.get("descriptor-file")?)?)?;
    let feerate: f64 = a.num("feerate", 2.0)?;
    let max_fee: u64 = a.num("max-fee", 100_000)?;
    let gap: u32 = a.num("gap-limit", 20)?;
    if !(1.0..=1000.0).contains(&feerate) {
        return Err("--feerate must be from 1 to 1000 sat/vB".to_string());
    }

    // Every output of the report, with the descriptor and index that derive it.
    let mut cands = Vec::new();
    for (i, o) in arr_of(&report, "outputs", "report")?.iter().enumerate() {
        let what = format!("report outputs[{i}]");
        let outpoint: OutPoint = str_of(o, "outpoint", &what)?.parse().map_err(|_| format!("{what}: bad outpoint"))?;
        let spk = ScriptBuf::from_bytes(
            Vec::<u8>::from_hex(str_of(o, "script_pubkey", &what)?).map_err(|_| format!("{what}: bad script"))?,
        );
        let index = o.get("source").and_then(|s| s.get("derivation_index")).and_then(Value::as_u64).unwrap_or(0) as u32;
        let mut source = None;
        for d in &singles {
            if script_at(d, index).ok().as_ref() == Some(&spk) {
                source = Some((d.clone(), index));
                break;
            }
        }
        cands.push(Candidate {
            outpoint,
            height: u64_of(o, "height", &what)?,
            value: u64_of(o, "value_sats", &what)?,
            level: str_of(o, "level", &what)?.to_string(),
            action: str_of(o, "action", &what)?.to_string(),
            script_type: str_of(o, "script_type", &what)?.to_string(),
            address: o.get("address").and_then(Value::as_str).unwrap_or("").to_string(),
            spk,
            source,
        });
    }

    // Selection: MIGRATE scripts, grouped; EXPOSED_ON_SPEND kept.
    let mut groups: BTreeMap<ScriptBuf, Vec<&Candidate>> = BTreeMap::new();
    let mut kept = Vec::new();
    let mut unsupported = Vec::new();
    for c in &cands {
        if c.action == "MIGRATE" {
            groups.entry(c.spk.clone()).or_default().push(c);
        } else {
            kept.push(json!({
                "outpoint": c.outpoint.to_string(), "value_sats": c.value, "address": c.address,
                "level": c.level, "action": c.action,
                "why": "hash-committed, no exposure found on chain: moving it to another hash-committed output \
                        gains nothing against key recovery and costs a fee; it moves when spent",
            }));
        }
    }
    let mut ordered: Vec<(ScriptBuf, Vec<&Candidate>)> = Vec::new();
    for (spk, members) in groups {
        let supported = members[0].source.as_ref().and_then(|(d, _)| InKind::of(d));
        if supported.is_none() || members.iter().any(|m| m.source.is_none()) {
            for m in &members {
                unsupported.push(json!({
                    "outpoint": m.outpoint.to_string(), "value_sats": m.value, "level": m.level,
                    "script_type": m.script_type,
                    "why": "this prototype builds PSBTs for P2WPKH and P2TR key-path inputs of the descriptor file only",
                }));
            }
            continue;
        }
        ordered.push((spk, members));
    }
    ordered.sort_by(|(sa, a), (sb, b)| {
        let ta: u64 = a.iter().map(|c| c.value).sum();
        let tb: u64 = b.iter().map(|c| c.value).sum();
        level_rank(&a[0].level).cmp(&level_rank(&b[0].level)).then(tb.cmp(&ta)).then(sa.cmp(sb))
    });
    if ordered.is_empty() {
        return Err("nothing to migrate: no output of the report asks for MIGRATE with a supported type".to_string());
    }

    // Destinations: fresh scripts of a scanned wpkh() descriptor.
    if !seen.complete {
        return Err("destination freshness needs facts with complete history (a full-mode source)".to_string());
    }
    let dest_text = a.get("dest-descriptor")?;
    let dest_parsed =
        parse_descriptor(dest_text, Network::Regtest, "destination descriptor").map_err(|e| e.to_string())?;
    let dest = match dest_parsed.singles.as_slice() {
        [s] if s.ranged => match &s.form {
            SingleForm::Miniscript(d) if d.desc_type() == DescriptorType::Wpkh => d.clone(),
            _ => {
                return Err(
                    "the destination must be a ranged wpkh() descriptor: P2TR and other types are refused".into()
                )
            }
        },
        _ => return Err("the destination must be one ranged wpkh() descriptor with one derivation path".into()),
    };
    let dest_scanned = singles.iter().any(|d| script_at(d, 0).ok() == script_at(&dest, 0).ok());
    if !dest_scanned {
        return Err("the destination descriptor is not one the facts were produced for: freshness unknown".into());
    }
    let input_scripts: BTreeSet<ScriptBuf> = ordered.iter().map(|(s, _)| s.clone()).collect();
    let mut last_used = None;
    for i in 0..SEARCH {
        if seen.scripts.contains(&script_at(&dest, i)?) {
            last_used = Some(i);
        }
    }
    let window_end = last_used.map_or(gap - 1, |u| u + gap);
    let mut picks = Vec::new();
    for i in 0..=window_end {
        if picks.len() == ordered.len() {
            break;
        }
        let s = script_at(&dest, i)?;
        let published = xcoords_at(&dest, i)?.iter().any(|x| seen.published_x.contains(x));
        if seen.scripts.contains(&s) || input_scripts.contains(&s) || published {
            continue;
        }
        picks.push((i, s));
    }
    if picks.len() < ordered.len() {
        return Err(format!(
            "only {} fresh destination scripts inside the scanned window (indexes 0 to {window_end}); {} needed",
            picks.len(),
            ordered.len()
        ));
    }

    // Fee: weight estimate, taken from the largest output.
    let n_in: usize = ordered.iter().map(|(_, m)| m.len()).sum();
    let mut weight: u64 = 42 + ordered.len() as u64 * 124;
    for (_, m) in &ordered {
        let k = InKind::of(&m[0].source.as_ref().map(|s| s.0.clone()).ok_or("no source")?).ok_or("unsupported")?;
        weight += k.weight() * m.len() as u64;
    }
    let vsize = weight.div_ceil(4);
    let fee = (vsize as f64 * feerate).ceil() as u64;
    if fee > max_fee {
        return Err(format!("the fee {fee} sats is above the cap of {max_fee} sats"));
    }
    let mut values: Vec<u64> = ordered.iter().map(|(_, m)| m.iter().map(|c| c.value).sum()).collect();
    let largest = (0..values.len()).max_by_key(|&i| (values[i], usize::MAX - i)).unwrap_or(0);
    values[largest] = values[largest].checked_sub(fee).ok_or("the fee is larger than the largest output")?;
    if let Some(v) = values.iter().find(|&&v| v < DUST_P2WPKH) {
        return Err(format!("an output of {v} sats would be dust"));
    }

    // The unsigned transaction.
    let mut tx_in = Vec::new();
    let mut inputs_json = Vec::new();
    for (g, (_, members)) in ordered.iter().enumerate() {
        for c in members {
            let (d, idx) = c.source.as_ref().ok_or("no source")?;
            tx_in.push(TxIn {
                previous_output: c.outpoint,
                script_sig: ScriptBuf::new(),
                sequence: Sequence(SEQUENCE),
                witness: Witness::new(),
            });
            inputs_json.push(json!({
                "outpoint": c.outpoint.to_string(), "height": c.height, "value_sats": c.value,
                "script_pubkey": c.spk.to_hex_string(), "script_type": c.script_type, "address": c.address,
                "level": c.level, "descriptor": d.to_string(), "derivation_index": idx, "group": g,
            }));
        }
    }
    let mut tx_out = Vec::new();
    let mut outputs_json = Vec::new();
    for (g, ((spk_from, _), (idx, s))) in ordered.iter().zip(picks.iter()).enumerate() {
        tx_out.push(TxOut { value: Amount::from_sat(values[g]), script_pubkey: s.clone() });
        let addr = Address::from_script(s, Network::Regtest).map(|a| a.to_string()).unwrap_or_default();
        outputs_json.push(json!({
            "vout": g, "address": addr, "script_pubkey": s.to_hex_string(), "value_sats": values[g],
            "descriptor": dest.to_string(), "derivation_index": idx, "replaces_script": spk_from.to_hex_string(),
        }));
    }
    let tx = Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: tx_in, output: tx_out };
    let txid = tx.compute_txid();
    let mut warnings = Vec::new();
    if ordered.len() > 1 {
        warnings.push(format!(
            "this transaction spends {} scripts together, which links them on chain; one transaction per script \
             avoids it at a higher total fee",
            ordered.len()
        ));
    }
    let tip = rfacts.get("tip").cloned().unwrap_or(Value::Null);
    let mut plan = json!({
        "format": "k2-plan/0",
        "network": "regtest",
        "report": {"digest": report.get("digest").cloned().unwrap_or(Value::Null), "facts_sha256": facts_sha,
                   "facts_history": facts.get("history").cloned().unwrap_or(Value::Null), "tip": tip},
        "inputs": inputs_json,
        "outputs": outputs_json,
        "kept": kept,
        "unsupported": unsupported,
        "fee_sats": fee,
        "feerate_sat_vb": feerate,
        "weight_estimate": weight,
        "vsize_estimate": vsize,
        "max_fee_sats": max_fee,
        "unsigned_tx": serialize(&tx).to_lower_hex_string(),
        "txid": txid.to_string(),
        "warnings": warnings,
    });
    let digest = digest_of(&plan);
    plan["digest"] = json!(digest);
    write_json(a.get("out")?, &plan)?;

    let total_in: u64 = ordered.iter().flat_map(|(_, m)| m.iter().map(|c| c.value)).sum();
    eprintln!(
        "k2 plan: {} scripts, {n_in} outputs, {} BTC to migrate; {} kept, {} unsupported; {} destinations \
         (indexes {}); fee {fee} sats ({feerate} sat/vB, {vsize} vB estimated); txid {txid}",
        ordered.len(),
        btc(total_in),
        kept.len(),
        unsupported.len(),
        picks.len(),
        picks.iter().map(|(i, _)| i.to_string()).collect::<Vec<_>>().join(", ")
    );
    Ok(())
}
