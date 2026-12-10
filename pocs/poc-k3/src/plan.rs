//! A POC-K2 plan (`k2-plan/0`), read and checked again before the custodian
//! acts on it: its digest, its unsigned transaction against its inputs and
//! outputs, its fee. Nothing a plan says is taken without that check.

use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use bmk_scan::canonical::canonical_json;
use serde_json::Value;

use crate::util::sha256_hex;

pub struct PlanIn {
    pub outpoint: OutPoint,
    pub prevout: TxOut,
    pub level: String,
    pub address: String,
}

pub struct PlanOut {
    pub txout: TxOut,
    pub address: String,
    pub derivation_index: u32,
}

pub struct PlanInfo {
    pub json: Value,
    /// SHA-256 of the plan's canonical JSON without its `digest` member, as `k2` writes it.
    pub digest: String,
    pub network: String,
    pub tx: Transaction,
    pub txid: Txid,
    pub inputs: Vec<PlanIn>,
    pub outputs: Vec<PlanOut>,
    pub total_in: u64,
    pub fee: u64,
    pub feerate: f64,
    pub vsize_estimate: u64,
}

fn s<'a>(v: &'a Value, k: &str, what: &str) -> Result<&'a str, String> {
    v.get(k).and_then(Value::as_str).ok_or_else(|| format!("{what}: missing string \"{k}\""))
}

fn u(v: &Value, k: &str, what: &str) -> Result<u64, String> {
    v.get(k).and_then(Value::as_u64).ok_or_else(|| format!("{what}: missing number \"{k}\""))
}

fn arr<'a>(v: &'a Value, k: &str, what: &str) -> Result<&'a Vec<Value>, String> {
    v.get(k).and_then(Value::as_array).ok_or_else(|| format!("{what}: missing array \"{k}\""))
}

fn script(v: &Value, what: &str) -> Result<ScriptBuf, String> {
    Ok(ScriptBuf::from_bytes(
        Vec::<u8>::from_hex(s(v, "script_pubkey", what)?).map_err(|_| format!("{what}: bad script"))?,
    ))
}

/// The digest `k2` writes: the canonical JSON (keys sorted, no whitespace) of
/// the plan without its `digest` member.
pub fn digest_of(v: &Value) -> String {
    let mut copy = v.clone();
    if let Some(o) = copy.as_object_mut() {
        o.remove("digest");
    }
    sha256_hex(canonical_json(&copy).as_bytes())
}

pub fn parse_plan(v: &Value) -> Result<PlanInfo, String> {
    if v.get("format").and_then(Value::as_str) != Some("k2-plan/0") {
        return Err("not a k2-plan/0 document".to_string());
    }
    let digest = digest_of(v);
    if s(v, "digest", "plan")? != digest {
        return Err("plan: its digest does not match its content (edited after it was written?)".to_string());
    }
    let network = s(v, "network", "plan")?.to_string();
    let raw = Vec::<u8>::from_hex(s(v, "unsigned_tx", "plan")?).map_err(|_| "plan: bad transaction hex")?;
    let tx: Transaction = deserialize(&raw).map_err(|e| format!("plan transaction: {e}"))?;
    let txid = tx.compute_txid();
    if txid.to_string() != s(v, "txid", "plan")? {
        return Err("plan: the txid does not match the transaction".to_string());
    }
    let mut inputs = Vec::new();
    for (i, e) in arr(v, "inputs", "plan")?.iter().enumerate() {
        let what = format!("plan inputs[{i}]");
        let outpoint: OutPoint = s(e, "outpoint", &what)?.parse().map_err(|_| format!("{what}: bad outpoint"))?;
        if tx.input.get(i).map(|t| t.previous_output) != Some(outpoint) {
            return Err(format!("{what}: not the transaction's input {i}"));
        }
        let prevout = TxOut { value: Amount::from_sat(u(e, "value_sats", &what)?), script_pubkey: script(e, &what)? };
        inputs.push(PlanIn {
            outpoint,
            prevout,
            level: s(e, "level", &what)?.to_string(),
            address: e.get("address").and_then(Value::as_str).unwrap_or("").to_string(),
        });
    }
    let mut outputs = Vec::new();
    for (i, e) in arr(v, "outputs", "plan")?.iter().enumerate() {
        let what = format!("plan outputs[{i}]");
        let txout = TxOut { value: Amount::from_sat(u(e, "value_sats", &what)?), script_pubkey: script(e, &what)? };
        if tx.output.get(i) != Some(&txout) {
            return Err(format!("{what}: not the transaction's output {i}"));
        }
        let index = u(e, "derivation_index", &what)?;
        let derivation_index = u32::try_from(index).ok().filter(|i| *i < 0x8000_0000).ok_or(format!("{what}: bad index"))?;
        outputs.push(PlanOut { txout, address: s(e, "address", &what)?.to_string(), derivation_index });
    }
    if inputs.len() != tx.input.len() || outputs.len() != tx.output.len() || inputs.is_empty() {
        return Err("plan: inputs or outputs differ from the transaction's".to_string());
    }
    let total_in = inputs.iter().try_fold(0u64, |a, i| a.checked_add(i.prevout.value.to_sat())).ok_or("plan: overflow")?;
    let total_out = outputs.iter().try_fold(0u64, |a, o| a.checked_add(o.txout.value.to_sat())).ok_or("plan: overflow")?;
    let fee = u(v, "fee_sats", "plan")?;
    if total_in.checked_sub(total_out) != Some(fee) {
        return Err("plan: inputs minus outputs is not the stated fee".to_string());
    }
    let feerate = v.get("feerate_sat_vb").and_then(Value::as_f64).ok_or("plan: no feerate")?;
    Ok(PlanInfo {
        json: v.clone(),
        digest,
        network,
        tx,
        txid,
        inputs,
        outputs,
        total_in,
        fee,
        feerate,
        vsize_estimate: u(v, "vsize_estimate", "plan")?,
    })
}
