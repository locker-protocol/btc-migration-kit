//! The PSBT of a plan (`k2 psbt`) and its finalisation with the checks before
//! broadcast (`k2 finalize`).
//!
//! The finaliser trusts nothing a signer returns but signatures, and only after
//! checking them: it starts again from its own unsigned PSBT, verifies each
//! signature against a sighash it recomputes from the plan's prevouts, copies
//! the valid ones in, finalises with miniscript (whose interpreter checks every
//! input again) and compares the transaction with the plan, output by output.

use std::str::FromStr;

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hashes::{hash160, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut};
use miniscript::psbt::PsbtExt;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

use crate::rest::Rest;
use crate::util::{arr_of, check_digest, read_bytes, read_json, str_of, u64_of, write_bytes, write_json, Args};

/// The plan's inputs: outpoint, prevout, descriptor and index.
pub struct PlanInput {
    pub outpoint: OutPoint,
    pub prevout: TxOut,
    pub descriptor: Descriptor<DescriptorPublicKey>,
    pub index: u32,
}

pub struct PlanOutput {
    pub txout: TxOut,
    pub descriptor: Descriptor<DescriptorPublicKey>,
    pub index: u32,
}

pub struct Plan {
    pub json: Value,
    pub tx: Transaction,
    pub inputs: Vec<PlanInput>,
    pub outputs: Vec<PlanOutput>,
    pub fee: u64,
    pub max_fee: u64,
    pub feerate: f64,
}

fn script_hex(v: &Value, what: &str) -> Result<ScriptBuf, String> {
    Ok(ScriptBuf::from_bytes(
        Vec::<u8>::from_hex(str_of(v, "script_pubkey", what)?).map_err(|_| format!("{what}: bad script"))?,
    ))
}

fn descriptor_of(v: &Value, what: &str) -> Result<Descriptor<DescriptorPublicKey>, String> {
    Descriptor::<DescriptorPublicKey>::from_str(str_of(v, "descriptor", what)?).map_err(|e| format!("{what}: {e}"))
}

pub fn load_plan(path: &str) -> Result<Plan, String> {
    let json = read_json(path)?;
    if json.get("format").and_then(Value::as_str) != Some("k2-plan/0") {
        return Err("not a k2-plan/0 document".to_string());
    }
    check_digest(&json, "plan")?;
    let raw = Vec::<u8>::from_hex(str_of(&json, "unsigned_tx", "plan")?).map_err(|_| "plan: bad transaction hex")?;
    let tx: Transaction = deserialize(&raw).map_err(|e| format!("plan transaction: {e}"))?;
    if tx.compute_txid().to_string() != str_of(&json, "txid", "plan")? {
        return Err("plan: the txid does not match the transaction".to_string());
    }
    let mut inputs = Vec::new();
    for (i, v) in arr_of(&json, "inputs", "plan")?.iter().enumerate() {
        let what = format!("plan inputs[{i}]");
        let outpoint: OutPoint = str_of(v, "outpoint", &what)?.parse().map_err(|_| format!("{what}: bad outpoint"))?;
        let prevout =
            TxOut { value: Amount::from_sat(u64_of(v, "value_sats", &what)?), script_pubkey: script_hex(v, &what)? };
        if tx.input.get(i).map(|t| t.previous_output) != Some(outpoint) {
            return Err(format!("{what}: not the transaction's input {i}"));
        }
        let index = u64_of(v, "derivation_index", &what)? as u32;
        inputs.push(PlanInput { outpoint, prevout, descriptor: descriptor_of(v, &what)?, index });
    }
    let mut outputs = Vec::new();
    for (i, v) in arr_of(&json, "outputs", "plan")?.iter().enumerate() {
        let what = format!("plan outputs[{i}]");
        let txout =
            TxOut { value: Amount::from_sat(u64_of(v, "value_sats", &what)?), script_pubkey: script_hex(v, &what)? };
        if tx.output.get(i) != Some(&txout) {
            return Err(format!("{what}: not the transaction's output {i}"));
        }
        let index = u64_of(v, "derivation_index", &what)? as u32;
        outputs.push(PlanOutput { txout, descriptor: descriptor_of(v, &what)?, index });
    }
    if inputs.len() != tx.input.len() || outputs.len() != tx.output.len() {
        return Err("plan: inputs or outputs differ from the transaction's".to_string());
    }
    let fee = u64_of(&json, "fee_sats", "plan")?;
    let max_fee = u64_of(&json, "max_fee_sats", "plan")?;
    let feerate = json.get("feerate_sat_vb").and_then(Value::as_f64).ok_or("plan: no feerate")?;
    let sum_in: u64 = inputs.iter().map(|i| i.prevout.value.to_sat()).sum();
    let sum_out: u64 = outputs.iter().map(|o| o.txout.value.to_sat()).sum();
    if sum_in.checked_sub(sum_out) != Some(fee) {
        return Err("plan: inputs minus outputs is not the stated fee".to_string());
    }
    Ok(Plan { json, tx, inputs, outputs, fee, max_fee, feerate })
}

/// `k2 psbt`: the unsigned PSBT v0 of a plan, updated from the descriptors,
/// with each input's previous transaction (read from the node and checked).
pub fn build(a: &Args) -> Result<(), String> {
    let plan = load_plan(a.get("plan")?)?;
    let rest = Rest::new(a.get("rest")?)?;
    let outpoints: Vec<OutPoint> = plan.inputs.iter().map(|i| i.outpoint).collect();
    let unspent = rest.unspent(&outpoints)?;
    if let Some(i) = unspent.iter().position(|u| !u) {
        return Err(format!("input {i} ({}) is no longer unspent: plan again", outpoints[i]));
    }
    let mut psbt = Psbt::from_unsigned_tx(plan.tx.clone()).map_err(|e| e.to_string())?;
    for (i, inp) in plan.inputs.iter().enumerate() {
        let prev = rest.tx(&inp.outpoint.txid)?;
        let out = prev.output.get(inp.outpoint.vout as usize).ok_or_else(|| format!("input {i}: no such output"))?;
        if *out != inp.prevout {
            return Err(format!("input {i}: the node's output differs from the plan's (amount or script)"));
        }
        psbt.inputs[i].witness_utxo = Some(out.clone());
        psbt.inputs[i].non_witness_utxo = Some(prev);
        let d = inp.descriptor.at_derivation_index(inp.index).map_err(|e| e.to_string())?;
        psbt.update_input_with_descriptor(i, &d).map_err(|e| format!("input {i}: {e:?}"))?;
    }
    for (o, out) in plan.outputs.iter().enumerate() {
        let d = out.descriptor.at_derivation_index(out.index).map_err(|e| e.to_string())?;
        psbt.update_output_with_descriptor(o, &d).map_err(|e| format!("output {o}: {e:?}"))?;
    }
    let bytes = psbt.serialize();
    let out = a.get("out")?;
    write_bytes(out, &bytes)?;
    write_bytes(&format!("{out}.b64"), psbt.to_string().as_bytes())?;
    eprintln!(
        "k2 psbt: PSBT v0, {} inputs (previous transactions read from the node, unspent), {} outputs, {} bytes",
        psbt.inputs.len(),
        psbt.outputs.len(),
        bytes.len()
    );
    Ok(())
}

/// Reads a PSBT, naming a version 2 one instead of a bare parse error.
pub fn parse_psbt(bytes: &[u8], what: &str) -> Result<Psbt, String> {
    Psbt::deserialize(bytes).map_err(|e| {
        if psbt_version(bytes) == Some(2) {
            format!("{what}: PSBT version 2 (BIP 370); this prototype reads version 0 only (rust-bitcoin 0.32)")
        } else {
            format!("{what}: not a PSBT v0 ({e})")
        }
    })
}

/// The PSBT_GLOBAL_VERSION (0xFB) of a serialized PSBT, read without parsing the rest.
pub fn psbt_version(bytes: &[u8]) -> Option<u32> {
    let mut at = 5;
    if bytes.get(..5) != Some(b"psbt\xff") {
        return None;
    }
    loop {
        let (klen, n) = compact(bytes, at)?;
        at += n;
        if klen == 0 {
            return Some(0);
        }
        let key = bytes.get(at..at + klen)?;
        at += klen;
        let (vlen, n) = compact(bytes, at)?;
        at += n;
        let value = bytes.get(at..at + vlen)?;
        at += vlen;
        if key == [0xfb] && value.len() == 4 {
            return Some(u32::from_le_bytes([value[0], value[1], value[2], value[3]]));
        }
    }
}

fn compact(b: &[u8], at: usize) -> Option<(usize, usize)> {
    match *b.get(at)? {
        n @ 0..=0xfc => Some((n as usize, 1)),
        0xfd => Some((u16::from_le_bytes([*b.get(at + 1)?, *b.get(at + 2)?]) as usize, 3)),
        0xfe => Some((u32::from_le_bytes(b.get(at + 1..at + 5)?.try_into().ok()?) as usize, 5)),
        _ => None,
    }
}

struct Check {
    name: &'static str,
    ok: bool,
    detail: String,
}

fn add(checks: &mut Vec<Check>, name: &'static str, ok: bool, detail: String) {
    checks.push(Check { name, ok, detail });
}

/// `k2 finalize`: signatures checked and copied, finalised, then every check
/// before broadcast; writes the transaction only when all pass.
pub fn finalize(a: &Args) -> Result<(), String> {
    let plan = load_plan(a.get("plan")?)?;
    let ours = parse_psbt(&read_bytes(a.get("unsigned")?)?, "unsigned PSBT")?;
    let signed = parse_psbt(&read_bytes(a.get("signed")?)?, "signed PSBT")?;
    let secp = Secp256k1::verification_only();
    let mut checks: Vec<Check> = Vec::new();

    // The unsigned transaction, byte for byte: ours, the signer's, the plan's.
    let plan_bytes = serialize(&plan.tx);
    let same = serialize(&ours.unsigned_tx) == plan_bytes && serialize(&signed.unsigned_tx) == plan_bytes;
    add(&mut checks, "unsigned transaction identical to the plan's", same, plan.tx.compute_txid().to_string());
    if !same {
        return report_and_fail(a, &checks, "the signer returned another transaction");
    }

    let prevouts: Vec<TxOut> = plan.inputs.iter().map(|i| i.prevout.clone()).collect();
    for (i, inp) in plan.inputs.iter().enumerate() {
        let wu = ours.inputs[i].witness_utxo.as_ref();
        add(&mut checks, "our PSBT carries the plan's prevout", wu == Some(&inp.prevout), format!("input {i}"));
    }
    let tx = plan.tx.clone();
    let mut cache = SighashCache::new(&tx);
    let mut fin = ours.clone();
    let mut ignored = Vec::new();
    for (i, inp) in plan.inputs.iter().enumerate() {
        let spk = &inp.prevout.script_pubkey;
        let theirs = &signed.inputs[i];
        if theirs.final_script_witness.is_some() || theirs.final_script_sig.is_some() {
            ignored.push(format!("input {i}: final scriptSig or witness (ignored, rebuilt from checked signatures)"));
        }
        if spk.is_p2wpkh() {
            let program = &spk.as_bytes()[2..22];
            let mine: Vec<_> = theirs
                .partial_sigs
                .iter()
                .filter(|(pk, _)| pk.compressed && hash160::Hash::hash(&pk.to_bytes()).as_byte_array() == program)
                .collect();
            if theirs.partial_sigs.len() > mine.len() {
                ignored.push(format!(
                    "input {i}: {} signature(s) by keys the script does not use",
                    theirs.partial_sigs.len() - mine.len()
                ));
            }
            let Some((pk, sig)) = mine.first().map(|(p, s)| (**p, **s)) else {
                add(&mut checks, "input signed", false, format!("input {i}: no signature by the key of its script"));
                continue;
            };
            let all = sig.sighash_type == EcdsaSighashType::All;
            add(&mut checks, "sighash type ALL", all, format!("input {i}: {}", sig.sighash_type));
            let h = cache
                .p2wpkh_signature_hash(i, spk, inp.prevout.value, EcdsaSighashType::All)
                .map_err(|e| format!("input {i}: {e}"))?;
            let ok =
                all && secp.verify_ecdsa(&Message::from_digest(h.to_byte_array()), &sig.signature, &pk.inner).is_ok();
            add(&mut checks, "ECDSA signature valid for the plan's sighash (BIP 143)", ok, format!("input {i}"));
            if ok {
                fin.inputs[i].partial_sigs.insert(pk, sig);
            }
        } else if spk.is_p2tr() {
            let Some(sig) = theirs.tap_key_sig else {
                add(&mut checks, "input signed", false, format!("input {i}: no key-path signature"));
                continue;
            };
            let ty_ok = matches!(sig.sighash_type, TapSighashType::Default | TapSighashType::All);
            add(&mut checks, "sighash type DEFAULT or ALL", ty_ok, format!("input {i}: {}", sig.sighash_type));
            let h = cache
                .taproot_key_spend_signature_hash(i, &Prevouts::All(&prevouts), sig.sighash_type)
                .map_err(|e| format!("input {i}: {e}"))?;
            let q = XOnlyPublicKey::from_slice(&spk.as_bytes()[2..34]).map_err(|e| e.to_string())?;
            let ok = ty_ok && secp.verify_schnorr(&sig.signature, &Message::from_digest(h.to_byte_array()), &q).is_ok();
            add(&mut checks, "Schnorr signature valid for the plan's sighash (BIP 341)", ok, format!("input {i}"));
            if ok {
                fin.inputs[i].tap_key_sig = Some(sig);
            }
        } else {
            add(&mut checks, "input type supported", false, format!("input {i}"));
        }
    }
    if checks.iter().any(|c| !c.ok) {
        return report_and_fail(a, &checks, "a signature is missing or invalid");
    }
    if let Err(errors) = fin.finalize_mut(&secp) {
        let text: Vec<String> = errors.iter().map(|e| e.to_string()).collect();
        add(&mut checks, "finalised by miniscript (interpreter check)", false, text.join("; "));
        return report_and_fail(a, &checks, "finalisation failed");
    }
    add(&mut checks, "finalised by miniscript (interpreter check)", true, String::new());
    let final_tx = fin.extract_tx().map_err(|e| format!("extract: {e}"))?;

    // Checks before broadcast (C4): the transaction is the plan's.
    let txid_ok = final_tx.compute_txid() == plan.tx.compute_txid();
    add(&mut checks, "txid equals the plan's", txid_ok, final_tx.compute_txid().to_string());
    add(
        &mut checks,
        "output count equals the plan's",
        final_tx.output.len() == plan.outputs.len(),
        format!("{} outputs", final_tx.output.len()),
    );
    for (o, po) in plan.outputs.iter().enumerate() {
        let got = final_tx.output.get(o);
        add(
            &mut checks,
            "output matches the plan (script and amount)",
            got == Some(&po.txout),
            format!("output {o}: {} sats to {}", po.txout.value.to_sat(), po.txout.script_pubkey.to_hex_string()),
        );
    }
    let ins_ok = final_tx.input.len() == plan.inputs.len()
        && final_tx
            .input
            .iter()
            .zip(plan.tx.input.iter())
            .all(|(f, p)| f.previous_output == p.previous_output && f.sequence == p.sequence);
    add(
        &mut checks,
        "inputs are the plan's (outpoints and sequences)",
        ins_ok,
        format!("{} inputs", final_tx.input.len()),
    );
    let sum_in: u64 = prevouts.iter().map(|p| p.value.to_sat()).sum();
    let sum_out: u64 = final_tx.output.iter().map(|o| o.value.to_sat()).sum();
    let fee = sum_in.saturating_sub(sum_out);
    add(
        &mut checks,
        "fee equals the plan's and is under its cap",
        fee == plan.fee && fee <= plan.max_fee,
        format!("{fee} sats"),
    );
    let vsize = final_tx.vsize() as f64;
    let rate = fee as f64 / vsize;
    let rate_ok = rate >= 1.0 && rate <= plan.feerate * 1.25;
    add(
        &mut checks,
        "fee rate within bounds",
        rate_ok,
        format!("{rate:.3} sat/vB for {vsize} vB (planned {} sat/vB)", plan.feerate),
    );
    let hex = serialize(&final_tx).to_lower_hex_string();
    if checks.iter().any(|c| !c.ok) {
        return report_and_fail(a, &checks, "the transaction does not match the plan");
    }
    write_bytes(a.get("out-tx")?, hex.as_bytes())?;
    write_report(a, &checks, Some(&final_tx), &ignored, true)?;
    eprintln!(
        "k2 finalize: {} checks passed; txid {} wtxid {} ({} vB, fee {fee} sats)",
        checks.len(),
        final_tx.compute_txid(),
        final_tx.compute_wtxid(),
        final_tx.vsize()
    );
    Ok(())
}

fn write_report(
    a: &Args,
    checks: &[Check],
    tx: Option<&Transaction>,
    ignored: &[String],
    ok: bool,
) -> Result<(), String> {
    let list: Vec<Value> = checks.iter().map(|c| json!({"check": c.name, "ok": c.ok, "detail": c.detail})).collect();
    let v = json!({
        "ok": ok,
        "txid": tx.map(|t| t.compute_txid().to_string()),
        "wtxid": tx.map(|t| t.compute_wtxid().to_string()),
        "vsize": tx.map(|t| t.vsize()),
        "checks": list,
        "signer_fields_ignored": ignored,
    });
    write_json(a.get("out-report")?, &v)
}

fn report_and_fail(a: &Args, checks: &[Check], why: &str) -> Result<(), String> {
    write_report(a, checks, None, &[], false)?;
    for c in checks.iter().filter(|c| !c.ok) {
        eprintln!("k2 finalize: FAILED: {} ({})", c.name, c.detail);
    }
    Err(why.to_string())
}

/// `k2 tamper --psbt IN --out OUT --what output|tap-sig`: a signed PSBT altered as a hostile or
/// broken signer could return it (one output 1000 sats lower, or one bit of a key-path signature
/// flipped), for the refusals of the smoke test.
pub fn tamper(a: &Args) -> Result<(), String> {
    let mut psbt = parse_psbt(&read_bytes(a.get("psbt")?)?, "PSBT")?;
    match a.get("what")? {
        "output" => {
            let o = psbt.unsigned_tx.output.first_mut().ok_or("no output")?;
            o.value = o.value.checked_sub(Amount::from_sat(1000)).ok_or("output too small")?;
        }
        "tap-sig" => {
            let s = psbt.inputs.iter_mut().find_map(|i| i.tap_key_sig.as_mut()).ok_or("no key-path signature")?;
            let mut b = s.signature.serialize();
            b[10] ^= 1;
            s.signature = bitcoin::secp256k1::schnorr::Signature::from_slice(&b).map_err(|e| e.to_string())?;
        }
        other => return Err(format!("--what {other}: output or tap-sig")),
    }
    write_bytes(a.get("out")?, &psbt.serialize())
}
