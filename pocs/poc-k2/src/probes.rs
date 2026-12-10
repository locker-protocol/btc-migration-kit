//! `k2 probes`: small PSBTs that show what an external signer accepts and
//! refuses (script types, paths, sighash types, previous transactions, PSBT
//! and UR versions). Built from public keys only (`keys-public.json`); each
//! input spends a synthetic previous transaction, so the probes are never
//! broadcast. The expectations belong to the signer under test, not here.

use std::str::FromStr;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::psbt::{Psbt, PsbtSighashType};
use bitcoin::sighash::EcdsaSighashType;
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use miniscript::psbt::PsbtExt;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

use crate::urqr::cbor_bytes;
use crate::util::{read_json, str_of, write_bytes, write_json, Args};

/// BIP 341's provably unspendable internal key (a script-path-only output).
const NUMS: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
const PREV_VALUE: u64 = 100_000;
const OUT_VALUE: u64 = 99_000;

fn fake_prev(label: &str, spk: &ScriptBuf) -> Transaction {
    let seed = Txid::from_raw_hash(sha256d::Hash::hash(format!("k2 probe/{label}").as_bytes()));
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: seed, vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(PREV_VALUE), script_pubkey: spk.clone() }],
    }
}

struct Probe {
    name: &'static str,
    tests: &'static str,
    inputs: Vec<String>,
    sighash: Option<u32>,
    wrong_prev_tx: bool,
}

fn desc(text: &str) -> Result<Descriptor<DescriptorPublicKey>, String> {
    Descriptor::<DescriptorPublicKey>::from_str(text).map_err(|e| format!("{text}: {e}"))
}

fn build(p: &Probe, dest: &ScriptBuf) -> Result<Psbt, String> {
    let mut prevs = Vec::new();
    let mut tx_in = Vec::new();
    for (i, d) in p.inputs.iter().enumerate() {
        let definite = desc(d)?.at_derivation_index(0).map_err(|e| e.to_string())?;
        let spk = definite.script_pubkey();
        let prev = fake_prev(&format!("{}/{i}", p.name), &spk);
        tx_in.push(TxIn {
            previous_output: OutPoint { txid: prev.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        });
        prevs.push((prev, definite));
    }
    let n = prevs.len() as u64;
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: tx_in,
        output: vec![TxOut { value: Amount::from_sat(OUT_VALUE * n), script_pubkey: dest.clone() }],
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).map_err(|e| e.to_string())?;
    for (i, (prev, definite)) in prevs.iter().enumerate() {
        let segwit = definite.desc_type().segwit_version().is_some();
        if segwit {
            psbt.inputs[i].witness_utxo = Some(prev.output[0].clone());
        }
        psbt.inputs[i].non_witness_utxo = Some(prev.clone());
        psbt.update_input_with_descriptor(i, definite).map_err(|e| format!("{}: {e:?}", p.name))?;
        if let Some(s) = p.sighash {
            psbt.inputs[i].sighash_type = Some(PsbtSighashType::from_u32(s));
        }
    }
    if p.wrong_prev_tx {
        // Another transaction paying the same script and amount: only its id differs.
        let other = fake_prev(&format!("{}/other", p.name), &prevs[0].0.output[0].script_pubkey);
        psbt.inputs[0].non_witness_utxo = Some(other);
    }
    Ok(psbt)
}

pub fn run(a: &Args) -> Result<(), String> {
    let keys = read_json(a.get("keys")?)?;
    let acc = |k: &str| -> Result<String, String> {
        keys.get("accounts")
            .and_then(|m| m.get(k))
            .and_then(Value::as_str)
            .map(str::to_string)
            .ok_or(format!("no account {k}"))
    };
    let k84 = acc("84h/0h/0h")?;
    let k86 = acc("86h/0h/0h")?;
    let k49 = acc("49h/0h/0h")?;
    let k44 = acc("44h/0h/0h")?;
    let k841 = acc("84h/1h/0h")?;
    let single = str_of(&keys, "single_key_pub", "keys")?.to_string();
    let out_dir = a.get("out-dir")?;
    std::fs::create_dir_all(out_dir).map_err(|e| format!("{out_dir}: {e}"))?;
    let dest = desc(&format!("wpkh({k84}/0/2)"))?.at_derivation_index(0).map_err(|e| e.to_string())?.script_pubkey();

    let one = |s: String| vec![s];
    let probes = vec![
        Probe { name: "p01-p2wpkh-receive-0", tests: "control: P2WPKH, BIP 84 coin type 0, receive index 0", inputs: one(format!("wpkh({k84}/0/0)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p02-p2tr-receive-0", tests: "control: P2TR key path, BIP 86, receive index 0", inputs: one(format!("tr({k86}/0/0)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p03-p2tr-sighash-all", tests: "P2TR key path asking SIGHASH_ALL (0x01)", inputs: one(format!("tr({k86}/0/0)")), sighash: Some(0x01), wrong_prev_tx: false },
        Probe { name: "p04-p2wpkh-receive-4", tests: "P2WPKH at receive index 4", inputs: one(format!("wpkh({k84}/0/4)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p05-p2wpkh-receive-5", tests: "P2WPKH at receive index 5", inputs: one(format!("wpkh({k84}/0/5)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p06-p2wpkh-change-0", tests: "P2WPKH on the change chain (1/0)", inputs: one(format!("wpkh({k84}/1/0)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p07-p2sh-p2wpkh", tests: "nested segwit P2SH-P2WPKH, BIP 49", inputs: one(format!("sh(wpkh({k49}/0/0))")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p08-p2pkh", tests: "legacy P2PKH, BIP 44", inputs: one(format!("pkh({k44}/0/0)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p09-p2wpkh-coin-type-1", tests: "P2WPKH on the test networks' coin type 1 (84h/1h/0h)", inputs: one(format!("wpkh({k841}/0/0)")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p10-p2wsh-multisig", tests: "P2WSH 1-of-2 multisig of two of its own keys", inputs: one(format!("wsh(multi(1,{k84}/0/0,{k84}/0/1))")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p11-p2tr-script-path", tests: "P2TR with an unspendable internal key and a leaf pk(own key)", inputs: one(format!("tr({NUMS},pk({k86}/0/0))")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p12-sighash-none", tests: "P2WPKH asking SIGHASH_NONE (0x02)", inputs: one(format!("wpkh({k84}/0/0)")), sighash: Some(EcdsaSighashType::None as u32), wrong_prev_tx: false },
        Probe { name: "p13-sighash-all-anyonecanpay", tests: "P2WPKH asking SIGHASH_ALL|ANYONECANPAY (0x81)", inputs: one(format!("wpkh({k84}/0/0)")), sighash: Some(0x81), wrong_prev_tx: false },
        Probe { name: "p14-wrong-previous-tx", tests: "P2WPKH whose full previous transaction is not the one spent", inputs: one(format!("wpkh({k84}/0/0)")), sighash: None, wrong_prev_tx: true },
        Probe { name: "p17-single-key-p2wpkh", tests: "P2WPKH of a key imported alone (no phrase, no derivation)", inputs: one(format!("wpkh({single})")), sighash: None, wrong_prev_tx: false },
        Probe { name: "p15-two-receive-indexes", tests: "two P2WPKH inputs, receive indexes 0 and 1 (two accounts of a signer that keeps one address per account)", inputs: vec![format!("wpkh({k84}/0/0)"), format!("wpkh({k84}/0/1)")], sighash: None, wrong_prev_tx: false },
    ];
    let mut list = Vec::new();
    let mut control = None;
    for p in &probes {
        let psbt = build(p, &dest)?;
        let bytes = psbt.serialize();
        let path = format!("{out_dir}/{}.psbt", p.name);
        write_bytes(&path, &bytes)?;
        if p.name.starts_with("p01") {
            control = Some(bytes.clone());
        }
        list.push(json!({"name": p.name, "file": path, "tests": p.tests, "inputs": p.inputs}));
    }
    // The control PSBT under both UR type names, as an animated UR (120-byte fragments).
    let control = control.ok_or("no control probe")?;
    for (name, ty) in [("u01-ur-crypto-psbt", "crypto-psbt"), ("u02-ur-psbt", "psbt")] {
        let payload = cbor_bytes(&control);
        let mut enc = ur::Encoder::new(&payload, 120, ty).map_err(|e| e.to_string())?;
        let parts: Vec<String> =
            (0..enc.fragment_count()).map(|_| enc.next_part().map_err(|e| e.to_string())).collect::<Result<_, _>>()?;
        let path = format!("{out_dir}/{name}.parts");
        write_bytes(&path, (parts.join("\n") + "\n").as_bytes())?;
        list.push(json!({"name": name, "file": path, "tests": format!("the control PSBT as ur:{ty}"), "inputs": []}));
    }
    let index = json!({"format": "k2-probes/0", "probes": list});
    write_json(&format!("{out_dir}/probes.json"), &index)?;
    eprintln!("k2 probes: {} probes in {out_dir}", index["probes"].as_array().map_or(0, Vec::len));
    Ok(())
}
