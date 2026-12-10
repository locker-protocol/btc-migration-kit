//! Light mode: chain facts from an Electrum server (electrs, Fulcrum), local by default.
//!
//! The server indexes by script, so the facts say `history: partial`: the
//! kit then gives `EXPOSED_AT_REST` where the evidence shows it and
//! `UNDETERMINED` otherwise, never `EXPOSED_ON_SPEND` (BIP 362, fail-closed).
//!
//! For every wallet script, its history (`blockchain.scripthash.get_history`,
//! confirmed entries only) and the raw transactions in it are listed in the
//! facts; the kit extracts the published keys, revealed scripts and leaves,
//! and counts the spends itself. Unspent outputs are computed from the
//! confirmed history alone, so a spend waiting in the mempool never hides an
//! output and never counts. For the scripts that hold unspent outputs, the
//! adapter also asks for the "neighbour" scripts: the other encodings and
//! wrappers of the same keys (P2PK, P2PKH, P2WPKH, P2SH-P2WPKH, an untweaked
//! P2TR) and of the same script (P2SH, P2WSH, P2SH-P2WSH). A key published
//! only inside another script or a Taproot leaf stays out of reach: only a
//! chain-wide index finds it.
//!
//! Every listed transaction is checked against the header of the block the server names for it,
//! by a Merkle proof (`blockchain.transaction.get_merkle`); a 64-byte transaction, which a proof
//! cannot tell from an inner node, is refused. The server's genesis block must be the network's.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Transaction, Txid};
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::derive::{derive_wallet, key_neighbours, script_neighbours};
use crate::electrum::{scripthash, wait_tip, Electrum};
use crate::merkle::{is_64_byte_transaction, proves_inclusion};
use crate::{Provenance, Reach};

pub struct LightOptions {
    pub electrum: String,
    pub reach: Reach,
    pub network: Network,
    pub gap_limit: u32,
    pub neighbours: bool,
    pub wait_tip: Option<BlockHash>,
}

/// Checks every listed transaction against its block header by a Merkle proof.
fn check_inclusion(el: &mut Electrum, heights: &BTreeMap<Txid, u32>) -> Result<u64, String> {
    let mut headers: BTreeMap<u32, bitcoin::block::Header> = BTreeMap::new();
    let mut checked = 0u64;
    for (txid, height) in heights {
        if !headers.contains_key(height) {
            headers.insert(*height, el.header(*height)?);
        }
        let v = el.call("blockchain.transaction.get_merkle", json!([txid.to_string(), height]))?;
        let pos = v.get("pos").and_then(Value::as_u64).ok_or("get_merkle: no pos")?;
        let branch = v
            .get("merkle")
            .and_then(Value::as_array)
            .ok_or("get_merkle: no merkle")?
            .iter()
            .map(|h| {
                let mut b = <[u8; 32]>::from_hex(h.as_str().unwrap_or_default()).map_err(|_| "get_merkle: bad hash")?;
                b.reverse(); // hex is in display order
                Ok(b)
            })
            .collect::<Result<Vec<_>, String>>()?;
        if !proves_inclusion(txid, pos, &branch, &headers[height].merkle_root) {
            return Err(format!("the server's Merkle proof does not put {txid} in the block at height {height}"));
        }
        checked += 1;
    }
    Ok(checked)
}

struct History {
    /// Confirmed entries at or below the tip.
    confirmed: Vec<(Txid, u32)>,
    unconfirmed: usize,
}

fn fetch_histories(
    el: &mut Electrum,
    scripts: &[ScriptBuf],
    tip_height: u32,
    out: &mut BTreeMap<ScriptBuf, History>,
) -> Result<(), String> {
    let todo: Vec<&ScriptBuf> = scripts.iter().filter(|s| !out.contains_key(*s)).collect();
    let calls: Vec<(String, Value)> =
        todo.iter().map(|s| ("blockchain.scripthash.get_history".to_string(), json!([scripthash(s)]))).collect();
    let results = el.batch(&calls)?;
    for (s, r) in todo.into_iter().zip(results) {
        let mut h = History { confirmed: Vec::new(), unconfirmed: 0 };
        for e in r.as_array().ok_or("get_history: not a list")? {
            let txid = e.get("tx_hash").and_then(Value::as_str).ok_or("get_history: no tx_hash")?;
            let txid = Txid::from_str(txid).map_err(|_| "get_history: bad tx_hash")?;
            let height = e.get("height").and_then(Value::as_i64).ok_or("get_history: no height")?;
            if height >= 1 && height <= i64::from(tip_height) {
                h.confirmed.push((txid, height as u32));
            } else {
                // Mempool entries (0 or -1), or a block above the tip read at the start.
                h.unconfirmed += 1;
            }
        }
        out.insert(s.clone(), h);
    }
    Ok(())
}

fn fetch_txs(el: &mut Electrum, txids: &BTreeSet<Txid>, out: &mut BTreeMap<Txid, Transaction>) -> Result<(), String> {
    let todo: Vec<&Txid> = txids.iter().filter(|t| !out.contains_key(*t)).collect();
    let calls: Vec<(String, Value)> =
        todo.iter().map(|t| ("blockchain.transaction.get".to_string(), json!([t.to_string()]))).collect();
    let results = el.batch(&calls)?;
    for (t, r) in todo.into_iter().zip(results) {
        let hex = r.as_str().ok_or("transaction.get: not hex")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "transaction.get: not hex")?;
        let tx: Transaction =
            bitcoin::consensus::deserialize(&bytes).map_err(|_| "transaction.get: not a transaction")?;
        if tx.compute_txid() != *t {
            return Err(format!("transaction.get: the server returned another transaction for {t}"));
        }
        if is_64_byte_transaction(&tx) {
            return Err(format!(
                "transaction.get: {t} is 64 bytes without its witness; a Merkle proof cannot vouch for it"
            ));
        }
        out.insert(*t, tx);
    }
    Ok(())
}

/// The outputs paying `s` in its confirmed history that no listed transaction spends.
fn unspent_of(
    hist: &BTreeMap<ScriptBuf, History>,
    txs: &BTreeMap<Txid, Transaction>,
    s: &ScriptBuf,
) -> Vec<(OutPoint, u64)> {
    let spent: BTreeSet<OutPoint> = txs.values().flat_map(|t| t.input.iter().map(|i| i.previous_output)).collect();
    let mut v = Vec::new();
    for (t, _) in &hist[s].confirmed {
        for (vout, out) in txs[t].output.iter().enumerate() {
            let op = OutPoint { txid: *t, vout: vout as u32 };
            if &out.script_pubkey == s && !spent.contains(&op) {
                v.push((op, out.value.to_sat()));
            }
        }
    }
    v
}

/// Writes the facts; returns a one-line summary.
pub fn facts(parsed: &[ParsedDescriptor], o: &LightOptions) -> Result<(Value, String), String> {
    let tip = wait_tip(&o.electrum, o.reach, o.wait_tip, Duration::from_secs(90))?;
    let mut el = Electrum::connect(&o.electrum, o.reach)?;
    let server = el.software()?;
    let genesis = el.header(0)?.block_hash();
    if genesis != bitcoin::constants::genesis_block(o.network).block_hash() {
        return Err(format!(
            "the electrum server's chain is not {}: its genesis block is {genesis}",
            network_name(o.network)
        ));
    }
    if el.tip()? != tip {
        return Err("the electrum server's tip moved; run again".to_string());
    }

    let mut hist: BTreeMap<ScriptBuf, History> = BTreeMap::new();
    let wallet = derive_wallet(parsed, o.gap_limit, &mut |scripts| {
        fetch_histories(&mut el, scripts, tip.height, &mut hist)?;
        Ok(scripts.iter().map(|s| !hist[s].confirmed.is_empty()).collect())
    })?;
    let wallet_scripts: BTreeSet<ScriptBuf> = wallet.iter().map(|w| w.script.clone()).collect();

    // The wallet's transactions, and its unspent outputs.
    let mut txs: BTreeMap<Txid, Transaction> = BTreeMap::new();
    let mut heights: BTreeMap<Txid, u32> = BTreeMap::new();
    let mut want: BTreeSet<Txid> = BTreeSet::new();
    for s in &wallet_scripts {
        for (t, h) in &hist[s].confirmed {
            want.insert(*t);
            heights.insert(*t, *h);
        }
    }
    fetch_txs(&mut el, &want, &mut txs)?;

    // Neighbour scripts of the scripts that hold unspent outputs.
    let mut neighbours: BTreeSet<ScriptBuf> = BTreeSet::new();
    if o.neighbours {
        for w in &wallet {
            if unspent_of(&hist, &txs, &w.script).is_empty() {
                continue;
            }
            for x in &w.keys {
                neighbours.extend(key_neighbours(x));
            }
            if let Some(inner) = &w.inner {
                neighbours.extend(script_neighbours(inner));
            }
        }
        neighbours.retain(|s| !wallet_scripts.contains(s));
        let list: Vec<ScriptBuf> = neighbours.iter().cloned().collect();
        fetch_histories(&mut el, &list, tip.height, &mut hist)?;
        let mut more = BTreeSet::new();
        for s in &neighbours {
            for (t, h) in &hist[s].confirmed {
                more.insert(*t);
                heights.insert(*t, *h);
            }
        }
        fetch_txs(&mut el, &more, &mut txs)?;
    }
    let neighbours_with_history = neighbours.iter().filter(|s| !hist[*s].confirmed.is_empty()).count();

    // Prevout scripts: the parents of every listed transaction.
    let listed: Vec<Txid> = txs.keys().copied().collect();
    let parents: BTreeSet<Txid> = txs
        .values()
        .flat_map(|t| t.input.iter().map(|i| i.previous_output))
        .filter(|op| !op.is_null())
        .map(|op| op.txid)
        .collect();
    let mut all = txs.clone();
    fetch_txs(&mut el, &parents, &mut all)?;

    let mut transactions = Vec::new();
    for t in &listed {
        let tx = &txs[t];
        let mut prevouts = Vec::new();
        for i in &tx.input {
            if i.previous_output.is_null() {
                prevouts.push(Value::Null);
            } else {
                let parent = &all[&i.previous_output.txid];
                let out = parent
                    .output
                    .get(i.previous_output.vout as usize)
                    .ok_or_else(|| format!("{t} spends a missing output"))?;
                prevouts.push(json!(out.script_pubkey.to_hex_string()));
            }
        }
        transactions.push(json!({
            "txid": t.to_string(),
            "height": heights[t],
            "hex": serialize_hex(tx),
            "prevout_scripts": prevouts,
        }));
    }
    let mut utxos = Vec::new();
    for s in &wallet_scripts {
        for (op, value) in unspent_of(&hist, &txs, s) {
            utxos.push(json!({
                "outpoint": op.to_string(),
                "script_pubkey": s.to_hex_string(),
                "value_sats": value,
                "height": heights[&op.txid],
            }));
        }
    }
    let merkle_checked = check_inclusion(&mut el, &heights)?;
    if el.tip()? != tip {
        return Err("the electrum server's tip moved during the scan; run again".to_string());
    }
    let unconfirmed: usize = hist.values().map(|h| h.unconfirmed).sum();
    let provenance = Provenance {
        mode: "light",
        server_kind: "electrum",
        server: o.electrum.clone(),
        software: Some(server.clone()),
        // The address actually connected to, not a second resolution of the name.
        remote: el.remote,
        scripts_asked: (wallet_scripts.len() + neighbours.len()) as u64,
        neighbour_scripts_asked: neighbours.len() as u64,
        merkle_proofs_checked: merkle_checked,
        unconfirmed_ignored: unconfirmed as u64,
    };
    let source = format!(
        "light mode: Electrum server {} ({server}), indexed by script, so the history is partial. \
         {} wallet scripts asked{}; {} calls, {} bytes received; {} unconfirmed history entries ignored. \
         The server saw every script asked.",
        o.electrum,
        wallet_scripts.len(),
        if o.neighbours {
            format!(
                ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
                neighbours.len(),
                neighbours_with_history
            )
        } else {
            ", no neighbour scripts".to_string()
        },
        el.calls,
        el.bytes_in,
        unconfirmed
    );
    let summary = format!(
        "light: tip {} ({}); {} wallet scripts, {} neighbour scripts, {} transactions listed and checked by Merkle proof, {} unspent outputs; {} electrum calls",
        tip.height,
        tip.hash,
        wallet_scripts.len(),
        neighbours.len(),
        transactions.len(),
        utxos.len(),
        el.calls
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(o.network),
        "tip": {"height": tip.height, "hash": tip.hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": utxos,
        "transactions": transactions,
    });
    Ok((facts, summary))
}
