//! The scan shared by the sources that index the chain by script: an Electrum server ([`crate::light`])
//! and an Esplora server ([`crate::esplora`]).
//!
//! The wallet's scripts are derived up to the gap limit, each script's confirmed history is listed
//! and every transaction in it is fetched, checked against its txid, and checked against the header
//! of the block the server names for it by a Merkle proof; a 64-byte transaction, which a proof
//! cannot tell from an inner node, is refused. Unspent outputs are computed from the confirmed
//! history alone, so a spend waiting in the mempool never hides an output and never counts. For the
//! scripts that hold unspent outputs, the "neighbour" scripts are asked too: the other encodings and
//! wrappers of the same keys (P2PK, P2PKH, P2WPKH, P2SH-P2WPKH, an untweaked P2TR) and of the same
//! script (P2SH, P2WSH, P2SH-P2WSH). The parents of every listed transaction are fetched for the
//! scripts their spent outputs carry, unless the server gives those scripts itself (a node, from
//! its undo data).

use std::collections::{BTreeMap, BTreeSet};

use bitcoin::block::Header;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::derive::{derive_wallet, key_neighbours, script_neighbours};
use crate::merkle::{is_64_byte_transaction, proves_inclusion};

/// A script's history as a server lists it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct History {
    /// Confirmed entries at or below the tip: the transaction and the height of its block.
    pub confirmed: Vec<(Txid, u32)>,
    /// Entries left out: in the mempool, or in a block above the tip read at the start.
    pub unconfirmed: usize,
}

/// A server that lists the history of a script.
pub trait ScriptIndex {
    /// The history of each script, in the order given, at `tip_height`.
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String>;
    /// The serialized transactions, in the order given; [`scan`] checks each against its txid.
    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String>;
    /// The header of the block at `height` on the server's chain.
    fn header(&mut self, height: u32) -> Result<Header, String>;
    /// Whether the server's proof puts `txid` in the block at `height`, whose header is `header`.
    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &Header) -> Result<bool, String>;
    /// The scripts of the outputs `tx` spends (`None` for a coinbase input), when the server gives
    /// them without the parent transactions (a node, from the block's undo data). `Ok(None)`, the
    /// default: [`scan`] fetches the parents with [`ScriptIndex::raw_transactions`].
    fn prevout_scripts(&mut self, _tx: &Transaction, _height: u32) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
        Ok(None)
    }
}

/// Whether the Merkle branch `branch` puts `txid` at `position` under `header`'s Merkle root.
pub fn branch_proves(txid: &Txid, position: u64, branch: &[[u8; 32]], header: &Header) -> bool {
    proves_inclusion(txid, position, branch, &header.merkle_root)
}

/// What a scan found, for the facts document.
#[derive(Clone, Debug, PartialEq)]
pub struct Scanned {
    /// The `transactions` member: every listed transaction, its height, its hex and the scripts of
    /// the outputs it spends.
    pub transactions: Vec<Value>,
    /// The `utxos` member: the wallet's unspent outputs.
    pub utxos: Vec<Value>,
    pub wallet_scripts: usize,
    pub neighbour_scripts: usize,
    pub neighbours_with_history: usize,
    /// Listed transactions checked by a Merkle proof (all of them).
    pub merkle_checked: u64,
    /// History entries left out because they were not confirmed at the tip.
    pub unconfirmed: u64,
}

/// Lists the wallet's scripts, their transactions and their unspent outputs at `tip_height`.
pub fn scan<I: ScriptIndex>(
    ix: &mut I,
    parsed: &[ParsedDescriptor],
    gap_limit: u32,
    neighbours: bool,
    tip_height: u32,
) -> Result<Scanned, String> {
    let mut hist: BTreeMap<ScriptBuf, History> = BTreeMap::new();
    let wallet = derive_wallet(parsed, gap_limit, &mut |scripts| {
        fetch_histories(ix, scripts, tip_height, &mut hist)?;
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
            note_height(&mut heights, *t, *h)?;
        }
    }
    fetch_txs(ix, &want, &mut txs)?;

    // Neighbour scripts of the scripts that hold unspent outputs.
    let mut near: BTreeSet<ScriptBuf> = BTreeSet::new();
    if neighbours {
        for w in &wallet {
            if unspent_of(&hist, &txs, &w.script).is_empty() {
                continue;
            }
            for x in &w.keys {
                near.extend(key_neighbours(x));
            }
            if let Some(inner) = &w.inner {
                near.extend(script_neighbours(inner));
            }
        }
        near.retain(|s| !wallet_scripts.contains(s));
        let list: Vec<ScriptBuf> = near.iter().cloned().collect();
        fetch_histories(ix, &list, tip_height, &mut hist)?;
        let mut more = BTreeSet::new();
        for s in &near {
            for (t, h) in &hist[s].confirmed {
                more.insert(*t);
                note_height(&mut heights, *t, *h)?;
            }
        }
        fetch_txs(ix, &more, &mut txs)?;
    }
    let neighbours_with_history = near.iter().filter(|s| !hist[*s].confirmed.is_empty()).count();

    // Prevout scripts: given by the server, or read from the parents of the listed transactions.
    let listed: Vec<Txid> = txs.keys().copied().collect();
    let mut given: BTreeMap<Txid, Vec<Option<ScriptBuf>>> = BTreeMap::new();
    for t in &listed {
        if let Some(scripts) = ix.prevout_scripts(&txs[t], heights[t])? {
            let tx = &txs[t];
            let shaped = scripts.len() == tx.input.len()
                && tx.input.iter().zip(&scripts).all(|(i, s)| i.previous_output.is_null() == s.is_none());
            if !shaped {
                return Err(format!("the server's spent outputs of {t} do not match its inputs"));
            }
            given.insert(*t, scripts);
        }
    }
    let parents: BTreeSet<Txid> = txs
        .iter()
        .filter(|(t, _)| !given.contains_key(*t))
        .flat_map(|(_, tx)| tx.input.iter().map(|i| i.previous_output))
        .filter(|op| !op.is_null())
        .map(|op| op.txid)
        .collect();
    let mut all = txs.clone();
    fetch_txs(ix, &parents, &mut all)?;

    let mut transactions = Vec::new();
    for t in &listed {
        let tx = &txs[t];
        let mut prevouts = Vec::new();
        for (n, i) in tx.input.iter().enumerate() {
            if i.previous_output.is_null() {
                prevouts.push(Value::Null);
            } else if let Some(scripts) = given.get(t) {
                let s = scripts[n].as_ref().ok_or_else(|| format!("{t}: no spent output for input {n}"))?;
                prevouts.push(json!(s.to_hex_string()));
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
    let merkle_checked = check_inclusion(ix, &heights)?;
    Ok(Scanned {
        transactions,
        utxos,
        wallet_scripts: wallet_scripts.len(),
        neighbour_scripts: near.len(),
        neighbours_with_history,
        merkle_checked,
        unconfirmed: hist.values().map(|h| h.unconfirmed as u64).sum(),
    })
}

/// A transaction listed under two scripts must be at one height.
fn note_height(heights: &mut BTreeMap<Txid, u32>, t: Txid, h: u32) -> Result<(), String> {
    match heights.insert(t, h) {
        Some(before) if before != h => {
            Err(format!("the server puts {t} at height {before} under one script and at {h} under another"))
        }
        _ => Ok(()),
    }
}

fn fetch_histories<I: ScriptIndex>(
    ix: &mut I,
    scripts: &[ScriptBuf],
    tip_height: u32,
    out: &mut BTreeMap<ScriptBuf, History>,
) -> Result<(), String> {
    let todo: Vec<&ScriptBuf> = scripts.iter().filter(|s| !out.contains_key(*s)).collect();
    let answers = ix.histories(&todo, tip_height)?;
    if answers.len() != todo.len() {
        return Err("the server's answer misses a script's history".to_string());
    }
    for (s, h) in todo.into_iter().zip(answers) {
        out.insert(s.clone(), h);
    }
    Ok(())
}

fn fetch_txs<I: ScriptIndex>(
    ix: &mut I,
    txids: &BTreeSet<Txid>,
    out: &mut BTreeMap<Txid, Transaction>,
) -> Result<(), String> {
    let todo: Vec<&Txid> = txids.iter().filter(|t| !out.contains_key(*t)).collect();
    let answers = ix.raw_transactions(&todo)?;
    if answers.len() != todo.len() {
        return Err("the server's answer misses a transaction".to_string());
    }
    for (t, bytes) in todo.into_iter().zip(answers) {
        let tx: Transaction = bitcoin::consensus::deserialize(&bytes)
            .map_err(|_| format!("the server's answer for {t} is not a transaction"))?;
        if tx.compute_txid() != *t {
            return Err(format!("the server returned another transaction for {t}"));
        }
        if is_64_byte_transaction(&tx) {
            return Err(format!("{t} is 64 bytes without its witness; a Merkle proof cannot vouch for it"));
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
    v.sort();
    v.dedup();
    v
}

/// Checks every listed transaction against its block header by a Merkle proof.
fn check_inclusion<I: ScriptIndex>(ix: &mut I, heights: &BTreeMap<Txid, u32>) -> Result<u64, String> {
    let mut headers: BTreeMap<u32, Header> = BTreeMap::new();
    let mut checked = 0u64;
    for (txid, height) in heights {
        if !headers.contains_key(height) {
            headers.insert(*height, ix.header(*height)?);
        }
        let header = headers[height];
        if !ix.proves_inclusion(txid, *height, &header)? {
            return Err(format!("the server's Merkle proof does not put {txid} in the block at height {height}"));
        }
        checked += 1;
    }
    Ok(checked)
}
