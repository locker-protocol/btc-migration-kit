//! Utxo-set mode: the wallet's unspent outputs read from Bitcoin Core's UTXO set
//! (`scantxoutset`, RPC with the node's cookie), at the node's tip.
//!
//! The UTXO set holds no history: no spend, no published key, no revealed script. The facts
//! therefore say `history: partial`, and the scan gives `EXPOSED_AT_REST` only where the output
//! itself shows a key (P2PK, bare multisig, P2TR) and `UNDETERMINED` for hash-committed outputs.
//! What the mode gives is fast: one pass over the UTXO set per batch of scripts, no index to
//! build; and a second, independent reading of the unspent outputs that the full mode's index
//! computes from the blocks.
//!
//! Each script is sent to the node as a `raw()` descriptor, derived by the kit's own code with the
//! scan's gap limit; a script counts as used when it holds an unspent output (an address emptied
//! long ago looks unused here). Every call must report the same tip, or the facts are refused.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

use bitcoin::{BlockHash, Network, OutPoint, ScriptBuf, Txid};
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::derive::derive_wallet;
use crate::rpc::Rpc;
use crate::{network_of_chain, Provenance};

/// Satoshis of an amount in bitcoins as Bitcoin Core writes it (8 decimals). Every valid amount
/// (at most 21 million coins, 2.1e15 satoshis) is below 2^53, so the conversion is exact.
fn sats(amount: &Value) -> Result<u64, String> {
    let btc = amount.as_f64().ok_or("scantxoutset: an amount is not a number")?;
    if !(0.0..=21_000_000.0).contains(&btc) {
        return Err("scantxoutset: an amount is out of range".to_string());
    }
    Ok((btc * 1e8).round() as u64)
}

struct Unspent {
    outpoint: OutPoint,
    script: ScriptBuf,
    value: u64,
    height: u32,
}

/// One `scantxoutset` over `scripts`: the node's tip and the unspent outputs of those scripts.
fn scan(rpc: &mut Rpc, scripts: &[ScriptBuf]) -> Result<((u32, BlockHash), Vec<Unspent>), String> {
    let descriptors: Vec<Value> = scripts.iter().map(|s| json!(format!("raw({})", s.to_hex_string()))).collect();
    let r = rpc.call("scantxoutset", json!(["start", descriptors]))?;
    if r.get("success").and_then(Value::as_bool) != Some(true) {
        return Err("scantxoutset did not complete (another scan running, or aborted)".to_string());
    }
    let height = r.get("height").and_then(Value::as_u64).ok_or("scantxoutset: no height")?;
    let height = u32::try_from(height).map_err(|_| "scantxoutset: height out of range")?;
    let best = r.get("bestblock").and_then(Value::as_str).ok_or("scantxoutset: no bestblock")?;
    let best = BlockHash::from_str(best).map_err(|_| "scantxoutset: bad bestblock")?;
    let asked: BTreeSet<&ScriptBuf> = scripts.iter().collect();
    let mut out = Vec::new();
    for u in r.get("unspents").and_then(Value::as_array).ok_or("scantxoutset: no unspents")? {
        let txid = u.get("txid").and_then(Value::as_str).ok_or("scantxoutset: an unspent has no txid")?;
        let txid = Txid::from_str(txid).map_err(|_| "scantxoutset: bad txid")?;
        let vout = u.get("vout").and_then(Value::as_u64).ok_or("scantxoutset: an unspent has no vout")?;
        let vout = u32::try_from(vout).map_err(|_| "scantxoutset: vout out of range")?;
        let spk = u.get("scriptPubKey").and_then(Value::as_str).ok_or("scantxoutset: an unspent has no script")?;
        let script = ScriptBuf::from_hex(spk).map_err(|_| "scantxoutset: a script is not hex")?;
        if !asked.contains(&script) {
            return Err(format!("scantxoutset returned {txid}:{vout}, whose script was not asked"));
        }
        let at = u.get("height").and_then(Value::as_u64).ok_or("scantxoutset: an unspent has no height")?;
        let at = u32::try_from(at).map_err(|_| "scantxoutset: height out of range")?;
        if at == 0 || at > height {
            return Err(format!("scantxoutset: {txid}:{vout} has height {at}, outside 1 to the tip {height}"));
        }
        out.push(Unspent {
            outpoint: OutPoint { txid, vout },
            script,
            value: sats(u.get("amount").unwrap_or(&Value::Null))?,
            height: at,
        });
    }
    Ok(((height, best), out))
}

/// Writes the facts; returns a one-line summary.
pub fn facts(
    parsed: &[ParsedDescriptor],
    rpc: &mut Rpc,
    network: Network,
    gap_limit: u32,
) -> Result<(Value, String), String> {
    let info = rpc.call("getblockchaininfo", json!([]))?;
    let chain = info.get("chain").and_then(Value::as_str).ok_or("getblockchaininfo: no chain")?.to_string();
    if network_of_chain(&chain) != Some(network) {
        return Err(format!("the node runs {chain}, not the network asked"));
    }
    let software = rpc
        .call("getnetworkinfo", json!([]))
        .ok()
        .and_then(|v| v.get("subversion").and_then(Value::as_str).map(str::to_string));

    let mut tip: Option<(u32, BlockHash)> = None;
    let mut unspent: BTreeMap<OutPoint, Unspent> = BTreeMap::new();
    let mut holding: BTreeSet<ScriptBuf> = BTreeSet::new();
    let mut scans = 0u64;
    let mut asked: BTreeSet<ScriptBuf> = BTreeSet::new();
    derive_wallet(parsed, gap_limit, &mut |scripts| {
        let todo: Vec<ScriptBuf> = scripts.iter().filter(|s| !asked.contains(*s)).cloned().collect();
        if !todo.is_empty() {
            let (at, found) = scan(rpc, &todo)?;
            scans += 1;
            match tip {
                Some(t) if t != at => {
                    return Err(format!("the node's tip moved between two scans ({} then {}); run again", t.0, at.0))
                }
                _ => tip = Some(at),
            }
            asked.extend(todo);
            for u in found {
                holding.insert(u.script.clone());
                unspent.insert(u.outpoint, u);
            }
        }
        Ok(scripts.iter().map(|s| holding.contains(s)).collect())
    })?;
    let (height, hash) = tip.ok_or("no script to scan")?;

    let utxos: Vec<Value> = unspent
        .values()
        .map(|u| {
            json!({
                "outpoint": u.outpoint.to_string(),
                "script_pubkey": u.script.to_hex_string(),
                "value_sats": u.value,
                "height": u.height,
            })
        })
        .collect();
    let provenance = Provenance {
        mode: "utxo-set",
        server_kind: "bitcoin-core-rpc",
        server: rpc.addr().to_string(),
        software: software.clone(),
        remote: rpc.remote,
        scripts_asked: asked.len() as u64,
        neighbour_scripts_asked: 0,
        merkle_proofs_checked: 0,
        unconfirmed_ignored: 0,
    };
    let source = format!(
        "utxo-set mode: Bitcoin Core's UTXO set at {} ({}), read by scantxoutset over RPC at {}; {} scripts asked in \
         {scans} scan(s). The UTXO set holds no history: no spend, no published key, no revealed script, so the \
         history is partial.",
        height,
        software.as_deref().unwrap_or("software not named"),
        rpc.addr(),
        asked.len()
    );
    let summary = format!(
        "utxo-set: tip {height} ({hash}); {} scripts asked in {scans} scan(s), {} unspent outputs",
        asked.len(),
        utxos.len()
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": height, "hash": hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": utxos,
    });
    Ok((facts, summary))
}
