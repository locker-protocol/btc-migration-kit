//! Full mode: chain facts from the local index of the whole best chain.
//!
//! Every confirmed transaction from the first block to the tip was examined
//! and every confirmed spend is counted, so the facts say `history: complete`
//! and a hash-committed output with no evidence can be `EXPOSED_ON_SPEND`.
//! The facts carry, for the wallet's scripts, their unspent outputs, their
//! transaction and spend counts, and the raw transactions that published a
//! key or revealed a script or leaf matching one of their commitments: the kit
//! extracts that evidence again itself.

use std::collections::BTreeSet;

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Network, ScriptBuf, Txid};
use bmk_core::classify::derived_lookups;
use bmk_core::facts_json::network_name;
use bmk_core::{recognize, ChainFacts};
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::derive::derive_wallet;
use crate::index::Replayed;
use crate::Provenance;

pub fn facts(
    parsed: &[ParsedDescriptor],
    r: &Replayed,
    gap_limit: u32,
    rest_addr: &str,
    network: Network,
    remote: bool,
) -> Result<(Value, String), String> {
    let wallet = derive_wallet(parsed, gap_limit, &mut |scripts| Ok(scripts.iter().map(|s| r.used(s)).collect()))?;
    let mut seen: BTreeSet<ScriptBuf> = BTreeSet::new();
    let mut scripts = Vec::new();
    let mut utxos = Vec::new();
    let mut evidence_txs: BTreeSet<Txid> = BTreeSet::new();
    let mut lookups = 0u64;
    for w in &wallet {
        if !seen.insert(w.script.clone()) {
            continue;
        }
        if let Some(n) = r.tx_counts.get(&w.script) {
            let mut entry = json!({"script_pubkey": w.script.to_hex_string(), "tx_count": n});
            if let Some(s) = r.spends.get(&w.script).filter(|s| s.count > 0) {
                entry["spend_count"] = json!(s.count);
                if let Some(f) = s.first {
                    entry["first_spend"] = json!({"txid": f.txid.to_string(), "height": f.height});
                }
            }
            scripts.push(entry);
        }
        let Some(outs) = r.utxos.get(&w.script) else { continue };
        for (op, value, height) in outs {
            utxos.push(json!({
                "outpoint": op.to_string(),
                "script_pubkey": w.script.to_hex_string(),
                "value_sats": value.to_sat(),
                "height": height,
            }));
        }
        for (_, q) in derived_lookups(&recognize(w.script.as_bytes())) {
            lookups += 1;
            if let Some(at) = r.evidence.lookup(&q).and_then(|s| s.at) {
                evidence_txs.insert(at.txid);
            }
        }
    }
    let mut transactions = Vec::new();
    for t in &evidence_txs {
        let (height, tx, prevouts) = &r.txs[t];
        let prevouts: Vec<Value> =
            prevouts.iter().map(|p| p.as_ref().map_or(Value::Null, |s| json!(s.to_hex_string()))).collect();
        transactions.push(json!({
            "txid": t.to_string(),
            "height": height,
            "hex": serialize_hex(tx),
            "prevout_scripts": prevouts,
        }));
    }
    let provenance = Provenance {
        mode: "full",
        server_kind: "bitcoin-core-rest",
        server: rest_addr.to_string(),
        software: None,
        remote,
        // The index reads whole blocks: the node is never asked about a script.
        scripts_asked: 0,
        neighbour_scripts_asked: 0,
        merkle_proofs_checked: 0,
        unconfirmed_ignored: 0,
    };
    let source = format!(
        "full mode: local index of every block of the node's best chain, 0 to {}, read from Bitcoin Core's \
         REST interface at {rest_addr} (/rest/block and /rest/spenttxouts; the spent outputs checked against the \
         outputs replayed); {} transactions examined, every confirmed spend counted; stored block hashes compared \
         with the node's best chain at each sync, so blocks reorganised away are dropped. No script was asked of the node.",
        r.tip.height, r.transactions
    );
    let summary = format!(
        "full: tip {} ({}); {} wallet scripts, {} with history, {} unspent outputs, {} commitment lookups, {} evidence transactions listed",
        r.tip.height,
        r.tip.hash,
        seen.len(),
        scripts.len(),
        utxos.len(),
        lookups,
        transactions.len()
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": r.tip.height, "hash": r.tip.hash.to_string()},
        "history": "complete",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": utxos,
        "scripts": scripts,
        "transactions": transactions,
    });
    Ok((facts, summary))
}
