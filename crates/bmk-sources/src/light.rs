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
//!
//! The scan itself ([`crate::script_scan`]) is shared with the Esplora source ([`crate::esplora`]).

use std::str::FromStr;
use std::time::Duration;

use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, Network, ScriptBuf, Txid};
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::electrum::{scripthash, wait_tip, Electrum};
use crate::script_scan::{branch_proves, scan, History, ScriptIndex};
use crate::{Provenance, Reach};

pub struct LightOptions {
    pub electrum: String,
    pub reach: Reach,
    pub network: Network,
    pub gap_limit: u32,
    pub neighbours: bool,
    pub wait_tip: Option<BlockHash>,
}

impl ScriptIndex for Electrum {
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String> {
        let calls: Vec<(String, Value)> =
            scripts.iter().map(|s| ("blockchain.scripthash.get_history".to_string(), json!([scripthash(s)]))).collect();
        let mut out = Vec::with_capacity(scripts.len());
        for r in self.batch(&calls)? {
            let mut h = History::default();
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
            out.push(h);
        }
        Ok(out)
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        let calls: Vec<(String, Value)> =
            txids.iter().map(|t| ("blockchain.transaction.get".to_string(), json!([t.to_string()]))).collect();
        self.batch(&calls)?
            .into_iter()
            .map(|r| {
                let hex = r.as_str().ok_or("transaction.get: not hex")?;
                Vec::<u8>::from_hex(hex).map_err(|_| "transaction.get: not hex".to_string())
            })
            .collect()
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        Electrum::header(self, height)
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let v = self.call("blockchain.transaction.get_merkle", json!([txid.to_string(), height]))?;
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
        Ok(branch_proves(txid, pos, &branch, header))
    }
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

    let found = scan(&mut el, parsed, o.gap_limit, o.neighbours, tip.height)?;
    if el.tip()? != tip {
        return Err("the electrum server's tip moved during the scan; run again".to_string());
    }
    let provenance = Provenance {
        mode: "light",
        server_kind: "electrum",
        server: o.electrum.clone(),
        software: Some(server.clone()),
        // The address actually connected to, not a second resolution of the name.
        remote: el.remote,
        scripts_asked: (found.wallet_scripts + found.neighbour_scripts) as u64,
        neighbour_scripts_asked: found.neighbour_scripts as u64,
        merkle_proofs_checked: found.merkle_checked,
        unconfirmed_ignored: found.unconfirmed,
    };
    let source = format!(
        "light mode: Electrum server {} ({server}), indexed by script, so the history is partial. \
         {} wallet scripts asked{}; {} calls, {} bytes received; {} unconfirmed history entries ignored. \
         The server saw every script asked.",
        o.electrum,
        found.wallet_scripts,
        if o.neighbours {
            format!(
                ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
                found.neighbour_scripts, found.neighbours_with_history
            )
        } else {
            ", no neighbour scripts".to_string()
        },
        el.calls,
        el.bytes_in,
        found.unconfirmed
    );
    let summary = format!(
        "light: tip {} ({}); {} wallet scripts, {} neighbour scripts, {} transactions listed and checked by Merkle proof, {} unspent outputs; {} electrum calls",
        tip.height,
        tip.hash,
        found.wallet_scripts,
        found.neighbour_scripts,
        found.transactions.len(),
        found.utxos.len(),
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
        "utxos": found.utxos,
        "transactions": found.transactions,
    });
    Ok((facts, summary))
}
