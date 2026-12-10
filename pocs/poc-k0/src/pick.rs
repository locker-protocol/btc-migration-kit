//! Chooses public test addresses by reading the block range: outputs created
//! in it, and what the range shows of their spends and of their commitments.
//! Each candidate is then checked against a server (test network only), so
//! that the chosen address still holds a confirmed unspent output.

use bitcoin::{Address, Network, ScriptBuf};
use bmk_core::script::{recognize, ScriptType};
use bmk_core::Lookup;
use serde_json::{json, Value};

use crate::chain::{lookup_key, RangeData, SpkInfo};
use crate::esplora::Esplora;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    SpentP2wpkh,
    NeverSpentP2wpkh,
    DerivedOnly,
    Taproot,
    SpentP2wsh,
    SpentP2pkh,
}

fn commitments(spk: &[u8]) -> Vec<Lookup> {
    match recognize(spk) {
        ScriptType::P2pkh { key_hash } | ScriptType::P2wpkh { key_hash } => vec![Lookup::KeyHash(key_hash)],
        ScriptType::P2sh { script_hash } => vec![
            Lookup::ScriptHash(script_hash),
            Lookup::WrappedScriptHash(script_hash),
            Lookup::WrappedKeyHash(script_hash),
        ],
        ScriptType::P2wsh { script_sha256 } => vec![Lookup::ScriptSha256(script_sha256)],
        _ => Vec::new(),
    }
}

fn kinds_of(spk: &ScriptBuf, info: &SpkInfo, range: &RangeData) -> Vec<Kind> {
    let in_filter = commitments(spk.as_bytes()).iter().any(|l| range.entries.contains_key(&lookup_key(l)));
    let refunded = info.first_spent.as_ref().is_some_and(|(h, _)| info.last_funded > *h);
    let mut out = Vec::new();
    match recognize(spk.as_bytes()) {
        ScriptType::P2wpkh { .. } => {
            if info.spent > 0 && refunded {
                out.push(Kind::SpentP2wpkh);
            }
            if info.spent == 0 && !in_filter {
                out.push(Kind::NeverSpentP2wpkh);
            }
            if info.spent == 0 && in_filter {
                out.push(Kind::DerivedOnly);
            }
        }
        ScriptType::P2pkh { .. } => {
            if info.spent > 0 && refunded {
                out.push(Kind::SpentP2pkh);
            }
            if info.spent == 0 && in_filter {
                out.push(Kind::DerivedOnly);
            }
        }
        ScriptType::P2sh { .. } => {
            if info.spent == 0 && in_filter {
                out.push(Kind::DerivedOnly);
            }
        }
        ScriptType::P2wsh { .. } => {
            if info.spent > 0 && refunded {
                out.push(Kind::SpentP2wsh);
            }
        }
        ScriptType::P2tr { .. } => out.push(Kind::Taproot),
        _ => {}
    }
    out
}

fn accept(kind: Kind, spent: u64, utxos: usize, tx_count: u64) -> bool {
    let small = (1..=10).contains(&utxos) && tx_count <= 60;
    match kind {
        Kind::SpentP2wpkh | Kind::SpentP2wsh | Kind::SpentP2pkh => small && spent > 0,
        Kind::NeverSpentP2wpkh | Kind::DerivedOnly => small && spent == 0,
        Kind::Taproot => small,
    }
}

pub fn pick(range: &RangeData, network: Network, esplora: &Esplora, max_checks: usize) -> Result<Value, String> {
    let wanted = [
        Kind::SpentP2wpkh,
        Kind::SpentP2wsh,
        Kind::SpentP2pkh,
        Kind::NeverSpentP2wpkh,
        Kind::DerivedOnly,
        Kind::Taproot,
    ];
    let mut candidates: Vec<(Kind, u32, String, ScriptBuf, SpkInfo)> = Vec::new();
    let mut counts = std::collections::BTreeMap::new();
    for (spk, info) in &range.spk {
        if info.funded == 0 || info.funded > 4 {
            continue;
        }
        for k in kinds_of(spk, info, range) {
            *counts.entry(format!("{k:?}")).or_insert(0u64) += 1;
            let first = info.first_funded.as_ref().map(|f| f.0).unwrap_or(0);
            candidates.push((k, first, spk.to_hex_string(), spk.clone(), info.clone()));
        }
    }
    // Deterministic order: latest funding first (most likely still unspent), then the script.
    candidates.sort_by(|a, b| (b.1, &a.2).cmp(&(a.1, &b.2)));
    let mut chosen = Vec::new();
    for kind in wanted {
        let mut checked = 0;
        for (k, _, _, spk, info) in candidates.iter().filter(|c| c.0 == kind) {
            if checked >= max_checks {
                break;
            }
            let Ok(address) = Address::from_script(spk, network) else { continue };
            let address = address.to_string();
            checked += 1;
            let stats = esplora.get_json(&format!("/address/{address}"))?;
            let cs = &stats["chain_stats"];
            let spent = cs["spent_txo_count"].as_u64().unwrap_or(0);
            let tx_count = cs["tx_count"].as_u64().unwrap_or(0);
            let utxo = esplora.get_json(&format!("/address/{address}/utxo"))?;
            let confirmed: Vec<&Value> = utxo
                .as_array()
                .map(|a| a.iter().filter(|u| u["status"]["confirmed"].as_bool() == Some(true)).collect())
                .unwrap_or_default();
            if accept(*k, spent, confirmed.len(), tx_count) {
                chosen.push(json!({
                    "kind": format!("{k:?}"),
                    "address": address,
                    "script_type": recognize(spk.as_bytes()).name(),
                    "range": {
                        "funded": info.funded,
                        "first_funded": info.first_funded.as_ref().map(|f| json!({"height": f.0, "outpoint": f.1})),
                        "spent": info.spent,
                        "first_spent": info.first_spent.as_ref().map(|f| json!({"height": f.0, "txid": f.1})),
                    },
                    "server": {"spent_txo_count": spent, "tx_count": tx_count, "confirmed_unspent_outputs": confirmed.len()},
                }));
                break;
            }
        }
    }
    Ok(json!({"candidates_by_kind": counts, "chosen": chosen}))
}
