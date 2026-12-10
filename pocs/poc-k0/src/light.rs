//! Light mode: the kit's `scan`, fed by public Esplora servers.
//!
//! The first server answers; every other one is asked the same questions and
//! the answers are compared. The facts are written in the kit's own format
//! (`chain-facts/1`, `history: partial`), parsed by the kit's parser and
//! classified by the kit's scan, so BIP 362's fail-closed rule applies
//! unchanged: a hash-committed output with no spend and no published key in
//! what the server returned is `UNDETERMINED`, never `EXPOSED_ON_SPEND`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use bitcoin::hex::DisplayHex;
use bitcoin::Network;
use bmk_core::facts_json::{network_name, parse_facts};
use bmk_inputs::addresses::{parse_address_list, AddressEntry};
use bmk_scan::canonical::report_digest;
use bmk_scan::{scan, Declarations, FactsInfo, ScanInput, ScanOptions};
use serde_json::{json, Value};

use crate::esplora::Esplora;

/// What one server says about one address.
#[derive(Clone, Debug, PartialEq, Eq)]
struct View {
    funded: u64,
    spent: u64,
    tx_count: u64,
    /// Confirmed unspent outputs at or below the pinned tip: (txid, vout, value, height).
    utxos: BTreeSet<(String, u32, u64, u32)>,
}

fn view(s: &Esplora, address: &str, tip: u32) -> Result<View, String> {
    let info = s.get_json(&format!("/address/{address}"))?;
    let cs = &info["chain_stats"];
    let n = |k: &str| cs[k].as_u64().ok_or_else(|| format!("{}: chain_stats.{k} missing", s.host()));
    let list = s.get_json(&format!("/address/{address}/utxo"))?;
    let mut utxos = BTreeSet::new();
    for u in list.as_array().ok_or("utxo list: not an array")? {
        if u["status"]["confirmed"].as_bool() != Some(true) {
            continue;
        }
        let height = u["status"]["block_height"].as_u64().ok_or("utxo: no height")? as u32;
        if height > tip {
            continue;
        }
        utxos.insert((
            u["txid"].as_str().ok_or("utxo: no txid")?.to_string(),
            u["vout"].as_u64().ok_or("utxo: no vout")? as u32,
            u["value"].as_u64().ok_or("utxo: no value")?,
            height,
        ));
    }
    Ok(View { funded: n("funded_txo_count")?, spent: n("spent_txo_count")?, tx_count: n("tx_count")?, utxos })
}

/// Confirmed transactions at or below `tip` that spend an output with
/// `spk_hex`, from the first pages of the address history (newest first).
fn spends(s: &Esplora, address: &str, spk_hex: &str, tip: u32, tx_count: u64) -> Result<(Vec<(u32, String, Value)>, bool), String> {
    let mut found = Vec::new();
    let mut last_seen: Option<String> = None;
    let mut seen = 0u64;
    let mut exhausted = false;
    for _page in 0..4 {
        let path = match &last_seen {
            None => format!("/address/{address}/txs/chain"),
            Some(t) => format!("/address/{address}/txs/chain/{t}"),
        };
        let page = s.get_json(&path)?;
        let arr = page.as_array().ok_or("history: not an array")?;
        for tx in arr {
            seen += 1;
            let height = tx["status"]["block_height"].as_u64().unwrap_or(u64::MAX);
            if height > u64::from(tip) {
                continue;
            }
            let spends_it = tx["vin"]
                .as_array()
                .is_some_and(|vin| vin.iter().any(|v| v["prevout"]["scriptpubkey"].as_str() == Some(spk_hex)));
            if spends_it {
                found.push((height as u32, tx["txid"].as_str().unwrap_or_default().to_string(), tx.clone()));
            }
        }
        if arr.len() < 25 || seen >= tx_count {
            exhausted = true;
            break;
        }
        last_seen = arr.last().and_then(|t| t["txid"].as_str()).map(str::to_string);
    }
    found.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    Ok((found, exhausted))
}

struct Gathered {
    tip: u32,
    tip_hash: String,
    /// Each server's own tip height when the questions started.
    heights: Vec<u32>,
    views: Vec<Vec<Result<View, String>>>,
}

fn tip_heights(sources: &[Esplora]) -> Result<Vec<u32>, String> {
    let mut heights = Vec::new();
    for s in sources {
        let h: u32 = s.get_text("/blocks/tip/height")?.parse().map_err(|_| format!("{}: tip height", s.host()))?;
        heights.push(h);
    }
    Ok(heights)
}

fn gather(sources: &[Esplora], entries: &[AddressEntry]) -> Result<Gathered, String> {
    let heights = tip_heights(sources)?;
    // The lowest tip every server has, and its hash, which they must agree on.
    let tip = *heights.iter().min().expect("at least one source");
    let mut tip_hash = String::new();
    for s in sources {
        let h = s.get_text(&format!("/block-height/{tip}"))?;
        if tip_hash.is_empty() {
            tip_hash = h;
        } else if h != tip_hash {
            return Err(format!("the servers disagree on the block at height {tip}: a fork, or a server is wrong"));
        }
    }
    let views = entries.iter().map(|e| sources.iter().map(|s| view(s, &e.address, tip)).collect()).collect();
    Ok(Gathered { tip, tip_hash, heights, views })
}

pub struct LightOut {
    pub summary: Value,
}

pub fn light_scan(
    network: Network,
    address_file: &Path,
    sources: &[Esplora],
    facts_out: &Path,
    crosscheck_out: &Path,
    report_out: &Path,
) -> Result<LightOut, String> {
    let bytes = std::fs::read(address_file).map_err(|e| format!("{}: {e}", address_file.display()))?;
    let file_sha256 = bmk_core::hashes::sha256(&bytes).to_lower_hex_string();
    let text = String::from_utf8(bytes).map_err(|_| "address list: not UTF-8")?;
    let entries = parse_address_list(&text, network, "address list 1").map_err(|e| e.to_string())?;
    if entries.is_empty() {
        return Err("address list: no address".into());
    }

    // Query, then read the tips again: if a server moved past the pinned tip
    // while answering, ask everything again once.
    let mut g = gather(sources, &entries)?;
    let mut tip_note = None;
    for attempt in 0..2 {
        let moved = tip_heights(sources)? != g.heights;
        if !moved {
            break;
        }
        if attempt == 0 {
            g = gather(sources, &entries)?;
        } else {
            tip_note = Some(format!(
                "a new block arrived while the servers answered; the facts are pinned at height {}, and an output spent in a \
                 later block may be missing from them",
                g.tip
            ));
        }
    }

    let primary = &sources[0];
    let mut utxos = Vec::new();
    let mut scripts = Vec::new();
    let mut transactions: BTreeMap<String, Value> = BTreeMap::new();
    let mut cross = Vec::new();
    let mut agree = 0usize;
    let mut warnings: Vec<String> = Vec::new();
    for (i, e) in entries.iter().enumerate() {
        let spk_hex = e.script_pubkey.to_hex_string();
        let views = &g.views[i];
        let answers: Vec<Value> = views
            .iter()
            .zip(sources)
            .map(|(v, s)| match v {
                Ok(v) => json!({
                    "server": s.base, "funded_txo_count": v.funded, "spent_txo_count": v.spent, "tx_count": v.tx_count,
                    "unspent_outputs": v.utxos.iter().map(|u| format!("{}:{} {} sats at {}", u.0, u.1, u.2, u.3)).collect::<Vec<_>>(),
                }),
                Err(err) => json!({"server": s.base, "error": err}),
            })
            .collect();
        let ok: Vec<&View> = views.iter().filter_map(|v| v.as_ref().ok()).collect();
        let all_agree = ok.len() == views.len() && ok.windows(2).all(|w| w[0] == w[1]);
        if all_agree {
            agree += 1;
        }
        cross.push(json!({"line": e.line, "address": e.address, "agree": all_agree, "answers": answers}));
        let Some(first) = views[0].as_ref().ok() else {
            warnings.push(format!(
                "address list line {}: {} did not answer for this address; it is not classified",
                e.line,
                primary.host()
            ));
            continue;
        };
        if !all_agree {
            warnings.push(format!(
                "address list line {}: the servers disagree (see the cross-check file); the facts take the unspent outputs of \
                 {} and the highest spend and transaction counts any server gave",
                e.line,
                primary.host()
            ));
        }
        for u in &first.utxos {
            utxos.push(json!({"outpoint": format!("{}:{}", u.0, u.1), "script_pubkey": spk_hex, "value_sats": u.2, "height": u.3}));
        }
        let spent = ok.iter().map(|v| v.spent).max().unwrap_or(0);
        let tx_count = ok.iter().map(|v| v.tx_count).max().unwrap_or(0);
        let mut entry = json!({"script_pubkey": spk_hex, "tx_count": tx_count, "spend_count": spent});
        if spent > 0 {
            let (found, exhausted) = spends(primary, &e.address, &spk_hex, g.tip, first.tx_count)?;
            if exhausted {
                if let Some((h, txid, _)) = found.first() {
                    entry["first_spend"] = json!({"txid": txid, "height": h});
                }
            }
            for (h, txid, tx) in found.iter().take(2) {
                if transactions.contains_key(txid) {
                    continue;
                }
                let hex = primary.get_text(&format!("/tx/{txid}/hex"))?;
                let prevouts: Vec<Value> = tx["vin"]
                    .as_array()
                    .ok_or("tx: no vin")?
                    .iter()
                    .map(|v| if v["is_coinbase"].as_bool() == Some(true) { Value::Null } else { v["prevout"]["scriptpubkey"].clone() })
                    .collect();
                transactions.insert(txid.clone(), json!({"txid": txid, "height": h, "hex": hex, "prevout_scripts": prevouts}));
            }
        }
        scripts.push(entry);
    }

    let others: Vec<String> = sources[1..].iter().map(|s| s.base.clone()).collect();
    let source = format!(
        "light mode (POC-K0), public Esplora servers, no node. Answered by {} (tip, unspent outputs, spend and \
         transaction counts, the spending transactions listed); cross-checked with {}: they agree on the block at \
         height {} and give the same counts and unspent outputs for {} of {} addresses. Address-indexed source: \
         history partial (BIP 362 fail-closed rule).",
        primary.base,
        if others.is_empty() { "no other server".to_string() } else { others.join(", ") },
        g.tip,
        agree,
        entries.len()
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": g.tip, "hash": g.tip_hash},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "utxos": utxos,
        "scripts": scripts,
        "transactions": transactions.into_values().collect::<Vec<_>>(),
    });
    let facts_text = serde_json::to_string_pretty(&facts).expect("json") + "\n";
    std::fs::write(facts_out, &facts_text).map_err(|e| format!("{}: {e}", facts_out.display()))?;

    // From here on, the kit's own code: parser, scan, report.
    let parsed = parse_facts(&facts_text).map_err(|e| format!("the kit refused the facts: {e}"))?;
    let info = FactsInfo {
        meta: parsed.meta.clone(),
        sha256: bmk_core::hashes::sha256(facts_text.as_bytes()).to_lower_hex_string(),
    };
    let inputs = vec![ScanInput::Addresses { entries: entries.clone(), file_sha256 }];
    let mut report = scan(&inputs, &Declarations::default(), &parsed.index, &info, &ScanOptions::new(network, 20))
        .map_err(|e| format!("scan: {e}"))?;

    let hosts: Vec<String> = sources.iter().map(|s| s.host()).collect();
    warnings.push(format!(
        "remote servers: {} each received the {} addresses of this scan from this machine's network address, in one \
         session, and can link them as one wallet; a local node, a local Esplora or Electrum server, or a compact filter \
         checked locally sends no address",
        hosts.join(" and "),
        entries.len()
    ));
    if let Some(n) = tip_note {
        warnings.push(n);
    }
    report.warnings.extend(warnings);
    report.warnings.sort();
    report.warnings.dedup();
    report.digest = String::new();
    report.digest = report_digest(&report.to_value());
    std::fs::write(report_out, report.to_json_pretty()).map_err(|e| format!("{}: {e}", report_out.display()))?;

    let asked: Vec<Value> = sources
        .iter()
        .map(|s| json!({"server": s.base, "requests": s.requests.get(), "bytes_received": s.bytes.get(), "paths_asked": *s.asked.borrow()}))
        .collect();
    let crosscheck = json!({
        "format": "poc-k0-crosscheck/1",
        "tip": {"height": g.tip, "hash": g.tip_hash},
        "addresses": entries.len(),
        "addresses_where_all_servers_agree": agree,
        "per_address": cross,
        "what_each_server_saw": asked,
    });
    std::fs::write(crosscheck_out, serde_json::to_string_pretty(&crosscheck).expect("json") + "\n")
        .map_err(|e| format!("{}: {e}", crosscheck_out.display()))?;

    let by_level: BTreeMap<String, u64> =
        report.summary.by_level.iter().map(|(k, t)| (k.clone(), t.outputs)).collect();
    Ok(LightOut {
        summary: json!({
            "tip": g.tip,
            "addresses": entries.len(),
            "servers_agree_on": agree,
            "outputs": report.summary.total.outputs,
            "by_level": by_level,
            "digest": report.digest,
        }),
    })
}
