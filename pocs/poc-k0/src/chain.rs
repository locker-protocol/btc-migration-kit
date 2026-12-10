//! A range of blocks read without a node: raw blocks from an Esplora server,
//! checked against their hash list and kept in a local cache; their
//! transactions turned into the commitments of BIP 362 by the kit's own
//! extraction (`bmk_core::extract`).
//!
//! Raw blocks do not carry the scripts of the outputs they spend. An output
//! created inside the range is known exactly; for an older one the type is
//! inferred from the shape of the spend (see `infer_prevout`), which is what
//! the extraction needs to find redeem scripts, witness scripts and leaves.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use bitcoin::consensus::encode::deserialize;
use bitcoin::{Block, BlockHash, OutPoint, Script, ScriptBuf, Transaction, TxIn};
use bmk_core::extract::{extract, Extracted};
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash, sha256};
use bmk_core::keys::{sec_key_x, six_encodings, XCoord};
use bmk_core::script::{decode, pushed_item, recognize, ScriptType};
use bmk_core::Lookup;
use serde_json::{json, Value};

use crate::esplora::Esplora;

/// Tag and bytes of a commitment.
pub fn lookup_parts(l: &Lookup) -> (u8, &[u8]) {
    match l {
        Lookup::KeyHash(h) => (1, h),
        Lookup::WrappedKeyHash(h) => (2, h),
        Lookup::ScriptHash(h) => (3, h),
        Lookup::WrappedScriptHash(h) => (4, h),
        Lookup::ScriptSha256(h) => (5, h),
        Lookup::TapNode(h) => (6, h),
    }
}

pub const LOOKUP_NAMES: [&str; 6] =
    ["key_hash", "wrapped_key_hash", "script_hash", "wrapped_script_hash", "script_sha256", "tap_node"];

pub fn lookup_name(l: &Lookup) -> &'static str {
    LOOKUP_NAMES[usize::from(lookup_parts(l).0 - 1)]
}

/// The 64-bit filter key of a commitment: the first 8 bytes of
/// SHA256(tag || commitment), so that the six kinds never collide.
pub fn lookup_key(l: &Lookup) -> u64 {
    let (tag, bytes) = lookup_parts(l);
    let mut data = Vec::with_capacity(1 + bytes.len());
    data.push(tag);
    data.extend_from_slice(bytes);
    let d = sha256(&data);
    u64::from_le_bytes(d[..8].try_into().expect("8 bytes"))
}

/// Commitments already emitted, so that a key, script or node met again is
/// not hashed again (blocks are read in height order: the first sighting is
/// the lowest height).
#[derive(Default)]
pub struct Seen {
    keys: HashSet<XCoord>,
    scripts: HashSet<[u8; 32]>,
    nodes: HashSet<[u8; 32]>,
}

#[derive(Default)]
pub struct Counts {
    pub keys: u64,
    pub scripts: u64,
    pub leaves: u64,
}

/// The commitments one transaction's evidence makes answerable, exactly as
/// `bmk_core::index::EvidenceIndex` records them: for each published key, the
/// HASH160 of its six encodings and their P2SH-P2WPKH wrapping; for each
/// revealed script, HASH160, P2SH-P2WSH wrapping and SHA256; for each revealed
/// leaf, the leaf hash and the branch hashes along its path.
pub fn new_lookups(ex: &Extracted, seen: &mut Seen, out: &mut Vec<Lookup>, counts: &mut Counts) {
    for x in ex.all_published_keys() {
        if seen.keys.insert(x) {
            counts.keys += 1;
            if let Some(encodings) = six_encodings(&x) {
                for (_, bytes) in encodings.iter() {
                    let kh = hash160(bytes);
                    out.push(Lookup::KeyHash(kh));
                    out.push(Lookup::WrappedKeyHash(p2sh_p2wpkh_hash(&kh)));
                }
            }
        }
    }
    for s in &ex.revealed_scripts {
        if seen.scripts.insert(sha256(s)) {
            counts.scripts += 1;
            out.push(Lookup::ScriptHash(hash160(s)));
            out.push(Lookup::WrappedScriptHash(p2sh_p2wsh_hash(s)));
            out.push(Lookup::ScriptSha256(sha256(s)));
        }
    }
    for leaf in &ex.revealed_leaves {
        counts.leaves += 1;
        for node in leaf.node_hashes() {
            if seen.nodes.insert(node) {
                out.push(Lookup::TapNode(node));
            }
        }
    }
}

/// How the script of a spent output was obtained.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PrevKind {
    Coinbase,
    InRange,
    InferredP2pkh,
    InferredP2wpkh,
    InferredP2sh,
    InferredP2shSegwit,
    InferredP2wsh,
    InferredP2trKeyPath,
    InferredP2trScriptPath,
    InferredP2pkOrMultisig,
    InferredOther,
}

fn p2sh_of(redeem: &[u8]) -> ScriptBuf {
    let mut v = vec![0xa9, 0x14];
    v.extend_from_slice(&hash160(redeem));
    v.push(0x87);
    ScriptBuf::from_bytes(v)
}

fn p2wsh_of(witness_script: &[u8]) -> ScriptBuf {
    let mut v = vec![0x00, 0x20];
    v.extend_from_slice(&sha256(witness_script));
    ScriptBuf::from_bytes(v)
}

fn p2wpkh_of(key: &[u8]) -> ScriptBuf {
    let mut v = vec![0x00, 0x14];
    v.extend_from_slice(&hash160(key));
    ScriptBuf::from_bytes(v)
}

fn p2pkh_of(key: &[u8]) -> ScriptBuf {
    let mut v = vec![0x76, 0xa9, 0x14];
    v.extend_from_slice(&hash160(key));
    v.extend_from_slice(&[0x88, 0xac]);
    ScriptBuf::from_bytes(v)
}

/// A P2TR script whose output key is irrelevant: the extraction only needs to
/// know the spent output is P2TR to read the control block.
fn p2tr_placeholder(key32: &[u8]) -> ScriptBuf {
    let mut v = vec![0x51, 0x20];
    v.extend_from_slice(&key32[..32]);
    ScriptBuf::from_bytes(v)
}

/// A script the extraction treats as "nothing more to reveal".
fn opaque() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x6a])
}

fn looks_like_der_signature(b: &[u8]) -> bool {
    b.len() >= 9 && b.len() <= 73 && b[0] == 0x30 && usize::from(b[1]) == b.len() - 3
}

/// Infers the script of the output an input spends, from the shape of the
/// spend. Exact for P2PKH and P2WPKH (the key hashes to the program) and for
/// the redeem and witness scripts of P2SH and P2WSH spends (consensus makes
/// them the last push and the last witness item); P2TR is recognized by its
/// control block. Anything else gets an opaque script, which reveals nothing.
pub fn infer_prevout(input: &TxIn) -> (ScriptBuf, PrevKind) {
    let sig = input.script_sig.as_bytes();
    let wit: Vec<&[u8]> = input.witness.iter().collect();
    let decoded = decode(sig);
    let push_only = decoded.complete && decoded.instructions.iter().all(|i| pushed_item(i).is_some());
    let items: Vec<Vec<u8>> = decoded.instructions.iter().filter_map(pushed_item).collect();
    if !wit.is_empty() {
        if sig.is_empty() {
            let annex = wit.len() >= 2 && wit[wit.len() - 1].first() == Some(&0x50);
            let stack = if annex { &wit[..wit.len() - 1] } else { &wit[..] };
            if stack.len() >= 2 {
                let c = stack[stack.len() - 1];
                if c.len() >= 33 && (c.len() - 33) % 32 == 0 && (c.len() - 33) / 32 <= 128 && (c[0] & 0xfe) == 0xc0 {
                    return (p2tr_placeholder(&c[1..33]), PrevKind::InferredP2trScriptPath);
                }
            }
            if annex || (stack.len() == 1 && (stack[0].len() == 64 || stack[0].len() == 65)) {
                return (opaque(), PrevKind::InferredP2trKeyPath);
            }
            if wit.len() == 2 && wit[1].len() == 33 && matches!(wit[1][0], 0x02 | 0x03) {
                return (p2wpkh_of(wit[1]), PrevKind::InferredP2wpkh);
            }
            return (p2wsh_of(wit[wit.len() - 1]), PrevKind::InferredP2wsh);
        }
        if push_only && items.len() == 1 {
            return (p2sh_of(&items[0]), PrevKind::InferredP2shSegwit);
        }
        if push_only && !items.is_empty() {
            return (p2sh_of(&items[items.len() - 1]), PrevKind::InferredP2sh);
        }
        return (opaque(), PrevKind::InferredOther);
    }
    if !push_only || items.is_empty() {
        return (opaque(), PrevKind::InferredOther);
    }
    let last = &items[items.len() - 1];
    if sec_key_x(last).is_some() {
        return (p2pkh_of(last), PrevKind::InferredP2pkh);
    }
    if last.is_empty() || looks_like_der_signature(last) {
        return (opaque(), PrevKind::InferredP2pkOrMultisig);
    }
    (p2sh_of(last), PrevKind::InferredP2sh)
}

/// Scripts of the outputs created so far in the range, to answer the inputs
/// that spend them exactly.
#[derive(Default)]
pub struct Prevouts {
    created: HashMap<OutPoint, ScriptBuf>,
}

impl Prevouts {
    /// The prevout scripts of `tx` (`None` for a coinbase input), then records its outputs.
    pub fn take(&mut self, tx: &Transaction, kinds: &mut BTreeMap<PrevKind, u64>) -> Vec<Option<ScriptBuf>> {
        let out = tx
            .input
            .iter()
            .map(|i| {
                if i.previous_output.is_null() {
                    *kinds.entry(PrevKind::Coinbase).or_default() += 1;
                    return None;
                }
                if let Some(s) = self.created.remove(&i.previous_output) {
                    *kinds.entry(PrevKind::InRange).or_default() += 1;
                    return Some(s);
                }
                let (s, k) = infer_prevout(i);
                *kinds.entry(k).or_default() += 1;
                Some(s)
            })
            .collect();
        let txid = tx.compute_txid();
        for (vout, o) in tx.output.iter().enumerate() {
            if !o.script_pubkey.is_op_return() {
                self.created.insert(OutPoint { txid, vout: vout as u32 }, o.script_pubkey.clone());
            }
        }
        out
    }
}

/// Extraction of one transaction with the kit's rules.
pub fn extract_tx(tx: &Transaction, prevouts: &[Option<ScriptBuf>]) -> Result<Extracted, String> {
    let refs: Vec<Option<&Script>> = prevouts.iter().map(|p| p.as_deref()).collect();
    extract(tx, &refs).map_err(|e| e.to_string())
}

pub fn block_path(cache: &Path, height: u32) -> PathBuf {
    cache.join(format!("block-{height}.bin"))
}

fn hashes_path(cache: &Path, from: u32, to: u32) -> PathBuf {
    cache.join(format!("hashes-{from}-{to}.txt"))
}

/// Checks a block against its expected hash and its parent, and its two
/// commitments to its transactions.
pub fn verify_block(block: &Block, expected: &BlockHash, prev: Option<&BlockHash>) -> Result<(), String> {
    if block.block_hash() != *expected {
        return Err(format!("block {expected}: the bytes received hash to another block"));
    }
    if let Some(p) = prev {
        if block.header.prev_blockhash != *p {
            return Err(format!("block {expected} does not follow {p}"));
        }
    }
    if !block.check_merkle_root() {
        return Err(format!("block {expected}: merkle root mismatch"));
    }
    if !block.check_witness_commitment() {
        return Err(format!("block {expected}: witness commitment mismatch"));
    }
    Ok(())
}

/// The hash list of `[from, to]` (from the cache, or read from the first
/// source and its last hash cross-checked with every other source), then each
/// missing block, read in turn from the sources and checked before it is kept.
pub fn fetch_range(sources: &[Esplora], from: u32, to: u32, cache: &Path) -> Result<Vec<BlockHash>, String> {
    std::fs::create_dir_all(cache).map_err(|e| format!("{}: {e}", cache.display()))?;
    let hp = hashes_path(cache, from, to);
    if sources.is_empty() && !hp.exists() {
        return Err(format!("no hash list for blocks {from} to {to} in the cache"));
    }
    let hashes: Vec<BlockHash> = if hp.exists() {
        let text = std::fs::read_to_string(&hp).map_err(|e| e.to_string())?;
        text.lines().map(|l| BlockHash::from_str(l.trim()).map_err(|e| e.to_string())).collect::<Result<_, _>>()?
    } else {
        let mut map: BTreeMap<u32, BlockHash> = BTreeMap::new();
        let mut h = to;
        loop {
            let page = sources[0].get_json(&format!("/blocks/{h}"))?;
            let arr = page.as_array().ok_or("block list: not an array")?;
            if arr.is_empty() {
                return Err("block list: empty page".into());
            }
            let mut lowest = h;
            for b in arr {
                let height = b["height"].as_u64().ok_or("block list: no height")? as u32;
                let id = b["id"].as_str().ok_or("block list: no id")?;
                if (from..=to).contains(&height) {
                    map.insert(height, BlockHash::from_str(id).map_err(|e| e.to_string())?);
                }
                lowest = lowest.min(height);
            }
            if lowest <= from {
                break;
            }
            h = lowest - 1;
        }
        if map.len() != (to - from + 1) as usize {
            return Err(format!("block list: {} hashes for {} heights", map.len(), to - from + 1));
        }
        for s in &sources[1..] {
            let other = s.get_text(&format!("/block-height/{to}"))?;
            if other != map[&to].to_string() {
                return Err(format!("{} and {} disagree on block {to}", sources[0].host(), s.host()));
            }
        }
        let v: Vec<BlockHash> = map.values().copied().collect();
        let text: String = v.iter().map(|h| format!("{h}\n")).collect();
        std::fs::write(&hp, text).map_err(|e| e.to_string())?;
        v
    };
    let mut fetched = 0u32;
    for (i, hash) in hashes.iter().enumerate() {
        let height = from + i as u32;
        let p = block_path(cache, height);
        if p.exists() {
            continue;
        }
        if sources.is_empty() {
            return Err(format!("block {height} is not in the cache"));
        }
        let src = &sources[i % sources.len()];
        let bytes = src.get_bytes(&format!("/block/{hash}/raw"))?;
        let block: Block = deserialize(&bytes).map_err(|e| format!("block {height}: {e}"))?;
        verify_block(&block, hash, if i > 0 { Some(&hashes[i - 1]) } else { None })?;
        let tmp = p.with_extension("part");
        std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
        std::fs::rename(&tmp, &p).map_err(|e| e.to_string())?;
        fetched += 1;
        if fetched % 50 == 0 {
            eprintln!("  {fetched} blocks read, at height {height}");
        }
    }
    eprintln!("blocks {from}..={to}: {} in cache, {fetched} read now", hashes.len());
    Ok(hashes)
}

/// What the range shows about one output script (for choosing test addresses).
#[derive(Default, Clone)]
pub struct SpkInfo {
    pub funded: u32,
    pub first_funded: Option<(u32, String)>,
    pub last_funded: u32,
    pub spent: u32,
    pub first_spent: Option<(u32, String)>,
}

pub struct RangeData {
    pub from: u32,
    pub to: u32,
    pub hashes: Vec<BlockHash>,
    /// Filter key of each commitment, and the height that first published it.
    pub entries: HashMap<u64, u32>,
    pub stats: Value,
    pub spk: HashMap<ScriptBuf, SpkInfo>,
}

fn output_commitments(spk: &[u8]) -> Vec<Lookup> {
    match recognize(spk) {
        ScriptType::P2pkh { key_hash } | ScriptType::P2wpkh { key_hash } => vec![Lookup::KeyHash(key_hash)],
        ScriptType::P2sh { script_hash } => vec![
            Lookup::ScriptHash(script_hash),
            Lookup::WrappedScriptHash(script_hash),
            Lookup::WrappedKeyHash(script_hash),
        ],
        ScriptType::P2wsh { script_sha256 } => vec![Lookup::ScriptSha256(script_sha256)],
        ScriptType::P2mr { merkle_root } => vec![Lookup::TapNode(merkle_root)],
        _ => Vec::new(),
    }
}

fn tracked(spk: &[u8]) -> bool {
    matches!(
        recognize(spk),
        ScriptType::P2pkh { .. }
            | ScriptType::P2wpkh { .. }
            | ScriptType::P2sh { .. }
            | ScriptType::P2wsh { .. }
            | ScriptType::P2tr { .. }
    )
}

/// Reads the cached blocks of the range and collects every commitment.
///
/// The commitments of a block are computed from that block alone (outputs it
/// creates, and the inference for the others), exactly as `k0 check` does
/// when it reads one block to confirm a hit: the filter never holds a
/// commitment that the confirming read could not find again. The scripts of
/// outputs created earlier in the range are used to measure the inference:
/// every transaction that spends one is extracted both ways and compared.
pub fn scan_range(cache: &Path, from: u32, to: u32, hashes: &[BlockHash], collect_spk: bool) -> Result<RangeData, String> {
    let started = std::time::Instant::now();
    let mut prevouts = Prevouts::default();
    let mut seen = Seen::default();
    let mut counts = Counts::default();
    let mut kinds: BTreeMap<PrevKind, u64> = BTreeMap::new();
    let mut local_kinds: BTreeMap<PrevKind, u64> = BTreeMap::new();
    let (mut compared, mut identical) = (0u64, 0u64);
    let mut differing: Vec<String> = Vec::new();
    let mut entries: HashMap<u64, u32> = HashMap::new();
    let mut per_kind = [0u64; 6];
    let mut out_keys: HashSet<u64> = HashSet::new();
    let mut spk_info: HashMap<ScriptBuf, SpkInfo> = HashMap::new();
    let (mut txs, mut inputs, mut outputs, mut bytes_total) = (0u64, 0u64, 0u64, 0u64);
    for (i, hash) in hashes.iter().enumerate() {
        let height = from + i as u32;
        let bytes = std::fs::read(block_path(cache, height)).map_err(|e| format!("block {height}: {e}"))?;
        bytes_total += bytes.len() as u64;
        let block: Block = deserialize(&bytes).map_err(|e| format!("block {height}: {e}"))?;
        verify_block(&block, hash, if i > 0 { Some(&hashes[i - 1]) } else { None })?;
        let mut local = Prevouts::default();
        for tx in &block.txdata {
            txs += 1;
            inputs += tx.input.len() as u64;
            outputs += tx.output.len() as u64;
            let known = |k: &BTreeMap<PrevKind, u64>| k.get(&PrevKind::InRange).copied().unwrap_or(0);
            let (range_before, local_before) = (known(&kinds), known(&local_kinds));
            let prev = prevouts.take(tx, &mut kinds);
            let local_prev = local.take(tx, &mut local_kinds);
            let ex = extract_tx(tx, &local_prev)?;
            // Some input's script was inferred here but is known from an earlier block of the range.
            if known(&kinds) - range_before > known(&local_kinds) - local_before {
                compared += 1;
                if extract_tx(tx, &prev)? == ex {
                    identical += 1;
                } else if differing.len() < 20 {
                    differing.push(format!("{} at {height}", tx.compute_txid()));
                }
            }
            let mut new = Vec::new();
            new_lookups(&ex, &mut seen, &mut new, &mut counts);
            for l in &new {
                if let std::collections::hash_map::Entry::Vacant(slot) = entries.entry(lookup_key(l)) {
                    slot.insert(height);
                    per_kind[usize::from(lookup_parts(l).0 - 1)] += 1;
                }
            }
            let txid = tx.compute_txid().to_string();
            for (vout, o) in tx.output.iter().enumerate() {
                let spk = o.script_pubkey.as_bytes();
                for l in output_commitments(spk) {
                    out_keys.insert(lookup_key(&l));
                }
                if collect_spk && tracked(spk) {
                    let info = spk_info.entry(o.script_pubkey.clone()).or_default();
                    info.funded += 1;
                    info.last_funded = height;
                    if info.first_funded.is_none() {
                        info.first_funded = Some((height, format!("{txid}:{vout}")));
                    }
                }
            }
            if collect_spk {
                for p in prev.iter().flatten() {
                    if tracked(p.as_bytes()) {
                        let info = spk_info.entry(p.clone()).or_default();
                        info.spent += 1;
                        if info.first_spent.is_none() {
                            info.first_spent = Some((height, txid.clone()));
                        }
                    }
                }
            }
        }
    }
    let entries_matching_outputs = entries.keys().filter(|k| out_keys.contains(k)).count() as u64;
    let by_kind: serde_json::Map<String, Value> =
        LOOKUP_NAMES.iter().zip(per_kind).map(|(n, c)| (n.to_string(), json!(c))).collect();
    let prevout_kinds: serde_json::Map<String, Value> =
        kinds.iter().map(|(k, v)| (format!("{k:?}"), json!(v))).collect();
    let local_prevout_kinds: serde_json::Map<String, Value> =
        local_kinds.iter().map(|(k, v)| (format!("{k:?}"), json!(v))).collect();
    let stats = json!({
        "blocks": hashes.len(),
        "block_bytes": bytes_total,
        "transactions": txs,
        "inputs": inputs,
        "outputs": outputs,
        "distinct_published_keys": counts.keys,
        "distinct_revealed_scripts": counts.scripts,
        "revealed_leaves": counts.leaves,
        "entries": entries.len(),
        "entries_by_kind": by_kind,
        "entries_per_transaction": entries.len() as f64 / txs.max(1) as f64,
        "entries_matching_an_output_created_in_range": entries_matching_outputs,
        "prevout_scripts_range_wide": prevout_kinds,
        "prevout_scripts_block_local_used_for_the_filter": local_prevout_kinds,
        "inference_check": {
            "transactions_spending_an_output_created_earlier_in_the_range": compared,
            "same_evidence_with_inferred_and_with_known_scripts": identical,
            "first_differences": differing,
        },
        "seconds": started.elapsed().as_secs_f64(),
    });
    Ok(RangeData {
        from,
        to,
        hashes: hashes.to_vec(),
        entries,
        stats,
        spk: spk_info,
    })
}
