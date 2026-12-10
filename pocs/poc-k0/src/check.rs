//! Filter mode: addresses checked against the compact filter on this machine.
//! No address, script or hash leaves it.
//!
//! The kit's own classifier (`bmk_core::classify`) runs against `FilterFacts`,
//! a `ChainFacts` source backed by the filter. A lookup the filter answers
//! "absent" is absent: the filter has no false negative. A lookup it answers
//! "present" is confirmed by one targeted read: the block whose height the
//! filter stores with the commitment, read from an Esplora server, checked
//! against the filter's hash list, and searched with the kit's own extraction
//! and index. The server learns a block height, never an address; a false
//! positive costs one block read and changes nothing.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::DisplayHex;
use bitcoin::{Block, Network, Script};
use bmk_core::facts::{Disclosure, SpendCount, Utxo};
use bmk_core::index::EvidenceIndex;
use bmk_core::{classify, ChainFacts, ChainTip, Evidence, History, Level, Lookup, Sighting, TxRef};
use bmk_inputs::addresses::parse_address_list;
use bmk_scan::report::level_key;
use serde_json::{json, Value};

use crate::chain::{extract_tx, lookup_key, lookup_name, lookup_parts, verify_block, Prevouts};
use crate::esplora::Esplora;
use crate::filter::FilterFile;

pub struct FilterFacts<'a> {
    filter: &'a FilterFile,
    esplora: &'a Esplora,
    tip: ChainTip,
    blocks: RefCell<HashMap<u32, Result<EvidenceIndex, String>>>,
    log: RefCell<Vec<Value>>,
    reads: RefCell<Vec<Value>>,
    errors: Cell<u32>,
}

impl FilterFacts<'_> {
    fn block_index(&self, height: u32) -> Result<EvidenceIndex, String> {
        let hash = self.filter.hash_at(height).ok_or("height outside the filter")?;
        let bytes = self.esplora.get_bytes(&format!("/block/{hash}/raw"))?;
        self.reads.borrow_mut().push(json!({
            "height": height, "hash": hash.to_string(), "bytes": bytes.len(), "server": self.esplora.host()
        }));
        let block: Block = deserialize(&bytes).map_err(|e| format!("block {height}: {e}"))?;
        let prev = if height > self.filter.first { self.filter.hash_at(height - 1) } else { None };
        verify_block(&block, &hash, prev.as_ref())?;
        let mut index = EvidenceIndex::new(self.filter.network, self.tip, History::Partial, false);
        let mut prevouts = Prevouts::default();
        let mut kinds = BTreeMap::new();
        for tx in &block.txdata {
            let prev = prevouts.take(tx, &mut kinds);
            let extracted = extract_tx(tx, &prev)?;
            index.add_extracted(&extracted, Some(TxRef { txid: tx.compute_txid(), height }));
        }
        Ok(index)
    }
}

impl ChainFacts for FilterFacts<'_> {
    fn network(&self) -> Network {
        self.filter.network
    }

    fn tip(&self) -> ChainTip {
        self.tip
    }

    fn bip360_active(&self) -> bool {
        false
    }

    /// Only a filter built from the first block covers every confirmed
    /// transaction up to its last block.
    fn history_complete(&self, _script_pubkey: &Script) -> bool {
        self.filter.first == 0
    }

    fn spend_count(&self, _script_pubkey: &Script) -> Option<SpendCount> {
        None
    }

    fn lookup(&self, query: &Lookup) -> Option<Sighting> {
        let (_, bytes) = lookup_parts(query);
        let mut entry = json!({"lookup": lookup_name(query), "commitment": bytes.to_lower_hex_string()});
        let result = match self.filter.get(lookup_key(query)) {
            None => {
                entry["filter"] = json!("absent");
                None
            }
            Some(h) => {
                entry["filter"] = json!("present");
                entry["stored_height"] = json!(h);
                if h < self.filter.first || h > self.filter.last {
                    entry["confirmation"] = json!("false positive: the stored height is outside the filter's range");
                    None
                } else {
                    let mut cache = self.blocks.borrow_mut();
                    let index = cache.entry(h).or_insert_with(|| self.block_index(h));
                    match index {
                        Ok(index) => match index.lookup(query) {
                            Some(s) => {
                                entry["confirmation"] = json!("confirmed in the block read");
                                entry["txid"] = json!(s.at.map(|r| r.txid.to_string()));
                                Some(s)
                            }
                            None => {
                                entry["confirmation"] = json!("false positive: the block read does not publish it");
                                None
                            }
                        },
                        Err(e) => {
                            self.errors.set(self.errors.get() + 1);
                            entry["confirmation"] = json!(format!("read failed: {e}"));
                            None
                        }
                    }
                }
            }
        };
        self.log.borrow_mut().push(entry);
        result
    }

    fn unspent_outputs(&self, _script_pubkey: &Script) -> Vec<Utxo> {
        Vec::new()
    }

    fn script_used(&self, _script_pubkey: &Script) -> bool {
        false
    }
}

fn disclosure_json(d: &Disclosure) -> Value {
    match d {
        Disclosure::PublishedKey { x, encoding } => {
            json!({"published_key_x": x.to_lower_hex_string(), "encoding": encoding.as_str()})
        }
        Disclosure::RevealedScript { script_sha256 } => json!({"revealed_script_sha256": script_sha256.to_lower_hex_string()}),
        Disclosure::RevealedLeaf { leaf_hash, leaf_version, depth } => {
            json!({"revealed_leaf_hash": leaf_hash.to_lower_hex_string(), "leaf_version": leaf_version, "depth": depth})
        }
        // Since M1b: a record of a chain-wide index (K0's filter never produces one).
        Disclosure::Indexed { table, index_height } => {
            json!({"index_table": table.file_name(), "index_height": index_height})
        }
    }
}

pub fn evidence_json(e: &Evidence) -> Value {
    match e {
        Evidence::StructuralPublicKey { valid_keys } => json!({"rule": "structural_public_key", "valid_keys": valid_keys}),
        Evidence::NoValidPublicKey => json!({"rule": "no_valid_public_key"}),
        Evidence::UnrecognizedScript => json!({"rule": "unrecognized_script"}),
        Evidence::OwnSpendCount { count, first_spend } => json!({
            "rule": "own_spend_count", "count": count,
            "txid": first_spend.map(|r| r.txid.to_string()), "height": first_spend.map(|r| r.height)
        }),
        Evidence::Derived { via, sighting } => json!({
            "rule": "derived", "via": via.as_str(),
            "txid": sighting.at.map(|r| r.txid.to_string()), "height": sighting.at.map(|r| r.height),
            "disclosure": disclosure_json(&sighting.disclosure)
        }),
        Evidence::DerivedConditionNotMet { tip_height } => json!({"rule": "derived_condition_not_met", "tip_height": tip_height}),
        Evidence::PartialHistory { spend_count } => json!({"rule": "partial_history", "spend_count": spend_count}),
    }
}

pub fn check(filter_path: &Path, address_file: &Path, esplora: &Esplora, out: &Path) -> Result<Value, String> {
    let bytes = std::fs::read(filter_path).map_err(|e| format!("{}: {e}", filter_path.display()))?;
    let filter_sha256 = bmk_core::hashes::sha256(&bytes).to_lower_hex_string();
    let filter = FilterFile::from_bytes(&bytes)?;
    let text = std::fs::read_to_string(address_file).map_err(|e| format!("{}: {e}", address_file.display()))?;
    let entries = parse_address_list(&text, filter.network, "address list 1").map_err(|e| e.to_string())?;
    let last_hash = *filter.hashes.last().ok_or("empty filter")?;
    let facts = FilterFacts {
        filter: &filter,
        esplora,
        tip: ChainTip { height: filter.last, hash: last_hash },
        blocks: RefCell::new(HashMap::new()),
        log: RefCell::new(Vec::new()),
        reads: RefCell::new(Vec::new()),
        errors: Cell::new(0),
    };
    let mut rows = Vec::new();
    let mut by_level: BTreeMap<String, u64> = BTreeMap::new();
    for e in &entries {
        let log_start = facts.log.borrow().len();
        let errors_before = facts.errors.get();
        let c = classify(&e.script_pubkey, &facts);
        let mut level = c.level;
        let mut notes = Vec::new();
        if facts.errors.get() > errors_before && level != Level::ExposedAtRest {
            // A hit that could not be confirmed is not an absence.
            level = Level::Undetermined;
            notes.push("a confirming block read failed: UNDETERMINED (fail-closed)");
        }
        *by_level.entry(level_key(level)).or_default() += 1;
        let lookups: Vec<Value> = facts.log.borrow()[log_start..].to_vec();
        rows.push(json!({
            "line": e.line,
            "address": e.address,
            "script_type": c.script_type.name(),
            "level": level_key(level),
            "action": serde_json::to_value(level.action()).expect("action"),
            "evidence": c.evidence.iter().map(evidence_json).collect::<Vec<_>>(),
            "filter_lookups": lookups,
            "notes": notes,
        }));
    }
    // Self-check: what left the machine names no address and no commitment.
    let asked = esplora.asked.borrow().clone();
    let mut leaked = 0usize;
    for path in &asked {
        for e in &entries {
            if path.contains(&e.address) || path.contains(&e.script_pubkey.to_hex_string()) {
                leaked += 1;
            }
        }
        for l in facts.log.borrow().iter() {
            if let Some(c) = l["commitment"].as_str() {
                if path.contains(c) {
                    leaked += 1;
                }
            }
        }
    }
    let coverage = if filter.first == 0 {
        format!("every block from 0 to {}: a lookup absent from the filter is absent from the chain up to that block", filter.last)
    } else {
        format!(
            "blocks {} to {} only: an absence in the filter says nothing of earlier or later blocks, so a hash-committed \
             output without a confirmed hit stays UNDETERMINED (BIP 362 needs every confirmed transaction up to the tip)",
            filter.first, filter.last
        )
    };
    let report = json!({
        "format": "poc-k0-filter-check/1",
        "filter": {
            "file_sha256": filter_sha256,
            "file_bytes": bytes.len(),
            "network": bmk_core::facts_json::network_name(filter.network),
            "first_height": filter.first,
            "last_height": filter.last,
            "last_hash": last_hash.to_string(),
            "entries": filter.entries,
            "fp_bits": filter.table.fp_bits,
            "value_bits": filter.table.value_bits,
            "coverage": coverage,
        },
        "privacy": {
            "addresses_sent": 0,
            "requests_carrying_an_address_or_commitment": leaked,
            "targeted_block_reads": *facts.reads.borrow(),
            "paths_asked": asked,
            "note": "each request asked for a whole block by its hash; the server learns which blocks, never which address",
        },
        "summary": {"addresses": entries.len(), "by_level": by_level},
        "addresses": rows,
    });
    std::fs::write(out, serde_json::to_string_pretty(&report).expect("json") + "\n")
        .map_err(|e| format!("{}: {e}", out.display()))?;
    if leaked > 0 {
        return Err(format!("{leaked} request(s) carried an address or a commitment"));
    }
    Ok(json!({
        "addresses": entries.len(),
        "by_level": report["summary"]["by_level"],
        "block_reads": facts.reads.borrow().len(),
        "requests": esplora.requests.get(),
        "bytes_received": esplora.bytes.get(),
    }))
}
