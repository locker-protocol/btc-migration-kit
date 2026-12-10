//! Size and false positive rate of the XOR table, measured on synthetic keys
//! and on the filter built from the chain, and the mainnet size that follows
//! from them (an estimate: its inputs are stated with it).

use std::time::Instant;

use serde_json::{json, Value};

use crate::filter::FilterFile;
use crate::xor::{Rng, XorTable};

const CONFIGS: [(u8, u8); 4] = [(8, 0), (16, 0), (8, 24), (16, 24)];

pub struct MainnetInputs {
    /// Distinct x-coordinates published on mainnet.
    pub keys: f64,
    /// Where that number comes from.
    pub keys_source: String,
    /// Rows of an index that keeps only the commitments some output on chain
    /// carries (its main tables).
    pub funded_entries: f64,
    pub funded_source: String,
}

pub fn bench(n: usize, queries: u64, filter: Option<&FilterFile>, range_stats: Option<&Value>, mainnet: &MainnetInputs) -> Value {
    let mut rng = Rng(0x0123_4567_89ab_cdef);
    let mut keys: Vec<u64> = (0..n).map(|_| rng.next()).collect();
    keys.sort_unstable();
    keys.dedup();
    let values: Vec<u32> = keys.iter().map(|k| ((k >> 40) as u32) & 0x00ff_ffff).collect();
    let mut synthetic = Vec::new();
    let mut bits_per_entry = Vec::new();
    for (fp, vb) in CONFIGS {
        let t = Instant::now();
        let table = XorTable::build(&keys, &values, fp, vb);
        let build_s = t.elapsed().as_secs_f64();
        let mut wrong = 0u64;
        for (k, v) in keys.iter().zip(&values) {
            match table.get(*k) {
                Some(x) if vb == 0 || x as u32 == *v => {}
                _ => wrong += 1,
            }
        }
        let mut q = Rng(0xfeed_face_dead_beef);
        let t = Instant::now();
        let mut hits = 0u64;
        for _ in 0..queries {
            if table.get(q.next()).is_some() {
                hits += 1;
            }
        }
        let qs = t.elapsed().as_secs_f64();
        let bytes = table.cells_len();
        let bpe = bytes as f64 * 8.0 / keys.len() as f64;
        bits_per_entry.push(bpe);
        synthetic.push(json!({
            "fp_bits": fp, "value_bits": vb, "entries": keys.len(), "cells": table.cells.len(),
            "bytes": bytes, "bits_per_entry": bpe,
            "megabytes_per_million_entries": bytes as f64 / (keys.len() as f64 / 1e6) / 1e6,
            "members_missed_or_wrong_value": wrong,
            "random_queries": queries, "false_positives": hits,
            "false_positive_rate": hits as f64 / queries as f64,
            "expected_rate": 2f64.powi(-i32::from(fp)),
            "build_seconds": build_s, "queries_per_second": queries as f64 / qs,
        }));
    }

    let real = filter.map(|f| {
        let mut q = Rng(0x0bad_c0de_1234_5678);
        let mut hits = 0u64;
        for _ in 0..queries {
            if f.get(q.next()).is_some() {
                hits += 1;
            }
        }
        let bytes = f.table.cells_len();
        json!({
            "network": bmk_core::facts_json::network_name(f.network),
            "first_height": f.first, "last_height": f.last, "entries": f.entries,
            "fp_bits": f.table.fp_bits, "value_bits": f.table.value_bits,
            "cell_bytes": bytes, "file_bytes_with_header_and_block_hashes": f.to_bytes().len(),
            "bits_per_entry": bytes as f64 * 8.0 / f.entries.max(1) as f64,
            "random_queries": queries, "false_positives": hits, "false_positive_rate": hits as f64 / queries as f64,
        })
    });

    // Mainnet estimate. Design A: every commitment, whether or not an output
    // with it exists (12 per key, 3 per script, the leaf and branch hashes per
    // leaf). Design B: only commitments that match an output created on chain.
    let ratio = |k: &str| range_stats.and_then(|s| s[k].as_f64()).unwrap_or(0.0);
    let signet_keys = ratio("distinct_published_keys").max(1.0);
    let scripts_per_key = ratio("distinct_revealed_scripts") / signet_keys;
    let nodes_per_key = range_stats.and_then(|s| s["entries_by_kind"]["tap_node"].as_f64()).unwrap_or(0.0) / signet_keys;
    let a_entries = mainnet.keys * (12.0 + 3.0 * scripts_per_key + nodes_per_key);
    let gb = |entries: f64, bpe: f64| entries * bpe / 8.0 / 1e9;
    let sizes = |entries: f64| -> Value {
        CONFIGS
            .iter()
            .zip(&bits_per_entry)
            .map(|((fp, vb), bpe)| json!({"fp_bits": fp, "value_bits": vb, "gigabytes": gb(entries, *bpe)}))
            .collect::<Vec<_>>()
            .into()
    };
    let estimate = json!({
        "status": "estimate, not a measurement",
        "inputs": {
            "mainnet_distinct_published_keys": mainnet.keys, "keys_source": mainnet.keys_source,
            "revealed_scripts_per_key": scripts_per_key, "tap_nodes_per_key": nodes_per_key,
            "ratios_source": "the signet range of this run (a proxy: mainnet's mix of script types differs)",
            "funded_commitments": mainnet.funded_entries, "funded_source": mainnet.funded_source,
        },
        "design_a_every_commitment": {
            "entries": a_entries,
            "sizes": sizes(a_entries),
            "note": "needed if the filter must also answer for outputs created after it was built",
        },
        "design_b_commitments_of_funded_outputs": {
            "entries": mainnet.funded_entries,
            "sizes": sizes(mainnet.funded_entries),
            "note": "only commitments that some output on chain carries, as the index's snapshot keeps them; it answers \
                     for outputs up to the filter's last block, so the publisher's block-by-block deltas must also add \
                     a new output whose commitment matches an old published key (a late funding)",
        },
    });
    json!({"synthetic": synthetic, "chain_filter": real, "mainnet_estimate": estimate})
}
