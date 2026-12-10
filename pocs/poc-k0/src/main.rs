//! `k0`: POC-K0, the exposure scan without a node.
//!
//! ```text
//! k0 blocks       --esplora URL [--esplora URL] --from H --to H --cache DIR
//! k0 build-filter --cache DIR --from H --to H --network NET --out FILE --stats FILE [--fp-bits 8] [--value-bits 24]
//! k0 pick         --cache DIR --from H --to H --network NET --esplora URL [--max-checks 6]
//! k0 light-scan   --network NET --addresses FILE --esplora URL [--esplora URL] --facts-out FILE --crosscheck-out FILE --out FILE
//! k0 check        --filter FILE --addresses FILE --esplora URL --out FILE
//! k0 bench        --entries N --queries N [--filter FILE] [--stats FILE] --out FILE
//! ```
//!
//! Prototype code: one path end to end, no polish.

#![forbid(unsafe_code)]

mod bench;
mod chain;
mod check;
mod esplora;
mod filter;
mod light;
mod pick;
mod xor;

use std::path::PathBuf;
use std::process::ExitCode;

use bmk_core::facts_json::parse_network;
use serde_json::{json, Value};

use crate::esplora::Esplora;

struct Args {
    command: String,
    pairs: Vec<(String, String)>,
}

impl Args {
    fn parse() -> Result<Args, String> {
        let mut it = std::env::args().skip(1);
        let command = it.next().ok_or("give a command: blocks, build-filter, pick, light-scan, check or bench")?;
        let mut pairs = Vec::new();
        while let Some(k) = it.next() {
            let name = k.strip_prefix("--").ok_or_else(|| format!("unexpected argument {k}"))?.to_string();
            let v = it.next().ok_or_else(|| format!("--{name} needs a value"))?;
            pairs.push((name, v));
        }
        Ok(Args { command, pairs })
    }
    fn all(&self, name: &str) -> Vec<&str> {
        self.pairs.iter().filter(|(k, _)| k == name).map(|(_, v)| v.as_str()).collect()
    }
    fn opt(&self, name: &str) -> Option<&str> {
        self.all(name).last().copied()
    }
    fn req(&self, name: &str) -> Result<&str, String> {
        self.opt(name).ok_or_else(|| format!("--{name} is required"))
    }
    fn num<T: std::str::FromStr>(&self, name: &str, default: Option<T>) -> Result<T, String> {
        match self.opt(name) {
            Some(v) => v.parse().map_err(|_| format!("--{name}: not a number")),
            None => default.ok_or_else(|| format!("--{name} is required")),
        }
    }
    fn path(&self, name: &str) -> Result<PathBuf, String> {
        self.req(name).map(PathBuf::from)
    }
    fn sources(&self) -> Result<Vec<Esplora>, String> {
        let gap = self.num("gap-ms", Some(300u64))?;
        let urls = self.all("esplora");
        if urls.is_empty() {
            return Err("give at least one --esplora URL".into());
        }
        Ok(urls.iter().map(|u| Esplora::new(u, gap)).collect())
    }
    fn network(&self) -> Result<bitcoin::Network, String> {
        parse_network(self.req("network")?).ok_or_else(|| "--network: bitcoin, testnet, testnet4, signet or regtest".into())
    }
}

fn write_json(path: &PathBuf, v: &Value) -> Result<(), String> {
    std::fs::write(path, serde_json::to_string_pretty(v).expect("json") + "\n").map_err(|e| format!("{}: {e}", path.display()))
}

fn range_hashes(a: &Args) -> Result<(PathBuf, u32, u32, Vec<bitcoin::BlockHash>), String> {
    let cache = a.path("cache")?;
    let from: u32 = a.num("from", None)?;
    let to: u32 = a.num("to", None)?;
    if to < from {
        return Err("--to is below --from".into());
    }
    // The hash list must already be in the cache (k0 blocks); nothing is fetched here.
    let hashes = chain::fetch_range(&[], from, to, &cache).map_err(|e| format!("{e} (run k0 blocks first)"))?;
    Ok((cache, from, to, hashes))
}

fn run(a: &Args) -> Result<Value, String> {
    match a.command.as_str() {
        "blocks" => {
            let sources = a.sources()?;
            let from: u32 = a.num("from", None)?;
            let to: u32 = a.num("to", None)?;
            let hashes = chain::fetch_range(&sources, from, to, &a.path("cache")?)?;
            let asked: Vec<Value> =
                sources.iter().map(|s| json!({"server": s.base, "requests": s.requests.get(), "bytes": s.bytes.get()})).collect();
            Ok(json!({"blocks": hashes.len(), "last_hash": hashes.last().map(|h| h.to_string()), "servers": asked}))
        }
        "build-filter" => {
            let network = a.network()?;
            let (cache, from, to, hashes) = range_hashes(a)?;
            let range = chain::scan_range(&cache, from, to, &hashes, false)?;
            let fp: u8 = a.num("fp-bits", Some(8))?;
            let vb: u8 = a.num("value-bits", Some(24))?;
            let t = std::time::Instant::now();
            let f = filter::FilterFile::build(network, &range, fp, vb);
            let build_s = t.elapsed().as_secs_f64();
            let bytes = f.to_bytes();
            let out = a.path("out")?;
            std::fs::write(&out, &bytes).map_err(|e| format!("{}: {e}", out.display()))?;
            let mut stats = range.stats.clone();
            stats["filter"] = json!({
                "file": out.display().to_string(),
                "file_bytes": bytes.len(),
                "file_sha256": bitcoin::hex::DisplayHex::to_lower_hex_string(&bmk_core::hashes::sha256(&bytes)[..]),
                "fp_bits": fp, "value_bits": vb, "cells": f.table.cells.len(),
                "cell_bytes": f.table.cells_len(),
                "bits_per_entry_cells_only": f.table.cells_len() as f64 * 8.0 / f.entries.max(1) as f64,
                "build_seconds": build_s,
            });
            write_json(&a.path("stats")?, &stats)?;
            Ok(stats)
        }
        "pick" => {
            let network = a.network()?;
            let (cache, from, to, hashes) = range_hashes(a)?;
            let range = chain::scan_range(&cache, from, to, &hashes, true)?;
            let sources = a.sources()?;
            pick::pick(&range, network, &sources[0], a.num("max-checks", Some(6usize))?)
        }
        "light-scan" => {
            let network = a.network()?;
            let sources = a.sources()?;
            let out = light::light_scan(
                network,
                &a.path("addresses")?,
                &sources,
                &a.path("facts-out")?,
                &a.path("crosscheck-out")?,
                &a.path("out")?,
            )?;
            Ok(out.summary)
        }
        "check" => {
            let sources = a.sources()?;
            check::check(&a.path("filter")?, &a.path("addresses")?, &sources[0], &a.path("out")?)
        }
        "bench" => {
            let n: usize = a.num("entries", Some(1_000_000))?;
            let q: u64 = a.num("queries", Some(10_000_000))?;
            let f = match a.opt("filter") {
                Some(p) => Some(filter::FilterFile::from_bytes(&std::fs::read(p).map_err(|e| format!("{p}: {e}"))?)?),
                None => None,
            };
            let stats: Option<Value> = match a.opt("stats") {
                Some(p) => Some(
                    serde_json::from_str(&std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?)
                        .map_err(|e| format!("{p}: {e}"))?,
                ),
                None => None,
            };
            let mainnet = bench::MainnetInputs {
                keys: a.num("mainnet-keys", Some(5.3e9 / 3.0))?,
                keys_source: "btc-exposure-index README (block 975,019): 'three bytes per distinct x-coordinate, about \
                              5.3 GB here'"
                    .into(),
                funded_entries: a.num("mainnet-funded-entries", Some(1_703_641_787f64))?,
                funded_source: "btc-exposure-index docs/extraction-rules.md section 5.5 (block 975,019): \
                                pubkey_hash_index 1,279,711,199 + script_hash_index_20 384,687,335 + \
                                script_hash_index_32 39,243,253 entries, filtered to funded programs (section 5.1)"
                    .into(),
            };
            let v = bench::bench(n, q, f.as_ref(), stats.as_ref(), &mainnet);
            write_json(&a.path("out")?, &v)?;
            Ok(v)
        }
        other => Err(format!("unknown command {other}")),
    }
}

fn main() -> ExitCode {
    // ring: no post-quantum key exchange, which public test data does not need.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let result = Args::parse().and_then(|a| run(&a));
    match result {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).expect("json"));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}
