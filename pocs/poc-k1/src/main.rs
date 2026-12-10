//! `k1`: POC-K1, the exposure scan with a node (the custodians' mode), on
//! regtest. It writes `chain-facts/1` files that the kit's own `bmk scan`
//! reads unchanged:
//!
//! * `k1 light`: from a local Electrum server (electrs): light mode, history partial;
//! * `k1 full`: from a local index of the whole best chain, read through
//!   Bitcoin Core's REST interface: full mode, history complete;
//! * `k1 index-sync`: brings the index to the node's best chain and reports
//!   blocks reorganised away;
//! * `k1 electrum-tip`: prints the Electrum server's tip, or waits for a block hash.

mod derive;
mod electrum;
mod full;
mod index;
mod light;
mod rest;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::{BlockHash, Network};
use bmk_inputs::descriptors::{parse_descriptor_file, ParsedDescriptor};

const USAGE: &str = "usage:
  k1 light --electrum HOST:PORT --descriptor-file PATH --out PATH [--gap-limit N] [--no-neighbours] [--wait-tip HASH]
  k1 full --rest http://HOST:PORT --index-dir DIR --descriptor-file PATH --out PATH [--gap-limit N]
  k1 index-sync --rest http://HOST:PORT --index-dir DIR
  k1 electrum-tip --electrum HOST:PORT [--wait-hash HASH] [--timeout SECS]";

struct Args {
    values: BTreeMap<String, String>,
    flags: Vec<String>,
}

impl Args {
    fn parse(items: &[String]) -> Result<Self, String> {
        let mut values = BTreeMap::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < items.len() {
            let k = items[i].strip_prefix("--").ok_or_else(|| format!("unexpected argument {}", items[i]))?;
            if k == "no-neighbours" {
                flags.push(k.to_string());
                i += 1;
                continue;
            }
            let v = items.get(i + 1).ok_or_else(|| format!("--{k} needs a value"))?;
            values.insert(k.to_string(), v.clone());
            i += 2;
        }
        Ok(Args { values, flags })
    }
    fn get(&self, k: &str) -> Result<&str, String> {
        self.values.get(k).map(String::as_str).ok_or_else(|| format!("--{k} is required"))
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.values.get(k).map(String::as_str)
    }
    fn gap_limit(&self) -> Result<u32, String> {
        let g: u32 = self.opt("gap-limit").unwrap_or("20").parse().map_err(|_| "--gap-limit must be a number")?;
        if g == 0 || g > 100_000 {
            return Err("--gap-limit must be from 1 to 100000".to_string());
        }
        Ok(g)
    }
}

fn descriptors(path: &str) -> Result<Vec<ParsedDescriptor>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    parse_descriptor_file(&text, Network::Regtest, "descriptor file").map_err(|e| e.to_string())
}

fn write_json(path: &str, v: &serde_json::Value) -> Result<(), String> {
    let text = serde_json::to_string_pretty(v).map_err(|e| e.to_string())? + "\n";
    std::fs::write(path, text).map_err(|e| format!("{path}: {e}"))
}

fn sync(rest: &mut rest::Rest, dir: &Path) -> Result<index::Store, String> {
    let mut store = index::Store::open(dir)?;
    let report = store.sync(rest)?;
    if report.chain_name != "regtest" {
        return Err(format!("the node runs {}, this prototype reads regtest only", report.chain_name));
    }
    if let (Some(first), Some(last)) = (report.dropped.first(), report.dropped.last()) {
        eprintln!(
            "index: reorganisation: {} stored block(s), heights {} to {}, are no longer on the node's best chain; dropped",
            report.dropped.len(),
            first.0,
            last.0
        );
        for (h, hash) in &report.dropped {
            eprintln!("index:   dropped height {h} block {hash}");
        }
    } else {
        eprintln!("index: no reorganisation");
    }
    eprintln!(
        "index: {} block(s) read; best chain 0 to {} ({}); {} REST requests, {} bytes",
        report.added, report.tip.height, report.tip.hash, rest.requests, rest.bytes_in
    );
    Ok(store)
}

fn run(argv: &[String]) -> Result<(), String> {
    let cmd = argv.first().ok_or(USAGE)?;
    let a = Args::parse(&argv[1..])?;
    match cmd.as_str() {
        "light" => {
            let parsed = descriptors(a.get("descriptor-file")?)?;
            let wait_tip = match a.opt("wait-tip") {
                Some(h) => Some(BlockHash::from_str(h).map_err(|_| "--wait-tip: not a block hash")?),
                None => None,
            };
            let o = light::LightOptions {
                electrum: a.get("electrum")?.to_string(),
                gap_limit: a.gap_limit()?,
                neighbours: !a.flags.iter().any(|f| f == "no-neighbours"),
                wait_tip,
            };
            let (facts, summary) = light::facts(&parsed, &o)?;
            write_json(a.get("out")?, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "full" => {
            let parsed = descriptors(a.get("descriptor-file")?)?;
            let mut rest = rest::Rest::new(a.get("rest")?)?;
            let store = sync(&mut rest, &PathBuf::from(a.get("index-dir")?))?;
            let r = store.replay(Network::Regtest)?;
            eprintln!(
                "index: replayed {} transactions, {} spent outputs checked against the node's undo data, {} commitments",
                r.transactions,
                r.inputs_checked,
                r.evidence.lookup_count()
            );
            let (facts, summary) = full::facts(&parsed, &r, a.gap_limit()?, rest.addr())?;
            write_json(a.get("out")?, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "index-sync" => {
            let mut rest = rest::Rest::new(a.get("rest")?)?;
            sync(&mut rest, &PathBuf::from(a.get("index-dir")?))?;
            Ok(())
        }
        "electrum-tip" => {
            let wait = match a.opt("wait-hash") {
                Some(h) => Some(BlockHash::from_str(h).map_err(|_| "--wait-hash: not a block hash")?),
                None => None,
            };
            let secs: u64 = a.opt("timeout").unwrap_or("90").parse().map_err(|_| "--timeout must be a number")?;
            let tip = electrum::wait_tip(a.get("electrum")?, wait, Duration::from_secs(secs))?;
            println!("{} {}", tip.height, tip.hash);
            Ok(())
        }
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
