//! `bmk-facts`: writes a `chain-facts/1` document for `bmk scan`, from a source the user runs.
//!
//!   bmk-facts light  --electrum HOST:PORT --network N (--descriptor D | --descriptor-file F | --xpub K | --addresses F)...
//!                    --out PATH [--gap-limit N] [--no-neighbours] [--wait-tip HASH] [--allow-remote]
//!   bmk-facts esplora --esplora http(s)://HOST[:PORT][/PREFIX] --network N (inputs as above) --out PATH
//!                    [--gap-limit N] [--no-neighbours] [--allow-remote]
//!   bmk-facts wallet --rpc http://HOST:PORT --rpc-cookie FILE --network N (inputs as above) --birthday DATE
//!                    --out PATH [--wallet NAME] [--gap-limit N] [--no-neighbours] [--allow-remote]
//!   bmk-facts full   --rest http://HOST:PORT --index-dir DIR --network N (inputs as above) --out PATH
//!                    [--gap-limit N] [--allow-remote]
//!   bmk-facts index-sync --rest http://HOST:PORT --index-dir DIR [--allow-remote]
//!   bmk-facts index-tables --index-dir DIR --network N --out DIR [--height H]
//!   bmk-facts filter-build --index-dir DIR --network N --out FILE [--from F] [--height H] [--fp-bits 8|16]
//!   bmk-facts filter-manifest --dir DIR --file NAME... --secret-key-file PATH
//!   bmk-facts filter (--filter FILE... | --manifest PATH --publisher-key KEY) --facts PATH
//!                    (--need | (--blocks-dir DIR | --rest http://HOST:PORT) --out PATH)
//!   bmk-facts utxos  --rpc http://HOST:PORT --rpc-cookie FILE --network N (inputs as above) --out PATH
//!                    [--gap-limit N] [--allow-remote]
//!   bmk-facts tables --tables DIR --facts PATH --out PATH
//!   bmk-facts electrum-tip --electrum HOST:PORT [--wait-hash HASH] [--timeout SECS] [--allow-remote]
//!
//! Connects only to the address given, and only to a loopback address unless `--allow-remote` is
//! given; then the facts, and the report the scan writes from them, say that a remote server saw
//! the wallet's scripts. Exit codes: 0 written; 2 usage; 3 an input refused; 4 the source failed or
//! disagreed; 5 the facts could not be written.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::{BlockHash, Network};
use bmk_core::facts_json::{parse_facts, parse_network};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{
    parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections, ParsedDescriptor,
};
use bmk_inputs::xpub::parse_xpub;
use bmk_sources::tables::{self, lookup_kind, IndexTables};
use bmk_sources::{
    core_wallet, electrum, esplora, filter, full, index, light, manifest, network_of_chain, rest, rpc, utxoset,
    Provenance, Reach,
};
use serde_json::{json, Value};

const USAGE: &str =
    "usage: bmk-facts light|esplora|wallet|full|index-sync|index-tables|filter-build|filter-manifest|filter|utxos|tables|electrum-tip ... (see bmk-facts --help)";
const HELP: &str = include_str!("help.txt");
const MAX_GAP_LIMIT: u32 = 100_000;
/// The input size limits of `bmk scan`: facts 256 MiB, descriptor files and address lists 64 MiB.
const MAX_FACTS_BYTES: u64 = 256 << 20;
const MAX_LIST_BYTES: u64 = 64 << 20;

struct Failure(u8, String);

fn usage(m: impl Into<String>) -> Failure {
    Failure(2, m.into())
}
fn input(m: impl Into<String>) -> Failure {
    Failure(3, m.into())
}
fn source(m: impl Into<String>) -> Failure {
    Failure(4, m.into())
}

struct Args {
    values: BTreeMap<String, Vec<String>>,
    flags: Vec<String>,
}

impl Args {
    fn parse(items: &[String]) -> Result<Self, Failure> {
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut flags = Vec::new();
        let mut i = 0;
        while i < items.len() {
            let k = items[i].strip_prefix("--").ok_or_else(|| usage("an argument must start with --"))?;
            if matches!(k, "no-neighbours" | "allow-remote" | "need") {
                flags.push(k.to_string());
                i += 1;
                continue;
            }
            let v = items.get(i + 1).ok_or_else(|| usage(format!("--{k} needs a value")))?;
            values.entry(k.to_string()).or_default().push(v.clone());
            i += 2;
        }
        Ok(Args { values, flags })
    }
    fn get(&self, k: &str) -> Result<&str, Failure> {
        self.opt(k).ok_or_else(|| usage(format!("--{k} is required")))
    }
    fn opt(&self, k: &str) -> Option<&str> {
        self.values.get(k).and_then(|v| v.last()).map(String::as_str)
    }
    fn all(&self, k: &str) -> &[String] {
        self.values.get(k).map_or(&[], Vec::as_slice)
    }
    fn flag(&self, k: &str) -> bool {
        self.flags.iter().any(|f| f == k)
    }
    fn reach(&self) -> Reach {
        if self.flag("allow-remote") {
            Reach::AllowRemote
        } else {
            Reach::LocalOnly
        }
    }
    fn network(&self) -> Result<Network, Failure> {
        parse_network(self.get("network")?)
            .ok_or_else(|| usage("--network must be bitcoin, testnet, testnet4, signet or regtest"))
    }
    fn gap_limit(&self) -> Result<u32, Failure> {
        let g: u32 =
            self.opt("gap-limit").unwrap_or("20").parse().map_err(|_| usage("--gap-limit must be a number"))?;
        if g == 0 || g > MAX_GAP_LIMIT {
            return Err(usage(format!("--gap-limit must be from 1 to {MAX_GAP_LIMIT}")));
        }
        Ok(g)
    }
}

fn read_text(path: &str, limit: u64, what: &str) -> Result<String, Failure> {
    use std::io::Read;
    let file = std::fs::File::open(path).map_err(|e| input(format!("cannot read the {what}: {e}")))?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).map_err(|e| input(format!("cannot read the {what}: {e}")))?;
    if bytes.len() as u64 > limit {
        return Err(input(format!("the {what} is larger than {} MiB; refused", limit >> 20)));
    }
    String::from_utf8(bytes).map_err(|_| input(format!("the {what} is not UTF-8 text")))
}

/// Every wallet input, as descriptors (an address list becomes `addr()` descriptors).
fn wallet(a: &Args, network: Network) -> Result<Vec<ParsedDescriptor>, Failure> {
    let mut out = Vec::new();
    for (i, d) in a.all("descriptor").iter().enumerate() {
        out.push(parse_descriptor(d, network, &format!("descriptor {}", i + 1)).map_err(|e| input(e.to_string()))?);
    }
    let mut files = Vec::new();
    let mut labels = Vec::new();
    for (i, f) in a.all("descriptor-file").iter().enumerate() {
        let text = read_text(f, MAX_LIST_BYTES, "descriptor file")?;
        let label = format!("descriptor file {}", i + 1);
        files.push(parse_descriptor_file_noting(&text, network, &label).map_err(|e| input(e.to_string()))?);
        labels.push(label);
    }
    let uncovered = resolve_cosigner_sections(&files, &labels).map_err(|e| input(e.to_string()))?;
    for ((file, label), left_out) in files.into_iter().zip(&labels).zip(uncovered) {
        if !left_out.is_empty() {
            eprintln!(
                "{label}: the multisig section(s) {} of the Coldcard export were not read: give the wallet's Coldcard multisig setup file or its descriptor",
                left_out.join(", ")
            );
        }
        out.extend(file.descriptors);
    }
    for (i, x) in a.all("xpub").iter().enumerate() {
        let p = parse_xpub(x, network, &format!("extended public key {}", i + 1)).map_err(|e| input(e.to_string()))?;
        out.extend(p.descriptors.into_iter().map(|(_, d)| d));
    }
    for (i, f) in a.all("addresses").iter().enumerate() {
        let text = read_text(f, MAX_LIST_BYTES, "address list")?;
        let label = format!("address list {}", i + 1);
        for e in parse_address_list(&text, network, &label).map_err(|e| input(e.to_string()))? {
            out.push(
                parse_descriptor(&format!("addr({})", e.address), network, &label).map_err(|e| input(e.to_string()))?,
            );
        }
    }
    if out.is_empty() {
        return Err(usage("give at least one --descriptor, --descriptor-file, --xpub or --addresses"));
    }
    Ok(out)
}

fn write_json(path: &str, v: &Value) -> Result<(), Failure> {
    let text = serde_json::to_string_pretty(v).map_err(|e| Failure(5, e.to_string()))? + "\n";
    std::fs::write(path, text).map_err(|e| Failure(5, format!("cannot write the facts: {e}")))
}

fn sync(rest: &mut rest::Rest, dir: &Path, network: Network) -> Result<index::Store, Failure> {
    let mut store = index::Store::open(dir).map_err(source)?;
    let report = store.sync(rest).map_err(source)?;
    if network_of_chain(&report.chain_name) != Some(network) {
        return Err(source(format!("the node runs {}, not the network asked", report.chain_name)));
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

/// Joins the confirmed hits of a compact filter to facts: the derived-condition lookups of the
/// facts' unspent outputs, looked up in the filter here, each hit confirmed by the one block the
/// filter names, read from a directory or a node; nothing about the wallet leaves the machine.
fn filter_check(a: &Args) -> Result<(), Failure> {
    use bitcoin::hex::DisplayHex;
    use bmk_sources::filter_check::{self, Found};

    let filter = match (a.opt("manifest"), a.all("filter")) {
        (Some(m), []) => {
            let key = manifest::parse_publisher_key(a.get("publisher-key")?).map_err(usage)?;
            manifest::load_set(Path::new(m), &key).map_err(|e| input(format!("filter refused: {e}")))?
        }
        (None, paths) if !paths.is_empty() => {
            let mut files = Vec::with_capacity(paths.len());
            for p in paths {
                let bytes = std::fs::read(p).map_err(|e| input(format!("cannot read the filter: {e}")))?;
                files.push(filter::FilterFile::from_bytes(&bytes).map_err(|e| input(format!("filter refused: {e}")))?);
            }
            filter::FilterSet::new(files).map_err(|e| input(format!("filter refused: {e}")))?
        }
        _ => {
            return Err(usage(
                "give --filter FILE (base first, then its updates) or --manifest PATH --publisher-key KEY",
            ))
        }
    };
    let text = read_text(a.get("facts")?, MAX_FACTS_BYTES, "facts file")?;
    let parsed = parse_facts(&text).map_err(|e| input(format!("facts refused: {e}")))?;
    if parsed.meta.network != filter.network() {
        return Err(input("the filter and the facts are not of the same network"));
    }
    let tip = parsed.meta.tip;
    if tip.height < filter.last() {
        return Err(source(format!(
            "the filter covers blocks 0 to {}, past the facts' tip at {}: read the facts at or above the filter's last block",
            filter.last(),
            tip.height
        )));
    }
    if tip.height == filter.last() && filter.hash_at(tip.height) != Some(tip.hash) {
        return Err(source("the facts' tip is not the filter's last block: they are not the same chain"));
    }
    let mut scripts = std::collections::BTreeSet::new();
    for u in parsed.index.all_utxos() {
        scripts.insert(u.script_pubkey.clone());
    }
    let (hits, outside) = filter_check::hits(&filter, scripts.iter().map(|s| s.as_script()));
    let blocks: std::collections::BTreeSet<(u32, BlockHash)> = hits.iter().map(|h| (h.height, h.hash)).collect();
    if a.flag("need") {
        for (height, hash) in &blocks {
            println!("{height} {hash}");
        }
        eprintln!(
            "filter: {} unspent script(s) looked up here, {} hit(s) in {} block(s) to read",
            scripts.len(),
            hits.len(),
            blocks.len()
        );
        return Ok(());
    }
    let out = a.get("out")?;
    let checked = match (a.opt("blocks-dir"), a.opt("rest")) {
        (Some(dir), None) => {
            let dir = PathBuf::from(dir);
            filter_check::confirm(&filter, &hits, &outside, |hash| {
                let p = dir.join(format!("{hash}.bin"));
                match std::fs::read(&p) {
                    Ok(b) => Ok(Some(b)),
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(e) => Err(format!("{}: {e}", p.display())),
                }
            })
        }
        (None, Some(url)) => {
            let mut rest = rest::Rest::new(url, a.reach()).map_err(usage)?;
            filter_check::confirm(&filter, &hits, &outside, |hash| rest.block(hash).map(Some))
        }
        _ => return Err(usage("give --blocks-dir DIR or --rest URL (one of them), or --need")),
    }
    .map_err(source)?;
    if !checked.missing.is_empty() {
        let list: Vec<String> = checked.missing.iter().map(|(h, hash)| format!("{h} {hash}")).collect();
        return Err(source(format!(
            "{} block(s) needed and not available: {}; --need lists them",
            list.len(),
            list.join(", ")
        )));
    }
    let mut facts: Value = serde_json::from_str(&text).map_err(|e| input(e.to_string()))?;
    let mut added = 0;
    for (_, found) in &checked.found {
        let (member, entry) = match found {
            Found::Key { x, at } => (
                "published_keys",
                json!({"key": x.to_lower_hex_string(), "txid": at.txid.to_string(), "height": at.height}),
            ),
            Found::Script { script, at } => (
                "revealed_scripts",
                json!({"script": script.to_lower_hex_string(), "txid": at.txid.to_string(), "height": at.height}),
            ),
            Found::Leaf { leaf, at } => (
                "revealed_leaves",
                json!({
                    "leaf_version": leaf.version(),
                    "script": leaf.script().to_lower_hex_string(),
                    "path": leaf.path().iter().map(|h| h.to_lower_hex_string()).collect::<Vec<_>>(),
                    "txid": at.txid.to_string(),
                    "height": at.height
                }),
            ),
        };
        let list = facts
            .as_object_mut()
            .ok_or_else(|| input("facts refused: not an object"))?
            .entry(member)
            .or_insert_with(|| Value::Array(Vec::new()));
        let list = list.as_array_mut().ok_or_else(|| input(format!("facts refused: {member} is not an array")))?;
        // Joined twice, the same entries stay once: the facts parser refuses an entry listed twice.
        if !list.contains(&entry) {
            list.push(entry);
            added += 1;
        }
    }
    let note = format!(
        "compact filter of blocks 0 to {} ({}, {} file(s)): {} hit(s), {} confirmed, {} false positive(s), {} block(s) read by hash",
        filter.last(),
        filter.hash_at(filter.last()).map_or_else(String::new, |h| h.to_string()),
        filter.files().len(),
        hits.len() + outside.len(),
        checked.found.len(),
        checked.false_positives.len(),
        checked.read.len()
    );
    let source_text = match facts.get("source").and_then(Value::as_str) {
        Some(s) if !s.contains(&note) => format!("{s}; {note}"),
        Some(s) => s.to_string(),
        None => note.clone(),
    };
    if source_text.len() > 4096 {
        return Err(Failure(5, "the facts' source text would pass 4096 bytes".into()));
    }
    facts["source"] = json!(source_text);
    write_json(out, &facts)?;
    eprintln!("filter: {note}; {added} new entr(y/ies) in the facts");
    Ok(())
}

fn tables(a: &Args) -> Result<(), Failure> {
    let mut t = IndexTables::open(&PathBuf::from(a.get("tables")?)).map_err(source)?;
    let text = read_text(a.get("facts")?, MAX_FACTS_BYTES, "facts file")?;
    let parsed = parse_facts(&text).map_err(|e| input(format!("facts refused: {e}")))?;
    if parsed.meta.tip.height != t.height() {
        return Err(source(format!(
            "the tables were built at height {}, the facts describe height {}: they cannot be joined",
            t.height(),
            parsed.meta.tip.height
        )));
    }
    let mut facts: Value = serde_json::from_str(&text).map_err(|e| input(e.to_string()))?;
    let mut seen = std::collections::BTreeSet::new();
    let mut records = Vec::new();
    for u in parsed.index.all_utxos() {
        if !seen.insert(u.script_pubkey.clone()) {
            continue;
        }
        for (lookup, table) in t.hits(u.script_pubkey.as_bytes()).map_err(source)? {
            let hash = match lookup {
                bmk_core::Lookup::ScriptSha256(h) => bitcoin::hex::DisplayHex::to_lower_hex_string(&h[..]),
                bmk_core::Lookup::KeyHash(h)
                | bmk_core::Lookup::WrappedKeyHash(h)
                | bmk_core::Lookup::ScriptHash(h)
                | bmk_core::Lookup::WrappedScriptHash(h) => bitcoin::hex::DisplayHex::to_lower_hex_string(&h[..]),
                bmk_core::Lookup::TapNode(_) => continue,
            };
            records.push(json!({"lookup": lookup_kind(&lookup), "hash": hash, "table": table.file_name(), "index_height": t.height()}));
        }
    }
    // Facts that already carry records (the same tables joined twice) keep them once: the facts
    // parser refuses an entry listed twice.
    let mut n = 0;
    match facts.get_mut("indexed_commitments").and_then(Value::as_array_mut) {
        Some(list) => {
            for r in records {
                if !list.contains(&r) {
                    list.push(r);
                    n += 1;
                }
            }
        }
        None => {
            n = records.len();
            facts["indexed_commitments"] = Value::Array(records);
        }
    }
    if facts.get("provenance").is_none_or(Value::is_null) {
        let p = Provenance {
            mode: "tables",
            server_kind: "index-tables",
            server: t.dir().file_name().map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
            software: None,
            remote: false,
            scripts_asked: 0,
            neighbour_scripts_asked: 0,
            merkle_proofs_checked: 0,
            unconfirmed_ignored: 0,
        };
        facts["provenance"] = p.to_json();
    }
    // The tables prove exposure where they hold a record, and nothing where they do not.
    if facts.get("history").and_then(Value::as_str) != Some("complete") {
        facts["history"] = json!("partial");
    }
    write_json(a.get("out")?, &facts)?;
    eprintln!(
        "tables: height {}, {} unspent script(s) looked up, {} new record(s), {} binary searches; digests checked: {}",
        t.height(),
        seen.len(),
        n,
        t.lookups,
        t.digests.keys().cloned().collect::<Vec<_>>().join(", ")
    );
    Ok(())
}

fn run(argv: &[String]) -> Result<(), Failure> {
    let cmd = argv.first().ok_or_else(|| usage(USAGE))?;
    if cmd == "--help" || cmd == "-h" {
        print!("{HELP}");
        return Ok(());
    }
    let a = Args::parse(&argv[1..])?;
    match cmd.as_str() {
        "light" => {
            let network = a.network()?;
            let parsed = wallet(&a, network)?;
            let wait_tip = match a.opt("wait-tip") {
                Some(h) => Some(BlockHash::from_str(h).map_err(|_| usage("--wait-tip: not a block hash"))?),
                None => None,
            };
            let o = light::LightOptions {
                electrum: a.get("electrum")?.to_string(),
                reach: a.reach(),
                network,
                gap_limit: a.gap_limit()?,
                neighbours: !a.flag("no-neighbours"),
                wait_tip,
            };
            let (facts, summary) = light::facts(&parsed, &o).map_err(source)?;
            write_json(a.get("out")?, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "esplora" => {
            let network = a.network()?;
            let parsed = wallet(&a, network)?;
            let o = esplora::EsploraOptions {
                esplora: a.get("esplora")?.to_string(),
                reach: a.reach(),
                network,
                gap_limit: a.gap_limit()?,
                neighbours: !a.flag("no-neighbours"),
                transport: None,
            };
            let out = a.get("out")?;
            let mut es = esplora::Esplora::new(&o.esplora, o.reach, o.transport).map_err(usage)?;
            let remote = bmk_sources::resolve(&es.url().authority(), Reach::AllowRemote)
                .is_ok_and(|sock| !sock.ip().is_loopback());
            if remote {
                eprintln!(
                    "warning: {} is not on this machine: it will see every script of the wallet, and its \
                     operator can link them; the facts and the report say so",
                    es.url()
                );
            }
            let (facts, summary) =
                esplora::facts_from(&mut es, &parsed, o.network, o.gap_limit, o.neighbours).map_err(source)?;
            write_json(out, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "wallet" => {
            let network = a.network()?;
            let parsed = wallet(&a, network)?;
            let birthday = core_wallet::parse_birthday(a.get("birthday")?).map_err(usage)?;
            let name = a.opt("wallet").unwrap_or(core_wallet::DEFAULT_WALLET).to_string();
            if !rpc::valid_wallet_name(&name) {
                return Err(usage("--wallet: letters, digits, - and _ only (1 to 64)"));
            }
            let out = a.get("out")?;
            let node = rpc::Rpc::new(a.get("rpc")?, Path::new(a.get("rpc-cookie")?), a.reach()).map_err(usage)?;
            let o = core_wallet::WalletOptions {
                network,
                wallet: name,
                birthday,
                gap_limit: a.gap_limit()?,
                neighbours: !a.flag("no-neighbours"),
            };
            let (facts, summary) = core_wallet::facts(&parsed, node, &o).map_err(source)?;
            write_json(out, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "full" => {
            let network = a.network()?;
            let parsed = wallet(&a, network)?;
            let mut rest = rest::Rest::new(a.get("rest")?, a.reach()).map_err(usage)?;
            let store = sync(&mut rest, &PathBuf::from(a.get("index-dir")?), network)?;
            let r = store.replay(network).map_err(source)?;
            eprintln!(
                "index: replayed {} transactions, {} spent outputs checked against the node's undo data, {} commitments",
                r.transactions,
                r.inputs_checked,
                r.evidence.lookup_count()
            );
            let (facts, summary) =
                full::facts(&parsed, &r, a.gap_limit()?, rest.addr(), network, rest.remote).map_err(source)?;
            write_json(a.get("out")?, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "index-sync" => {
            let mut rest = rest::Rest::new(a.get("rest")?, a.reach()).map_err(usage)?;
            let mut store = index::Store::open(&PathBuf::from(a.get("index-dir")?)).map_err(source)?;
            let report = store.sync(&mut rest).map_err(source)?;
            eprintln!(
                "index: {} block(s) read; best chain 0 to {} ({})",
                report.added, report.tip.height, report.tip.hash
            );
            Ok(())
        }
        "index-tables" => {
            let network = a.network()?;
            let store = index::Store::open(&PathBuf::from(a.get("index-dir")?)).map_err(source)?;
            let height = match a.opt("height") {
                Some(h) => Some(h.parse::<u32>().map_err(|_| usage("--height must be a block height"))?),
                None => None,
            };
            let replayed = store.replay_to(network, height).map_err(source)?;
            let built = replayed.tables();
            let out = PathBuf::from(a.get("out")?);
            tables::write_tables(&out, &built, replayed.tip.height).map_err(|e| Failure(5, e))?;
            eprintln!(
                "tables at height {} ({}): {} key hash(es), {} 20-byte and {} 32-byte script hash(es), in {}",
                replayed.tip.height,
                replayed.tip.hash,
                built.pubkey_hash.len(),
                built.script_hash_20.len(),
                built.script_hash_32.len(),
                out.display()
            );
            Ok(())
        }
        "filter-build" => {
            let network = a.network()?;
            let height = match a.opt("height") {
                Some(h) => Some(h.parse::<u32>().map_err(|_| usage("--height must be a block height"))?),
                None => None,
            };
            let fp_bits = match a.opt("fp-bits").unwrap_or("8") {
                "8" => 8,
                "16" => 16,
                _ => return Err(usage("--fp-bits is 8 or 16")),
            };
            let out = PathBuf::from(a.get("out")?);
            if out.exists() {
                return Err(Failure(5, format!("{}: exists; the filter is written to a new file", out.display())));
            }
            let from = match a.opt("from") {
                Some(h) => h.parse::<u32>().map_err(|_| usage("--from must be a block height"))?,
                None => 0,
            };
            let store = index::Store::open(&PathBuf::from(a.get("index-dir")?)).map_err(source)?;
            let replayed = store.replay_to(network, height).map_err(source)?;
            if from > replayed.tip.height {
                return Err(usage(format!("--from {from} is past the last block, {}", replayed.tip.height)));
            }
            // The commitments held from block `from` on: all of them for a base file.
            let entries: BTreeMap<bmk_core::Lookup, u32> = replayed
                .filter_entries_held()
                .into_iter()
                .filter(|(_, (_, held))| *held >= from)
                .map(|(l, (published, _))| (l, published))
                .collect();
            let hashes = replayed.hashes[from as usize..].to_vec();
            let file = if from == 0 {
                filter::FilterFile::build(network, &entries, hashes, fp_bits)
            } else {
                filter::FilterFile::build_update(
                    network,
                    &entries,
                    from,
                    replayed.hashes[from as usize - 1],
                    hashes,
                    fp_bits,
                )
            }
            .map_err(source)?;
            let bytes = file.to_bytes();
            let tmp = out.with_extension("tmp");
            std::fs::write(&tmp, &bytes)
                .and_then(|()| std::fs::rename(&tmp, &out))
                .map_err(|e| Failure(5, format!("{}: {e}", out.display())))?;
            eprintln!(
                "filter of blocks {} to {} ({}): {} entries, {}-bit fingerprints, {} bytes, in {}",
                from,
                replayed.tip.height,
                replayed.tip.hash,
                file.entries,
                fp_bits,
                bytes.len(),
                out.display()
            );
            Ok(())
        }
        "filter-manifest" => {
            let dir = PathBuf::from(a.get("dir")?);
            let names = a.all("file");
            if names.is_empty() {
                return Err(usage("--file NAME, once per file of the set, base first"));
            }
            let secret = manifest::read_secret_key(Path::new(a.get("secret-key-file")?)).map_err(input)?;
            let mut files = Vec::with_capacity(names.len());
            let mut listed = Vec::with_capacity(names.len());
            for name in names {
                let bytes = std::fs::read(dir.join(name)).map_err(|e| input(format!("{name}: {e}")))?;
                let file = filter::FilterFile::from_bytes(&bytes).map_err(|e| input(format!("{name}: {e}")))?;
                listed.push(manifest::ManifestFile::of(name, &bytes, &file).map_err(input)?);
                files.push(file);
            }
            let set = filter::FilterSet::new(files).map_err(input)?;
            let doc = manifest::Manifest { network: set.network(), files: listed };
            let bytes = doc.to_bytes();
            let signature = manifest::sign(&bytes, &secret);
            let out = dir.join("manifest.json");
            let sig = dir.join("manifest.json.sig");
            std::fs::write(&out, &bytes)
                .and_then(|()| {
                    std::fs::write(&sig, format!("{}\n", bitcoin::hex::DisplayHex::to_lower_hex_string(&signature[..])))
                })
                .map_err(|e| Failure(5, format!("{}: {e}", out.display())))?;
            eprintln!(
                "manifest of {} file(s), blocks 0 to {}, signed by {}, in {}",
                doc.files.len(),
                set.last(),
                manifest::public_key(&secret),
                out.display()
            );
            Ok(())
        }
        "utxos" => {
            let network = a.network()?;
            let parsed = wallet(&a, network)?;
            let mut node = rpc::Rpc::new(a.get("rpc")?, Path::new(a.get("rpc-cookie")?), a.reach()).map_err(usage)?;
            let (facts, summary) = utxoset::facts(&parsed, &mut node, network, a.gap_limit()?).map_err(source)?;
            write_json(a.get("out")?, &facts)?;
            eprintln!("{summary}");
            Ok(())
        }
        "tables" => tables(&a),
        "filter" => filter_check(&a),
        "electrum-tip" => {
            let wait = match a.opt("wait-hash") {
                Some(h) => Some(BlockHash::from_str(h).map_err(|_| usage("--wait-hash: not a block hash"))?),
                None => None,
            };
            let secs: u64 =
                a.opt("timeout").unwrap_or("90").parse().map_err(|_| usage("--timeout must be a number"))?;
            let tip =
                electrum::wait_tip(a.get("electrum")?, a.reach(), wait, Duration::from_secs(secs)).map_err(source)?;
            println!("{} {}", tip.height, tip.hash);
            Ok(())
        }
        _ => Err(usage(USAGE)),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, m)) => {
            eprintln!("error: {m}");
            ExitCode::from(code)
        }
    }
}
