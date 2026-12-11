//! The Esplora source (lot M2h), five test classes, against a fake Esplora server that serves a
//! small regtest chain: three blocks, a wallet script paid twice and spent once.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::{sha256, sha256d, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Txid, Witness,
};
use bmk_core::facts_json::parse_facts;
use bmk_inputs::descriptors::{parse_descriptor, ParsedDescriptor};
use bmk_sources::esplora::{facts_from, parse_url, Esplora, Transport};
use bmk_sources::Reach;
use serde_json::{json, Value};

fn pubkey(i: u8) -> PublicKey {
    let secp = Secp256k1::new();
    PublicKey::new(SecretKey::from_slice(&[i; 32]).expect("secret").public_key(&secp))
}

fn p2wpkh(i: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&pubkey(i).wpubkey_hash().expect("compressed"))
}

fn spend(prev: OutPoint, witness: Witness, outputs: Vec<(ScriptBuf, u64)>, lock: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(lock),
        input: vec![TxIn { previous_output: prev, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness }],
        output: outputs
            .into_iter()
            .map(|(script_pubkey, v)| TxOut { value: Amount::from_sat(v), script_pubkey })
            .collect(),
    }
}

/// The chain the fake server serves. The wallet script `s` (key 1) is paid by `a` (height 2) and by
/// `c` (height 3); `b` (height 3) spends `a`'s output and publishes key 1. `f` (height 1) funds `a`
/// and `c`. Each block holds a filler transaction too, so every proof has siblings.
struct Chain {
    hashes: Vec<BlockHash>,
    headers: Vec<Header>,
    blocks: Vec<Vec<Transaction>>,
    s: ScriptBuf,
    f: Transaction,
    a: Transaction,
    b: Transaction,
    c: Transaction,
}

fn chain() -> Chain {
    let s = p2wpkh(1);
    let x = p2wpkh(9);
    let filler = |n: u32| {
        spend(
            OutPoint { txid: Txid::from_byte_array([n as u8; 32]), vout: 0 },
            Witness::new(),
            vec![(x.clone(), 1000 + u64::from(n))],
            n,
        )
    };
    let f = spend(
        OutPoint { txid: Txid::from_byte_array([0x11; 32]), vout: 0 },
        Witness::new(),
        vec![(x.clone(), 100_000), (x.clone(), 60_000)],
        0,
    );
    let a = spend(
        OutPoint { txid: f.compute_txid(), vout: 0 },
        Witness::new(),
        vec![(s.clone(), 50_000), (x.clone(), 49_000)],
        0,
    );
    let mut sig = vec![0x30; 71];
    sig[70] = 0x01;
    let b = spend(
        OutPoint { txid: a.compute_txid(), vout: 0 },
        Witness::from_slice(&[sig, pubkey(1).to_bytes()]),
        vec![(x.clone(), 49_500)],
        0,
    );
    let c = spend(OutPoint { txid: f.compute_txid(), vout: 1 }, Witness::new(), vec![(s.clone(), 30_000)], 0);
    let blocks =
        vec![vec![], vec![filler(1), f.clone()], vec![a.clone(), filler(2)], vec![filler(3), b.clone(), c.clone()]];
    let genesis = bitcoin::constants::genesis_block(Network::Regtest);
    let mut hashes = vec![genesis.block_hash()];
    let mut headers = vec![genesis.header];
    for (h, txs) in blocks.iter().enumerate().skip(1) {
        let root = merkle_tree::calculate_root(
            txs.iter().map(|t| TxMerkleNode::from_byte_array(t.compute_txid().to_byte_array())),
        )
        .expect("non-empty");
        let header = Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: hashes[h - 1],
            merkle_root: root,
            time: 1_700_000_000 + h as u32,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: h as u32,
        };
        hashes.push(header.block_hash());
        headers.push(header);
    }
    Chain { hashes, headers, blocks, s, f, a, b, c }
}

/// The Merkle branch of the leaf at `pos` (Bitcoin's tree: the last hash of an odd level is paired
/// with itself).
fn branch(leaves: &[[u8; 32]], mut pos: usize) -> Vec<[u8; 32]> {
    let mut level = leaves.to_vec();
    let mut out = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty"));
        }
        out.push(level[pos ^ 1]);
        level = level.chunks(2).map(|p| sha256d::Hash::hash(&[p[0], p[1]].concat()).to_byte_array()).collect();
        pos /= 2;
    }
    out
}

/// Esplora's script hash, as Blockstream's electrs parses it (`parse_scripthash`: the hex decoded
/// as is, no reversal) and as mempool.space answers it: the SHA-256 of the script, natural order.
fn scripthash(s: &ScriptBuf) -> String {
    sha256::Hash::hash(s.as_bytes()).to_byte_array().to_lower_hex_string()
}

/// What the fake server does wrong, or differently.
#[derive(Clone, Default)]
struct Faults {
    /// History page size (2 when 0).
    page: usize,
    /// `/tx/<a>/raw` answers `c`'s bytes.
    wrong_tx: bool,
    /// Every Merkle proof has its first sibling changed.
    bad_merkle: bool,
    /// Height 0 is mainnet's genesis block.
    other_genesis: bool,
    /// The tip read a second time names another block.
    tip_moves: bool,
    /// Every page after the first is the first page again.
    loop_pages: bool,
    /// The first n requests answer 429.
    busy: u32,
    /// `/tx/<a>/raw` answers 10,000 bytes.
    huge_raw: bool,
    /// Every answer is sent chunked.
    chunked: bool,
    /// The wallet script's history starts with a mempool entry.
    mempool_entry: bool,
    /// The header of block 2 is block 3's.
    other_header: bool,
}

struct Server {
    url: String,
    log: Arc<Mutex<Vec<String>>>,
}

fn serve(faults: Faults) -> Server {
    let chain = chain();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    std::thread::spawn(move || {
        let mut tips = 0;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            let n = {
                let mut l = seen.lock().expect("log");
                l.push(path.clone());
                l.len() as u32
            };
            let (status, body) =
                if n <= faults.busy { (429, b"busy".to_vec()) } else { route(&chain, &faults, &path, &mut tips) };
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n").into_bytes();
            if faults.chunked {
                out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                for part in body.chunks(100) {
                    out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                    out.extend_from_slice(part);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
            } else {
                out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
                out.extend_from_slice(&body);
            }
            let _ = stream.write_all(&out);
        }
    });
    Server { url, log }
}

fn route(chain: &Chain, faults: &Faults, path: &str, tips: &mut u32) -> (u16, Vec<u8>) {
    let ok = |v: Value| (200, v.to_string().into_bytes());
    let text = |t: String| (200, t.into_bytes());
    let Some(p) = path.strip_prefix("/api/") else { return (404, b"no".to_vec()) };
    let parts: Vec<&str> = p.split('/').collect();
    let tip = chain.hashes.len() - 1;
    let moved = BlockHash::from_byte_array([0x77; 32]);
    let txs: Vec<(usize, usize, &Transaction)> =
        chain.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t))).collect();
    let find = |txid: &str| txs.iter().find(|(_, _, t)| t.compute_txid().to_string() == txid).copied();
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => {
            *tips += 1;
            if faults.tip_moves && *tips > 1 {
                text(moved.to_string())
            } else {
                text(chain.hashes[tip].to_string())
            }
        }
        ["block-height", h] => {
            let h: usize = h.parse().unwrap_or(usize::MAX);
            if h == 0 && faults.other_genesis {
                return text(bitcoin::constants::genesis_block(Network::Bitcoin).block_hash().to_string());
            }
            match chain.hashes.get(h) {
                Some(hash) => text(hash.to_string()),
                None => (404, b"no".to_vec()),
            }
        }
        ["block", hash] => {
            if *hash == moved.to_string() {
                return ok(json!({"id": hash, "height": tip + 1}));
            }
            match chain.hashes.iter().position(|x| x.to_string() == *hash) {
                Some(h) => ok(json!({"id": hash, "height": h})),
                None => (404, b"no".to_vec()),
            }
        }
        ["block", hash, "header"] => match chain.hashes.iter().position(|x| x.to_string() == *hash) {
            Some(h) => {
                let h = if faults.other_header && h == 2 { 3 } else { h };
                text(bitcoin::consensus::encode::serialize_hex(&chain.headers[h]))
            }
            None => (404, b"no".to_vec()),
        },
        ["scripthash", sh, "txs", "chain", rest @ ..] => {
            let touches = |t: &Transaction| {
                t.output.iter().any(|o| scripthash(&o.script_pubkey) == *sh)
                    || t.input.iter().any(|i| {
                        find(&i.previous_output.txid.to_string()).is_some_and(|(_, _, p)| {
                            p.output
                                .get(i.previous_output.vout as usize)
                                .is_some_and(|o| scripthash(&o.script_pubkey) == *sh)
                        })
                    })
            };
            let mut list: Vec<(usize, usize, &Transaction)> =
                txs.iter().copied().filter(|(_, _, t)| touches(t)).collect();
            list.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
            let entry = |(h, _, t): &(usize, usize, &Transaction)| json!({"txid": t.compute_txid().to_string(), "status": {"confirmed": true, "block_height": h, "block_hash": chain.hashes[*h].to_string()}});
            let size = if faults.page == 0 { 2 } else { faults.page };
            let start = match rest {
                [] => 0,
                [last] => {
                    if faults.loop_pages {
                        0
                    } else {
                        match list.iter().position(|(_, _, t)| t.compute_txid().to_string() == *last) {
                            Some(i) => i + 1,
                            None => return (400, b"unknown last txid".to_vec()),
                        }
                    }
                }
                _ => return (404, b"no".to_vec()),
            };
            let mut page: Vec<Value> = list.iter().skip(start).take(size).map(entry).collect();
            if faults.mempool_entry && rest.is_empty() && *sh == scripthash(&chain.s) {
                let t = Txid::from_byte_array([0x55; 32]);
                page.insert(0, json!({"txid": t.to_string(), "status": {"confirmed": false}}));
            }
            ok(Value::Array(page))
        }
        ["tx", txid, "raw"] => {
            if faults.huge_raw && *txid == chain.a.compute_txid().to_string() {
                return (200, vec![0u8; 10_000]);
            }
            if faults.wrong_tx && *txid == chain.a.compute_txid().to_string() {
                return (200, bitcoin::consensus::serialize(&chain.c));
            }
            match find(txid) {
                Some((_, _, t)) => (200, bitcoin::consensus::serialize(t)),
                None if *txid == chain.f.compute_txid().to_string() => (200, bitcoin::consensus::serialize(&chain.f)),
                None => (404, b"no".to_vec()),
            }
        }
        ["tx", txid, "merkle-proof"] => match find(txid) {
            Some((h, i, _)) => {
                let leaves: Vec<[u8; 32]> = chain.blocks[h].iter().map(|t| t.compute_txid().to_byte_array()).collect();
                let mut br = branch(&leaves, i);
                if faults.bad_merkle {
                    br[0][0] ^= 1;
                }
                let merkle: Vec<String> = br
                    .iter()
                    .map(|b| {
                        let mut d = *b;
                        d.reverse();
                        d.to_lower_hex_string()
                    })
                    .collect();
                ok(json!({"block_height": h, "merkle": merkle, "pos": i}))
            }
            None => (404, b"no".to_vec()),
        },
        _ => (404, b"no".to_vec()),
    }
}

fn wallet(keys: &[u8]) -> Vec<ParsedDescriptor> {
    keys.iter()
        .map(|k| parse_descriptor(&format!("wpkh({})", pubkey(*k)), Network::Regtest, "d").expect("descriptor"))
        .collect()
}

fn client(server: &Server, transport: Option<Transport>) -> Esplora {
    let mut es = Esplora::new(&server.url, Reach::LocalOnly, transport).expect("client");
    es.retry_delay = Duration::from_millis(5);
    es
}

fn read(faults: Faults, keys: &[u8]) -> Result<Value, String> {
    let server = serve(faults);
    let mut es = client(&server, None);
    facts_from(&mut es, &wallet(keys), Network::Regtest, 20, true).map(|(f, _)| f)
}

/// The facts without their `source` text, which counts requests and bytes, and without the
/// server's address: each fake server listens on a port of its own.
fn without_source(mut v: Value) -> Value {
    v.as_object_mut().expect("object").remove("source");
    v["provenance"].as_object_mut().expect("provenance").remove("server");
    v
}

fn curl_present() -> bool {
    Command::new("curl").arg("--version").output().is_ok_and(|o| o.status.success())
}

#[test]
fn passing_the_facts_list_the_wallet_s_transactions_checked_by_merkle_proof_and_its_unspent_output() {
    let c = chain();
    let facts = read(Faults::default(), &[1]).expect("facts");
    assert_eq!(facts["format"], "chain-facts/1");
    assert_eq!(facts["network"], "regtest");
    assert_eq!(facts["history"], "partial");
    assert_eq!(facts["tip"], json!({"height": 3, "hash": c.hashes[3].to_string()}));
    let listed: BTreeMap<String, u64> = facts["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|t| (t["txid"].as_str().expect("txid").to_string(), t["height"].as_u64().expect("height")))
        .collect();
    let want: BTreeMap<String, u64> =
        [(&c.a, 2), (&c.b, 3), (&c.c, 3)].iter().map(|(t, h)| (t.compute_txid().to_string(), *h)).collect();
    assert_eq!(listed, want, "a, b and c, at their heights; f only as a parent");
    let b = facts["transactions"]
        .as_array()
        .expect("list")
        .iter()
        .find(|t| t["txid"] == c.b.compute_txid().to_string())
        .expect("b");
    assert_eq!(b["prevout_scripts"], json!([c.s.to_hex_string()]), "b spends the wallet script");
    assert_eq!(
        facts["utxos"],
        json!([{"outpoint": format!("{}:0", c.c.compute_txid()), "script_pubkey": c.s.to_hex_string(), "value_sats": 30_000, "height": 3}])
    );
    let p = &facts["provenance"];
    assert_eq!(
        (p["mode"].as_str(), p["server_kind"].as_str(), p["remote"].as_bool()),
        (Some("light"), Some("esplora"), Some(false))
    );
    assert_eq!(p["merkle_proofs_checked"], 3);
    assert_eq!(p["unconfirmed_ignored"], 0);
    assert!(p["neighbour_scripts_asked"].as_u64().expect("count") > 0, "the script holds an unspent output");
    parse_facts(&facts.to_string()).expect("the kit's parser reads the facts");
}

#[test]
fn passing_a_server_busy_for_two_requests_is_asked_again_and_the_reading_completes() {
    let server = serve(Faults { busy: 2, ..Faults::default() });
    let mut es = client(&server, None);
    let (facts, _) = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts");
    assert_eq!(es.retries, 2);
    assert!(facts["source"].as_str().expect("source").contains("2 tried again after a refusal for load"));
    assert_eq!(without_source(facts), without_source(read(Faults::default(), &[1]).expect("facts")));
}

#[test]
fn passing_bmk_facts_esplora_writes_the_facts_file_and_says_what_it_read() {
    let server = serve(Faults::default());
    let out = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("esplora-cli.json");
    let _ = std::fs::remove_file(&out);
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", &server.url, "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out", out.to_str().expect("path")])
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(err.contains("esplora: tip 3"), "{err}");
    assert!(!err.contains("warning"), "a loopback server draws no warning: {err}");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&out).expect("facts")).expect("json");
    assert_eq!(v["provenance"]["server"], server.url);
    assert_eq!(v["utxos"].as_array().map(Vec::len), Some(1));
}

#[test]
fn breaking_a_server_that_lies_or_moves_is_refused_and_nothing_is_concluded() {
    let cases: [(&str, Faults, &str); 7] = [
        ("another transaction", Faults { wrong_tx: true, ..Faults::default() }, "another transaction"),
        ("a proof off the header", Faults { bad_merkle: true, ..Faults::default() }, "Merkle proof does not put"),
        ("another network", Faults { other_genesis: true, ..Faults::default() }, "chain is not regtest"),
        ("a tip that moved", Faults { tip_moves: true, ..Faults::default() }, "tip moved"),
        ("a page served again", Faults { loop_pages: true, ..Faults::default() }, "twice for one script"),
        ("another block's header", Faults { other_header: true, ..Faults::default() }, "another block's"),
        ("busy for good", Faults { busy: 100, ..Faults::default() }, "HTTP 429"),
    ];
    for (what, faults, said) in cases {
        let err = read(faults, &[1]).expect_err(what);
        assert!(err.contains(said), "{what}: {err}");
    }
}

#[test]
fn breaking_an_overlong_answer_is_refused_by_both_transports() {
    let mut transports = vec![Transport::Socket];
    if curl_present() {
        transports.push(Transport::Curl);
    }
    for t in transports {
        let server = serve(Faults { huge_raw: true, ..Faults::default() });
        let mut es = client(&server, Some(t));
        es.max_response = 4096;
        let err = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect_err("refused");
        assert!(err.contains("longer than 4096 bytes"), "{t:?}: {err}");
    }
}

#[test]
fn breaking_addresses_the_kit_will_not_read() {
    for bad in [
        "ftp://127.0.0.1/api",
        "127.0.0.1:3000",
        "http://user:pass@127.0.0.1:3000",
        "http://127.0.0.1:3000/api?x=1",
        "http://127.0.0.1:3000/../api",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://[::1/api",
        "http://exa mple.com",
    ] {
        assert!(parse_url(bad).is_err(), "{bad} accepted");
    }
    assert!(parse_url(&format!("http://127.0.0.1/{}", "a".repeat(200))).is_err(), "overlong");
    let err = Esplora::new("http://192.0.2.1:3000/api", Reach::LocalOnly, None).err().expect("remote refused");
    assert!(err.contains("--allow-remote"), "{err}");
    let err =
        Esplora::new("https://127.0.0.1:3443/api", Reach::LocalOnly, Some(Transport::Socket)).err().expect("no TLS");
    assert!(err.contains("no TLS"), "{err}");
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", "http://192.0.2.1:3000/api", "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out", "/nonexistent/never-written.json"])
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn neutral_reading_twice_chunked_by_pages_of_25_or_with_a_mempool_entry_gives_the_same_facts() {
    let base = without_source(read(Faults::default(), &[1]).expect("facts"));
    assert_eq!(without_source(read(Faults::default(), &[1]).expect("again")), base, "twice");
    assert_eq!(
        without_source(read(Faults { chunked: true, ..Faults::default() }, &[1]).expect("chunked")),
        base,
        "chunked"
    );
    assert_eq!(without_source(read(Faults { page: 25, ..Faults::default() }, &[1]).expect("25")), base, "pages of 25");
    let mut mempool = without_source(read(Faults { mempool_entry: true, ..Faults::default() }, &[1]).expect("mempool"));
    assert_eq!(mempool["provenance"]["unconfirmed_ignored"], 1, "the mempool entry is counted");
    mempool["provenance"]["unconfirmed_ignored"] = json!(0);
    assert_eq!(mempool, base, "and nothing else moves");
}

#[test]
fn inverse_curl_reads_the_same_facts_as_the_sockets() {
    assert!(curl_present(), "curl is needed for the https:// transport and for this test");
    let server = serve(Faults::default());
    let mut es = client(&server, Some(Transport::Curl));
    let (facts, _) = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts through curl");
    assert!(facts["source"].as_str().expect("source").contains("read through curl"));
    assert_eq!(without_source(facts), without_source(read(Faults::default(), &[1]).expect("facts")));
}

#[test]
fn inverse_an_unused_wallet_lists_nothing_and_asks_no_neighbour() {
    let server = serve(Faults::default());
    let mut es = client(&server, None);
    let (facts, _) = facts_from(&mut es, &wallet(&[2]), Network::Regtest, 20, true).expect("facts");
    assert_eq!(facts["utxos"], json!([]));
    assert_eq!(facts["transactions"], json!([]));
    let p = &facts["provenance"];
    assert_eq!(
        (p["scripts_asked"].as_u64(), p["neighbour_scripts_asked"].as_u64(), p["merkle_proofs_checked"].as_u64()),
        (Some(1), Some(0), Some(0))
    );
    let log = server.log.lock().expect("log").clone();
    assert!(!log.iter().any(|p| p.contains("/tx/")), "no transaction fetched: {log:?}");
}

#[test]
fn derived_the_scan_names_the_reused_script_s_output_exposed_at_rest() {
    let facts = read(Faults::default(), &[1]).expect("facts");
    let parsed = parse_facts(&facts.to_string()).expect("facts");
    let info = bmk_scan::FactsInfo::new(parsed.meta.clone(), "00".repeat(32));
    let report = bmk_scan::scan(
        &[bmk_scan::ScanInput::Descriptor { parsed: wallet(&[1]).remove(0) }],
        &bmk_scan::Declarations::default(),
        &parsed.index,
        &info,
        &bmk_scan::ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
    .to_value();
    let outputs = report["outputs"].as_array().expect("outputs");
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0]["outpoint"], format!("{}:0", chain().c.compute_txid()));
    assert_eq!(outputs[0]["level"], "EXPOSED_AT_REST", "its script was spent once: key 1 is published");
}

#[test]
fn derived_scripts_are_asked_by_their_electrum_hash_under_the_prefix_and_history_is_read_to_an_empty_page() {
    let c = chain();
    let server = serve(Faults::default());
    let mut es = client(&server, None);
    facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts");
    let log = server.log.lock().expect("log").clone();
    assert!(log.iter().all(|p| p.starts_with("/api/")), "{log:?}");
    assert!(!log.iter().any(|p| p.contains("/address/")), "no address is formed: {log:?}");
    let sh = scripthash(&c.s);
    let pages: Vec<&String> =
        log.iter().filter(|p| p.starts_with(&format!("/api/scripthash/{sh}/txs/chain"))).collect();
    // c and b (height 3), then a (height 2), then the empty page.
    assert_eq!(pages.len(), 3, "{pages:?}");
    assert_eq!(pages[2], &format!("/api/scripthash/{sh}/txs/chain/{}", c.a.compute_txid()));
    assert_eq!(es.requests as usize, log.len());
    let u = parse_url("http://127.0.0.1:80/api/").expect("url");
    assert_eq!(u.to_string(), "http://127.0.0.1/api", "the default port and the trailing slash drop");
    assert_eq!(parse_url("https://[::1]:3443").expect("v6").to_string(), "https://[::1]:3443");
}

#[test]
fn derived_the_esplora_script_hash_is_the_sha256_in_natural_order_and_the_electrum_one_its_reverse() {
    // A signet P2WPKH script of POC-K0 (tb1qyajef5ngjjgwgpngxs23l693e6vnylq297v9zu). On 2026-12-11,
    // mempool.space (signet) answered /scripthash/9708...61d8 with the chain_stats of
    // /address/tb1qyajef... (57 transactions), and an empty history for the reversed hash, which
    // the kit's first Esplora client sent.
    let spk = ScriptBuf::from_bytes(
        bitcoin::hex::FromHex::from_hex("0014276594d2689490e4066834151fe8b1ce99327c0a").expect("hex"),
    );
    let esplora = bmk_sources::esplora::esplora_scripthash(&spk);
    assert_eq!(esplora, "97086019d185646cf074f5e50204ebc2e74f83cbb01eafbaf3410231b3f461d8");
    let electrum = bmk_sources::electrum::scripthash(&spk);
    assert_eq!(electrum, "d861f4b3310241f3baaf1eb0cb834fe7c2eb0402e5f574f06c6485d119600897");
    let mut reversed =
        <[u8; 32]>::try_from(bitcoin::hex::FromHex::from_hex(&esplora).map(|v: Vec<u8>| v).expect("hex").as_slice())
            .expect("32");
    reversed.reverse();
    assert_eq!(reversed.to_lower_hex_string(), electrum);
    assert_eq!(scripthash(&spk), esplora, "the fake server of these tests uses the same hash");
}
