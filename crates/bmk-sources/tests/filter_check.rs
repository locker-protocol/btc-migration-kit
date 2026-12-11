//! The checker of the compact filter (lot K2), end to end through `bmk-facts filter`: a wallet's
//! outputs looked up in the filter here, each hit confirmed by the one block the filter names.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::{Address, Block, BlockHash, Network, ScriptBuf, Transaction, TxIn, Witness};
use bmk_core::facts_json::parse_facts;
use bmk_core::hashes::hash160;
use bmk_core::leaf::RevealedLeaf;
use bmk_core::Lookup;
use bmk_inputs::descriptors::parse_descriptor;
use bmk_sources::filter::{FilterFile, FilterSet};
use bmk_sources::filter_check::{block_evidence, Found};
use bmk_sources::index::Store;
use common::*;
use serde_json::{json, Value};

struct Setup {
    dir: PathBuf,
    filter: PathBuf,
    blocks: PathBuf,
    tip: BlockHash,
    spend_txid: String,
}

/// The two-block chain of the shared helpers, its index, and the filter built from it, with
/// `extra` entries added to the filter as a builder that erred would add them.
fn setup(name: &str, extra: &[(Lookup, u32)]) -> Setup {
    let dir = new_dir(name);
    let index = dir.join("index");
    two_block_chain(&index);
    let replayed = Store::open(&index).expect("store").replay(Network::Regtest).expect("replay");
    let mut entries = replayed.filter_entries();
    entries.extend(extra.iter().copied());
    let file = FilterFile::build(Network::Regtest, &entries, replayed.hashes.clone(), 8).expect("filter");
    let filter = dir.join("chain.bmkbf");
    std::fs::write(&filter, file.to_bytes()).expect("filter file");
    let spend_txid = replayed
        .txs
        .iter()
        .find(|(_, (h, tx, _))| *h == 1 && !tx.is_coinbase())
        .map(|(txid, _)| txid.to_string())
        .expect("the spend");
    Setup { blocks: index.join("blocks"), dir, filter, tip: replayed.tip.hash, spend_txid }
}

fn write_facts(d: &Path, name: &str, height: u32, tip: &BlockHash, network: &str, scripts: &[Vec<u8>]) -> PathBuf {
    let utxos: Vec<Value> = scripts
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({"outpoint": format!("{}:0", format!("{:02x}", i + 1).repeat(32)), "script_pubkey": s.to_lower_hex_string(),
                   "value_sats": 10_000, "height": height})
        })
        .collect();
    let facts = json!({
        "format": "chain-facts/1", "network": network,
        "tip": {"height": height, "hash": tip.to_string()}, "history": "partial", "bip360_active": false,
        "source": "test facts", "utxos": utxos,
    });
    let p = d.join(name);
    std::fs::write(&p, facts.to_string()).expect("facts");
    p
}

fn filter_cmd(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts")).arg("filter").args(args).output().expect("run bmk-facts");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn path(p: &Path) -> &str {
    p.to_str().expect("path")
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).expect("read")).expect("json")
}

fn level(facts: &Path, script: &[u8]) -> String {
    let parsed = parse_facts(&std::fs::read_to_string(facts).expect("read")).expect("facts");
    let address =
        Address::from_script(ScriptBuf::from_bytes(script.to_vec()).as_script(), Network::Regtest).expect("address");
    let desc = parse_descriptor(&format!("addr({address})"), Network::Regtest, "a").expect("descriptor");
    let info = bmk_scan::FactsInfo::new(parsed.meta.clone(), "00".repeat(32));
    let report = bmk_scan::scan(
        &[bmk_scan::ScanInput::Descriptor { parsed: desc }],
        &bmk_scan::Declarations::default(),
        &parsed.index,
        &info,
        &bmk_scan::ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
    .to_value();
    report["outputs"][0]["level"].as_str().expect("level").to_string()
}

#[test]
fn passing_hits_are_confirmed_by_their_block_and_the_scan_finds_the_outputs_exposed() {
    let s = setup("filter-check-passing", &[]);
    let (k1, rs) = (hash160(&key(1)), script());
    let (key_spk, script_spk) = (p2wpkh(&k1), p2sh(&hash160(&rs)));
    let facts = write_facts(&s.dir, "facts.json", 1, &s.tip, "regtest", &[key_spk.clone(), script_spk.clone()]);

    let (code, out, err) = filter_cmd(&["--filter", path(&s.filter), "--facts", path(&facts), "--need"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(out, format!("1 {}\n", s.tip));

    let result = s.dir.join("out.json");
    let (code, _, err) = filter_cmd(&[
        "--filter",
        path(&s.filter),
        "--facts",
        path(&facts),
        "--blocks-dir",
        path(&s.blocks),
        "--out",
        path(&result),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("2 confirmed, 0 false positive(s), 1 block(s) read"), "{err}");
    let v = read(&result);
    let x = &key(1)[1..];
    assert_eq!(v["published_keys"], json!([{"key": x.to_lower_hex_string(), "txid": s.spend_txid, "height": 1}]));
    assert_eq!(v["revealed_scripts"], json!([{"script": rs.to_lower_hex_string(), "txid": s.spend_txid, "height": 1}]));
    assert_eq!(level(&result, &key_spk), "EXPOSED_AT_REST");
    assert_eq!(level(&result, &script_spk), "EXPOSED_AT_REST");
}

#[test]
fn breaking_a_missing_or_foreign_block_and_facts_of_another_chain_are_refused() {
    let s = setup("filter-check-breaking", &[]);
    let spk = p2wpkh(&hash160(&key(1)));
    let facts = write_facts(&s.dir, "facts.json", 1, &s.tip, "regtest", std::slice::from_ref(&spk));
    let out = s.dir.join("out.json");
    let run = |facts: &Path, blocks: &Path| {
        filter_cmd(&[
            "--filter",
            path(&s.filter),
            "--facts",
            path(facts),
            "--blocks-dir",
            path(blocks),
            "--out",
            path(&out),
        ])
    };

    let empty = s.dir.join("no-blocks");
    std::fs::create_dir_all(&empty).expect("dir");
    let (code, _, err) = run(&facts, &empty);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains(&format!("1 {}", s.tip)) && err.contains("--need"), "{err}");

    // The block of height 0 under the name of block 1.
    let foreign = s.dir.join("foreign-blocks");
    std::fs::create_dir_all(&foreign).expect("dir");
    let block0 = std::fs::read_dir(&s.blocks)
        .expect("blocks")
        .map(|e| e.expect("entry").path())
        .find(|p| !p.ends_with(format!("{}.bin", s.tip)))
        .expect("block 0");
    std::fs::copy(block0, foreign.join(format!("{}.bin", s.tip))).expect("copy");
    let (code, _, err) = run(&facts, &foreign);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("the bytes are block"), "{err}");

    let below = write_facts(&s.dir, "below.json", 0, &s.tip, "regtest", std::slice::from_ref(&spk));
    let (code, _, err) = run(&below, &s.blocks);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("past the facts' tip"), "{err}");
    let other_tip =
        write_facts(&s.dir, "other.json", 1, &BlockHash::all_zeros(), "regtest", std::slice::from_ref(&spk));
    let (code, _, err) = run(&other_tip, &s.blocks);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("not the same chain"), "{err}");
    let signet = write_facts(&s.dir, "signet.json", 1, &s.tip, "signet", std::slice::from_ref(&spk));
    assert_eq!(run(&signet, &s.blocks).0, 3);
    let (code, _, _) = filter_cmd(&["--filter", path(&s.filter), "--facts", path(&facts), "--out", path(&out)]);
    assert_eq!(code, 2, "no block source is a usage error");
    assert!(!out.exists(), "nothing written");
}

#[test]
fn neutral_joining_twice_adds_nothing_and_an_output_without_a_hit_needs_no_block() {
    let s = setup("filter-check-neutral", &[]);
    let spk = p2wpkh(&hash160(&key(1)));
    let facts = write_facts(&s.dir, "facts.json", 1, &s.tip, "regtest", std::slice::from_ref(&spk));
    let (once, twice) = (s.dir.join("once.json"), s.dir.join("twice.json"));
    for (input, output) in [(&facts, &once), (&once, &twice)] {
        let (code, _, err) = filter_cmd(&[
            "--filter",
            path(&s.filter),
            "--facts",
            path(input),
            "--blocks-dir",
            path(&s.blocks),
            "--out",
            path(output),
        ]);
        assert_eq!(code, 0, "{err}");
    }
    assert_eq!(read(&once), read(&twice));
    parse_facts(&std::fs::read_to_string(&twice).expect("read")).expect("the parser accepts the result");

    // Key 2 is funded but never published: no hit, no block, the facts unchanged but for the note.
    let quiet = write_facts(&s.dir, "quiet.json", 1, &s.tip, "regtest", &[p2pkh(&hash160(&key(2)))]);
    let (code, out, _) = filter_cmd(&["--filter", path(&s.filter), "--facts", path(&quiet), "--need"]);
    assert_eq!((code, out.as_str()), (0, ""));
}

#[test]
fn inverse_a_false_positive_is_shown_by_its_block_and_adds_nothing() {
    // A filter that says key 2's hash is published at height 1; block 1 does not publish it.
    let k2 = hash160(&key(2));
    let s = setup("filter-check-inverse", &[(Lookup::KeyHash(k2), 1)]);
    let spk = p2pkh(&k2);
    let facts = write_facts(&s.dir, "facts.json", 1, &s.tip, "regtest", std::slice::from_ref(&spk));
    let out = s.dir.join("out.json");
    let (code, _, err) = filter_cmd(&[
        "--filter",
        path(&s.filter),
        "--facts",
        path(&facts),
        "--blocks-dir",
        path(&s.blocks),
        "--out",
        path(&out),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("0 confirmed, 1 false positive(s), 1 block(s) read"), "{err}");
    assert!(read(&out).get("published_keys").is_none());
    assert_eq!(level(&out, &spk), "UNDETERMINED");
    assert_eq!(level(&facts, &spk), "UNDETERMINED");
}

#[test]
fn derived_only_block_hashes_are_printed_and_leaves_and_output_keys_are_confirmed_from_a_block() {
    let s = setup("filter-check-derived", &[]);
    let k1 = hash160(&key(1));
    let facts = write_facts(&s.dir, "facts.json", 1, &s.tip, "regtest", &[p2wpkh(&k1)]);
    let (_, out, err) = filter_cmd(&["--filter", path(&s.filter), "--facts", path(&facts), "--need"]);
    for secret in [k1.to_lower_hex_string(), p2wpkh(&k1).to_lower_hex_string(), key(1).to_lower_hex_string()] {
        assert!(!out.contains(&secret) && !err.contains(&secret), "{secret} printed");
    }

    // A Taproot script-path spend: the leaf, its branch hash and the internal key are found; so is
    // the x-only key of a P2TR output and the key of a P2PK output.
    let leaf_script = [&[0x20][..], &key(5)[1..], &[0xac]].concat();
    let internal = &key(6)[1..];
    let sibling = [3u8; 32];
    let control = [&[0xc0][..], internal, &sibling].concat();
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([1; 32]), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: Witness::from_slice(&[vec![7; 64], leaf_script.clone(), control]),
        }],
        output: vec![],
    };
    let outputs =
        tx(vec![], vec![[&[0x51, 0x20][..], &key(8)[1..]].concat(), [&[0x21][..], &key(9), &[0xac]].concat()]);
    let block: Block = block(BlockHash::all_zeros(), vec![coinbase(0, vec![]), spend.clone(), outputs]);
    let e = block_evidence(Network::Regtest, &block, 7);
    let leaf = RevealedLeaf::new(0xc0, leaf_script, vec![sibling]).expect("leaf");
    let nodes = leaf.node_hashes();
    for node in &nodes {
        match e.confirm(&Lookup::TapNode(*node)) {
            Some(Found::Leaf { leaf: l, at }) => {
                assert_eq!(l, leaf);
                assert_eq!((at.txid, at.height), (spend.compute_txid(), 7));
            }
            other => panic!("leaf node not confirmed: {other:?}"),
        }
    }
    for k in [5u8, 6, 8, 9] {
        assert!(matches!(e.confirm(&Lookup::KeyHash(hash160(&key(k)))), Some(Found::Key { .. })), "key {k}");
    }
    assert!(e.confirm(&Lookup::KeyHash(hash160(&key(10)))).is_none());
}

#[test]
fn breaking_a_block_changed_under_its_header_or_a_forged_list_is_refused_before_anything_is_taken() {
    use bitcoin::consensus::{deserialize, serialize};
    use bmk_sources::filter_check::check_block;

    let s = setup("filter-check-tampered", &[]);
    let filter =
        FilterSet::new(vec![FilterFile::from_bytes(&std::fs::read(&s.filter).expect("filter")).expect("read")])
            .expect("set");
    let bytes = std::fs::read(s.blocks.join(format!("{}.bin", s.tip))).expect("block 1");
    check_block(&filter, 1, &bytes).expect("the block as the node gave it");

    // A transaction changed: the header still hashes to the listed hash, the Merkle root does not
    // hold.
    let mut b: Block = deserialize(&bytes).expect("block");
    b.txdata[0].output[0].value = bitcoin::Amount::from_sat(1);
    assert!(check_block(&filter, 1, &serialize(&b)).unwrap_err().contains("Merkle root"));

    // A witness changed (a key slipped into a spend): the Merkle root of the txids holds, the
    // witness commitment does not.
    let mut b: Block = deserialize(&bytes).expect("block");
    let spend =
        b.txdata.iter_mut().find(|t| !t.is_coinbase() && t.input.iter().any(|i| !i.witness.is_empty())).expect("spend");
    spend.input[0].witness = Witness::from_slice(&[vec![0x30; 71], key(4).to_vec()]);
    assert!(check_block(&filter, 1, &serialize(&b)).unwrap_err().contains("witness commitment"));

    // A list whose block 0 is not block 1's parent.
    let mut forged = filter.files()[0].clone();
    forged.hashes[0] = BlockHash::all_zeros();
    let forged = FilterSet::new(vec![forged]).expect("set");
    assert!(check_block(&forged, 1, &bytes).unwrap_err().contains("parent"));
    // And bytes that are not one block.
    assert!(check_block(&filter, 1, &bytes[..bytes.len() - 1]).unwrap_err().contains("not one block"));
}

#[test]
fn derived_a_witness_script_and_an_uncompressed_witness_key_are_confirmed_from_a_block() {
    let ws = script();
    let p2wsh_spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([2; 32]), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: Witness::from_slice(&[vec![], vec![0x30; 71], ws.clone()]),
        }],
        output: vec![],
    };
    let uncompressed = bitcoin::secp256k1::PublicKey::from_slice(&key(11)).expect("key").serialize_uncompressed();
    let mut p2wpkh_spend = p2wsh_spend.clone();
    p2wpkh_spend.input[0].previous_output.txid = bitcoin::Txid::from_byte_array([3; 32]);
    p2wpkh_spend.input[0].witness = Witness::from_slice(&[vec![0x30; 71], uncompressed.to_vec()]);
    let block: Block = block(BlockHash::all_zeros(), vec![coinbase(0, vec![]), p2wsh_spend.clone(), p2wpkh_spend]);
    let e = block_evidence(Network::Regtest, &block, 3);
    match e.confirm(&Lookup::ScriptSha256(sha(&ws))) {
        Some(Found::Script { script: found, at }) => {
            assert_eq!(found, ws);
            assert_eq!(at.txid, p2wsh_spend.compute_txid());
        }
        other => panic!("witness script not confirmed: {other:?}"),
    }
    assert!(matches!(e.confirm(&Lookup::KeyHash(hash160(&uncompressed))), Some(Found::Key { .. })));
}

#[test]
fn derived_a_p2mr_script_path_spend_confirms_its_branch_hash() {
    // A P2MR control block of 1 + 32 bytes, low bit set; read as Taproot (33 bytes, empty path) it
    // would give the leaf hash only, not the branch hash above it.
    let leaf_script = [&[0x20][..], &key(12)[1..], &[0xac]].concat();
    let sibling = [9u8; 32];
    let control = [&[0xc1][..], &sibling].concat();
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: bitcoin::OutPoint { txid: bitcoin::Txid::from_byte_array([4; 32]), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: bitcoin::Sequence::MAX,
            witness: Witness::from_slice(&[vec![7; 64], leaf_script.clone(), control]),
        }],
        output: vec![],
    };
    let block: Block = block(BlockHash::all_zeros(), vec![coinbase(0, vec![]), spend]);
    let e = block_evidence(Network::Regtest, &block, 4);
    let leaf = RevealedLeaf::new(0xc0, leaf_script, vec![sibling]).expect("leaf");
    let branch = leaf.node_hashes()[1];
    assert!(matches!(e.confirm(&Lookup::TapNode(branch)), Some(Found::Leaf { leaf: l, .. }) if l == leaf));
}
