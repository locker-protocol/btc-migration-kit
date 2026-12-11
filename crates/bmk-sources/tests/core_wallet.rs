//! The watch-only wallet source (lot M2h), five test classes: birthdays, the `raw()` descriptors
//! imported, the histories read from the wallet's transactions, the node's Merkle proofs, and the
//! command line's refusals. The source against a real node is in the regtest bench (`regtest/run.sh`).

use std::collections::BTreeMap;
use std::process::Command;

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::Hash;
use bitcoin::transaction::Version;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, MerkleBlock, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxMerkleNode, TxOut, Txid, Witness,
};
use bmk_sources::core_wallet::{
    date_of, histories_from, merkle_block_proves, parse_birthday, raw_descriptor, script_of_raw, WalletTx,
};
use bmk_sources::rpc::valid_wallet_name;

fn script(i: u8) -> ScriptBuf {
    let mut b = vec![0x00, 0x14];
    b.extend_from_slice(&[i; 20]);
    ScriptBuf::from_bytes(b)
}

fn tx(prev: OutPoint, outputs: &[(ScriptBuf, u64)], lock: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(lock),
        input: vec![TxIn {
            previous_output: prev,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: outputs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
    }
}

/// A wallet of script 1: `a` pays it (height 2), `b` spends that output (height 3), `c` pays it
/// again and waits in the mempool, `d` pays script 9 only (height 3).
fn wallet() -> (BTreeMap<Txid, WalletTx>, [Txid; 4]) {
    let foreign = OutPoint { txid: Txid::from_byte_array([0x11; 32]), vout: 0 };
    let a = tx(foreign, &[(script(1), 50_000), (script(9), 1_000)], 0);
    let b = tx(OutPoint { txid: a.compute_txid(), vout: 0 }, &[(script(9), 49_000)], 0);
    let c = tx(OutPoint { txid: Txid::from_byte_array([0x22; 32]), vout: 1 }, &[(script(1), 7_000)], 0);
    let d = tx(OutPoint { txid: Txid::from_byte_array([0x33; 32]), vout: 0 }, &[(script(9), 3_000)], 7);
    let ids = [a.compute_txid(), b.compute_txid(), c.compute_txid(), d.compute_txid()];
    let mut w = BTreeMap::new();
    w.insert(ids[0], WalletTx { tx: a, height: Some(2) });
    w.insert(ids[1], WalletTx { tx: b, height: Some(3) });
    w.insert(ids[2], WalletTx { tx: c, height: None });
    w.insert(ids[3], WalletTx { tx: d, height: Some(3) });
    (w, ids)
}

fn block(n: u32) -> (Header, Vec<Txid>) {
    let txids: Vec<Txid> = (0..n).map(|i| tx(OutPoint::null(), &[(script(3), 1)], i).compute_txid()).collect();
    let root = merkle_tree::calculate_root(txids.iter().map(|t| TxMerkleNode::from_byte_array(t.to_byte_array())))
        .expect("non-empty");
    let header = Header {
        version: BlockVersion::from_consensus(0x2000_0000),
        prev_blockhash: BlockHash::from_byte_array([0x44; 32]),
        merkle_root: root,
        time: 1_700_000_000,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: n,
    };
    (header, txids)
}

fn proof(header: &Header, txids: &[Txid], target: Txid) -> Vec<u8> {
    bitcoin::consensus::serialize(&MerkleBlock::from_header_txids_with_predicate(header, txids, |t| *t == target))
}

fn bmk_facts(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts")).args(args).output().expect("run bmk-facts");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn passing_a_birthday_reads_as_genesis_a_date_or_a_unix_time() {
    assert_eq!(parse_birthday("genesis"), Ok(0));
    assert_eq!(parse_birthday("2009-01-03"), Ok(1_230_940_800), "the genesis block's day");
    assert_eq!(parse_birthday("2024-02-29"), Ok(1_709_164_800), "a leap day");
    assert_eq!(parse_birthday("2000000000"), Ok(2_000_000_000));
    assert_eq!(parse_birthday(" 2021-11-14 "), Ok(1_636_848_000), "surrounding spaces");
}

#[test]
fn passing_a_script_s_history_is_every_wallet_transaction_that_pays_or_spends_it() {
    let (w, [a, b, _, _]) = wallet();
    let s1 = script(1);
    let h = histories_from(&w, &[&s1]);
    let mut confirmed = h[0].confirmed.clone();
    confirmed.sort();
    let mut want = vec![(a, 2), (b, 3)];
    want.sort();
    assert_eq!(confirmed, want, "a pays it, b spends a's output");
    assert_eq!(h[0].unconfirmed, 1, "c waits in the mempool: counted, not listed");
}

#[test]
fn passing_the_node_s_merkle_block_proves_its_transaction() {
    let (header, txids) = block(7);
    for t in &txids {
        assert!(merkle_block_proves(&proof(&header, &txids, *t), t, &header), "{t}");
    }
}

#[test]
fn breaking_birthdays_that_are_not_days_of_2009_to_2099_are_refused() {
    for bad in [
        "",
        "yesterday",
        "2009-02-30",
        "2023-02-29",
        "2008-12-31",
        "2100-01-01",
        "2024-13-01",
        "2024-00-10",
        "2024-1-01",
        "24-01-01",
        "12-01-2024",
        "-5",
        "4102444801",
        "2024-01-01T00:00",
    ] {
        assert!(parse_birthday(bad).is_err(), "{bad:?} accepted");
    }
}

#[test]
fn breaking_a_merkle_block_of_another_block_another_transaction_or_garbage_proves_nothing() {
    let (header, txids) = block(5);
    let (other, _) = block(6);
    let good = proof(&header, &txids, txids[2]);
    assert!(!merkle_block_proves(&good, &txids[2], &other), "another header");
    assert!(!merkle_block_proves(&good, &txids[3], &header), "a transaction the proof does not match");
    assert!(!merkle_block_proves(&good[..good.len() - 1], &txids[2], &header), "truncated");
    assert!(!merkle_block_proves(b"not a merkle block", &txids[2], &header), "garbage");
}

#[test]
fn breaking_wallet_names_that_would_leave_the_url_path_are_refused() {
    for bad in ["", "a/b", "../x", "x y", "é", "a?b", "a#b", &"w".repeat(65)] {
        assert!(!valid_wallet_name(bad), "{bad:?} accepted");
    }
    assert!(valid_wallet_name("bmk-facts-watch") && valid_wallet_name("A_1") && valid_wallet_name(&"w".repeat(64)));
}

#[test]
fn breaking_the_command_refuses_a_missing_or_bad_birthday_and_a_bad_wallet_name_before_any_connection() {
    let base = [
        "wallet",
        "--rpc",
        "http://127.0.0.1:1",
        "--rpc-cookie",
        "/nonexistent/cookie",
        "--network",
        "regtest",
        "--addresses",
        "/nonexistent/list",
        "--out",
        "/nonexistent/out.json",
    ];
    // The address list is read first: an empty one would fail as an input; use a descriptor instead.
    let desc = "addr(bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080)";
    let mut args: Vec<&str> =
        base.iter().copied().filter(|a| *a != "--addresses" && *a != "/nonexistent/list").collect();
    args.extend(["--descriptor", desc]);
    let (code, err) = bmk_facts(&args);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains("--birthday is required"), "{err}");
    let mut bad = args.clone();
    bad.extend(["--birthday", "2009-02-30"]);
    let (code, err) = bmk_facts(&bad);
    assert_eq!((code, err.contains("birthday")), (2, true), "{err}");
    let mut name = args.clone();
    name.extend(["--birthday", "genesis", "--wallet", "../other"]);
    let (code, err) = bmk_facts(&name);
    assert_eq!((code, err.contains("--wallet")), (2, true), "{err}");
}

#[test]
fn neutral_other_scripts_transactions_and_the_order_asked_change_no_history() {
    let (w, _) = wallet();
    let (s1, s9) = (script(1), script(9));
    let alone = histories_from(&w, &[&s1]);
    let both = histories_from(&w, &[&s9, &s1]);
    assert_eq!(alone[0], both[1], "asking script 9 too changes nothing for script 1");
    let mut smaller = w.clone();
    let d = *w.iter().find(|(_, x)| x.tx.lock_time.to_consensus_u32() == 7).expect("d").0;
    smaller.remove(&d);
    assert_eq!(histories_from(&smaller, &[&s1]), alone, "d pays script 9 only");
    assert_eq!(parse_birthday("2021-11-14"), parse_birthday("1636848000"), "a date and its Unix time");
}

#[test]
fn inverse_date_of_reads_back_every_date_a_birthday_names() {
    let mut t = parse_birthday("2009-01-03").expect("start");
    let end = parse_birthday("2099-12-31").expect("end");
    let mut n = 0;
    while t <= end {
        assert_eq!(parse_birthday(&date_of(t)), Ok(t), "{}", date_of(t));
        t += 37 * 86_400;
        n += 1;
    }
    assert!(n > 800);
    assert_eq!(date_of(0), "1970-01-01");
}

#[test]
fn inverse_a_raw_descriptor_reads_back_to_its_script() {
    for s in [script(1), ScriptBuf::new(), ScriptBuf::from_bytes(vec![0x51, 0x20, 0xab, 0xcd]), script(0xff)] {
        assert_eq!(script_of_raw(&raw_descriptor(&s)), Some(s.clone()));
    }
    assert_eq!(script_of_raw("wpkh(02aa)#abcdefgh"), None, "only raw() descriptors are the kit's");
    assert_eq!(script_of_raw("raw(zz)"), None);
}

#[test]
fn derived_the_checksum_is_bip_380_s_as_miniscript_verifies_it_and_bitcoin_core_computes_it() {
    let s = script(1);
    let d = raw_descriptor(&s);
    assert!(miniscript::descriptor::checksum::verify_checksum(&d).is_ok(), "{d}");
    // A changed character breaks the checksum.
    let broken = d.replacen("raw(00", "raw(01", 1);
    assert!(miniscript::descriptor::checksum::verify_checksum(&broken).is_err());
    // Bitcoin Core 32.1, getdescriptorinfo "raw(00140101010101010101010101010101010101010101)", 2026-12-12.
    assert_eq!(d, CORE_RAW_DESCRIPTOR);
}

const CORE_RAW_DESCRIPTOR: &str = "raw(00140101010101010101010101010101010101010101)#gn7guah7";
