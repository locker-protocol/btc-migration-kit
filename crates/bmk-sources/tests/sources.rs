//! The sources of chain facts (lot M1b), five test classes: Merkle proofs, the reach of a source,
//! the Electrum client's bound on a reply, the RPC client and its cookie, the index tables,
//! provenance, the shared gap limit.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::{sha256, sha256d, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::transaction::Version;
use bitcoin::{merkle_tree, Network, Transaction, Txid};
use bmk_core::facts_json::parse_facts;
use bmk_core::hashes::hash160;
use bmk_core::Lookup;
use bmk_inputs::descriptors::parse_descriptor;
use bmk_sources::derive::derive_wallet;
use bmk_sources::electrum::Electrum;
use bmk_sources::merkle::{is_64_byte_transaction, proves_inclusion, root_from_branch, MAX_BRANCH};
use bmk_sources::tables::{IndexTables, Table};
use bmk_sources::{resolve, Provenance, Reach};

fn tx(n: u32) -> Transaction {
    Transaction { version: Version::TWO, lock_time: LockTime::from_consensus(n), input: vec![], output: vec![] }
}

/// The Merkle branch of the leaf at `pos` among `leaves` (Bitcoin's tree: the last hash of an odd
/// level is paired with itself).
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

fn block_of(n: u32) -> (Vec<Txid>, bitcoin::TxMerkleNode) {
    let txids: Vec<Txid> = (0..n).map(|i| tx(i).compute_txid()).collect();
    let root =
        merkle_tree::calculate_root(txids.iter().map(|t| bitcoin::TxMerkleNode::from_byte_array(t.to_byte_array())))
            .expect("non-empty");
    (txids, root)
}

#[test]
fn passing_a_merkle_proof_puts_each_transaction_of_a_block_in_its_header() {
    let (txids, root) = block_of(7);
    let leaves: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
    for (i, t) in txids.iter().enumerate() {
        assert!(proves_inclusion(t, i as u64, &branch(&leaves, i), &root), "tx {i}");
    }
}

#[test]
fn breaking_a_proof_with_a_changed_sibling_or_an_overlong_branch_proves_nothing() {
    let (txids, root) = block_of(5);
    let leaves: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
    let mut b = branch(&leaves, 2);
    b[1][0] ^= 1;
    assert!(!proves_inclusion(&txids[2], 2, &b, &root));
    let long = vec![[0u8; 32]; MAX_BRANCH + 1];
    assert!(root_from_branch(&txids[0], 0, &long).is_none());
    // A position that does not fit the branch.
    assert!(root_from_branch(&txids[0], 8, &branch(&leaves, 0)).is_none());
}

#[test]
fn inverse_the_same_branch_at_another_position_does_not_prove_inclusion() {
    let (txids, root) = block_of(4);
    let leaves: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
    assert!(!proves_inclusion(&txids[1], 0, &branch(&leaves, 1), &root));
    assert!(!proves_inclusion(&txids[0], 1, &branch(&leaves, 1), &root));
}

#[test]
fn derived_the_root_from_a_branch_is_rust_bitcoin_s_root_and_a_64_byte_transaction_is_named() {
    for n in [1u32, 2, 3, 9, 16] {
        let (txids, root) = block_of(n);
        let leaves: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
        assert_eq!(
            root_from_branch(&txids[n as usize - 1], u64::from(n - 1), &branch(&leaves, n as usize - 1)),
            Some(root)
        );
    }
    // version 4 + count 1 + input 41 + count 1 + output 9 (value 8, script length 1) + lock time 4 =
    // 60 bytes; a 4-byte script makes 64.
    let mut t = tx(0);
    t.input.push(bitcoin::TxIn::default());
    t.output.push(bitcoin::TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: bitcoin::ScriptBuf::from_bytes(vec![0x51; 4]),
    });
    assert_eq!(t.base_size(), 64);
    assert!(is_64_byte_transaction(&t));
    assert!(!is_64_byte_transaction(&tx(1)));
}

#[test]
fn breaking_a_source_refuses_a_server_on_another_machine_unless_allowed() {
    let e = resolve("192.0.2.1:50001", Reach::LocalOnly).expect_err("refused");
    assert!(e.contains("not on this machine") && e.contains("--allow-remote"), "{e}");
    assert!(resolve("192.0.2.1:50001", Reach::AllowRemote).is_ok());
}

#[test]
fn passing_a_loopback_server_is_reached() {
    assert!(resolve("127.0.0.1:50001", Reach::LocalOnly).is_ok());
    assert!(resolve("[::1]:50001", Reach::LocalOnly).is_ok());
}

/// A one-connection Electrum server that answers `server.version`, then sends `then`.
fn fake_electrum(then: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut writer = stream;
        let mut line = String::new();
        reader.read_line(&mut line).expect("version request");
        writer.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":[\"fake 1.0\",\"1.4\"]}\n").expect("reply");
        line.clear();
        if reader.read_line(&mut line).is_ok() {
            let _ = writer.write_all(&then);
        }
    });
    addr
}

#[test]
fn passing_the_electrum_client_reads_a_tip_from_a_header() {
    let header = bitcoin::constants::genesis_block(Network::Regtest).header;
    let reply = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"height\":0,\"hex\":\"{}\"}}}}\n",
        bitcoin::consensus::serialize(&header).to_lower_hex_string()
    );
    let mut el = Electrum::connect(&fake_electrum(reply.into_bytes()), Reach::LocalOnly).expect("connect");
    let tip = el.tip().expect("tip");
    assert_eq!((tip.height, tip.hash), (0, header.block_hash()));
    // The provenance's `remote` is the address actually connected to: a loopback one here.
    assert!(!el.remote);
}

#[test]
fn breaking_an_overlong_electrum_reply_is_refused_without_reading_it_whole() {
    // 64 MiB and one byte, never a newline: the client stops at its bound.
    let huge = vec![b'x'; (bmk_sources::electrum::MAX_LINE + 1) as usize];
    let mut el = Electrum::connect(&fake_electrum(huge), Reach::LocalOnly).expect("connect");
    let e = el.tip().expect_err("refused");
    assert!(e.contains("longer than"), "{e}");
}

/// Writes tables in the format of btc-exposure-index into a new directory.
fn write_tables(name: &str, pubkey: &[[u8; 20]], s20: &[[u8; 20]], s32: &[[u8; 32]]) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("dir");
    let write = |file: &str, mut recs: Vec<Vec<u8>>| {
        recs.sort();
        recs.dedup();
        std::fs::write(dir.join(file), recs.concat()).expect("write");
    };
    write("pubkey_hash_index.bin", pubkey.iter().map(|r| r.to_vec()).collect());
    write("script_hash_index_20.bin", s20.iter().map(|r| r.to_vec()).collect());
    write("script_hash_index_32.bin", s32.iter().map(|r| r.to_vec()).collect());
    std::fs::write(dir.join("last_indexed_height"), "975019\n").expect("height");
    let mut sums = String::new();
    for f in ["pubkey_hash_index.bin", "script_hash_index_20.bin", "script_hash_index_32.bin", "last_indexed_height"] {
        let h = sha256::Hash::hash(&std::fs::read(dir.join(f)).expect("read"));
        sums.push_str(&format!("{}  {f}\n", h.to_byte_array().to_lower_hex_string()));
    }
    std::fs::write(dir.join("SHA256SUMS"), sums).expect("sums");
    dir
}

fn key(i: u8) -> [u8; 33] {
    // Valid compressed points: 2*G-style constants are not needed for hashing tests; any 33 bytes
    // hash to a 20-byte value, which is all a table holds.
    let mut k = [i; 33];
    k[0] = 0x02;
    k
}

#[test]
fn passing_tables_checked_against_their_sums_answer_lookups() {
    let a = hash160(&key(1));
    let b = hash160(&key(2));
    let dir = write_tables("tables-ok", &[a, b], &[[5; 20]], &[[6; 32]]);
    let mut t = IndexTables::open(&dir).expect("open");
    assert_eq!(t.height(), 975019);
    assert!(t.contains(Table::PubkeyHash, &a).expect("lookup"));
    assert!(!t.contains(Table::PubkeyHash, &hash160(&key(3))).expect("lookup"));
    let p2wpkh = [vec![0x00, 0x14], a.to_vec()].concat();
    let hits = t.hits(&p2wpkh).expect("hits");
    assert_eq!(hits, vec![(Lookup::KeyHash(a), Table::PubkeyHash)]);
}

#[test]
fn breaking_a_table_that_differs_from_its_sum_is_refused_before_any_lookup() {
    let dir = write_tables("tables-tampered", &[hash160(&key(1))], &[], &[]);
    let mut bytes = std::fs::read(dir.join("pubkey_hash_index.bin")).expect("read");
    bytes[0] ^= 1;
    std::fs::write(dir.join("pubkey_hash_index.bin"), bytes).expect("write");
    let e = IndexTables::open(&dir).err().expect("refused");
    assert!(e.contains("pubkey_hash_index.bin") && e.contains("refused"), "{e}");
    let dir = write_tables("tables-unlisted", &[], &[], &[]);
    let sums = std::fs::read_to_string(dir.join("SHA256SUMS")).expect("sums");
    std::fs::write(
        dir.join("SHA256SUMS"),
        sums.lines().filter(|l| !l.ends_with("last_indexed_height")).collect::<Vec<_>>().join("\n"),
    )
    .expect("w");
    assert!(IndexTables::open(&dir).err().expect("refused").contains("does not list last_indexed_height"));
}

#[test]
fn neutral_looking_up_twice_gives_the_same_answer_and_reads_no_more_than_the_search_needs() {
    let recs: Vec<[u8; 20]> = (0..1000u32).map(|i| hash160(&i.to_be_bytes())).collect();
    let dir = write_tables("tables-many", &recs, &[], &[]);
    let mut t = IndexTables::open(&dir).expect("open");
    assert_eq!(t.records(Table::PubkeyHash), 1000);
    for r in recs.iter().take(50) {
        assert_eq!(t.contains(Table::PubkeyHash, r).expect("a"), t.contains(Table::PubkeyHash, r).expect("b"));
    }
    assert_eq!(t.lookups, 100);
}

#[test]
fn inverse_a_p2mr_or_a_p2tr_output_asks_no_table() {
    let dir = write_tables("tables-p2mr", &[], &[], &[[7; 32]]);
    let mut t = IndexTables::open(&dir).expect("open");
    let p2mr = [vec![0x52, 0x20], vec![7; 32]].concat();
    assert!(t.hits(&p2mr).expect("hits").is_empty());
    let p2tr = [vec![0x51, 0x20], vec![7; 32]].concat();
    assert!(t.hits(&p2tr).expect("hits").is_empty());
    assert_eq!(t.lookups, 0);
}

#[test]
fn derived_a_provenance_written_by_a_source_reads_back_through_the_kit_s_facts_parser() {
    let p = Provenance {
        mode: "light",
        server_kind: "electrum",
        server: "127.0.0.1:50001".to_string(),
        software: Some("electrs/0.12.0".to_string()),
        remote: false,
        scripts_asked: 40,
        neighbour_scripts_asked: 12,
        merkle_proofs_checked: 9,
        unconfirmed_ignored: 1,
    };
    let facts = serde_json::json!({
        "format": "chain-facts/1", "network": "regtest",
        "tip": {"height": 1, "hash": "00".repeat(32)}, "history": "partial", "bip360_active": false,
        "provenance": p.to_json(),
    });
    let parsed = parse_facts(&facts.to_string()).expect("facts");
    let back = parsed.meta.provenance.expect("provenance");
    assert_eq!((back.mode.as_str(), back.scripts_asked, back.merkle_proofs_checked), ("light", 40, 9));
}

#[test]
fn derived_the_gap_limit_of_a_source_stops_where_the_scan_s_stops() {
    // Index 3 used: with a gap limit of 5, scripts 0 to 8 are derived (3 + 1 + 5), by the source's
    // derivation and by the scan's own, on the same facts.
    let d = parse_descriptor(
        "wpkh(tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp/0/*)",
        Network::Regtest,
        "d",
    )
    .expect("descriptor");
    let none = derive_wallet(std::slice::from_ref(&d), 5, &mut |batch| Ok(vec![false; batch.len()])).expect("derive");
    assert_eq!(none.len(), 5, "nothing used: the gap limit alone");
    let target = none[3].script.clone();
    let source =
        derive_wallet(std::slice::from_ref(&d), 5, &mut |batch| Ok(batch.iter().map(|s| *s == target).collect()))
            .expect("derive");
    let facts = serde_json::json!({
        "format": "chain-facts/1", "network": "regtest",
        "tip": {"height": 1, "hash": "00".repeat(32)}, "history": "partial", "bip360_active": false,
        "scripts": [{"script_pubkey": target.to_hex_string(), "tx_count": 1}],
    });
    let parsed = parse_facts(&facts.to_string()).expect("facts");
    let info = bmk_scan::FactsInfo::new(parsed.meta.clone(), "00".repeat(32));
    let report = bmk_scan::scan(
        &[bmk_scan::ScanInput::Descriptor { parsed: d }],
        &bmk_scan::Declarations::default(),
        &parsed.index,
        &info,
        &bmk_scan::ScanOptions::new(Network::Regtest, 5),
    )
    .expect("scan");
    assert_eq!(source.len(), 9);
    assert_eq!(report.inputs[0].scripts, 9);
}

/// A one-request HTTP server: records the request's head, answers `status` and `body`.
fn fake_rpc(status: u16, body: String) -> (String, std::sync::mpsc::Receiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept");
        let mut reader = BufReader::new(stream.try_clone().expect("clone"));
        let mut head = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                break;
            }
            head.push_str(&line);
        }
        // The request's body is read before the answer: a socket closed with unread data sends a reset (Linux), and
        // the client could lose the answer (seen on GitHub's runners).
        let length = head
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")))
            .and_then(|(_, v)| v.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let mut request_body = vec![0u8; length];
        let _ = reader.read_exact(&mut request_body);
        let _ = tx.send(head);
        let mut w = stream;
        let _ = write!(w, "HTTP/1.0 {status} X\r\nContent-Length: {}\r\n\r\n{body}", body.len());
    });
    (format!("http://{addr}"), rx)
}

fn cookie_file(name: &str, text: &str) -> PathBuf {
    let p = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&p, text).expect("cookie");
    p
}

#[test]
fn passing_the_rpc_client_sends_the_cookie_as_basic_authentication_and_reads_the_result() {
    use bitcoin::base64::Engine as _;
    let cookie = "__cookie__:0f1e2d3c4b5a69788796a5b4c3d2e1f0";
    let (url, head) = fake_rpc(200, r#"{"result":{"chain":"regtest"},"error":null,"id":1}"#.to_string());
    let mut rpc = bmk_sources::rpc::Rpc::new(&url, &cookie_file("cookie-ok", &format!("{cookie}\n")), Reach::LocalOnly)
        .expect("rpc");
    let v = rpc.call("getblockchaininfo", serde_json::json!([])).expect("call");
    assert_eq!(v["chain"], "regtest");
    let head = head.recv().expect("head");
    let expected = bitcoin::base64::engine::general_purpose::STANDARD.encode(cookie);
    assert!(head.contains(&format!("Authorization: Basic {expected}\r\n")), "{head}");
    assert!(!rpc.remote);
}

#[test]
fn breaking_a_refused_cookie_a_malformed_cookie_file_and_a_node_error_never_show_the_cookie() {
    let secret = "__cookie__:5ec2e75ec2e75ec2e75ec2e75ec2e75e";
    let (url, _) = fake_rpc(401, String::new());
    let mut rpc = bmk_sources::rpc::Rpc::new(&url, &cookie_file("cookie-bad", secret), Reach::LocalOnly).expect("rpc");
    let e = rpc.call("getblockchaininfo", serde_json::json!([])).expect_err("refused");
    assert!(e.contains("refused the cookie") && !e.contains("5ec2e7"), "{e}");
    let e = bmk_sources::rpc::Rpc::new(&url, &cookie_file("cookie-nocolon", "5ec2e75ec2e7"), Reach::LocalOnly)
        .err()
        .expect("refused");
    assert!(e.contains("user:password") && !e.contains("5ec2e7"), "{e}");
    let (url, _) =
        fake_rpc(500, r#"{"result":null,"error":{"code":-8,"message":"Scan already in progress"},"id":1}"#.to_string());
    let mut rpc = bmk_sources::rpc::Rpc::new(&url, &cookie_file("cookie-err", secret), Reach::LocalOnly).expect("rpc");
    let e = rpc.call("scantxoutset", serde_json::json!(["start", []])).expect_err("node error");
    assert!(e.contains("-8") && e.contains("already in progress") && !e.contains("5ec2e7"), "{e}");
    let e = bmk_sources::rpc::Rpc::new("http://192.0.2.1:8332", &cookie_file("cookie-far", secret), Reach::LocalOnly)
        .err()
        .expect("refused");
    assert!(e.contains("--allow-remote"), "{e}");
}
