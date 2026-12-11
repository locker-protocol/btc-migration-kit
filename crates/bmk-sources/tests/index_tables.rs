//! The tables the kit writes from its own index, in the format of btc-exposure-index: what they
//! keep, what they refuse, how they are written and how they read back.

use std::path::{Path, PathBuf};

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, Network, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode,
    TxOut, VarInt, Witness,
};
use bmk_core::facts::{ChainTip, History};
use bmk_core::hashes::{hash160, p2sh_p2wpkh_hash, p2sh_p2wsh_hash};
use bmk_core::{EvidenceIndex, Lookup};
use bmk_sources::index::Store;
use bmk_sources::tables::{build_tables, write_tables, BuiltTables, Funded, IndexTables, Table};

fn key(i: u8) -> [u8; 33] {
    let secp = Secp256k1::new();
    PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[i; 32]).expect("secret")).serialize()
}

fn sha(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

fn p2pkh(h: &[u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], h, &[0x88, 0xac]].concat()
}
fn p2wpkh(h: &[u8; 20]) -> Vec<u8> {
    [&[0x00, 0x14][..], h].concat()
}
fn p2sh(h: &[u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], h, &[0x87]].concat()
}
fn p2wsh(h: &[u8; 32]) -> Vec<u8> {
    [&[0x00, 0x20][..], h].concat()
}

/// A 2-of-2 multisig script of keys 7 and 8: a revealed script.
fn script() -> Vec<u8> {
    [&[0x52, 0x21][..], &key(7), &[0x21], &key(8), &[0x52, 0xae]].concat()
}

fn evidence() -> EvidenceIndex {
    let tip = ChainTip { height: 9, hash: BlockHash::all_zeros() };
    let mut e = EvidenceIndex::new(Network::Regtest, tip, History::Complete, false);
    for i in [1, 2, 3] {
        assert!(e.publish_key(&key(i), false, None));
    }
    e.reveal_script(&script(), None);
    e
}

fn new_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[test]
fn passant_commitments_funded_as_their_type_are_kept_and_read_back_from_the_written_tables() {
    let (k1, k2) = (hash160(&key(1)), hash160(&key(2)));
    let w3 = p2sh_p2wpkh_hash(&hash160(&key(3)));
    let s = script();
    let mut funded = Funded::default();
    for spk in [p2pkh(&k1), p2wpkh(&k2), p2sh(&w3), p2sh(&hash160(&s)), p2sh(&p2sh_p2wsh_hash(&s)), p2wsh(&sha(&s))] {
        funded.add(&spk);
    }
    let built = build_tables(evidence().lookups(), &funded);
    assert_eq!(built.pubkey_hash.iter().copied().collect::<Vec<_>>(), {
        let mut v = vec![k1, k2, w3];
        v.sort();
        v
    });
    assert_eq!(built.script_hash_20.len(), 2);
    assert_eq!(built.script_hash_32.iter().copied().collect::<Vec<_>>(), [sha(&s)]);

    let dir = new_dir("index-tables-passant");
    write_tables(&dir, &built, 9).expect("written");
    let mut tables = IndexTables::open(&dir).expect("the reader accepts them");
    assert_eq!(tables.height(), 9);
    for spk in [p2pkh(&k1), p2wpkh(&k2), p2sh(&w3), p2sh(&hash160(&s)), p2sh(&p2sh_p2wsh_hash(&s)), p2wsh(&sha(&s))] {
        assert!(!tables.hits(&spk).expect("lookup").is_empty(), "{}", spk.to_lower_hex_string());
    }
}

#[test]
fn cassant_a_commitment_funded_as_another_type_or_never_published_is_not_kept() {
    let (k1, w1) = (hash160(&key(1)), p2sh_p2wpkh_hash(&hash160(&key(1))));
    let s = script();
    let mut funded = Funded::default();
    // The key hash funded only as P2SH, its wrapped hash only as P2PKH, the script's hash only as
    // P2PKH, and the key hash of a key never published, as P2PKH.
    for spk in [p2sh(&k1), p2pkh(&w1), p2pkh(&hash160(&s)), p2pkh(&hash160(&key(9)))] {
        funded.add(&spk);
    }
    assert_eq!(build_tables(evidence().lookups(), &funded), BuiltTables::default());

    // Tables are written only into a new or empty directory; what is there is left alone.
    let dir = new_dir("index-tables-cassant");
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(dir.join("notes.txt"), "mine").expect("file");
    let err = write_tables(&dir, &BuiltTables::default(), 1).expect_err("refused");
    assert!(err.contains("not empty"), "{err}");
    assert_eq!(std::fs::read_dir(&dir).expect("dir").count(), 1);
    assert_eq!(std::fs::read_to_string(dir.join("notes.txt")).expect("file"), "mine");

    // Only the four funded types count, recognised by their exact bytes.
    let mut f = Funded::default();
    for spk in [
        [&[0x51, 0x20][..], &[1; 32]].concat(),                       // P2TR
        [&[0x52, 0x20][..], &[1; 32]].concat(),                       // P2MR
        [&[0x21][..], &key(1), &[0xac]].concat(),                     // P2PK
        [&[0x6a, 0x14][..], &k1].concat(),                            // OP_RETURN
        [&[0x00, 0x13][..], &[1; 19]].concat(),                       // 19-byte witness program
        [&[0x76, 0xa9, 0x14][..], &k1, &[0x88, 0xac, 0x00]].concat(), // P2PKH with a trailing byte
        [&[0xa9, 0x15][..], &k1, &[0x87]].concat(),                   // P2SH-like, wrong push length
        [&[0x00, 0x21][..], &[1; 32]].concat(),                       // P2WSH-like, wrong push length
        [&[0x00, 0x15][..], &k1].concat(),                            // P2WPKH-like, wrong push length
    ] {
        f.add(&spk);
    }
    assert_eq!(f, Funded::default());

    // Any fixed byte of the four patterns changed, the output funds nothing.
    for spk in [p2pkh(&k1), p2wpkh(&k1), p2sh(&k1), p2wsh(&[1; 32])] {
        let program_len = if spk.len() == 34 { 32 } else { 20 };
        let fixed: Vec<usize> = match spk[0] {
            0x76 => vec![0, 1, 2, 23, 24],
            0xa9 => vec![0, 1, 22],
            _ => vec![0, 1],
        };
        assert_eq!(fixed.len() + program_len, spk.len());
        for i in fixed {
            let mut changed = spk.clone();
            changed[i] ^= 0x01;
            let mut f = Funded::default();
            f.add(&changed);
            assert_eq!(f, Funded::default(), "{} with byte {i} changed", spk.to_lower_hex_string());
        }
    }
}

#[test]
fn neutre_the_same_evidence_gives_the_same_files_whatever_the_order_of_the_outputs() {
    let s = script();
    let spks = [p2pkh(&hash160(&key(1))), p2wsh(&sha(&s)), p2sh(&hash160(&s)), p2wpkh(&hash160(&key(2)))];
    let mut forward = Funded::default();
    spks.iter().for_each(|spk| forward.add(spk));
    let mut backward = Funded::default();
    spks.iter().rev().chain(spks.iter()).for_each(|spk| backward.add(spk));
    let e = evidence();
    let lookups_before = e.lookup_count();
    let (a, b) = (build_tables(e.lookups(), &forward), build_tables(e.lookups(), &backward));
    assert_eq!(a, b);
    assert_eq!(e.lookup_count(), lookups_before);

    let (d1, d2) = (new_dir("index-tables-neutre-1"), new_dir("index-tables-neutre-2"));
    assert_eq!(write_tables(&d1, &a, 9).expect("1"), write_tables(&d2, &b, 9).expect("2"));
    for name in ["pubkey_hash_index.bin", "script_hash_index_20.bin", "script_hash_index_32.bin", "SHA256SUMS"] {
        assert_eq!(std::fs::read(d1.join(name)).expect("1"), std::fs::read(d2.join(name)).expect("2"), "{name}");
    }
}

#[test]
fn inverse_a_written_table_changed_by_one_byte_is_refused_and_a_hash_funded_twice_is_one_record() {
    let k1 = hash160(&key(1));
    let mut funded = Funded::default();
    // P2PKH and P2WPKH of one key share their program: one record.
    funded.add(&p2pkh(&k1));
    funded.add(&p2wpkh(&k1));
    let built = build_tables(evidence().lookups(), &funded);
    assert_eq!(built.pubkey_hash.len(), 1);

    let dir = new_dir("index-tables-inverse");
    write_tables(&dir, &built, 9).expect("written");
    let path = dir.join("pubkey_hash_index.bin");
    let mut bytes = std::fs::read(&path).expect("read");
    bytes[0] ^= 1;
    std::fs::write(&path, bytes).expect("write");
    let err = IndexTables::open(&dir).err().expect("refused");
    assert!(err.contains("pubkey_hash_index.bin") && err.contains("refused"), "{err}");
}

/// Writes a stored chain as `index-sync` leaves it: `chain.txt`, each block and its spent outputs.
fn store_chain(dir: &Path, blocks: &[(Block, Vec<Vec<TxOut>>)]) {
    for sub in ["blocks", "undo"] {
        std::fs::create_dir_all(dir.join(sub)).expect("dir");
    }
    let mut chain = String::new();
    for (height, (block, spent)) in blocks.iter().enumerate() {
        let hash = block.block_hash();
        std::fs::write(dir.join("blocks").join(format!("{hash}.bin")), serialize(block)).expect("block");
        std::fs::write(dir.join("undo").join(format!("{hash}.bin")), undo_bytes(spent)).expect("undo");
        chain.push_str(&format!("{height} {hash}\n"));
    }
    std::fs::write(dir.join("chain.txt"), chain).expect("chain");
}

/// The bytes of `/rest/spenttxouts`: a count, then each transaction's spent outputs.
fn undo_bytes(spent: &[Vec<TxOut>]) -> Vec<u8> {
    let mut out = serialize(&VarInt(spent.len() as u64));
    for outs in spent {
        out.extend(serialize(outs));
    }
    out
}

fn block(prev: BlockHash, txdata: Vec<Transaction>) -> Block {
    let header = Header {
        version: BlockVersion::TWO,
        prev_blockhash: prev,
        merkle_root: TxMerkleNode::all_zeros(),
        time: 0,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let mut b = Block { header, txdata };
    b.header.merkle_root = b.compute_merkle_root().expect("transactions");
    b
}

fn tx(inputs: Vec<TxIn>, outputs: Vec<Vec<u8>>) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: inputs,
        output: outputs
            .into_iter()
            .map(|s| TxOut { value: Amount::from_sat(1_000), script_pubkey: ScriptBuf::from_bytes(s) })
            .collect(),
    }
}

fn coinbase(tag: u8, outputs: Vec<Vec<u8>>) -> Transaction {
    let input = TxIn {
        previous_output: OutPoint::null(),
        script_sig: ScriptBuf::from_bytes(vec![0x01, tag]),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    };
    tx(vec![input], outputs)
}

/// A stored chain of two blocks. Block 0 funds key 1 as P2WPKH, the script as P2SH and key 2 as
/// P2PKH. Block 1 spends the first two: the witness publishes key 1, the scriptSig reveals the
/// script. Key 2 is never published.
fn two_block_chain(dir: &Path) {
    let (k1, k2, s) = (hash160(&key(1)), hash160(&key(2)), script());
    let cb0 = coinbase(0, vec![p2wpkh(&k1), p2sh(&hash160(&s)), p2pkh(&k2)]);
    let b0 = block(BlockHash::all_zeros(), vec![cb0.clone()]);
    let txid = cb0.compute_txid();
    let spend_key = TxIn {
        previous_output: OutPoint { txid, vout: 0 },
        script_sig: ScriptBuf::new(),
        sequence: Sequence::MAX,
        witness: Witness::from_slice(&[vec![0x30; 71], key(1).to_vec()]),
    };
    let spend_script = TxIn {
        previous_output: OutPoint { txid, vout: 1 },
        script_sig: ScriptBuf::from_bytes([&[0x00, 0x4c, s.len() as u8][..], &s].concat()),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    };
    let spend = tx(vec![spend_key, spend_script], vec![p2wsh(&[9; 32])]);
    let b1 = block(b0.block_hash(), vec![coinbase(1, vec![p2wsh(&[8; 32])]), spend.clone()]);
    let spent_b1 = vec![vec![], vec![cb0.output[0].clone(), cb0.output[1].clone()]];

    store_chain(dir, &[(b0, vec![vec![]]), (b1, spent_b1)]);
}

#[test]
fn derive_the_index_of_a_stored_chain_writes_tables_of_its_own_spends_only() {
    let (k1, k2, s) = (hash160(&key(1)), hash160(&key(2)), script());
    let index_dir = new_dir("index-tables-derive-index");
    two_block_chain(&index_dir);
    let replayed = Store::open(&index_dir).expect("store").replay(Network::Regtest).expect("replay");
    let built = replayed.tables();
    assert_eq!(built.pubkey_hash.iter().copied().collect::<Vec<_>>(), [k1]);
    assert_eq!(built.script_hash_20.iter().copied().collect::<Vec<_>>(), [hash160(&s)]);
    assert!(built.script_hash_32.is_empty());

    let out = new_dir("index-tables-derive-out");
    let digests = write_tables(&out, &built, replayed.tip.height).expect("written");
    for t in [Table::PubkeyHash, Table::ScriptHash20, Table::ScriptHash32] {
        let bytes = std::fs::read(out.join(t.file_name())).expect("table");
        assert_eq!(bytes.len(), built.records(t).len() * t.width(), "{}", t.file_name());
        let records: Vec<&[u8]> = bytes.chunks(t.width()).collect();
        assert!(records.windows(2).all(|w| w[0] < w[1]), "{}: sorted, no duplicate", t.file_name());
    }
    assert_eq!(std::fs::read_to_string(out.join("last_indexed_height")).expect("height"), "1\n");
    let sums = std::fs::read_to_string(out.join("SHA256SUMS")).expect("sums");
    let names: Vec<&str> = sums.lines().map(|l| &l[66..]).collect();
    assert_eq!(
        names,
        ["pubkey_hash_index.bin", "script_hash_index_20.bin", "script_hash_index_32.bin", "last_indexed_height"]
    );
    assert!(sums.lines().all(|l| digests[&l[66..]] == l[..64]));
    let mut tables = IndexTables::open(&out).expect("open");
    assert_eq!(tables.hits(&p2wpkh(&k1)).expect("lookup").len(), 1);
    assert!(tables.hits(&p2pkh(&k2)).expect("lookup").is_empty());
}

#[test]
fn derive_every_lookup_kind_goes_to_its_table() {
    // One value per kind, funded as every type it could match.
    let v20 = [4u8; 20];
    let v32 = [5u8; 32];
    let mut funded = Funded::default();
    for spk in [p2pkh(&v20), p2wpkh(&v20), p2sh(&v20), p2wsh(&v32)] {
        funded.add(&spk);
    }
    let kinds = [
        (Lookup::KeyHash(v20), Table::PubkeyHash),
        (Lookup::WrappedKeyHash(v20), Table::PubkeyHash),
        (Lookup::ScriptHash(v20), Table::ScriptHash20),
        (Lookup::WrappedScriptHash(v20), Table::ScriptHash20),
        (Lookup::ScriptSha256(v32), Table::ScriptHash32),
        (Lookup::TapNode(v32), Table::ScriptHash32),
    ];
    for (lookup, table) in kinds {
        let built = build_tables([&lookup], &funded);
        for t in [Table::PubkeyHash, Table::ScriptHash20, Table::ScriptHash32] {
            assert_eq!(built.records(t).len(), usize::from(t == table), "{lookup:?} in {}", t.file_name());
        }
    }
}

fn index_tables_cmd(args: &[&str]) -> (i32, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .arg("index-tables")
        .args(args)
        .output()
        .expect("run bmk-facts");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn passant_index_tables_writes_the_tables_of_the_stored_chain_and_tables_reads_them() {
    let index_dir = new_dir("index-tables-cli-index");
    two_block_chain(&index_dir);
    let out = new_dir("index-tables-cli-out");
    let (code, err) = index_tables_cmd(&[
        "--index-dir",
        index_dir.to_str().expect("path"),
        "--network",
        "regtest",
        "--out",
        out.to_str().expect("path"),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("tables at height 1") && err.contains("1 key hash(es)"), "{err}");
    let mut tables = IndexTables::open(&out).expect("open");
    assert_eq!(tables.height(), 1);
    assert!(!tables.hits(&p2wpkh(&hash160(&key(1)))).expect("lookup").is_empty());
}

#[test]
fn cassant_index_tables_refuses_no_network_an_empty_index_and_a_used_directory() {
    let index_dir = new_dir("index-tables-cli-cassant-index");
    two_block_chain(&index_dir);
    let out = new_dir("index-tables-cli-cassant-out");
    let (i, o) = (index_dir.to_str().expect("path"), out.to_str().expect("path"));

    let (code, _) = index_tables_cmd(&["--index-dir", i, "--out", o]);
    assert_eq!(code, 2, "no --network is a usage error");

    let empty = new_dir("index-tables-cli-cassant-empty");
    let (code, err) =
        index_tables_cmd(&["--index-dir", empty.to_str().expect("path"), "--network", "regtest", "--out", o]);
    assert_eq!(code, 4, "{err}");
    assert!(err.contains("the index is empty"), "{err}");
    assert!(!out.exists(), "nothing written for an empty index");

    std::fs::create_dir_all(&out).expect("dir");
    std::fs::write(out.join("mine.txt"), "kept").expect("file");
    let (code, err) = index_tables_cmd(&["--index-dir", i, "--network", "regtest", "--out", o]);
    assert_eq!(code, 5, "{err}");
    assert!(err.contains("not empty"), "{err}");
    assert_eq!(std::fs::read_dir(&out).expect("dir").count(), 1);
}

#[test]
fn inverse_tables_at_a_lower_height_hold_only_what_was_published_by_then() {
    // Key 1 is published by the spend of block 1: at height 0 its hash is funded but not
    // published, at height 1 it is both.
    let index_dir = new_dir("index-tables-height-index");
    two_block_chain(&index_dir);
    let store = Store::open(&index_dir).expect("store");
    let at0 = store.replay_to(Network::Regtest, Some(0)).expect("height 0");
    assert_eq!(at0.tip.height, 0);
    assert_eq!(at0.tables(), BuiltTables::default());
    let at1 = store.replay_to(Network::Regtest, Some(1)).expect("height 1");
    assert_eq!(at1.tables(), store.replay(Network::Regtest).expect("tip").tables());
    assert_eq!(at1.tables().pubkey_hash.iter().copied().collect::<Vec<_>>(), [hash160(&key(1))]);

    let out = new_dir("index-tables-height-out");
    let (i, o) = (index_dir.to_str().expect("path"), out.to_str().expect("path"));
    let (code, err) = index_tables_cmd(&["--index-dir", i, "--network", "regtest", "--out", o, "--height", "0"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(std::fs::read_to_string(out.join("last_indexed_height")).expect("height"), "0\n");
    assert_eq!(std::fs::read(out.join("pubkey_hash_index.bin")).expect("table").len(), 0);
}

#[test]
fn cassant_a_height_past_the_index_or_not_a_number_is_refused() {
    let index_dir = new_dir("index-tables-height-cassant");
    two_block_chain(&index_dir);
    let err = Store::open(&index_dir).expect("store").replay_to(Network::Regtest, Some(2)).err().expect("refused");
    assert!(err.contains("height 2 is past the index's tip, 1"), "{err}");
    let out = new_dir("index-tables-height-cassant-out");
    let (i, o) = (index_dir.to_str().expect("path"), out.to_str().expect("path"));
    let (code, err) = index_tables_cmd(&["--index-dir", i, "--network", "regtest", "--out", o, "--height", "2"]);
    assert_eq!(code, 4, "{err}");
    let (code, _) = index_tables_cmd(&["--index-dir", i, "--network", "regtest", "--out", o, "--height", "one"]);
    assert_eq!(code, 2);
    assert!(!out.exists(), "nothing written");
}

fn filter_build_cmd(args: &[&str]) -> (i32, String) {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .arg("filter-build")
        .args(args)
        .output()
        .expect("run bmk-facts");
    (o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).into_owned())
}

#[test]
fn passant_the_filter_of_a_stored_chain_holds_what_its_tables_hold_with_the_publishing_height() {
    use bmk_sources::filter::FilterFile;

    let index_dir = new_dir("filter-build-index");
    two_block_chain(&index_dir);
    let replayed = Store::open(&index_dir).expect("store").replay(Network::Regtest).expect("replay");
    let entries = replayed.filter_entries();
    let (k1, s) = (hash160(&key(1)), script());
    assert_eq!(entries.into_iter().collect::<Vec<_>>(), {
        let mut v = vec![(Lookup::KeyHash(k1), 1), (Lookup::ScriptHash(hash160(&s)), 1)];
        v.sort();
        v
    });

    let out = new_dir("filter-build-out").with_extension("bmkbf");
    let _ = std::fs::remove_file(&out);
    let (i, o) = (index_dir.to_str().expect("path"), out.to_str().expect("path"));
    let (code, err) = filter_build_cmd(&["--index-dir", i, "--network", "regtest", "--out", o]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("2 entries"), "{err}");
    let file = FilterFile::from_bytes(&std::fs::read(&out).expect("file")).expect("read");
    assert_eq!(file.lookup(&Lookup::KeyHash(k1)), Some(1));
    assert_eq!(file.hash_at(1), Some(replayed.tip.hash));
    assert_eq!(file.last, 1);
}

#[test]
fn cassant_filter_build_refuses_an_existing_file_a_bad_width_and_a_height_past_the_index() {
    let index_dir = new_dir("filter-build-cassant-index");
    two_block_chain(&index_dir);
    let out = new_dir("filter-build-cassant-out").with_extension("bmkbf");
    let _ = std::fs::remove_file(&out);
    let (i, o) = (index_dir.to_str().expect("path"), out.to_str().expect("path"));
    let (code, _) = filter_build_cmd(&["--index-dir", i, "--network", "regtest", "--out", o, "--fp-bits", "12"]);
    assert_eq!(code, 2);
    let (code, _) = filter_build_cmd(&["--index-dir", i, "--network", "regtest", "--out", o, "--height", "5"]);
    assert_eq!(code, 4);
    assert!(!out.exists(), "nothing written");
    std::fs::write(&out, "mine").expect("file");
    let (code, err) = filter_build_cmd(&["--index-dir", i, "--network", "regtest", "--out", o]);
    assert_eq!(code, 5, "{err}");
    assert_eq!(std::fs::read_to_string(&out).expect("file"), "mine");
}
