//! The updates of the compact filter and its signed manifest (lot K2): a base and its updates hold
//! what one base file would, they must form one chain, and a manifest is taken only with the
//! publisher's signature over its exact bytes and the exact files it lists.

mod common;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::SecretKey;
use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use bmk_core::hashes::{hash160, sha256};
use bmk_core::Lookup;
use bmk_sources::filter::{FilterFile, FilterSet};
use bmk_sources::index::{Replayed, Store};
use bmk_sources::manifest::{self, Manifest, ManifestFile};
use common::*;
use serde_json::{json, Value};

/// Block 0 funds key 1 as P2WPKH and the script (keys 7 and 8) as P2SH. Block 1 spends both: key 1
/// is published, the script revealed, and with it keys 7 and 8. Block 2 pays key 7 as P2PKH: a key
/// published at height 1 and held from height 2 (late funding).
fn late_funding_chain(dir: &Path) -> Vec<Block> {
    let (k1, s) = (hash160(&key(1)), script());
    let cb0 = coinbase(0, vec![p2wpkh(&k1), p2sh(&hash160(&s))]);
    let b0 = block(BlockHash::all_zeros(), vec![cb0.clone()]);
    let txid = cb0.compute_txid();
    let spend = tx(
        vec![
            TxIn {
                previous_output: OutPoint { txid, vout: 0 },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[vec![0x30; 71], key(1).to_vec()]),
            },
            TxIn {
                previous_output: OutPoint { txid, vout: 1 },
                script_sig: ScriptBuf::from_bytes([&[0x00, 0x4c, s.len() as u8][..], &s].concat()),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            },
        ],
        vec![p2wsh(&[9; 32])],
    );
    let b1 = block(b0.block_hash(), vec![coinbase(1, vec![]), spend]);
    // Block 2 also pays key 1 again: its first funding, at block 0, is the one that counts.
    let b2 = block(b1.block_hash(), vec![coinbase(2, vec![p2pkh(&hash160(&key(7))), p2wpkh(&k1)])]);
    let spent1: Vec<Vec<TxOut>> = vec![vec![], cb0.output.clone()];
    store_chain(dir, &[(b0.clone(), vec![vec![]]), (b1.clone(), spent1), (b2.clone(), vec![vec![]])]);
    vec![b0, b1, b2]
}

fn replayed(name: &str) -> (PathBuf, Replayed) {
    let dir = new_dir(name);
    late_funding_chain(&dir.join("index"));
    let r = Store::open(&dir.join("index")).expect("store").replay(Network::Regtest).expect("replay");
    (dir, r)
}

/// The base of blocks 0 to `split - 1` and the update of `split` to the tip.
fn split_set(r: &Replayed, split: u32) -> FilterSet {
    let held = r.filter_entries_held();
    let pick = |lo: u32, hi: u32| -> BTreeMap<Lookup, u32> {
        held.iter().filter(|(_, (_, h))| *h >= lo && *h <= hi).map(|(l, (p, _))| (*l, *p)).collect()
    };
    let tip = r.tip.height;
    let base =
        FilterFile::build(Network::Regtest, &pick(0, split - 1), r.hashes[..split as usize].to_vec(), 8).expect("base");
    let update = FilterFile::build_update(
        Network::Regtest,
        &pick(split, tip),
        split,
        r.hashes[split as usize - 1],
        r.hashes[split as usize..].to_vec(),
        8,
    )
    .expect("update");
    FilterSet::new(vec![base, update]).expect("set")
}

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("secret")
}

fn write_key(dir: &Path, i: u8, mode: u32) -> PathBuf {
    let p = dir.join(format!("key-{i}.hex"));
    std::fs::write(&p, format!("{}\n", [i; 32].to_lower_hex_string())).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).expect("mode");
    }
    p
}

fn facts_cmd(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts")).args(args).output().expect("run bmk-facts");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn p(path: &Path) -> &str {
    path.to_str().expect("path")
}

/// The published set of a run: a base of blocks 0 to 1 and the update of block 2, written by the
/// commands, then signed with key 3.
fn published(name: &str) -> (PathBuf, PathBuf, Replayed) {
    let (dir, r) = replayed(name);
    let index = dir.join("index");
    let pub_dir = dir.join("pub");
    std::fs::create_dir_all(&pub_dir).expect("dir");
    for (args, out) in [(vec!["--height", "1"], "base.bmkbf"), (vec!["--from", "2"], "update-2.bmkbf")] {
        let o = pub_dir.join(out);
        let mut all = vec!["filter-build", "--index-dir", p(&index), "--network", "regtest", "--out", p(&o)];
        all.extend(args);
        let (code, _, err) = facts_cmd(&all);
        assert_eq!(code, 0, "{err}");
    }
    let key = write_key(&dir, 3, 0o600);
    let (code, _, err) = facts_cmd(&[
        "filter-manifest",
        "--dir",
        p(&pub_dir),
        "--file",
        "base.bmkbf",
        "--file",
        "update-2.bmkbf",
        "--secret-key-file",
        p(&key),
    ]);
    assert_eq!(code, 0, "{err}");
    assert!(!err.contains(&[3u8; 32].to_lower_hex_string()), "the secret key is never printed");
    (dir, pub_dir, r)
}

fn facts_at(dir: &Path, r: &Replayed, scripts: &[Vec<u8>]) -> PathBuf {
    let utxos: Vec<Value> = scripts
        .iter()
        .enumerate()
        .map(|(i, s)| {
            json!({"outpoint": format!("{}:0", format!("{:02x}", i + 1).repeat(32)), "script_pubkey": s.to_lower_hex_string(),
                   "value_sats": 10_000, "height": r.tip.height})
        })
        .collect();
    let facts = json!({"format": "chain-facts/1", "network": "regtest",
        "tip": {"height": r.tip.height, "hash": r.tip.hash.to_string()}, "history": "partial", "bip360_active": false,
        "utxos": utxos});
    let path = dir.join("facts.json");
    std::fs::write(&path, facts.to_string()).expect("facts");
    path
}

#[test]
fn passing_a_signed_base_and_update_confirm_a_key_published_before_the_output_that_pays_it() {
    let (dir, pub_dir, r) = published("updates-passing");
    let spk = p2pkh(&hash160(&key(7)));
    let facts = facts_at(&dir, &r, std::slice::from_ref(&spk));
    let publisher = manifest::public_key(&secret(3)).to_string();
    let manifest_path = pub_dir.join("manifest.json");
    let base = ["filter", "--manifest", p(&manifest_path), "--publisher-key", publisher.as_str(), "--facts", p(&facts)];

    let mut need = base.to_vec();
    need.push("--need");
    let (code, out, err) = facts_cmd(&need);
    assert_eq!(code, 0, "{err}");
    // Key 7 is in the update (held from block 2) but was published by block 1, in the base's range.
    assert_eq!(out, format!("1 {}\n", r.hashes[1]));

    let result = dir.join("out.json");
    let blocks = dir.join("index").join("blocks");
    let mut run = base.to_vec();
    run.extend(["--blocks-dir", p(&blocks), "--out", p(&result)]);
    let (code, _, err) = facts_cmd(&run);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("2 file(s)") && err.contains("1 confirmed"), "{err}");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&result).expect("out")).expect("json");
    assert_eq!(v["published_keys"][0]["key"], json!(key(7)[1..].to_lower_hex_string()));
    assert_eq!(v["published_keys"][0]["height"], json!(1));
}

#[test]
fn breaking_a_broken_chain_a_wrong_key_and_a_changed_byte_are_refused() {
    let (dir, pub_dir, r) = published("updates-breaking");
    let m = pub_dir.join("manifest.json");
    let ok_key = manifest::public_key(&secret(3));
    manifest::load_set(&m, &ok_key).expect("the published set");

    // Another publisher's key.
    let err = manifest::load_set(&m, &manifest::public_key(&secret(4))).unwrap_err();
    assert!(err.contains("not the publisher's signature"), "{err}");

    // One byte of the manifest changed, then one byte of a file.
    let original = std::fs::read(&m).expect("manifest");
    let mut changed = original.clone();
    let at = changed.iter().position(|b| *b == b'0').expect("a digit");
    changed[at] = b'1';
    std::fs::write(&m, &changed).expect("write");
    assert!(manifest::load_set(&m, &ok_key).unwrap_err().contains("signature"));
    std::fs::write(&m, &original).expect("restore");
    let file = pub_dir.join("update-2.bmkbf");
    let good = std::fs::read(&file).expect("file");
    std::fs::write(&file, &good[..good.len() - 1]).expect("write");
    assert!(manifest::load_set(&m, &ok_key).unwrap_err().contains("bytes, the manifest says"), "size first");
    let mut bytes = good.clone();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    std::fs::write(&file, &bytes).expect("write");
    assert!(manifest::load_set(&m, &ok_key).unwrap_err().contains("SHA-256"));
    std::fs::write(&file, &good).expect("restore");

    // A manifest signed by the publisher whose metadata contradict a file's header.
    let mut doc = Manifest::parse(&original).expect("parse");
    doc.files[1].last_hash = BlockHash::all_zeros();
    let lying = doc.to_bytes();
    std::fs::write(&m, &lying).expect("write");
    std::fs::write(
        pub_dir.join("manifest.json.sig"),
        format!("{}\n", manifest::sign(&lying, &secret(3)).to_lower_hex_string()),
    )
    .expect("sig");
    assert!(manifest::load_set(&m, &ok_key).unwrap_err().contains("header does not say"));

    // Sets that are not one chain: an update alone, a gap, an anchor on another block.
    let set = split_set(&r, 2);
    let (base, update) = (set.files()[0].clone(), set.files()[1].clone());
    assert!(FilterSet::new(vec![update.clone()]).unwrap_err().contains("base file"));
    let short = FilterFile::build(Network::Regtest, &BTreeMap::new(), r.hashes[..1].to_vec(), 8).expect("base 0");
    assert!(FilterSet::new(vec![short, update.clone()]).unwrap_err().contains("starts at block 2"));
    let elsewhere = FilterFile::build_update(
        Network::Regtest,
        &BTreeMap::new(),
        2,
        BlockHash::all_zeros(),
        r.hashes[2..].to_vec(),
        8,
    )
    .expect("update");
    assert!(FilterSet::new(vec![base.clone(), elsewhere]).unwrap_err().contains("anchored on another block"));
    // An update overlapping the base whose anchor is the base's last block, and one of another
    // network.
    let overlapping = FilterFile::build_update(
        Network::Regtest,
        &BTreeMap::new(),
        1,
        *base.hashes.last().expect("hash"),
        r.hashes[1..].to_vec(),
        8,
    )
    .expect("update");
    assert!(FilterSet::new(vec![base.clone(), overlapping]).unwrap_err().contains("starts at block 1"));
    let signet = FilterFile::build_update(
        Network::Signet,
        &BTreeMap::new(),
        2,
        *base.hashes.last().expect("hash"),
        r.hashes[2..].to_vec(),
        8,
    )
    .expect("update");
    assert!(FilterSet::new(vec![base, signet]).unwrap_err().contains("one network"));

    // A secret key readable by others, an unknown manifest member, a name with a path.
    let open_key = write_key(&dir, 5, 0o644);
    #[cfg(unix)]
    assert!(manifest::read_secret_key(&open_key).unwrap_err().contains("chmod 600"));
    let mut doc: Value = serde_json::from_slice(&original).expect("json");
    doc["extra"] = json!(1);
    assert!(Manifest::parse(doc.to_string().as_bytes()).unwrap_err().contains("unknown member extra"));
    let mut doc: Value = serde_json::from_slice(&original).expect("json");
    doc["files"][0]["name"] = json!("../base.bmkbf");
    assert!(Manifest::parse(doc.to_string().as_bytes()).unwrap_err().contains("plain file name"));
}

#[test]
fn neutral_signing_twice_gives_the_same_bytes_and_a_base_alone_is_a_set_of_one() {
    let (_, r) = replayed("updates-neutral");
    let set = split_set(&r, 1);
    let listed: Vec<ManifestFile> = set
        .files()
        .iter()
        .enumerate()
        .map(|(i, f)| ManifestFile::of(&format!("f{i}.bmkbf"), &f.to_bytes(), f).expect("file"))
        .collect();
    let doc = Manifest { network: Network::Regtest, files: listed };
    let bytes = doc.to_bytes();
    assert_eq!(bytes, doc.to_bytes());
    assert_eq!(manifest::sign(&bytes, &secret(3)), manifest::sign(&bytes, &secret(3)));
    assert_eq!(Manifest::parse(&bytes).expect("parse"), doc);

    let base = FilterFile::build(Network::Regtest, &r.filter_entries(), r.hashes.clone(), 8).expect("base");
    let one = FilterSet::new(vec![base.clone()]).expect("set of one");
    for (l, h) in r.filter_entries() {
        assert_eq!(one.lookup(&l), vec![h]);
        assert_eq!(base.lookup(&l), Some(h));
    }
    assert_eq!(one.last(), base.last);
}

#[test]
fn inverse_the_right_key_verifies_and_an_update_of_a_replaced_block_does_not_chain() {
    let bytes = b"{\"format\":\"bmk-filter-manifest/1\"}\n";
    let sig = manifest::sign(bytes, &secret(3));
    manifest::verify(bytes, &sig, &manifest::public_key(&secret(3))).expect("the signer's key");
    assert!(manifest::verify(bytes, &sig, &manifest::public_key(&secret(6))).is_err());

    // A base built on the chain up to block 1, and an update of a block 2 whose parent is
    // another block 1: the update is refused.
    let (_, r) = replayed("updates-inverse");
    let base =
        FilterFile::build(Network::Regtest, &BTreeMap::new(), r.hashes[..2].to_vec(), 8).expect("base to block 1");
    let other_parent = BlockHash::from_byte_array([0x42; 32]);
    let update =
        FilterFile::build_update(Network::Regtest, &BTreeMap::new(), 2, other_parent, r.hashes[2..].to_vec(), 8)
            .expect("update");
    assert!(FilterSet::new(vec![base, update]).is_err());
}

#[test]
fn derived_every_split_holds_what_one_base_file_holds_and_the_signature_is_the_documented_one() {
    let (_, r) = replayed("updates-derived");
    let held = r.filter_entries_held();
    assert!(held.values().all(|(published, held)| held >= published));
    let k7 = Lookup::KeyHash(hash160(&key(7)));
    assert_eq!(held.get(&k7), Some(&(1, 2)), "published at 1, held from 2");
    assert_eq!(held.get(&Lookup::KeyHash(hash160(&key(1)))), Some(&(1, 1)), "funded at 0 and 2, held from 1");
    let whole = FilterFile::build(Network::Regtest, &r.filter_entries(), r.hashes.clone(), 8).expect("whole");
    for split in 1..=r.tip.height {
        let set = split_set(&r, split);
        let in_files: usize = set.files().iter().map(|f| f.entries as usize).sum();
        assert_eq!(in_files, held.len(), "split at {split}: every entry once");
        for (l, (published, _)) in &held {
            assert!(set.lookup(l).contains(published), "split at {split}: {l:?}");
            assert_eq!(whole.lookup(l), Some(*published));
        }
    }
    // SHA256(T || T || m), T = SHA256("bmk/filter-manifest/1").
    let m = b"manifest";
    let t = sha256(b"bmk/filter-manifest/1");
    assert_eq!(manifest::message(m), sha256(&[&t[..], &t[..], &m[..]].concat()));
}
