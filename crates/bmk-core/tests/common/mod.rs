//! Fixtures shared by the integration tests of `bmk-core`.
#![allow(dead_code)]

use std::io::Write;

use bitcoin::absolute::LockTime;
use bitcoin::hashes::Hash;
use bitcoin::hex::FromHex;
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, BlockHash, Network, OutPoint, Script, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use bmk_core::facts::{ChainTip, History, SpendCount, TxRef};
use bmk_core::hashes::{hash160, sha256};
use bmk_core::leaf::RevealedLeaf;
use bmk_core::{classify, EvidenceIndex, Level};

/// x-coordinate of the generator G.
pub const G_X: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
/// x-coordinate of 2G.
pub const G2_X: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
/// x-coordinate of 3G.
pub const G3_X: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
/// Uncompressed public key of the genesis block coinbase output.
pub const GENESIS_KEY: &str = "04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f";

pub fn h(s: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(s).expect("hex")
}

pub fn x32(s: &str) -> [u8; 32] {
    <[u8; 32]>::from_hex(s).expect("32-byte hex")
}

/// `02 || x`: compressed key with even y (G, 2G and 3G all have even y).
pub fn key02(x: &str) -> Vec<u8> {
    let mut k = vec![0x02];
    k.extend(h(x));
    k
}

pub fn push(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    if data.len() <= 75 {
        out.push(data.len() as u8);
    } else if data.len() <= 255 {
        out.push(0x4c);
        out.push(data.len() as u8);
    } else {
        out.push(0x4d);
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    }
    out.extend_from_slice(data);
    out
}

pub fn spk(bytes: Vec<u8>) -> ScriptBuf {
    ScriptBuf::from_bytes(bytes)
}

pub fn p2pk(key: &[u8]) -> ScriptBuf {
    let mut s = push(key);
    s.push(0xac);
    spk(s)
}

pub fn p2pkh(key: &[u8]) -> ScriptBuf {
    let mut s = vec![0x76, 0xa9, 0x14];
    s.extend(hash160(key));
    s.extend([0x88, 0xac]);
    spk(s)
}

pub fn p2wpkh(key: &[u8]) -> ScriptBuf {
    let mut s = vec![0x00, 0x14];
    s.extend(hash160(key));
    spk(s)
}

pub fn p2sh(redeem: &[u8]) -> ScriptBuf {
    let mut s = vec![0xa9, 0x14];
    s.extend(hash160(redeem));
    s.push(0x87);
    spk(s)
}

pub fn p2wsh(witness_script: &[u8]) -> ScriptBuf {
    let mut s = vec![0x00, 0x20];
    s.extend(sha256(witness_script));
    spk(s)
}

pub fn p2tr(x: &[u8; 32]) -> ScriptBuf {
    let mut s = vec![0x51, 0x20];
    s.extend(x);
    spk(s)
}

pub fn p2mr(root: &[u8; 32]) -> ScriptBuf {
    let mut s = vec![0x52, 0x20];
    s.extend(root);
    spk(s)
}

/// `m <keys...> n OP_CHECKMULTISIG`.
pub fn multisig(m: u8, keys: &[&[u8]]) -> Vec<u8> {
    let mut s = vec![0x50 + m];
    for k in keys {
        s.extend(push(k));
    }
    s.push(0x50 + keys.len() as u8);
    s.push(0xae);
    s
}

/// A leaf `<x-only key> OP_CHECKSIG`.
pub fn checksig_leaf(x: &[u8; 32]) -> Vec<u8> {
    let mut s = push(x);
    s.push(0xac);
    s
}

pub fn leaf(script: Vec<u8>, path: Vec<[u8; 32]>) -> RevealedLeaf {
    RevealedLeaf::new(0xc0, script, path).expect("leaf")
}

/// A Merkle path of `n` distinct sibling hashes.
pub fn path_of(n: u32) -> Vec<[u8; 32]> {
    (0..n)
        .map(|i| {
            let mut h = [0x44u8; 32];
            h[..4].copy_from_slice(&i.to_be_bytes());
            h
        })
        .collect()
}

/// A `transactions[]` entry of a facts document.
pub fn tx_entry(t: &Transaction, height: u32, prevouts: &[Option<&Script>]) -> serde_json::Value {
    serde_json::json!({
        "txid": t.compute_txid().to_string(),
        "height": height,
        "hex": bitcoin::consensus::encode::serialize_hex(t),
        "prevout_scripts": prevouts.iter().map(|p| p.map(|s| s.to_hex_string())).collect::<Vec<_>>()
    })
}

/// One input spending `outpoint`.
pub fn input_from(outpoint: OutPoint, script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> TxIn {
    TxIn { previous_output: outpoint, ..input(script_sig, witness) }
}

pub fn tip() -> ChainTip {
    ChainTip { height: 1000, hash: BlockHash::from_byte_array([7u8; 32]) }
}

pub fn txref(n: u8, height: u32) -> TxRef {
    TxRef { txid: Txid::from_byte_array([n; 32]), height }
}

pub fn index(history: History) -> EvidenceIndex {
    EvidenceIndex::new(Network::Bitcoin, tip(), history, false)
}

pub fn complete() -> EvidenceIndex {
    index(History::Complete)
}

pub fn partial() -> EvidenceIndex {
    index(History::Partial)
}

pub fn level(script: &Script, facts: &EvidenceIndex) -> Level {
    classify(script, facts).level
}

pub fn spends(index: &mut EvidenceIndex, script: &Script, count: u64) {
    index.set_spend_count(script.to_owned(), SpendCount { count, first_spend: None });
}

/// One input spending a dummy outpoint.
pub fn input(script_sig: Vec<u8>, witness: Vec<Vec<u8>>) -> TxIn {
    TxIn {
        previous_output: OutPoint { txid: Txid::from_byte_array([0x11; 32]), vout: 0 },
        script_sig: ScriptBuf::from_bytes(script_sig),
        sequence: Sequence::MAX,
        witness: Witness::from_slice(&witness),
    }
}

pub fn coinbase_input(script_sig: Vec<u8>) -> TxIn {
    TxIn {
        previous_output: OutPoint::null(),
        script_sig: ScriptBuf::from_bytes(script_sig),
        sequence: Sequence::MAX,
        witness: Witness::new(),
    }
}

pub fn output(script: ScriptBuf) -> TxOut {
    TxOut { value: Amount::from_sat(1000), script_pubkey: script }
}

pub fn tx(inputs: Vec<TxIn>, outputs: Vec<TxOut>) -> Transaction {
    Transaction { version: Version::TWO, lock_time: LockTime::ZERO, input: inputs, output: outputs }
}

/// Writes to the test's standard error, outside the harness capture, so the
/// line shows in `cargo test` output.
pub fn say(line: &str) {
    let _ = writeln!(std::io::stderr(), "{line}");
}

/// A small deterministic generator (xorshift64*), so random tests replay.
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }

    /// A script biased towards the shapes the recognizer looks at.
    pub fn script(&mut self) -> Vec<u8> {
        let prefixes: [&[u8]; 12] = [
            &[0x00, 0x14],
            &[0x00, 0x20],
            &[0x51, 0x20],
            &[0x52, 0x20],
            &[0x60, 0x28],
            &[0x76, 0xa9, 0x14],
            &[0xa9, 0x14],
            &[0x21, 0x02],
            &[0x41, 0x04],
            &[0x51, 0x21, 0x03],
            &[0x6a],
            &[],
        ];
        let mut s = prefixes[self.below(prefixes.len() as u64) as usize].to_vec();
        let n = self.below(80) as usize;
        s.extend(self.bytes(n));
        if self.below(3) == 0 {
            s.push([0xac, 0xae, 0x87, 0x88][self.below(4) as usize]);
        }
        s
    }
}
