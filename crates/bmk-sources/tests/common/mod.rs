//! Helpers shared by the integration tests of the index tables, the filter and its checker.

#![allow(dead_code)]

use std::path::{Path, PathBuf};

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::serialize;
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{PublicKey, Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    Amount, Block, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxMerkleNode, TxOut,
    VarInt, Witness,
};
use bmk_core::hashes::hash160;

pub fn key(i: u8) -> [u8; 33] {
    let secp = Secp256k1::new();
    PublicKey::from_secret_key(&secp, &SecretKey::from_slice(&[i; 32]).expect("secret")).serialize()
}

pub fn sha(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

pub fn p2pkh(h: &[u8; 20]) -> Vec<u8> {
    [&[0x76, 0xa9, 0x14][..], h, &[0x88, 0xac]].concat()
}

pub fn p2wpkh(h: &[u8; 20]) -> Vec<u8> {
    [&[0x00, 0x14][..], h].concat()
}

pub fn p2sh(h: &[u8; 20]) -> Vec<u8> {
    [&[0xa9, 0x14][..], h, &[0x87]].concat()
}

pub fn p2wsh(h: &[u8; 32]) -> Vec<u8> {
    [&[0x00, 0x20][..], h].concat()
}

/// A 2-of-2 multisig script of keys 7 and 8: a revealed script.
pub fn script() -> Vec<u8> {
    [&[0x52, 0x21][..], &key(7), &[0x21], &key(8), &[0x52, 0xae]].concat()
}

pub fn new_dir(name: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Writes a stored chain as `index-sync` leaves it: `chain.txt`, each block and its spent outputs.
pub fn store_chain(dir: &Path, blocks: &[(Block, Vec<Vec<TxOut>>)]) {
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
pub fn undo_bytes(spent: &[Vec<TxOut>]) -> Vec<u8> {
    let mut out = serialize(&VarInt(spent.len() as u64));
    for outs in spent {
        out.extend(serialize(outs));
    }
    out
}

pub fn block(prev: BlockHash, txdata: Vec<Transaction>) -> Block {
    let header = Header {
        version: BlockVersion::TWO,
        prev_blockhash: prev,
        merkle_root: TxMerkleNode::all_zeros(),
        time: 0,
        bits: CompactTarget::from_consensus(0x207f_ffff),
        nonce: 0,
    };
    let mut b = Block { header, txdata };
    // A block with witness data commits to it in its coinbase (BIP 141): the reserved value as
    // the coinbase's witness, and the commitment in an OP_RETURN output.
    let has_witness = b.txdata.iter().skip(1).any(|t| t.input.iter().any(|i| !i.witness.is_empty()));
    if has_witness {
        b.txdata[0].input[0].witness = Witness::from_slice(&[[0u8; 32]]);
        let root = b.witness_root().expect("witness root");
        let commitment = Block::compute_witness_commitment(&root, &[0u8; 32]);
        let script = [&[0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed][..], commitment.as_byte_array()].concat();
        b.txdata[0].output.push(TxOut { value: Amount::ZERO, script_pubkey: ScriptBuf::from_bytes(script) });
    }
    b.header.merkle_root = b.compute_merkle_root().expect("transactions");
    assert!(b.check_witness_commitment(), "a valid test block");
    b
}

pub fn tx(inputs: Vec<TxIn>, outputs: Vec<Vec<u8>>) -> Transaction {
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

pub fn coinbase(tag: u8, outputs: Vec<Vec<u8>>) -> Transaction {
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
pub fn two_block_chain(dir: &Path) {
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
