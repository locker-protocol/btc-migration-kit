//! The regtest path: test keys, the script trees, the funding transaction that
//! creates the P2MR outputs, the spends through one leaf, and the replay of the
//! chain through the kit's evidence index.
//!
//! Test keys only: key `n` is `SHA256("poc-k5/key/<n>")`, so anyone can recompute
//! it. Nothing here may hold a real coin.

use std::collections::HashMap;

use bitcoin::address::KnownHrp;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::sighash::{EcdsaSighashType, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{
    absolute, transaction, Address, Amount, Block, CompressedPublicKey, Network, OutPoint, ScriptBuf, Sequence,
    Transaction, TxIn, TxOut, Txid, Witness,
};
use bmk_core::extract::extract;
use bmk_core::facts::{ChainTip, History, SpendCount, TxRef};
use bmk_core::{classify, EvidenceIndex, Level};
use serde_json::{json, Value};

use crate::p2mr::{P2mr, Tree};

/// The test key `n`.
pub fn secret(n: u32) -> SecretKey {
    let digest = bmk_core::hashes::sha256(format!("poc-k5/key/{n}").as_bytes());
    SecretKey::from_slice(&digest).expect("a SHA-256 digest is a valid key with overwhelming probability")
}

/// The x-only public key of test key `n`.
pub fn xonly(n: u32) -> XOnlyPublicKey {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(n)).x_only_public_key().0
}

/// `<32-byte key> OP_CHECKSIG`.
pub fn checksig_leaf(n: u32) -> Vec<u8> {
    let mut s = vec![0x20];
    s.extend_from_slice(&xonly(n).serialize());
    s.push(0xac);
    s
}

/// `144 OP_CHECKSEQUENCEVERIFY OP_DROP <key> OP_CHECKSIG`: a recovery leaf.
pub fn delayed_leaf(n: u32) -> Vec<u8> {
    let mut s = vec![0x02, 0x90, 0x00, 0xb2, 0x75];
    s.extend_from_slice(&checksig_leaf(n));
    s
}

/// Key 0 pays the coinbase outputs and takes the change, as P2WPKH.
pub fn miner() -> (SecretKey, CompressedPublicKey, ScriptBuf) {
    let sk = secret(0);
    let pk = CompressedPublicKey(PublicKey::from_secret_key(&Secp256k1::new(), &sk));
    let spk = ScriptBuf::new_p2wpkh(&pk.wpubkey_hash());
    (sk, pk, spk)
}

/// The miner's regtest address.
pub fn miner_address() -> String {
    Address::p2wpkh(&miner().1, Network::Regtest).to_string()
}

/// Tree 1: `[[A, B], C]`, with A and B `<key> OP_CHECKSIG` (keys 1 and 2) and C a
/// leaf that key 3 can spend after 144 blocks. The shape is the one the node's
/// `createp2mraddress` gives three leaves, so both can be compared.
pub fn tree1() -> Tree {
    Tree::branch(Tree::branch(Tree::leaf(checksig_leaf(1)), Tree::leaf(checksig_leaf(2))), Tree::leaf(delayed_leaf(3)))
}

/// Tree 2: `[D, E]` (keys 4 and 5). Funded, never spent.
pub fn tree2() -> Tree {
    Tree::branch(Tree::leaf(checksig_leaf(4)), Tree::leaf(checksig_leaf(5)))
}

/// Tree 0: one leaf (key 6), at depth zero. Refused for receiving; built only to show that
/// BIP 360 0.13.0 runs its script.
pub fn tree0() -> Tree {
    Tree::leaf(checksig_leaf(6))
}

/// The leaf form of `p2mr_pqc_construction.json`: a 32-byte commitment then
/// `0x7f` (OP_SUBSTR in legacy script, OP_SUCCESS127 in tapscript), standing for
/// a post-quantum signature opcode that does not exist yet.
pub fn pq_placeholder_leaf() -> Vec<u8> {
    let mut s = vec![0x20];
    s.extend_from_slice(&bmk_core::hashes::sha256(b"poc-k5/pq-placeholder"));
    s.push(0x7f);
    s
}

/// Tree 3: `[placeholder, <key 8> OP_CHECKSIG]`. Built only to show that the
/// placeholder leaf protects nothing today.
pub fn tree3() -> Tree {
    Tree::branch(Tree::leaf(pq_placeholder_leaf()), Tree::leaf(checksig_leaf(8)))
}

/// Description of the trees and the node RPC argument that builds tree 1.
pub fn describe() -> Value {
    let t1 = P2mr::build_for_receiving(&tree1()).expect("tree 1");
    let t2 = P2mr::build_for_receiving(&tree2()).expect("tree 2");
    let refused = P2mr::build_for_receiving(&tree0()).err().map(|e| e.to_string());
    let t0 = P2mr::build(&tree0()).expect("tree 0");
    let t3 = P2mr::build_for_receiving(&tree3()).expect("tree 3");
    let show = |o: &P2mr| {
        json!({
            "address": o.address(KnownHrp::Regtest),
            "scriptPubKey": o.script_pubkey().to_hex_string(),
            "merkle_root": o.root.to_lower_hex_string(),
            "leaves": o.leaves.iter().map(|l| json!({
                "script": l.script.to_lower_hex_string(),
                "leaf_hash": l.leaf_hash.to_lower_hex_string(),
                "control_block": l.control_block().to_lower_hex_string(),
                "depth": l.path.len(),
            })).collect::<Vec<_>>(),
        })
    };
    json!({
        "miner_address": miner_address(),
        "tree1": show(&t1),
        "tree2": show(&t2),
        "tree0": show(&t0),
        "tree3": show(&t3),
        "tree0_refused_for_receiving": refused,
        // 32-byte entries are wrapped by the RPC as `<key> OP_CHECKSIG`; others are raw tapscript.
        "createp2mraddress_leaves": [
            xonly(1).serialize().to_lower_hex_string(),
            xonly(2).serialize().to_lower_hex_string(),
            delayed_leaf(3).to_lower_hex_string(),
        ],
        "createp2mraddress_tree0": [xonly(6).serialize().to_lower_hex_string()],
    })
}

/// Compares tree 1 with the node's `createp2mraddress` answer.
pub fn compare_node_tree(node: &Value) -> Result<Vec<String>, String> {
    let ours = P2mr::build_for_receiving(&tree1()).map_err(|e| e.to_string())?;
    let mut checked = Vec::new();
    let mut expect = |what: &str, a: Option<&str>, b: String| -> Result<(), String> {
        if a == Some(b.as_str()) {
            checked.push(format!("{what} {b}"));
            Ok(())
        } else {
            Err(format!("{what}: node {a:?}, ours {b}"))
        }
    };
    expect("address", node["address"].as_str(), ours.address(KnownHrp::Regtest))?;
    expect("scriptPubKey", node["scriptPubKey"].as_str(), ours.script_pubkey().to_hex_string())?;
    expect("merkle_root", node["merkle_root"].as_str(), ours.root.to_lower_hex_string())?;
    for (i, l) in ours.leaves.iter().enumerate() {
        let n = &node["leaves"][i];
        expect(&format!("leaf {i} script"), n["script"].as_str(), l.script.to_lower_hex_string())?;
        expect(&format!("leaf {i} control_block"), n["control_block"].as_str(), l.control_block().to_lower_hex_string())?;
    }
    Ok(checked)
}

/// The funding outputs: tree 1 twice (the second one reuses the address), tree 0,
/// tree 2, tree 3, and the change.
pub const FUND_VALUES: [u64; 5] = [100_000_000, 50_000_000, 10_000_000, 20_000_000, 30_000_000];
const FUND_FEE: u64 = 5_000;
const SPEND_FEE: u64 = 2_000;

/// Spends the coinbase output `coinbase` (P2WPKH of key 0, `amount` sats) to the P2MR outputs.
pub fn fund(coinbase: OutPoint, amount: u64) -> Result<Value, String> {
    let t1 = P2mr::build_for_receiving(&tree1()).map_err(|e| e.to_string())?;
    let t2 = P2mr::build_for_receiving(&tree2()).map_err(|e| e.to_string())?;
    // Test only: the one place a depth-zero output is created, to show the rule of 0.13.0.
    let t0 = P2mr::build(&tree0()).map_err(|e| e.to_string())?;
    let t3 = P2mr::build_for_receiving(&tree3()).map_err(|e| e.to_string())?;
    let (sk, pk, miner_spk) = miner();
    let spks = [t1.script_pubkey(), t1.script_pubkey(), t0.script_pubkey(), t2.script_pubkey(), t3.script_pubkey()];
    let mut output: Vec<TxOut> =
        spks.iter().zip(FUND_VALUES).map(|(s, v)| TxOut { value: Amount::from_sat(v), script_pubkey: s.clone() }).collect();
    let change = amount
        .checked_sub(FUND_VALUES.iter().sum::<u64>() + FUND_FEE)
        .ok_or("the coinbase output is too small")?;
    output.push(TxOut { value: Amount::from_sat(change), script_pubkey: miner_spk.clone() });
    let mut tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: coinbase,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output,
    };
    let secp = Secp256k1::new();
    let sighash = SighashCache::new(&tx)
        .p2wpkh_signature_hash(0, &miner_spk, Amount::from_sat(amount), EcdsaSighashType::All)
        .map_err(|e| e.to_string())?;
    let sig = secp.sign_ecdsa(&Message::from_digest(sighash.to_byte_array()), &sk);
    let sig = bitcoin::ecdsa::Signature { signature: sig, sighash_type: EcdsaSighashType::All };
    tx.input[0].witness = Witness::p2wpkh(&sig, &pk.0);
    Ok(json!({
        "hex": serialize_hex(&tx),
        "txid": tx.compute_txid().to_string(),
        "outputs": ["tree1", "tree1 (address reused)", "tree0 (depth zero)", "tree2", "tree3 (placeholder leaf)", "change"],
    }))
}

/// How to spend output 0 of the funding transaction (tree 1) through leaf B.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Variant {
    /// Signed by key 2, the key of leaf B.
    Good,
    /// Signed by key 7, which no leaf names.
    WrongKey,
    /// A valid signature, but the control byte has its low bit cleared.
    ControlByte,
    /// A valid signature, but one bit of the Merkle path flipped.
    BadPath,
    /// No witness at all: for the node's own signer (`signp2mrspend`).
    Unsigned,
}

impl Variant {
    pub fn parse(s: &str) -> Option<Variant> {
        Some(match s {
            "good" => Variant::Good,
            "wrong-key" => Variant::WrongKey,
            "control-byte" => Variant::ControlByte,
            "bad-path" => Variant::BadPath,
            "unsigned" => Variant::Unsigned,
            _ => return None,
        })
    }
}

fn spend_tx(prevout: OutPoint, amount: u64) -> Result<Transaction, String> {
    let (_, _, miner_spk) = miner();
    let value = amount.checked_sub(SPEND_FEE).ok_or("amount below the fee")?;
    Ok(Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: prevout,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(value), script_pubkey: miner_spk }],
    })
}

/// Spends `prevout` (an output of tree 1 holding `amount` sats) through leaf B.
pub fn spend(prevout: OutPoint, amount: u64, variant: Variant) -> Result<Value, String> {
    let t1 = P2mr::build_for_receiving(&tree1()).map_err(|e| e.to_string())?;
    let leaf = &t1.leaves[1];
    let mut tx = spend_tx(prevout, amount)?;
    let spent = TxOut { value: Amount::from_sat(amount), script_pubkey: t1.script_pubkey() };
    let unsigned = serialize_hex(&tx);
    if variant != Variant::Unsigned {
        let key = if variant == Variant::WrongKey { secret(7) } else { secret(2) };
        let sig = leaf_signature(&tx, &spent, leaf.leaf_hash, &key)?;
        let mut control = leaf.control_block();
        match variant {
            Variant::ControlByte => control[0] &= 0xfe,
            Variant::BadPath => control[1] ^= 0x01,
            _ => {}
        }
        let mut w = Witness::new();
        w.push(sig.serialize());
        w.push(&leaf.script);
        w.push(&control);
        tx.input[0].witness = w;
    }
    let outcome = crate::verify::verify_input(&tx, 0, &[spent.clone()]);
    Ok(json!({
        "hex": serialize_hex(&tx),
        "unsigned_hex": unsigned,
        "txid": tx.compute_txid().to_string(),
        "verifier": format!("{outcome:?}"),
        "leaf_script": leaf.script.to_lower_hex_string(),
        "control_block": leaf.control_block().to_lower_hex_string(),
        "prevout": { "scriptPubKey": spent.script_pubkey.to_hex_string(), "amount_sats": amount },
        // For the node's `signp2mrspend` only: a test key anyone can recompute.
        "test_key_hex": secret(2).secret_bytes().to_lower_hex_string(),
    }))
}

/// The Schnorr signature of input 0 of `tx` by `key` through the leaf `leaf_hash`, all-zero
/// auxiliary randomness: BIP 360 signs the message BIP 342 defines for a tapscript leaf.
fn leaf_signature(
    tx: &Transaction,
    spent: &TxOut,
    leaf_hash: [u8; 32],
    key: &SecretKey,
) -> Result<bitcoin::secp256k1::schnorr::Signature, String> {
    let sighash = SighashCache::new(tx)
        .taproot_script_spend_signature_hash(
            0,
            &Prevouts::All(&[spent.clone()]),
            TapLeafHash::from_byte_array(leaf_hash),
            TapSighashType::Default,
        )
        .map_err(|e| e.to_string())?;
    let secp = Secp256k1::new();
    let kp = Keypair::from_secret_key(&secp, key);
    Ok(secp.sign_schnorr_with_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp, &[0u8; 32]))
}

/// Spends the depth-zero output of tree 0, signed by key 6 (the key of its leaf) or with no
/// signature at all, which BIP 360 0.13.0 refuses: the leaf runs its `OP_CHECKSIG`.
pub fn spend_depth_zero(prevout: OutPoint, amount: u64, signed: bool) -> Result<Value, String> {
    let t0 = P2mr::build(&tree0()).map_err(|e| e.to_string())?;
    let leaf = &t0.leaves[0];
    let mut tx = spend_tx(prevout, amount)?;
    let spent = TxOut { value: Amount::from_sat(amount), script_pubkey: t0.script_pubkey() };
    let unsigned = serialize_hex(&tx);
    let mut w = Witness::new();
    if signed {
        w.push(leaf_signature(&tx, &spent, leaf.leaf_hash, &secret(6))?.serialize());
    }
    w.push(&leaf.script);
    w.push(leaf.control_block());
    tx.input[0].witness = w;
    let outcome = crate::verify::verify_input(&tx, 0, &[spent.clone()]);
    Ok(json!({
        "hex": serialize_hex(&tx),
        "unsigned_hex": unsigned,
        "txid": tx.compute_txid().to_string(),
        "witness": tx.input[0].witness.iter().map(|e| e.to_lower_hex_string()).collect::<Vec<_>>(),
        "verifier": format!("{outcome:?}"),
        "leaf_script": leaf.script.to_lower_hex_string(),
        "control_block": leaf.control_block().to_lower_hex_string(),
        "prevout": { "scriptPubKey": spent.script_pubkey.to_hex_string(), "amount_sats": amount },
        // For the node's `signp2mrspend` only: a test key anyone can recompute.
        "test_key_hex": secret(6).secret_bytes().to_lower_hex_string(),
    }))
}

/// Spends, with no signature and no argument, the tree 3 output through its placeholder leaf.
pub fn spend_placeholder(prevout: OutPoint, amount: u64) -> Result<Value, String> {
    let out = P2mr::build_for_receiving(&tree3()).map_err(|e| e.to_string())?;
    let leaf = &out.leaves[0];
    let mut tx = spend_tx(prevout, amount)?;
    let mut w = Witness::new();
    w.push(&leaf.script);
    w.push(leaf.control_block());
    tx.input[0].witness = w;
    let spent = TxOut { value: Amount::from_sat(amount), script_pubkey: out.script_pubkey() };
    let outcome = crate::verify::verify_input(&tx, 0, &[spent]);
    Ok(json!({
        "hex": serialize_hex(&tx),
        "txid": tx.compute_txid().to_string(),
        "witness": tx.input[0].witness.iter().map(|e| e.to_lower_hex_string()).collect::<Vec<_>>(),
        "verifier": format!("{outcome:?}"),
    }))
}

/// Runs the verifier of this POC on input 0 of a transaction spending one output.
pub fn verify_hex(tx_hex: &str, spk_hex: &str, amount: u64) -> Result<String, String> {
    let tx: Transaction = deserialize_hex(tx_hex).map_err(|e| e.to_string())?;
    let spk = ScriptBuf::from_bytes(Vec::<u8>::from_hex(spk_hex).map_err(|e| e.to_string())?);
    Ok(format!("{:?}", crate::verify::verify_input(&tx, 0, &[TxOut { value: Amount::from_sat(amount), script_pubkey: spk }])))
}

/// Replays every block of the regtest chain (raw hex, one per line, from height 0)
/// through the kit's evidence index, with complete history, then classifies every
/// unspent P2MR output with the kit's classifier, and reads back, with the kit's
/// extractor, the leaf each confirmed P2MR spend revealed.
pub fn inspect(blocks: &str) -> Result<Value, String> {
    let mut utxos: HashMap<OutPoint, (TxOut, u32)> = HashMap::new();
    let mut spends: HashMap<ScriptBuf, SpendCount> = HashMap::new();
    let mut reveals = Vec::new();
    let mut confirmed: Vec<(Transaction, Vec<Option<ScriptBuf>>, TxRef)> = Vec::new();
    let mut tip = None;
    for (height, line) in blocks.lines().filter(|l| !l.trim().is_empty()).enumerate() {
        let block: Block = deserialize_hex(line.trim()).map_err(|e| format!("block {height}: {e}"))?;
        let height = height as u32;
        tip = Some(ChainTip { height, hash: block.block_hash() });
        for tx in &block.txdata {
            let txid: Txid = tx.compute_txid();
            let at = TxRef { txid, height };
            let mut prevouts = Vec::new();
            for input in &tx.input {
                if input.previous_output.is_null() {
                    prevouts.push(None);
                    continue;
                }
                let (spent, _) = utxos.remove(&input.previous_output).ok_or("a spent output is unknown")?;
                let c = spends.entry(spent.script_pubkey.clone()).or_insert(SpendCount { count: 0, first_spend: None });
                c.count += 1;
                c.first_spend.get_or_insert(at);
                prevouts.push(Some(spent.script_pubkey));
            }
            let refs: Vec<Option<&bitcoin::Script>> = prevouts.iter().map(|p| p.as_deref()).collect();
            let found = extract(tx, &refs).map_err(|e| format!("{txid}: {e:?}"))?;
            for (i, leaf) in found.revealed_leaves.iter().enumerate() {
                let spk = prevouts.iter().flatten().filter(|s| s.as_bytes().first() == Some(&0x52)).nth(i);
                reveals.push(json!({
                    "txid": txid.to_string(),
                    "height": height,
                    "leaf_script": leaf.script().to_lower_hex_string(),
                    "depth": leaf.path().len(),
                    "root_from_leaf": leaf.node_hashes().last().map(|h| h.to_lower_hex_string()),
                    "spent_program": spk.map(|s| s.as_bytes()[2..].to_lower_hex_string()),
                }));
            }
            for (vout, out) in tx.output.iter().enumerate() {
                utxos.insert(OutPoint { txid, vout: vout as u32 }, (out.clone(), height));
            }
            confirmed.push((tx.clone(), prevouts, at));
        }
    }
    let tip = tip.ok_or("no block")?;
    // P2MR is enforced from genesis on this regtest: BIP 360 counts as active.
    let mut index = EvidenceIndex::new(Network::Regtest, tip, History::Complete, true);
    for (tx, prevouts, at) in &confirmed {
        let refs: Vec<Option<&bitcoin::Script>> = prevouts.iter().map(|p| p.as_deref()).collect();
        index.add_transaction(tx, &refs, Some(*at)).map_err(|e| format!("{e:?}"))?;
    }
    for (spk, count) in spends {
        index.set_spend_count(spk, count);
    }
    let mut outputs: Vec<Value> = utxos
        .iter()
        .filter(|(_, (o, _))| o.script_pubkey.as_bytes().first() == Some(&0x52))
        .map(|(op, (o, h))| {
            let c = classify(&o.script_pubkey, &index);
            let level = match c.level {
                Level::ExposedAtRest => "EXPOSED_AT_REST",
                Level::ExposedOnSpend => "EXPOSED_ON_SPEND",
                Level::NotExposed => "NOT_EXPOSED",
                Level::Undetermined => "UNDETERMINED",
            };
            json!({
                "outpoint": op.to_string(),
                "height": h,
                "sats": o.value.to_sat(),
                "scriptPubKey": o.script_pubkey.to_hex_string(),
                "type": c.script_type.name(),
                "level": level,
                "evidence": format!("{:?}", c.evidence),
                "p2mr_pre_activation": c.p2mr_pre_activation,
            })
        })
        .collect();
    outputs.sort_by(|a, b| a["outpoint"].as_str().cmp(&b["outpoint"].as_str()));
    Ok(json!({ "tip": tip.height, "p2mr_unspent": outputs, "revealed_leaves": reveals }))
}
