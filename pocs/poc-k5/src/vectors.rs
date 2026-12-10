//! The BIP 360 vector files of bitcoin/bips (`bip-0360/ref-impl/common/tests/data`):
//! `p2mr_construction.json` and `p2mr_pqc_construction.json` (script tree in; leaf
//! hashes, root, scriptPubKey, address and control blocks out) and
//! `p2mr_spending.json` (signature messages, signature hashes, witnesses and whole
//! signed transactions; and invalid spends, each with the error it must raise).

use std::path::Path;

use bitcoin::address::KnownHrp;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::sighash::{Annex, Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::TapLeafHash;
use bitcoin::{Amount, ScriptBuf, Transaction, TxOut, Witness};
use bmk_core::leaf::RevealedLeaf;
use bmk_core::script::{recognize, ScriptType};
use serde::Deserialize;
use serde_json::Value;

use crate::p2mr::{P2mr, Tree};
use crate::verify::{verify_input, Failure, Outcome};

/// Checks passed and failed, with a line per failure.
#[derive(Default)]
pub struct Tally {
    pub passed: usize,
    pub failures: Vec<String>,
}

impl Tally {
    fn check(&mut self, ok: bool, what: impl FnOnce() -> String) {
        if ok {
            self.passed += 1;
        } else {
            self.failures.push(what());
        }
    }
}

fn hex(v: &Value) -> Vec<u8> {
    Vec::<u8>::from_hex(v.as_str().unwrap_or("")).unwrap_or_default()
}

/// The script tree of a vector, with the leaf ids in depth-first order; `None`
/// for a missing, null or empty tree.
pub fn parse_tree(v: Option<&Value>) -> Option<(Tree, Vec<i64>)> {
    fn go(v: &Value, ids: &mut Vec<i64>) -> Option<Tree> {
        match v {
            Value::Object(o) => {
                ids.push(o.get("id")?.as_i64()?);
                let version = u8::try_from(o.get("leafVersion")?.as_u64()?).ok()?;
                let script = Vec::<u8>::from_hex(o.get("script")?.as_str()?).ok()?;
                Some(Tree::Leaf { version, script })
            }
            Value::Array(a) if a.len() == 2 => Some(Tree::branch(go(&a[0], ids)?, go(&a[1], ids)?)),
            _ => None,
        }
    }
    let mut ids = Vec::new();
    let tree = go(v?, &mut ids)?;
    Some((tree, ids))
}

fn tree_of(given: &Value) -> Option<&Value> {
    given.get("scriptTree").or_else(|| given.get("script_tree"))
}

/// The kit's own path: `bmk-core` recomputes the root from every revealed leaf
/// and recognizes the output as P2MR.
fn kit_agrees(out: &P2mr) -> bool {
    let roots_ok = out.leaves.iter().all(|l| {
        RevealedLeaf::new(l.version, l.script.clone(), l.path.clone())
            .map(|r| r.node_hashes().last().copied() == Some(out.root))
            .unwrap_or(false)
    });
    roots_ok && recognize(out.script_pubkey().as_bytes()) == ScriptType::P2mr { merkle_root: out.root }
}

/// One construction file. Returns the tally and the number of vectors.
pub fn construction(path: &Path) -> Result<(Tally, usize), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let doc: Value = serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let vectors = doc["test_vectors"].as_array().ok_or("no test_vectors")?;
    let mut t = Tally::default();
    for v in vectors {
        let id = v["id"].as_str().unwrap_or("?").to_string();
        let given = &v["given"];
        let expected = &v["expected"];
        if given.get("internalPubkey").is_some() {
            // P2MR has no internal key: such a request is refused before any tree.
            t.check(expected.get("error").is_some(), || format!("{id}: an internal key must be an error"));
            continue;
        }
        let Some((tree, ids)) = parse_tree(tree_of(given)) else {
            t.check(expected.get("error").is_some(), || format!("{id}: a missing tree must be an error"));
            continue;
        };
        let out = match P2mr::build(&tree) {
            Ok(o) => o,
            Err(e) => {
                t.failures.push(format!("{id}: build failed: {e}"));
                continue;
            }
        };
        let inter = &v["intermediary"];
        t.check(ids.iter().enumerate().all(|(i, id)| *id == i as i64), || format!("{id}: leaf ids not depth first"));
        let leaf_hashes: Vec<String> = out.leaves.iter().map(|l| l.leaf_hash.to_lower_hex_string()).collect();
        let want: Vec<String> =
            inter["leafHashes"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        t.check(leaf_hashes == want, || format!("{id}: leaf hashes {leaf_hashes:?} != {want:?}"));
        t.check(inter["merkleRoot"].as_str() == Some(out.root.to_lower_hex_string().as_str()), || {
            format!("{id}: merkle root")
        });
        t.check(expected["scriptPubKey"].as_str() == Some(out.script_pubkey().to_hex_string().as_str()), || {
            format!("{id}: scriptPubKey")
        });
        t.check(expected["bip350Address"].as_str() == Some(out.address(KnownHrp::Mainnet).as_str()), || {
            format!("{id}: address {}", out.address(KnownHrp::Mainnet))
        });
        let controls: Vec<String> = out.leaves.iter().map(|l| l.control_block().to_lower_hex_string()).collect();
        let want: Vec<String> = expected["scriptPathControlBlocks"]
            .as_array()
            .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
            .unwrap_or_default();
        t.check(controls == want, || format!("{id}: control blocks {controls:?} != {want:?}"));
        t.check(kit_agrees(&out), || format!("{id}: bmk-core does not recompute the root"));
    }
    Ok((t, vectors.len()))
}

fn prevouts_of(list: &Value) -> Vec<TxOut> {
    list.as_array()
        .map(|a| {
            a.iter()
                .map(|u| TxOut {
                    value: Amount::from_sat(u["amountSats"].as_u64().unwrap_or(0)),
                    script_pubkey: ScriptBuf::from_bytes(hex(&u["scriptPubKey"])),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// The spending file: every signed input is signed again here and must give the
/// same message, hash, witness and transaction; every input of the signed
/// transactions verifies; every invalid spend fails with its error.
pub fn spending(path: &Path) -> Result<(Tally, usize, usize), String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // The depth-128 tree is nested deeper than serde_json's default limit of 128.
    let mut de = serde_json::Deserializer::from_str(&text);
    de.disable_recursion_limit();
    let doc = Value::deserialize(&mut de).map_err(|e| format!("{}: {e}", path.display()))?;
    let secp = Secp256k1::new();
    let mut t = Tally::default();
    let groups = doc["scriptPathSpending"].as_array().ok_or("no scriptPathSpending")?;
    let mut inputs = 0;
    for (g, group) in groups.iter().enumerate() {
        let mut tx: Transaction = deserialize_hex(group["given"]["rawUnsignedTx"].as_str().unwrap_or(""))
            .map_err(|e| format!("group {g}: {e}"))?;
        let prevouts = prevouts_of(&group["given"]["utxosSpent"]);
        let unsigned = tx.clone();
        for input in group["inputSpending"].as_array().ok_or("no inputSpending")? {
            inputs += 1;
            let given = &input["given"];
            let inter = &input["intermediary"];
            let n = given["txinIndex"].as_u64().unwrap_or(0) as usize;
            let tag = format!("group {g} input {n}");
            let Some((tree, ids)) = parse_tree(tree_of(given)) else {
                t.failures.push(format!("{tag}: no tree"));
                continue;
            };
            let out = P2mr::build(&tree).map_err(|e| format!("{tag}: {e}"))?;
            let pos = ids.iter().position(|id| Some(*id) == given["leafId"].as_i64()).ok_or("leafId")?;
            let leaf = &out.leaves[pos];
            t.check(inter["leafHash"].as_str() == Some(leaf.leaf_hash.to_lower_hex_string().as_str()), || {
                format!("{tag}: leaf hash")
            });
            t.check(inter["merkleRoot"].as_str() == Some(out.root.to_lower_hex_string().as_str()), || {
                format!("{tag}: merkle root")
            });
            t.check(prevouts[n].script_pubkey == out.script_pubkey(), || format!("{tag}: spent output"));
            let control = leaf.control_block();
            t.check(inter["controlBlock"].as_str() == Some(control.to_lower_hex_string().as_str()), || {
                format!("{tag}: control block")
            });
            let annex_bytes = given["annex"].as_str().map(|s| Vec::<u8>::from_hex(s).unwrap_or_default());
            let mut witness = Witness::new();
            if let Some(key) = given["privkey"].as_str() {
                let raw = given["hashType"].as_u64().unwrap_or(0) as u8;
                let hash_type = TapSighashType::from_consensus_u8(raw).map_err(|e| format!("{tag}: {e}"))?;
                let annex = annex_bytes.as_deref().map(Annex::new).transpose().map_err(|e| format!("{tag}: {e:?}"))?;
                let leaf_hash = TapLeafHash::from_byte_array(leaf.leaf_hash);
                let mut cache = SighashCache::new(&unsigned);
                let mut msg = Vec::new();
                cache
                    .taproot_encode_signing_data_to(
                        &mut msg,
                        n,
                        &Prevouts::All(&prevouts),
                        annex,
                        Some((leaf_hash, 0xFFFF_FFFF)),
                        hash_type,
                    )
                    .map_err(|e| format!("{tag}: {e:?}"))?;
                t.check(inter["sigMsg"].as_str() == Some(msg.to_lower_hex_string().as_str()), || {
                    format!("{tag}: signature message")
                });
                let annex = annex_bytes.as_deref().map(Annex::new).transpose().map_err(|e| format!("{tag}: {e:?}"))?;
                let sighash = cache
                    .taproot_signature_hash(n, &Prevouts::All(&prevouts), annex, Some((leaf_hash, 0xFFFF_FFFF)), hash_type)
                    .map_err(|e| format!("{tag}: {e}"))?;
                t.check(inter["sigHash"].as_str() == Some(sighash.to_byte_array().to_lower_hex_string().as_str()), || {
                    format!("{tag}: signature hash")
                });
                let sk = SecretKey::from_slice(&Vec::<u8>::from_hex(key).unwrap_or_default())
                    .map_err(|e| format!("{tag}: {e}"))?;
                let kp = Keypair::from_secret_key(&secp, &sk);
                let sig =
                    secp.sign_schnorr_with_aux_rand(&Message::from_digest(sighash.to_byte_array()), &kp, &[0u8; 32]);
                let mut sig = sig.serialize().to_vec();
                if hash_type != TapSighashType::Default {
                    sig.push(hash_type as u8);
                }
                witness.push(sig);
            }
            witness.push(&leaf.script);
            witness.push(&control);
            if let Some(a) = &annex_bytes {
                witness.push(a);
            }
            let ours: Vec<String> = witness.iter().map(|e| e.to_lower_hex_string()).collect();
            let want: Vec<String> = input["expected"]["witness"]
                .as_array()
                .map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect())
                .unwrap_or_default();
            t.check(ours == want, || format!("{tag}: witness"));
            tx.input[n].witness = witness;
        }
        let full = group["auxiliary"]["fullySignedTx"].as_str().unwrap_or("");
        t.check(serialize_hex(&tx) == full, || format!("group {g}: signed transaction"));
        for i in 0..tx.input.len() {
            let outcome = verify_input(&tx, i, &prevouts);
            t.check(matches!(outcome, Outcome::Valid(_) | Outcome::NotExecuted), || {
                format!("group {g} input {i}: verifier says {outcome:?}")
            });
        }
    }
    let invalid = doc["invalidSpending"].as_array().ok_or("no invalidSpending")?;
    for v in invalid {
        let id = v["id"].as_str().unwrap_or("?");
        let tx: Transaction =
            deserialize_hex(v["given"]["rawTx"].as_str().unwrap_or("")).map_err(|e| format!("{id}: {e}"))?;
        let u = &v["given"]["utxoSpent"];
        let prevouts = vec![TxOut {
            value: Amount::from_sat(u["amountSats"].as_u64().unwrap_or(0)),
            script_pubkey: ScriptBuf::from_bytes(hex(&u["scriptPubKey"])),
        }];
        let want = v["expected"]["error"].as_str().and_then(Failure::from_vector_error);
        let got = verify_input(&tx, 0, &prevouts);
        t.check(want.is_some() && got == Outcome::Invalid(want.unwrap()), || {
            format!("{id}: expected {:?}, verifier says {got:?}", v["expected"]["error"])
        });
    }
    Ok((t, inputs, invalid.len()))
}
