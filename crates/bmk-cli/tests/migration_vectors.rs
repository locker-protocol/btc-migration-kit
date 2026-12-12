//! The end-to-end migration vectors (lot M2g), `vectors/migration/migration-vectors-1.json`, in the
//! five classes.
//!
//! Each case runs the whole migration through the `bmk` command: the scan of synthetic chain facts,
//! the plan, the PSBTs for a signer (with their QR parts), the signers' answers, the finalized
//! transactions and the check after the migration. The keys are test keys from fixed seeds (BIP 32
//! master keys of 32 times one byte, network test): anyone can recompute them, and nothing here
//! holds value. The answers are signed the way Bitcoin Core signs: ECDSA by RFC 6979 with a low R
//! (the same counter grinding), Schnorr by BIP 340 without auxiliary randomness.
//!
//! `BMK_WRITE_VECTORS=1 cargo test -p bmk-cli --test migration_vectors` rewrites the file after a
//! change of the kit's outputs; the diff then shows what changed.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::key::{Keypair, TapTweak as _};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::{Address, Amount, Network, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const VECTORS: &str = "../../vectors/migration/migration-vectors-1.json";
const FORMAT: &str = "bmk-migration-vectors/1";

fn vectors_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(VECTORS)
}

// ---- Test keys and scripts -------------------------------------------------------------------

fn master(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master key")
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &master(seed))
}

/// A single-key descriptor of kind `wpkh`, `pkh`, `sh-wpkh` or `tr` on `/0/*`, public or private.
fn single(kind: &str, seed: u8, private: bool) -> String {
    let k = if private { master(seed).to_string() } else { tpub(seed).to_string() };
    match kind {
        "wpkh" => format!("wpkh({k}/0/*)"),
        "pkh" => format!("pkh({k}/0/*)"),
        "sh-wpkh" => format!("sh(wpkh({k}/0/*))"),
        "tr" => format!("tr({k}/0/*)"),
        _ => unreachable!("{kind}"),
    }
}

/// A 2-of-3 `wsh(sortedmulti(...))` on `/0/*`; `private` names the one cosigner given privately.
fn multisig(seeds: [u8; 3], private: Option<u8>) -> String {
    let keys: Vec<String> = seeds
        .iter()
        .map(|s| if Some(*s) == private { format!("{}/0/*", master(*s)) } else { format!("{}/0/*", tpub(*s)) })
        .collect();
    format!("wsh(sortedmulti(2,{}))", keys.join(","))
}

fn definite(desc: &str, index: u32) -> Descriptor<miniscript::descriptor::DefiniteDescriptorKey> {
    Descriptor::<DescriptorPublicKey>::from_str(desc).expect("descriptor").at_derivation_index(index).expect("index")
}

fn spk(desc: &str, index: u32) -> ScriptBuf {
    definite(desc, index).script_pubkey()
}

/// The compressed public key of `seed` at `/0/index`, hex.
fn key(seed: u8, index: u32) -> String {
    let path = DerivationPath::from_str(&format!("m/0/{index}")).expect("path");
    let child = master(seed).derive_priv(&Secp256k1::new(), &path).expect("derive");
    child.private_key.public_key(&Secp256k1::new()).to_string()
}

fn address(script: &ScriptBuf) -> String {
    Address::from_script(script, Network::Regtest).expect("address").to_string()
}

/// A transaction paying `outputs`, its one input made up (the facts are synthetic).
fn funding(tag: u8, outputs: &[(ScriptBuf, u64)]) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([tag; 32]), vout: 0 },
            ..Default::default()
        }],
        output: outputs.iter().map(|(s, v)| TxOut { value: Amount::from_sat(*v), script_pubkey: s.clone() }).collect(),
    }
}

// ---- Signing the way Bitcoin Core does --------------------------------------------------------

/// Adds the signatures of `seed`'s keys to every input of `psbt` they can sign.
fn sign(psbt: &mut Psbt, seed: u8) {
    let secp = Secp256k1::new();
    let m = master(seed);
    let fingerprint = m.fingerprint(&secp);
    let tx = psbt.unsigned_tx.clone();
    let prevouts: Vec<TxOut> = psbt
        .inputs
        .iter()
        .zip(&psbt.unsigned_tx.input)
        .map(|(i, txin)| {
            i.witness_utxo.clone().unwrap_or_else(|| {
                let prev = i.non_witness_utxo.as_ref().expect("a legacy input carries its previous transaction");
                prev.output[txin.previous_output.vout as usize].clone()
            })
        })
        .collect();
    for n in 0..psbt.inputs.len() {
        if let Some(internal) = psbt.inputs[n].tap_internal_key {
            let Some((_, (f, path))) = psbt.inputs[n].tap_key_origins.get(&internal).cloned() else { continue };
            if f != fingerprint {
                continue;
            }
            let sk = m.derive_priv(&secp, &path).expect("derive").private_key;
            let tweaked = Keypair::from_secret_key(&secp, &sk).tap_tweak(&secp, psbt.inputs[n].tap_merkle_root);
            let hash = SighashCache::new(&tx)
                .taproot_key_spend_signature_hash(n, &Prevouts::All(&prevouts), TapSighashType::Default)
                .expect("sighash");
            let msg = Message::from_digest(hash.to_byte_array());
            let signature = secp.sign_schnorr_no_aux_rand(&msg, &tweaked.to_keypair());
            psbt.inputs[n].tap_key_sig =
                Some(bitcoin::taproot::Signature { signature, sighash_type: TapSighashType::Default });
            continue;
        }
        let (msg, sighash_type) = psbt.sighash_ecdsa(n, &mut SighashCache::new(&tx)).expect("sighash");
        for (pk, (f, path)) in psbt.inputs[n].bip32_derivation.clone() {
            if f != fingerprint {
                continue;
            }
            let sk = m.derive_priv(&secp, &path).expect("derive").private_key;
            assert_eq!(sk.public_key(&secp), pk);
            let signature = secp.sign_ecdsa_low_r(&msg, &sk);
            psbt.inputs[n]
                .partial_sigs
                .insert(bitcoin::PublicKey::new(pk), bitcoin::ecdsa::Signature { signature, sighash_type });
        }
    }
}

// ---- Running bmk -------------------------------------------------------------------------------

struct Run {
    code: i32,
    stderr: String,
}

fn bmk(dir: &Path, args: &[String]) -> Run {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("run bmk");
    // A message never names the temporary directory in a vector.
    let stderr = String::from_utf8_lossy(&o.stderr).replace(&dir.display().to_string(), "<dir>");
    Run { code: o.status.code().unwrap_or(-1), stderr }
}

fn s(p: &Path) -> String {
    p.display().to_string()
}

fn read(p: &Path) -> String {
    std::fs::read_to_string(p).expect("read")
}

/// A new directory for one run of a case: the tests run in parallel, and two runs of the same case
/// must never share their files.
fn new_dir(name: &str) -> PathBuf {
    static RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = RUNS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join("migration-vectors")
        .join(format!("{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// The inputs of a case: what a person gives the kit.
#[derive(Clone)]
struct Inputs {
    id: String,
    class: &'static str,
    description: String,
    descriptors: Vec<String>,
    destination: String,
    facts: String,
    fee_rate: u64,
    max_fee: u64,
    per_cluster: bool,
    include_small: bool,
    labels: Option<String>,
    prev_txs: Vec<String>,
    signer: String,
    /// The facts after the migration, given the finalized transactions; `None`: no check after.
    after: Option<AfterInputs>,
}

#[derive(Clone)]
struct AfterInputs {
    min_confirmations: u64,
    /// Extra unspent outputs the chain shows after the migration (a deposit on a migrated script).
    deposits: Vec<(ScriptBuf, u64)>,
}

/// Runs a case through `bmk`; `answers` gives the signers' answers (base64 PSBTs, per transaction
/// and per cosigner) for the PSBTs written. Returns the case as a vector (inputs and outputs).
fn run_case(inp: &Inputs, answers: &mut dyn FnMut(&[Psbt]) -> Vec<Vec<String>>) -> Value {
    let d = new_dir(&inp.id);
    let facts = d.join("facts.json");
    std::fs::write(&facts, &inp.facts).expect("write facts");
    let mut scan_args = vec!["scan".to_string(), "--network".into(), "regtest".into(), "--facts".into(), s(&facts)];
    for desc in inp.descriptors.iter().chain([&inp.destination]) {
        scan_args.extend(["--descriptor".to_string(), desc.clone()]);
    }
    let report = d.join("report.json");
    scan_args.extend(["--out".to_string(), s(&report)]);
    let r = bmk(&d, &scan_args);
    assert_eq!(r.code, 0, "{}: scan: {}", inp.id, r.stderr);
    let mut case = json!({
        "id": inp.id,
        "class": inp.class,
        "description": inp.description,
        "network": "regtest",
        "descriptors": inp.descriptors,
        "destination": inp.destination,
        "facts": inp.facts,
        "report": read(&report),
        "plan_args": {
            "fee_rate_sat_vb": inp.fee_rate,
            "max_fee_sats": inp.max_fee,
            "per_cluster": inp.per_cluster,
            "include_small": inp.include_small,
            "labels": inp.labels,
        },
        "prev_txs": inp.prev_txs,
        "signer": inp.signer,
    });

    let plan = d.join("plan.json");
    let mut plan_args = vec![
        "plan".to_string(),
        "--report".into(),
        s(&report),
        "--facts".into(),
        s(&facts),
        "--network".into(),
        "regtest".into(),
    ];
    for desc in &inp.descriptors {
        plan_args.extend(["--descriptor".to_string(), desc.clone()]);
    }
    plan_args.extend([
        "--destination".to_string(),
        inp.destination.clone(),
        "--fee-rate".into(),
        inp.fee_rate.to_string(),
        "--max-fee".into(),
        inp.max_fee.to_string(),
        "--out".into(),
        s(&plan),
    ]);
    if inp.per_cluster {
        plan_args.push("--per-cluster".into());
    }
    if inp.include_small {
        plan_args.push("--include-small".into());
    }
    if let Some(labels) = &inp.labels {
        let p = d.join("labels.jsonl");
        std::fs::write(&p, labels).expect("labels");
        plan_args.extend(["--labels".to_string(), s(&p)]);
    }
    let r = bmk(&d, &plan_args);
    if r.code != 0 {
        case["plan"] = json!({ "exit": r.code, "stderr": r.stderr });
        return case;
    }
    case["plan"] = json!({ "exit": 0, "text": read(&plan) });

    let prev = d.join("prev.txt");
    std::fs::write(&prev, inp.prev_txs.iter().map(|t| format!("{t}\n")).collect::<String>()).expect("prev");
    let out = d.join("psbt");
    let r = bmk(
        &d,
        &[
            "psbt".into(),
            "--plan".into(),
            s(&plan),
            "--prev-txs".into(),
            s(&prev),
            "--signer".into(),
            inp.signer.clone(),
            "--out-dir".into(),
            s(&out),
        ],
    );
    assert_eq!(r.code, 0, "{}: psbt: {}", inp.id, r.stderr);
    let count = serde_json::from_str::<Value>(&read(&plan)).expect("plan")["transactions"]
        .as_array()
        .map(Vec::len)
        .unwrap_or(0);
    let mut psbts = Vec::new();
    let mut psbt_values = Vec::new();
    for n in 0..count {
        let bytes = std::fs::read(out.join(format!("tx-{n}.psbt"))).expect("psbt");
        psbts.push(Psbt::deserialize(&bytes).expect("psbt decodes"));
        let qr = ["ur", "bbqr"].iter().find_map(|kind| {
            std::fs::read_to_string(out.join(format!("tx-{n}.{kind}.txt")))
                .ok()
                .map(|t| json!({ "kind": kind, "parts": t.lines().collect::<Vec<_>>() }))
        });
        psbt_values.push(json!({ "base64": bmk_transport::to_base64(&bytes), "qr": qr }));
    }
    case["psbts"] = json!(psbt_values);

    let given = answers(&psbts);
    case["answers"] = json!(given);
    let mut finalized = Vec::new();
    let mut txs = Vec::new();
    for (n, per_tx) in given.iter().enumerate() {
        let mut args = vec!["finalize".to_string(), "--plan".into(), s(&plan), "--transaction".into(), n.to_string()];
        args.extend(["--psbt".to_string(), s(&out.join(format!("tx-{n}.psbt")))]);
        for (c, a) in per_tx.iter().enumerate() {
            let p = d.join(format!("answer-{n}-{c}.txt"));
            std::fs::write(&p, format!("{a}\n")).expect("answer");
            args.extend(["--answer".to_string(), s(&p)]);
        }
        let hex_path = d.join(format!("tx-{n}.hex"));
        args.extend(["--out".to_string(), s(&hex_path)]);
        let r = bmk(&d, &args);
        if r.code != 0 {
            finalized.push(json!({ "exit": r.code, "stderr": r.stderr }));
            continue;
        }
        let hex = read(&hex_path).trim().to_string();
        let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(&hex).expect("tx");
        finalized.push(json!({ "exit": 0, "txid": tx.compute_txid().to_string(), "hex": hex, "stderr": r.stderr }));
        txs.push(tx);
    }
    case["finalized"] = json!(finalized);

    let Some(after) = &inp.after else { return case };
    if txs.len() != count {
        return case;
    }
    let after_facts = facts_after(&inp.facts, &txs, &after.deposits);
    let after_path = d.join("facts-after.json");
    std::fs::write(&after_path, &after_facts).expect("facts after");
    let after_report = d.join("report-after.json");
    let mut args = scan_args.clone();
    let at = args.iter().position(|a| a == &s(&facts)).expect("facts arg");
    args[at] = s(&after_path);
    let last = args.len() - 1;
    args[last] = s(&after_report);
    let r = bmk(&d, &args);
    assert_eq!(r.code, 0, "{}: scan after: {}", inp.id, r.stderr);
    let r = bmk(
        &d,
        &[
            "after".into(),
            "--plan".into(),
            s(&plan),
            "--before".into(),
            s(&report),
            "--after".into(),
            s(&after_report),
            "--min-confirmations".into(),
            after.min_confirmations.to_string(),
        ],
    );
    case["after"] = json!({
        "min_confirmations": after.min_confirmations,
        "facts": after_facts,
        "report": read(&after_report),
        "exit": r.code,
        "stderr": r.stderr,
    });
    case
}

// ---- Synthetic chain facts ---------------------------------------------------------------------

struct FactsSpec {
    history: &'static str,
    /// (funding transaction, vout, height) of every unspent output of the wallet.
    utxos: Vec<(Transaction, u32, u32)>,
    published_keys: Vec<String>,
    revealed_scripts: Vec<ScriptBuf>,
    /// Scripts with history and no unspent output: (script, transactions, spends).
    used: Vec<(ScriptBuf, u64, u64)>,
}

fn facts_text(f: &FactsSpec) -> String {
    let utxos: Vec<Value> = f
        .utxos
        .iter()
        .map(|(tx, vout, height)| {
            let o = &tx.output[*vout as usize];
            json!({
                "outpoint": format!("{}:{vout}", tx.compute_txid()),
                "script_pubkey": o.script_pubkey.to_hex_string(),
                "value_sats": o.value.to_sat(),
                "height": height,
            })
        })
        .collect();
    let mut v = json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": f.history,
        "bip360_active": false,
        "source": "synthetic regtest facts of the kit's migration vectors (test keys), not chain data",
        "utxos": utxos,
        "scripts": f.used.iter().map(|(s, t, sp)| json!({ "script_pubkey": s.to_hex_string(), "tx_count": t, "spend_count": sp })).collect::<Vec<_>>(),
    });
    if !f.published_keys.is_empty() {
        v["published_keys"] = json!(f.published_keys.iter().map(|k| json!({ "key": k })).collect::<Vec<_>>());
    }
    if !f.revealed_scripts.is_empty() {
        v["revealed_scripts"] =
            json!(f.revealed_scripts.iter().map(|s| json!({ "script": s.to_hex_string() })).collect::<Vec<_>>());
    }
    serde_json::to_string_pretty(&v).expect("facts") + "\n"
}

/// The facts after the migration: the tip at 310, the migration's transactions confirmed at 305,
/// their inputs gone, their outputs unspent, and `deposits` paid at 307.
fn facts_after(before: &str, txs: &[Transaction], deposits: &[(ScriptBuf, u64)]) -> String {
    let mut v: Value = serde_json::from_str(before).expect("facts");
    v["tip"] = json!({ "height": 310, "hash": format!("{}{}", "00".repeat(30), "0136") });
    let spent: Vec<String> = txs.iter().flat_map(|t| t.input.iter().map(|i| i.previous_output.to_string())).collect();
    let mut utxos: Vec<Value> = v["utxos"]
        .as_array()
        .expect("utxos")
        .iter()
        .filter(|u| !spent.contains(&u["outpoint"].as_str().unwrap_or_default().to_string()))
        .cloned()
        .collect();
    for t in txs {
        for (n, o) in t.output.iter().enumerate() {
            utxos.push(json!({
                "outpoint": format!("{}:{n}", t.compute_txid()),
                "script_pubkey": o.script_pubkey.to_hex_string(),
                "value_sats": o.value.to_sat(),
                "height": 305,
            }));
        }
    }
    if !deposits.is_empty() {
        let dep = funding(0x77, deposits);
        for (n, (s, value)) in deposits.iter().enumerate() {
            utxos.push(json!({
                "outpoint": format!("{}:{n}", dep.compute_txid()),
                "script_pubkey": s.to_hex_string(),
                "value_sats": value,
                "height": 307,
            }));
        }
    }
    v["utxos"] = json!(utxos);
    serde_json::to_string_pretty(&v).expect("facts") + "\n"
}

fn hex(tx: &Transaction) -> String {
    bitcoin::consensus::encode::serialize_hex(tx)
}

// ---- The cases ----------------------------------------------------------------------------------

const WALLET: u8 = 1;
const DEST: u8 = 2;

/// The basic wallet: `wpkh` of seed 1. Index 0 holds two outputs and its key is published (at
/// rest), index 1 one untouched output (on spend), index 2 a small output whose key is published.
/// The destination (`wpkh` of seed 2) has history at index 0, so the plan starts at index 1.
fn basic(id: &str, class: &'static str, description: &str) -> Inputs {
    let w = single("wpkh", WALLET, false);
    let fund = funding(0x55, &[(spk(&w, 0), 30_000), (spk(&w, 0), 20_000), (spk(&w, 1), 50_000), (spk(&w, 2), 800)]);
    let spec = FactsSpec {
        history: "complete",
        utxos: (0..4).map(|v| (fund.clone(), v, 150)).collect(),
        published_keys: vec![key(WALLET, 0), key(WALLET, 2)],
        revealed_scripts: vec![],
        used: vec![(spk(&single("wpkh", DEST, false), 0), 1, 0)],
    };
    Inputs {
        id: id.to_string(),
        class,
        description: description.to_string(),
        descriptors: vec![w],
        destination: single("wpkh", DEST, false),
        facts: facts_text(&spec),
        fee_rate: 2,
        max_fee: 10_000,
        per_cluster: false,
        include_small: false,
        labels: None,
        prev_txs: vec![hex(&fund)],
        signer: "bitcoin-core".to_string(),
        after: Some(AfterInputs { min_confirmations: 6, deposits: vec![] }),
    }
}

fn signed_by<'a>(seeds: &'a [&'a [u8]]) -> impl FnMut(&[Psbt]) -> Vec<Vec<String>> + 'a {
    move |psbts: &[Psbt]| {
        psbts
            .iter()
            .map(|p| {
                seeds
                    .iter()
                    .map(|cosigner| {
                        let mut a = p.clone();
                        for seed in cosigner.iter() {
                            sign(&mut a, *seed);
                        }
                        bmk_transport::to_base64(&a.serialize())
                    })
                    .collect()
            })
            .collect()
    }
}

fn generate() -> Value {
    let mut cases = Vec::new();

    let c = basic(
        "wpkh-at-rest",
        "PASSING",
        "The outputs whose key is published move, in one transaction, to the destination's first fresh index (1); \
         the untouched output (on spend) and the small one (800 sats) stay. One answer, then the check after six confirmations.",
    );
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let mut c = basic(
        "wpkh-at-rest-jade",
        "NEUTRAL",
        "The case wpkh-at-rest for another signer (Jade): the same plan, the same PSBT and the same transaction; only \
         the QR parts change (UR crypto-psbt).",
    );
    c.signer = "jade".to_string();
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let mut c = basic(
        "wpkh-include-small",
        "INVERSE",
        "The case wpkh-at-rest with --include-small: the 800-sat output whose key is published moves too.",
    );
    c.include_small = true;
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let mut c = basic(
        "wpkh-per-cluster",
        "INVERSE",
        "The case wpkh-at-rest with --include-small, BIP 329 labels and --per-cluster: index 0 (two outputs on one \
         script, which move together) is labelled savings, the 800-sat output of index 2 exchange, so they move in two \
         transactions, to destination indexes 1 and 2, and no transaction links the two clusters. For Coldcard Q (BBQr).",
    );
    let w = single("wpkh", WALLET, false);
    let fund_txid =
        funding(0x55, &[(spk(&w, 0), 30_000), (spk(&w, 0), 20_000), (spk(&w, 1), 50_000), (spk(&w, 2), 800)])
            .compute_txid();
    c.per_cluster = true;
    c.include_small = true;
    c.labels = Some(format!(
        "{}\n{}\n",
        json!({ "type": "addr", "ref": address(&spk(&w, 0)), "label": "savings" }),
        json!({ "type": "output", "ref": format!("{fund_txid}:3"), "label": "exchange" })
    ));
    c.signer = "coldcard-q".to_string();
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    // Several script types in one transaction.
    let (pkh, shw, tr) = (single("pkh", 3, false), single("sh-wpkh", 4, false), single("tr", 5, false));
    let fund = funding(0x56, &[(spk(&pkh, 0), 40_000), (spk(&shw, 0), 35_000), (spk(&tr, 0), 25_000)]);
    let spec = FactsSpec {
        history: "complete",
        utxos: (0..3).map(|v| (fund.clone(), v, 160)).collect(),
        published_keys: vec![key(3, 0), key(4, 0)],
        revealed_scripts: vec![],
        used: vec![],
    };
    let c = Inputs {
        id: "mixed-script-types".to_string(),
        class: "PASSING",
        description:
            "A P2PKH output and a P2SH-P2WPKH output whose keys are published, and a P2TR output (its key is in \
                      its script), all at rest, move together to a fresh P2WPKH destination (index 0). The answer is \
                      signed by the three keys: ECDSA for the first two, a BIP 340 key-path signature for the third."
                .to_string(),
        descriptors: vec![pkh, shw, tr],
        destination: single("wpkh", DEST, false),
        facts: facts_text(&spec),
        fee_rate: 3,
        max_fee: 10_000,
        per_cluster: false,
        include_small: false,
        labels: None,
        prev_txs: vec![hex(&fund)],
        signer: "sparrow".to_string(),
        after: Some(AfterInputs { min_confirmations: 6, deposits: vec![] }),
    };
    cases.push(run_case(&c, &mut signed_by(&[&[3, 4, 5]])));

    // A 2-of-3 multisig whose witness script is revealed.
    let ms = multisig([6, 7, 8], None);
    let fund = funding(0x57, &[(spk(&ms, 0), 120_000), (spk(&ms, 1), 60_000)]);
    let witness_script = definite(&ms, 0).explicit_script().expect("script");
    let spec = FactsSpec {
        history: "complete",
        utxos: (0..2).map(|v| (fund.clone(), v, 170)).collect(),
        published_keys: vec![],
        revealed_scripts: vec![witness_script],
        used: vec![],
    };
    let c = Inputs {
        id: "multisig-2-of-3".to_string(),
        class: "PASSING",
        description:
            "A 2-of-3 P2WSH multisig: index 0, whose witness script is revealed, moves; index 1, never spent, \
                      stays (on spend). Two cosigners (seeds 6 and 8) answer separately; the kit assembles their \
                      signatures."
                .to_string(),
        descriptors: vec![ms],
        destination: single("wpkh", DEST, false),
        facts: facts_text(&spec),
        fee_rate: 2,
        max_fee: 10_000,
        per_cluster: false,
        include_small: false,
        labels: None,
        prev_txs: vec![hex(&fund)],
        signer: "bitcoin-core".to_string(),
        after: Some(AfterInputs { min_confirmations: 6, deposits: vec![] }),
    };
    cases.push(run_case(&c, &mut signed_by(&[&[6], &[8]])));

    // Refusals.
    let mut c = basic(
        "partial-history",
        "BREAKING",
        "The facts of wpkh-at-rest with a partial history: no destination can be proven fresh, so no plan.",
    );
    c.facts = c.facts.replace("\"history\": \"complete\"", "\"history\": \"partial\"");
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let mut c = basic(
        "fee-over-cap",
        "BREAKING",
        "The case wpkh-at-rest with a fee cap of 100 sats, below the fee of the one transaction: no plan.",
    );
    c.max_fee = 100;
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let mut c = basic(
        "destination-key-published",
        "BREAKING",
        "The facts of wpkh-at-rest also publish the key of the destination's index 1, the first one without history: \
         the plan refuses it.",
    );
    let mut v: Value = serde_json::from_str(&c.facts).expect("facts");
    v["published_keys"].as_array_mut().expect("keys").push(json!({ "key": key(DEST, 1) }));
    c.facts = serde_json::to_string_pretty(&v).expect("facts") + "\n";
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let c = basic(
        "answer-wrong-key",
        "BREAKING",
        "The plan of wpkh-at-rest answered by a signer holding another key (seed 9): no signature of the expected \
         keys, so nothing is finalized.",
    );
    cases.push(run_case(&c, &mut signed_by(&[&[9]])));

    let c = basic(
        "answer-other-transaction",
        "BREAKING",
        "The plan of wpkh-at-rest answered with a signed PSBT of another transaction (its output 1,000 sats lower): \
         refused, nothing is finalized.",
    );
    cases.push(run_case(&c, &mut |psbts: &[Psbt]| {
        psbts
            .iter()
            .map(|p| {
                let mut other = p.clone();
                other.unsigned_tx.output[0].value -= Amount::from_sat(1_000);
                sign(&mut other, WALLET);
                vec![bmk_transport::to_base64(&other.serialize())]
            })
            .collect()
    }));

    let mut c = basic(
        "deposit-after-migration",
        "BREAKING",
        "After wpkh-at-rest, someone pays 5,000 sats to the migrated script (index 0), whose key is published: the check \
         after the migration fails and names the deposit.",
    );
    c.after = Some(AfterInputs { min_confirmations: 6, deposits: vec![(spk(&w, 0), 5_000)] });
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let mut c = basic(
        "after-too-few-confirmations",
        "INVERSE",
        "After wpkh-at-rest, seven confirmations asked when the chain shows six: the check after fails.",
    );
    c.after = Some(AfterInputs { min_confirmations: 7, deposits: vec![] });
    cases.push(run_case(&c, &mut signed_by(&[&[WALLET]])));

    let keys: Vec<Value> = [1u8, 2, 3, 4, 5, 6, 7, 8, 9]
        .iter()
        .map(|s| json!({ "seed_byte": s, "tprv": master(*s).to_string(), "tpub": tpub(*s).to_string() }))
        .collect();
    json!({
        "format": FORMAT,
        "description": "End-to-end migration vectors of btc-migration-kit: for each case, the inputs a person gives (public \
                        descriptors, synthetic chain facts, plan options, previous transactions, the signers' answers) and \
                        what the kit writes at each step (the exposure report, the plan, the PSBTs and their QR parts, the \
                        finalized transactions, the check after the migration). Texts are the exact bytes of the files.",
        "test_keys": "BIP 32 master keys of 32 times the seed byte, network test. Test keys only: never send coins to them.",
        "keys": keys,
        "cases": cases,
    })
}

fn rendered(v: &Value) -> String {
    serde_json::to_string_pretty(v).expect("vectors") + "\n"
}

/// Replays a case of the file: its inputs and answers through `bmk`, the outputs compared.
fn replay(case: &Value) -> Value {
    let strings = |k: &str| -> Vec<String> {
        case[k].as_array().into_iter().flatten().filter_map(|v| v.as_str().map(str::to_string)).collect()
    };
    let args = &case["plan_args"];
    let after = case.get("after").filter(|a| !a.is_null()).map(|a| {
        // The deposits are read back from the facts after: the outputs at height 307.
        let facts: Value = serde_json::from_str(a["facts"].as_str().unwrap_or_default()).expect("facts after");
        let deposits = facts["utxos"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|u| u["height"] == 307)
            .map(|u| {
                (
                    ScriptBuf::from_hex(u["script_pubkey"].as_str().unwrap_or_default()).expect("script"),
                    u["value_sats"].as_u64().unwrap_or_default(),
                )
            })
            .collect();
        AfterInputs { min_confirmations: a["min_confirmations"].as_u64().unwrap_or(6), deposits }
    });
    let class: &'static str = match case["class"].as_str() {
        Some("PASSING") => "PASSING",
        Some("BREAKING") => "BREAKING",
        Some("NEUTRAL") => "NEUTRAL",
        Some("INVERSE") => "INVERSE",
        Some("DERIVED") => "DERIVED",
        other => panic!("unknown class {other:?}"),
    };
    let inp = Inputs {
        id: format!("replay-{}", case["id"].as_str().unwrap_or_default()),
        class,
        description: case["description"].as_str().unwrap_or_default().to_string(),
        descriptors: strings("descriptors"),
        destination: case["destination"].as_str().unwrap_or_default().to_string(),
        facts: case["facts"].as_str().unwrap_or_default().to_string(),
        fee_rate: args["fee_rate_sat_vb"].as_u64().unwrap_or_default(),
        max_fee: args["max_fee_sats"].as_u64().unwrap_or_default(),
        per_cluster: args["per_cluster"].as_bool().unwrap_or_default(),
        include_small: args["include_small"].as_bool().unwrap_or_default(),
        labels: args["labels"].as_str().map(str::to_string),
        prev_txs: strings("prev_txs"),
        signer: case["signer"].as_str().unwrap_or_default().to_string(),
        after,
    };
    let given: Vec<Vec<String>> = case["answers"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|t| t.as_array().into_iter().flatten().filter_map(|a| a.as_str().map(str::to_string)).collect())
        .collect();
    let mut out = run_case(&inp, &mut |_| given.clone());
    out["id"] = case["id"].clone();
    if case.get("answers").is_none() {
        out.as_object_mut().expect("case").remove("answers");
    }
    out
}

fn committed() -> Value {
    serde_json::from_str(&std::fs::read_to_string(vectors_path()).expect("the vectors file")).expect("JSON")
}

// ---- The tests ------------------------------------------------------------------------------

#[test]
fn derived_the_published_vectors_are_what_the_kit_computes_from_the_seeds() {
    let v = generate();
    let text = rendered(&v);
    if std::env::var("BMK_WRITE_VECTORS").as_deref() == Ok("1") {
        std::fs::create_dir_all(vectors_path().parent().expect("dir")).expect("dir");
        std::fs::write(vectors_path(), &text).expect("write the vectors");
    }
    let file = std::fs::read_to_string(vectors_path()).expect("the vectors file (BMK_WRITE_VECTORS=1 writes it)");
    assert!(file == text, "vectors/migration/migration-vectors-1.json differs from what the kit computes now");
}

#[test]
fn passing_every_case_of_the_file_replays_to_the_same_outputs() {
    let v = committed();
    assert_eq!(v["format"], FORMAT);
    for case in v["cases"].as_array().expect("cases") {
        let again = replay(case);
        for k in ["report", "plan", "psbts", "finalized", "after"] {
            assert_eq!(again.get(k), case.get(k), "{}: {k}", case["id"]);
        }
    }
}

#[test]
fn breaking_a_changed_answer_or_fact_in_the_file_is_caught_by_the_replay() {
    let v = committed();
    let first = &v["cases"][0];
    // A signature byte changed: the replay no longer finalizes the same transaction.
    let mut tampered = first.clone();
    let a = tampered["answers"][0][0].as_str().expect("answer").to_string();
    let mut psbt = Psbt::deserialize(&bmk_transport::read_psbt(a.as_bytes()).expect("answer")).expect("psbt");
    // The first signature replaced by one of the same key over another message.
    let (pk, sig) = psbt.inputs[0].partial_sigs.iter().next().map(|(k, s)| (*k, *s)).expect("a signature");
    let path = psbt.inputs[0].bip32_derivation[&pk.inner].1.clone();
    let secp = Secp256k1::new();
    let sk = master(WALLET).derive_priv(&secp, &path).expect("derive").private_key;
    let other = secp.sign_ecdsa_low_r(&Message::from_digest([7; 32]), &sk);
    psbt.inputs[0]
        .partial_sigs
        .insert(pk, bitcoin::ecdsa::Signature { signature: other, sighash_type: sig.sighash_type });
    tampered["answers"][0][0] = json!(bmk_transport::to_base64(&psbt.serialize()));
    let again = replay(&tampered);
    assert_eq!(
        again["finalized"][0]["exit"], 7,
        "a signature over another message is refused: {}",
        again["finalized"][0]["stderr"]
    );
    assert!(again["finalized"][0]["stderr"].as_str().unwrap_or_default().contains("ECDSA signature valid"));
    // A fact removed (the key of index 2 no longer published): another report, another plan.
    let mut tampered = first.clone();
    let mut facts: Value = serde_json::from_str(tampered["facts"].as_str().expect("facts")).expect("facts");
    facts["published_keys"].as_array_mut().expect("keys").retain(|k| k["key"] != key(WALLET, 2));
    tampered["facts"] = json!(serde_json::to_string_pretty(&facts).expect("facts") + "\n");
    let again = replay(&tampered);
    assert_ne!(again["report"], first["report"]);
    assert_ne!(again["plan"], first["plan"], "the plan names the report it was made from");
}

#[test]
fn neutral_the_signer_changes_only_the_qr_parts_and_two_generations_agree() {
    let v = committed();
    let by_id = |id: &str| v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect(id).clone();
    let (core, jade) = (by_id("wpkh-at-rest"), by_id("wpkh-at-rest-jade"));
    assert_eq!(core["plan"], jade["plan"]);
    assert_eq!(core["psbts"][0]["base64"], jade["psbts"][0]["base64"]);
    assert_eq!(core["finalized"], jade["finalized"]);
    assert!(core["psbts"][0]["qr"].is_null());
    assert_eq!(jade["psbts"][0]["qr"]["kind"], "ur");
    assert!(jade["psbts"][0]["qr"]["parts"][0].as_str().expect("part").starts_with("UR:CRYPTO-PSBT/"));
    assert_eq!(rendered(&generate()), rendered(&generate()), "the generation is deterministic");
}

#[test]
fn inverse_passing_cases_reach_the_check_after_and_breaking_ones_stop_at_their_step() {
    let v = committed();
    let cases = v["cases"].as_array().expect("cases");
    let classes: std::collections::BTreeSet<&str> = cases.iter().filter_map(|c| c["class"].as_str()).collect();
    for c in ["PASSING", "BREAKING", "NEUTRAL", "INVERSE"] {
        assert!(classes.contains(c), "no {c} case");
    }
    for c in cases {
        let id = c["id"].as_str().expect("id");
        let finalized_ok = c["finalized"].as_array().is_some_and(|f| !f.is_empty() && f.iter().all(|t| t["exit"] == 0));
        match id {
            "partial-history" => assert_eq!(c["plan"]["exit"], 4),
            "fee-over-cap" | "destination-key-published" => assert_eq!(c["plan"]["exit"], 3),
            "answer-wrong-key" | "answer-other-transaction" => {
                assert!(c["finalized"].as_array().expect("finalized").iter().all(|t| t["exit"] == 7), "{id}")
            }
            "deposit-after-migration" => {
                assert_eq!(c["after"]["exit"], 7);
                assert!(c["after"]["stderr"].as_str().expect("stderr").contains("ALERT"), "{id}");
            }
            "after-too-few-confirmations" => assert_eq!(c["after"]["exit"], 7),
            _ => {
                assert_eq!(c["plan"]["exit"], 0, "{id}");
                assert!(finalized_ok, "{id}");
                assert_eq!(c["after"]["exit"], 0, "{id}");
            }
        }
    }
    let per_cluster = cases.iter().find(|c| c["id"] == "wpkh-per-cluster").expect("case");
    assert_eq!(per_cluster["finalized"].as_array().map(Vec::len), Some(2), "two clusters, two transactions");
}

#[test]
fn derived_each_finalized_transaction_spends_the_planned_inputs_and_pays_the_planned_outputs() {
    let v = committed();
    for c in v["cases"].as_array().expect("cases") {
        let Some(plan) = c["plan"]["text"].as_str() else { continue };
        let plan: Value = serde_json::from_str(plan).expect("plan");
        for (n, f) in c["finalized"].as_array().into_iter().flatten().enumerate() {
            let Some(h) = f["hex"].as_str() else { continue };
            let tx: Transaction = bitcoin::consensus::encode::deserialize_hex(h).expect("tx");
            let planned: Transaction = bitcoin::consensus::encode::deserialize_hex(
                plan["transactions"][n]["unsigned_tx"].as_str().expect("unsigned"),
            )
            .expect("unsigned tx");
            let mut bare = tx.clone();
            for i in &mut bare.input {
                i.script_sig = ScriptBuf::new();
                i.witness = bitcoin::Witness::new();
            }
            assert_eq!(bare.compute_txid(), planned.compute_txid(), "{}: tx {n}", c["id"]);
            // The txid the plan fixed, when it could: every input segwit.
            match plan["transactions"][n]["txid"].as_str() {
                Some(id) => assert_eq!(f["txid"].as_str(), Some(id), "{}: tx {n}", c["id"]),
                None => assert!(tx.input.iter().any(|i| i.witness.is_empty()), "{}: a legacy input", c["id"]),
            }
            assert!(tx.input.iter().all(|i| !i.witness.is_empty() || !i.script_sig.is_empty()), "{}: signed", c["id"]);
        }
    }
}
