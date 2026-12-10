//! `k2-testkeys`: the test keys of one POC-K2 run, regtest only.
//!
//! A BIP 39 phrase is derived from the run name (SHA-256 of a fixed label and
//! the run name, first 16 bytes as entropy), so every run gets fresh keys and
//! the shared regtest chain never shows a script used by an earlier run. It
//! writes three files:
//!
//! * `keys-secret.json`: the phrase, the master key and the private descriptors
//!   imported into the software signer's wallet, and one single private key (no
//!   derivation) for a probe. Test material for the signers only; `k2` never
//!   reads this file.
//! * `keys-public.json`: the master fingerprint and the account public keys
//!   (with their origin) the probes and the plan use.
//! * `watch-descriptors.json`: the public descriptors of the wallet that is
//!   scanned and migrated, in the shape of Bitcoin Core's `listdescriptors`.
//!
//! Keys follow the paths a common air-gapped signer derives: BIP 84 and BIP 86
//! with coin type 0 even on regtest, receive chain `0`, change chain `1`.

use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::NetworkKind;
use miniscript::descriptor::checksum::Engine;
use serde_json::json;

const USAGE: &str = "usage: k2-testkeys --run NAME --out-dir DIR";

/// Accounts whose public keys the probes need, as `purpose'/coin'/account'`.
const ACCOUNTS: [&str; 5] = ["84h/0h/0h", "86h/0h/0h", "49h/0h/0h", "44h/0h/0h", "84h/1h/0h"];

fn with_checksum(desc: &str) -> Result<String, String> {
    let mut engine = Engine::new();
    engine.input(desc).map_err(|e| format!("checksum of a descriptor: {e}"))?;
    Ok(format!("{desc}#{}", engine.checksum()))
}

fn run(args: &[String]) -> Result<(), String> {
    let mut run_name = None;
    let mut out_dir = None;
    let mut i = 0;
    while i < args.len() {
        let v = args.get(i + 1).ok_or_else(|| format!("{} needs a value\n{USAGE}", args[i]))?;
        match args[i].as_str() {
            "--run" => run_name = Some(v.clone()),
            "--out-dir" => out_dir = Some(v.clone()),
            other => return Err(format!("unexpected argument {other}\n{USAGE}")),
        }
        i += 2;
    }
    let run_name = run_name.ok_or(USAGE)?;
    let out_dir = out_dir.ok_or(USAGE)?;

    let digest = sha256::Hash::hash(format!("poc-k2 regtest test phrase/{run_name}").as_bytes());
    let mnemonic = bip39::Mnemonic::from_entropy(&digest.as_byte_array()[..16]).map_err(|e| e.to_string())?;
    let seed = mnemonic.to_seed("");
    let secp = Secp256k1::new();
    let master = Xpriv::new_master(NetworkKind::Test, &seed).map_err(|e| e.to_string())?;
    let fp = master.fingerprint(&secp);

    let mut accounts = serde_json::Map::new();
    let mut account_keys = Vec::new();
    for acc in ACCOUNTS {
        let path = DerivationPath::from_str(&format!("m/{acc}")).map_err(|e| e.to_string())?;
        let xprv = master.derive_priv(&secp, &path).map_err(|e| e.to_string())?;
        let xpub = Xpub::from_priv(&secp, &xprv);
        let key = format!("[{fp}/{acc}]{xpub}");
        accounts.insert(acc.to_string(), json!(key));
        account_keys.push((acc, key));
    }
    let key_of = |acc: &str| account_keys.iter().find(|(a, _)| *a == acc).map(|(_, k)| k.clone()).unwrap_or_default();

    // The scanned wallet: P2WPKH (BIP 84) and P2TR (BIP 86), receive and change.
    let mut watch = Vec::new();
    for (form, acc) in [("wpkh", "84h/0h/0h"), ("tr", "86h/0h/0h")] {
        for (chain, internal) in [(0, false), (1, true)] {
            let desc = with_checksum(&format!("{form}({}/{chain}/*)", key_of(acc)))?;
            watch.push(json!({"desc": desc, "timestamp": 0, "active": true, "internal": internal,
                              "range": [0, 999], "next": 0, "next_index": 0}));
        }
    }

    // The software signer's wallet: the same descriptors with the master key.
    let mut import = Vec::new();
    for (form, acc) in [("wpkh", "84h/0h/0h"), ("tr", "86h/0h/0h")] {
        for (chain, internal) in [(0, false), (1, true)] {
            let desc = with_checksum(&format!("{form}({master}/{acc}/{chain}/*)"))?;
            import.push(json!({"desc": desc, "timestamp": "now", "active": true, "internal": internal,
                               "range": [0, 30]}));
        }
    }

    // A single test key (no derivation), for the probe of a wallet imported from one private key.
    let single = sha256::Hash::hash(format!("poc-k2 regtest single key/{run_name}").as_bytes());
    let single_sk = bitcoin::secp256k1::SecretKey::from_slice(single.as_byte_array()).map_err(|e| e.to_string())?;
    let single_pk = bitcoin::secp256k1::PublicKey::from_secret_key(&secp, &single_sk);

    let secret = json!({
        "warning": "regtest test keys of one POC-K2 run; never use them on any other network",
        "run": run_name,
        "mnemonic": mnemonic.to_string(),
        "master_tprv": master.to_string(),
        "core_import": import,
        "single_key_hex": single_sk.display_secret().to_string(),
    });
    let public = json!({
        "run": run_name,
        "fingerprint": fp.to_string(),
        "accounts": accounts,
        "single_key_pub": single_pk.to_string(),
    });
    let watch = json!({"wallet_name": format!("k2-{run_name}-watch"), "descriptors": watch});
    std::fs::create_dir_all(&out_dir).map_err(|e| format!("{out_dir}: {e}"))?;
    for (name, v) in [("keys-secret.json", secret), ("keys-public.json", public), ("watch-descriptors.json", watch)] {
        let path = format!("{out_dir}/{name}");
        let text = serde_json::to_string_pretty(&v).map_err(|e| e.to_string())? + "\n";
        std::fs::write(&path, text).map_err(|e| format!("{path}: {e}"))?;
    }
    eprintln!("k2-testkeys: run {run_name}, fingerprint {fp}, files in {out_dir}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("k2-testkeys: {e}");
            ExitCode::from(2)
        }
    }
}
