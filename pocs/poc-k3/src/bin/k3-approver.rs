//! `k3-approver`: the approver's side of POC-K3, with test keys (regtest only).
//!
//! * `keygen` writes one test key per name (BIP 340, derived from the run name
//!   so a run is replayable): `<name>.secret.json` (mode 0600) and the public
//!   keys in `keys-public.json`. The log's key is one of them (`log`).
//! * `sign` shows the statement an approver reviews (the network, the policy's
//!   SHA-256, the log instance (`log_id` of `getinfo`), the batch, the plan,
//!   what it spends, each payment, the fee),
//!   signs it, and writes the approval the custodian records.
//!
//! In a real deployment each approver signs on a device of their own; `k3`
//! never reads these secret files, except the log key's.

use std::process::ExitCode;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use poc_k3::approval;
use poc_k3::plan::parse_plan;
use poc_k3::policy::Policy;
use poc_k3::util::{key_file_json, pretty, read_bytes, read_json, read_key_file, write_bytes, write_private, xonly_hex, Args};
use serde_json::json;

const USAGE: &str = "usage:
  k3-approver keygen --run NAME --out-dir DIR --names NAME,NAME,...
  k3-approver sign --key-file FILE --policy FILE --log-id HASH --plan FILE --batch N --out FILE";

fn keygen(a: &Args) -> Result<(), String> {
    let run = a.get("run")?;
    let dir = a.get("out-dir")?;
    std::fs::create_dir_all(dir).map_err(|e| format!("{dir}: {e}"))?;
    let secp = Secp256k1::new();
    let mut public = Vec::new();
    for name in a.get("names")?.split(',') {
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(format!("bad key name {name:?}"));
        }
        let seed = sha256::Hash::hash(format!("poc-k3 regtest test key/{run}/{name}").as_bytes());
        let sk = SecretKey::from_slice(seed.as_byte_array()).map_err(|e| e.to_string())?;
        let kp = Keypair::from_secret_key(&secp, &sk);
        write_private(&format!("{dir}/{name}.secret.json"), pretty(&key_file_json(name, &kp)).as_bytes())?;
        public.push(json!({"name": name, "key": xonly_hex(&kp.x_only_public_key().0)}));
    }
    write_bytes(&format!("{dir}/keys-public.json"), pretty(&json!({"run": run, "keys": public})).as_bytes())?;
    eprintln!("k3-approver keygen: {} test keys in {dir}", public.len());
    Ok(())
}

fn sign(a: &Args) -> Result<(), String> {
    let (name, kp) = read_key_file(a.get("key-file")?)?;
    let policy = Policy::from_bytes(&read_bytes(a.get("policy")?)?)?;
    let plan = parse_plan(&read_json(a.get("plan")?)?)?;
    let batch: u64 = a.get("batch")?.parse().map_err(|_| "--batch must be a number")?;
    let log_id = a.get("log-id")?;
    let statement = approval::statement(&policy.sha256, log_id, batch, &plan);
    eprintln!("k3-approver: {name} reviews and signs:\n{statement}");
    let approval = json!({
        "format": approval::FORMAT,
        "batch": batch,
        "approver": name,
        "approver_key": xonly_hex(&kp.x_only_public_key().0),
        "statement": statement,
        "signature": approval::sign(&kp, &statement),
    });
    write_bytes(a.get("out")?, pretty(&approval).as_bytes())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.split_first() {
        Some((cmd, rest)) => Args::parse(rest, &[]).and_then(|a| match cmd.as_str() {
            "keygen" => keygen(&a),
            "sign" => sign(&a),
            _ => Err(USAGE.to_string()),
        }),
        None => Err(USAGE.to_string()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("k3-approver: {e}");
            ExitCode::from(1)
        }
    }
}
