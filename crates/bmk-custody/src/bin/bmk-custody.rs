//! `bmk-custody`: the custodian mode's command (lot M4).
//!
//!   bmk-custody pubkey --secret-key-file KEY
//!   bmk-custody approve (--policy FILE | --plan FILE) --secret-key-file KEY [--approvals FILE]
//!   bmk-custody check --policy FILE --approvals FILE --plan FILE [--at UNIX] [--log FILE]
//!   bmk-custody log-checkpoint --log FILE --policy FILE --secret-key-file KEY
//!   bmk-custody log-verify --log FILE --policy FILE
//!   bmk-custody export --plan FILE --before FILE [--after FILE [--min-confirmations N]] --policy FILE
//!                      --log FILE --out-json FILE --out-csv FILE
//!
//! The key it reads is an approver's (32 bytes of hex in a file only its owner can read), never a
//! wallet's: approving a plan moves nothing, it lets `bmk psbt` and `bmk finalize` go on. Exit
//! codes: 0 done or held; 2 usage; 3 an input refused; 5 a file could not be written; 7 a check of
//! the policy, a quorum or the log failed.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::ExitCode;

use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{parse_file, Approval, Subject};
use bmk_custody::{engine, export, log, policy};
use serde_json::{json, Value};

const USAGE: &str =
    "usage: bmk-custody pubkey|approve|check|log-checkpoint|log-verify ... (see the header of src/bin/bmk-custody.rs)";
const MAX_FILE: u64 = 64 << 20;

struct Failure(u8, String);

fn usage(m: impl Into<String>) -> Failure {
    Failure(2, m.into())
}
fn input(m: impl Into<String>) -> Failure {
    Failure(3, m.into())
}

fn args(items: &[String]) -> Result<BTreeMap<String, String>, Failure> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < items.len() {
        let k = items[i].strip_prefix("--").ok_or_else(|| usage("an argument must start with --"))?;
        let v = items.get(i + 1).ok_or_else(|| usage(format!("--{k} needs a value")))?;
        if out.insert(k.to_string(), v.clone()).is_some() {
            return Err(usage(format!("--{k} is given twice")));
        }
        i += 2;
    }
    Ok(out)
}

fn get<'a>(a: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, Failure> {
    a.get(k).map(String::as_str).ok_or_else(|| usage(format!("--{k} is required")))
}

fn read(path: &str, what: &str) -> Result<Vec<u8>, Failure> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| input(format!("cannot read the {what}: {}", e.kind())))?;
    let mut bytes = Vec::new();
    f.take(MAX_FILE + 1).read_to_end(&mut bytes).map_err(|e| input(format!("cannot read the {what}: {}", e.kind())))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(input(format!("the {what} is larger than {} MiB", MAX_FILE >> 20)));
    }
    Ok(bytes)
}

fn text(path: &str, what: &str) -> Result<String, Failure> {
    String::from_utf8(read(path, what)?).map_err(|_| input(format!("the {what} is not UTF-8 text")))
}

/// An approver's secret key: 64 hex characters in a file only its owner can read. Never shown.
fn secret_key(path: &str) -> Result<SecretKey, Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| input(format!("the secret key file: {}", e.kind())))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            return Err(input("the secret key file is readable by others than its owner (chmod 600)"));
        }
    }
    let t = text(path, "secret key file")?;
    let bytes = <[u8; 32]>::from_hex(t.trim()).map_err(|_| input("the secret key file: not 32 bytes of hex"))?;
    SecretKey::from_slice(&bytes).map_err(|_| input("the secret key file: not a valid secret key"))
}

fn load_policy(path: &str) -> Result<policy::Policy, Failure> {
    policy::parse(&read(path, "policy")?).map_err(input)
}

fn plan_value(path: &str) -> Result<Value, Failure> {
    serde_json::from_slice(&read(path, "plan")?).map_err(|_| input("the plan is not JSON"))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Appends `line` and a newline to the log at `path`.
fn append(path: &str, line: &str) -> Result<(), Failure> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| Failure(5, format!("cannot open the log: {e}")))?;
    writeln!(f, "{line}").map_err(|e| Failure(5, format!("cannot write the log: {e}")))
}

fn log_text(path: &str) -> Result<String, Failure> {
    match std::fs::metadata(path) {
        Ok(_) => text(path, "log"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(input(format!("cannot read the log: {}", e.kind()))),
    }
}

fn run(argv: &[String]) -> Result<(), Failure> {
    let cmd = argv.first().ok_or_else(|| usage(USAGE))?;
    let a = args(&argv[1..])?;
    let mut err = std::io::stderr();
    match cmd.as_str() {
        "pubkey" => {
            let sk = secret_key(get(&a, "secret-key-file")?)?;
            let key = Keypair::from_secret_key(&Secp256k1::signing_only(), &sk).x_only_public_key().0;
            println!("{}", key.serialize().to_lower_hex_string());
            Ok(())
        }
        "approve" => {
            let subject = match (a.get("policy"), a.get("plan")) {
                (Some(p), None) => Subject::Policy(load_policy(p)?.digest),
                (None, Some(p)) => Subject::Plan(
                    engine::plan_digest(&plan_value(p)?).map_err(|e| input(format!("plan refused: {e}")))?,
                ),
                _ => return Err(usage("give --policy FILE or --plan FILE")),
            };
            let sk = secret_key(get(&a, "secret-key-file")?)?;
            let line = Approval::sign(subject, &sk).to_line();
            match a.get("approvals") {
                Some(path) => append(path, &line)?,
                None => println!("{line}"),
            }
            Ok(())
        }
        "check" => {
            let policy_path = get(&a, "policy")?;
            let p = load_policy(policy_path)?;
            let approvals = parse_file(&text(get(&a, "approvals")?, "approvals file")?).map_err(input)?;
            let plan = plan_value(get(&a, "plan")?)?;
            let at = match a.get("at") {
                Some(t) => t.parse::<u64>().map_err(|_| usage("--at must be a Unix time"))?,
                None => now(),
            };
            let e = engine::evaluate(&p, &approvals, &plan, at).map_err(input)?;
            for c in &e.checks {
                let _ = writeln!(err, "{} {}: {}", if c.ok { "ok  " } else { "FAIL" }, c.name, c.detail);
            }
            for (what, q) in [("policy", &e.policy_quorum), ("plan", &e.plan_quorum)] {
                let _ = writeln!(
                    err,
                    "{} {what} approved by {} of {} needed{}{}: {}",
                    if q.met() { "ok  " } else { "FAIL" },
                    q.approved_by.len(),
                    q.needed,
                    if q.invalid > 0 {
                        format!(", {} signature(s) that do not hold", q.invalid)
                    } else {
                        String::new()
                    },
                    if q.unknown_keys > 0 {
                        format!(", {} by keys the policy does not list", q.unknown_keys)
                    } else {
                        String::new()
                    },
                    q.approved_by.join(", ")
                );
            }
            if let Some(path) = a.get("log") {
                let event = json!({
                    "kind": "plan-checked",
                    "plan": e.plan_digest,
                    "ok": e.ok(),
                    "approved_by": e.plan_quorum.approved_by,
                    "failed": e.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect::<Vec<_>>(),
                });
                let line = log::next_line(&log_text(path)?, now(), &p.digest, &event).map_err(input)?;
                append(path, &line)?;
            }
            if e.ok() {
                let _ = writeln!(err, "plan {}: held to the policy {}", e.plan_digest, p.digest.to_lower_hex_string());
                Ok(())
            } else {
                Err(Failure(7, format!("plan {}: not allowed by the policy", e.plan_digest)))
            }
        }
        "log-checkpoint" => {
            let path = get(&a, "log")?;
            let p = load_policy(get(&a, "policy")?)?;
            let sk = secret_key(get(&a, "secret-key-file")?)?;
            let key = Keypair::from_secret_key(&Secp256k1::signing_only(), &sk).x_only_public_key().0;
            if !p.approvers.iter().any(|x| x.key == key) {
                return Err(input("this key is no approver's in the policy: its checkpoint would not count"));
            }
            let current = log_text(path)?;
            let report = log::verify(&current, &p.approvers);
            if !report.ok() {
                return Err(Failure(7, format!("the log does not hold, no checkpoint added: {}", report.problems[0])));
            }
            let event = log::checkpoint_event(&report.head, &sk);
            let line = log::next_line(&current, now(), &p.digest, &event).map_err(input)?;
            append(path, &line)?;
            let _ =
                writeln!(err, "checkpoint over {} entries, head {}", report.entries, report.head.to_lower_hex_string());
            Ok(())
        }
        "log-verify" => {
            let p = load_policy(get(&a, "policy")?)?;
            let report = log::verify(&log_text(get(&a, "log")?)?, &p.approvers);
            let _ = writeln!(
                err,
                "{} entries, head {}, {} checkpoint(s) by approvers{}",
                report.entries,
                report.head.to_lower_hex_string(),
                report.checkpoints.len(),
                report.checkpoints.last().map(|(s, n)| format!(", the last at entry {s} by {n}")).unwrap_or_default()
            );
            for (seq, d) in &report.policies {
                let _ = writeln!(err, "policy {d} in force from entry {seq}");
            }
            for problem in &report.problems {
                let _ = writeln!(err, "FAIL {problem}");
            }
            if report.ok() {
                Ok(())
            } else {
                Err(Failure(7, "the log does not hold".to_string()))
            }
        }
        "export" => {
            let p = load_policy(get(&a, "policy")?)?;
            let log_path = get(&a, "log")?;
            let plan = plan_value(get(&a, "plan")?)?;
            let before: Value = serde_json::from_slice(&read(get(&a, "before")?, "report before")?)
                .map_err(|_| input("the report before is not JSON"))?;
            let after: Option<Value> = match a.get("after") {
                Some(path) => Some(
                    serde_json::from_slice(&read(path, "report after")?)
                        .map_err(|_| input("the report after is not JSON"))?,
                ),
                None => None,
            };
            let min = match a.get("min-confirmations") {
                Some(n) => n.parse::<u64>().map_err(|_| usage("--min-confirmations must be a number"))?,
                None => 6,
            };
            let (out_json, out_csv) = (get(&a, "out-json")?, get(&a, "out-csv")?);
            let current = log_text(log_path)?;
            let e = export::export(&export::ExportInput {
                plan: &plan,
                before: &before,
                after: after.as_ref().map(|v| (v, min)),
                policy: &p,
                log_text: &current,
                at: now(),
            })
            .map_err(|e| Failure(7, e))?;
            let mut text = serde_json::to_string_pretty(&e.json).expect("an export always serializes");
            text.push('\n');
            std::fs::write(out_json, text).map_err(|e| Failure(5, format!("cannot write the JSON export: {e}")))?;
            std::fs::write(out_csv, &e.csv).map_err(|e| Failure(5, format!("cannot write the CSV export: {e}")))?;
            let digest = e.json["digest"].as_str().unwrap_or_default().to_string();
            let event = json!({ "kind": "exported", "export": digest, "plan": e.json["plan_digest"] });
            let line = log::next_line(&current, now(), &p.digest, &event).map_err(input)?;
            append(log_path, &line)?;
            let _ = writeln!(
                err,
                "export {digest}: {} transaction(s), {} kept, tied to the log's head {}",
                e.json["transactions"].as_array().map_or(0, Vec::len),
                e.json["kept"].as_array().map_or(0, Vec::len),
                e.json["log"]["head"].as_str().unwrap_or_default()
            );
            Ok(())
        }
        _ => Err(usage(USAGE)),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, m)) => {
            eprintln!("error: {m}");
            ExitCode::from(code)
        }
    }
}
