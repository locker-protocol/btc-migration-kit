//! `k3`: POC-K3, the custodian mode on POC-K2's path, regtest.
//!
//! The API's methods (`getinfo` to `verifylog` below) run on the command line
//! too: the command line reads the files, builds the same params as an API
//! client sends, and calls the same `custody::dispatch`. Entries it writes say
//! `via: cli`; the API's say `via: api`.

use std::path::Path;
use std::process::ExitCode;

use bitcoin::hex::DisplayHex;
use poc_k3::custody;
use poc_k3::log;
use poc_k3::plan::parse_plan;
use poc_k3::policy::{Policy, Stage};
use poc_k3::server;
use poc_k3::timefmt::{fmt_rfc3339, now_unix, parse_rfc3339};
use poc_k3::util::{pretty, read_bytes, read_json, read_key_file, read_text, write_bytes, Args};
use serde_json::{json, Value};

const USAGE: &str = "usage:
  k3 init --data DIR --policy FILE --log-key-file FILE
  k3 serve --data DIR [--port N] [--writes]
  k3 getinfo --data DIR
  k3 listplan --data DIR [--batch N]
  k3 addbatch --data DIR --plan FILE
  k3 approve --data DIR --approval FILE
  k3 gate --data DIR --batch N --stage psbt
  k3 gate --data DIR --batch N --stage broadcast --tx HEXFILE --finalize-report FILE
  k3 record --data DIR --batch N --event psbt_created --psbt FILE
  k3 record --data DIR --batch N --event broadcast --txid TXID
  k3 record --data DIR --batch N --event confirmed --txid TXID --height H --block-hash HASH --confirmations N
  k3 record --data DIR --batch N --event after_checked --after FILE
  k3 exportprogress --data DIR [--format json|csv] [--out FILE]
  k3 verifylog --data DIR [--head EXPORT.json]
  k3 log-verify --log FILE --policy FILE [--head EXPORT.json]
  k3 policy-eval --policy FILE --plan FILE [--stage add|psbt|broadcast] [--at YYYY-MM-DDTHH:MM:SSZ]
  k3 tamper-log --in FILE --out FILE --what edit|edit-rehash|delete|swap|truncate|extra-member|forge-append
                --seq N --forger-key-file FILE        (test helper)
exit codes: 0 done; 1 error; 2 usage; 3 refused (policy, approval, gate, record); 4 the log does not verify";

const METHODS: [&str; 8] = ["getinfo", "listplan", "addbatch", "approve", "gate", "record", "exportprogress", "verifylog"];

enum Out {
    Done,
    Code(u8),
}

fn num(a: &Args, k: &str) -> Result<u64, String> {
    a.get(k)?.parse().map_err(|_| format!("--{k} must be a number"))
}

/// The params an API client would send for the same call.
fn params_of(method: &str, a: &Args) -> Result<Value, String> {
    Ok(match method {
        "listplan" => match a.opt("batch") {
            Some(_) => json!({"batch": num(a, "batch")?}),
            None => json!({}),
        },
        "addbatch" => json!({"plan": read_json(a.get("plan")?)?}),
        "approve" => json!({"approval": read_json(a.get("approval")?)?}),
        "gate" => {
            let mut p = json!({"batch": num(a, "batch")?, "stage": a.get("stage")?});
            if let Some(t) = a.opt("tx") {
                p["tx_hex"] = json!(read_text(t)?.trim());
            }
            if let Some(f) = a.opt("finalize-report") {
                p["finalize_report"] = read_json(f)?;
            }
            p
        }
        "record" => {
            let mut p = json!({"batch": num(a, "batch")?, "event": a.get("event")?});
            if let Some(f) = a.opt("psbt") {
                p["psbt_hex"] = json!(read_bytes(f)?.to_lower_hex_string());
            }
            for k in ["txid", "block-hash"] {
                if let Some(v) = a.opt(k) {
                    p[k.replace('-', "_")] = json!(v);
                }
            }
            for k in ["height", "confirmations"] {
                if a.opt(k).is_some() {
                    p[k] = json!(num(a, k)?);
                }
            }
            if let Some(f) = a.opt("after") {
                p["after"] = read_json(f)?;
            }
            p
        }
        "exportprogress" => json!({"format": a.opt("format").unwrap_or("json")}),
        "verifylog" => match a.opt("head") {
            Some(h) => json!({"head": read_json(h)?}),
            None => json!({}),
        },
        _ => json!({}),
    })
}

fn method(name: &str, a: &Args) -> Result<Out, String> {
    let ctx = custody::open(Path::new(a.get("data")?), true, "cli")?;
    let params = params_of(name, a)?;
    match custody::dispatch(&ctx, name, &params) {
        Ok(result) => {
            if name == "exportprogress" && a.opt("out").is_some() {
                let out = a.get("out")?;
                match result.get("content").and_then(Value::as_str) {
                    Some(csv) => write_bytes(out, csv.as_bytes())?,
                    None => write_bytes(out, pretty(&result).as_bytes())?,
                }
                eprintln!("k3 exportprogress: written to {out}");
            } else {
                print!("{}", pretty(&result));
            }
            let failed = name == "verifylog" && result.get("ok") != Some(&json!(true));
            Ok(if failed { Out::Code(4) } else { Out::Done })
        }
        Err(f) => {
            print!("{}", pretty(&json!({"error": {"code": f.code(), "message": f.message(), "data": f.data()}})));
            eprintln!("k3 {name}: {}", f.message());
            Ok(Out::Code(f.exit_code()))
        }
    }
}

fn log_verify(a: &Args) -> Result<Out, String> {
    let policy = Policy::load(a.get("policy")?)?;
    let text = read_text(a.get("log")?)?;
    let entries = match log::verify_text(&text, &policy.log_key, &policy.sha256) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("k3 log-verify: FAILED at seq {}: {}", e.seq, e.why);
            print!("{}", pretty(&json!({"ok": false, "error": {"seq": e.seq, "why": e.why}})));
            return Ok(Out::Code(4));
        }
    };
    let head = entries.last().map(|e| json!({"seq": e.seq, "hash": e.hash}));
    if let Some(h) = a.opt("head") {
        if let Err(e) = log::check_head(&entries, &read_json(h)?, &policy.log_key) {
            eprintln!("k3 log-verify: FAILED against the export's head (seq {}): {}", e.seq, e.why);
            print!("{}", pretty(&json!({"ok": false, "entries": entries.len(), "error": {"seq": e.seq, "why": e.why}})));
            return Ok(Out::Code(4));
        }
    }
    eprintln!("k3 log-verify: {} entries verified (chain, hashes, signatures, policy)", entries.len());
    print!("{}", pretty(&json!({"ok": true, "entries": entries.len(), "head": head})));
    Ok(Out::Done)
}

fn policy_eval(a: &Args) -> Result<Out, String> {
    let policy = Policy::load(a.get("policy")?)?;
    let plan = parse_plan(&read_json(a.get("plan")?)?)?;
    let at = match a.opt("at") {
        Some(t) => parse_rfc3339(t)?,
        None => now_unix(),
    };
    let stage = match a.opt("stage").unwrap_or("psbt") {
        "add" => Stage::Add,
        "psbt" => Stage::Psbt,
        "broadcast" => Stage::Broadcast,
        _ => return Err("--stage add, psbt or broadcast".to_string()),
    };
    let rules = policy.evaluate(&plan, stage, at);
    let allowed = rules.iter().all(|r| r.ok);
    print!(
        "{}",
        pretty(&json!({"at": fmt_rfc3339(at), "allowed": allowed, "quorum": policy.quorum_for(plan.total_in),
                       "rules": rules.iter().map(|r| r.json()).collect::<Vec<_>>()}))
    );
    for r in rules.iter().filter(|r| !r.ok) {
        eprintln!("k3 policy-eval: refused: {}: {}", r.rule, r.detail);
    }
    Ok(if allowed { Out::Done } else { Out::Code(3) })
}

fn run(args: &[String]) -> Result<Out, String> {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    let a = Args::parse(rest, &["writes"])?;
    match cmd.as_str() {
        "init" => {
            let e = custody::init(Path::new(a.get("data")?), a.get("policy")?, a.get("log-key-file")?)?;
            eprintln!("k3 init: log opened, seq 0, hash {}", e.hash);
            Ok(Out::Done)
        }
        "serve" => {
            let ctx = custody::open(Path::new(a.get("data")?), a.flag("writes"), "api")?;
            server::serve(&ctx, a.num("port", 0u16)?)?;
            Ok(Out::Done)
        }
        "log-verify" => log_verify(&a),
        "policy-eval" => policy_eval(&a),
        "tamper-log" => {
            let (_, forger) = read_key_file(a.get("forger-key-file")?)?;
            let text = log::tamper(&read_text(a.get("in")?)?, a.get("what")?, num(&a, "seq")? as usize, &forger)?;
            write_bytes(a.get("out")?, text.as_bytes())?;
            Ok(Out::Done)
        }
        m if METHODS.contains(&m) => method(m, &a),
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(Out::Done) => ExitCode::SUCCESS,
        Ok(Out::Code(c)) => ExitCode::from(c),
        Err(e) if e == USAGE => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
        Err(e) => {
            eprintln!("k3: {e}");
            ExitCode::from(1)
        }
    }
}
