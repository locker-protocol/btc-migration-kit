//! The custodian: the functions the local API and the command line share. The
//! audit log is the only state. Every call takes the data directory's lock,
//! verifies the whole log against the policy, rebuilds the batches from it,
//! and appends what it decides, refusals included. A log that does not verify
//! stops every write.
//!
//! A batch is one POC-K2 plan (one transaction). Its states:
//! `refused` (by the policy, when added) or `pending_approval`, then
//! `approved` (quorum reached), `psbt_allowed` (gate before the PSBT),
//! `psbt_created`, `broadcast_allowed` (gate before the broadcast),
//! `broadcast`, `confirmed`, `verified` (the check after, POC-K2's `k2 after`).

use std::path::{Path, PathBuf};
use std::time::Duration;

use bitcoin::consensus::encode::{deserialize, serialize};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Keypair;
use bitcoin::Transaction;
use bmk_scan::canonical::canonical_json;
use serde_json::{json, Value};

use crate::approval;
use crate::log::{self, Entry, GENESIS_PREV};
use crate::plan::{parse_plan, PlanInfo};
use crate::policy::{Policy, Rule, Stage};
use crate::timefmt::{fmt_rfc3339, now_unix, parse_rfc3339};
use crate::util::{pretty, random_bytes, read_json, read_key_file, sha256_hex, write_bytes, write_json, xonly, xonly_hex};

pub const TOOL: &str = "poc-k3 0.0.0";

pub struct Ctx {
    pub dir: PathBuf,
    pub policy: Policy,
    /// The log key, needed to append (writes only).
    pub log_key: Option<Keypair>,
    pub writes: bool,
    /// `api` or `cli`, written into every entry.
    pub via: &'static str,
}

pub enum Fail {
    Refused(String, Value),
    LogInvalid(String),
    WritesDisabled,
    BadParams(String),
    NoMethod(String),
    Internal(String),
}

impl From<String> for Fail {
    fn from(s: String) -> Fail {
        Fail::Internal(s)
    }
}

impl Fail {
    pub fn code(&self) -> i64 {
        match self {
            Fail::Refused(..) => 10,
            Fail::LogInvalid(_) => 11,
            Fail::WritesDisabled => 12,
            Fail::BadParams(_) => -32602,
            Fail::NoMethod(_) => -32601,
            Fail::Internal(_) => -32603,
        }
    }

    pub fn message(&self) -> String {
        match self {
            Fail::Refused(m, _) => m.clone(),
            Fail::LogInvalid(m) => format!("the audit log does not verify, nothing is written: {m}"),
            Fail::WritesDisabled => "this API is read-only (start k3 serve with --writes)".to_string(),
            Fail::BadParams(m) => format!("invalid params: {m}"),
            Fail::NoMethod(m) => format!("no method {m}"),
            Fail::Internal(m) => m.clone(),
        }
    }

    pub fn data(&self) -> Value {
        match self {
            Fail::Refused(_, d) => d.clone(),
            _ => Value::Null,
        }
    }

    pub fn exit_code(&self) -> u8 {
        match self {
            Fail::Refused(..) => 3,
            Fail::LogInvalid(_) => 4,
            _ => 1,
        }
    }
}

fn log_path(dir: &Path) -> PathBuf {
    dir.join("audit.log")
}

/// An exclusive lock on the data directory (a file created new), released on drop.
struct Lock(PathBuf);

impl Lock {
    fn take(dir: &Path) -> Result<Lock, Fail> {
        let p = dir.join("lock");
        for _ in 0..200 {
            match std::fs::OpenOptions::new().write(true).create_new(true).open(&p) {
                Ok(_) => return Ok(Lock(p)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => std::thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(Fail::Internal(format!("{}: {e}", p.display()))),
            }
        }
        Err(Fail::Internal(format!("{} is held: another k3 is writing, or a crashed one left it", p.display())))
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// `k3 init`: a new data directory, its pinned copy of the policy, and the
/// log's first entry.
pub fn init(dir: &Path, policy_path: &str, key_file: &str) -> Result<Entry, String> {
    std::fs::create_dir_all(dir.join("plans")).map_err(|e| format!("{}: {e}", dir.display()))?;
    if log_path(dir).exists() {
        return Err(format!("{} exists: a data directory is initialised once", log_path(dir).display()));
    }
    let bytes = std::fs::read(policy_path).map_err(|e| format!("{policy_path}: {e}"))?;
    let policy = Policy::from_bytes(&bytes)?;
    let (_, kp) = read_key_file(key_file)?;
    if kp.x_only_public_key().0 != policy.log_key {
        return Err("the log key file does not hold the key the policy names for the log".to_string());
    }
    let key_abs = std::fs::canonicalize(key_file).map_err(|e| format!("{key_file}: {e}"))?;
    write_bytes(&dir.join("policy.toml").to_string_lossy(), &bytes)?;
    write_json(&dir.join("config.json").to_string_lossy(), &json!({"log_key_file": key_abs.to_string_lossy()}))?;
    let e = Entry::new_signed(
        &kp,
        0,
        fmt_rfc3339(now_unix()),
        GENESIS_PREV.to_string(),
        policy.sha256.clone(),
        "cli",
        "log_opened",
        // A random instance nonce: two data directories opened with the same
        // policy and key in the same second still get two log ids.
        json!({"policy": policy.summary(), "tool": TOOL, "instance": random_bytes(16)?.to_lower_hex_string()}),
    );
    log::append(&log_path(dir), &e)?;
    Ok(e)
}

/// The context of a data directory: its pinned policy, and the log key when writing.
pub fn open(dir: &Path, writes: bool, via: &'static str) -> Result<Ctx, String> {
    let policy = Policy::load(&dir.join("policy.toml").to_string_lossy())?;
    let log_key = if writes {
        let config = read_json(&dir.join("config.json").to_string_lossy())?;
        let file = config.get("log_key_file").and_then(Value::as_str).ok_or("config.json: no log_key_file")?;
        let (_, kp) = read_key_file(file)?;
        if kp.x_only_public_key().0 != policy.log_key {
            return Err("the log key file does not hold the policy's log key".to_string());
        }
        Some(kp)
    } else {
        None
    };
    Ok(Ctx { dir: dir.to_path_buf(), policy, log_key, writes, via })
}

#[derive(Default, Clone)]
pub struct Batch {
    pub id: u64,
    pub state: String,
    pub plan_digest: String,
    pub txid: String,
    pub inputs: u64,
    pub total_sats: u64,
    pub fee_sats: u64,
    pub quorum: u64,
    pub approvals: Vec<Value>,
    pub reasons: Vec<String>,
    pub refused_attempts: u64,
    pub psbt_sha256: Option<String>,
    pub wtxid: Option<String>,
    pub confirmed: Option<Value>,
    pub after: Option<Value>,
}

/// The batches, replayed from the verified log.
fn fold(entries: &[Entry]) -> Vec<Batch> {
    let mut batches: Vec<Batch> = Vec::new();
    for e in entries {
        let d = &e.data;
        let s = |k: &str| d.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let n = |k: &str| d.get(k).and_then(Value::as_u64).unwrap_or(0);
        if e.event == "batch_added" || e.event == "batch_refused" {
            let added = e.event == "batch_added";
            batches.push(Batch {
                id: n("batch"),
                state: if added { "pending_approval" } else { "refused" }.to_string(),
                plan_digest: s("plan_digest"),
                txid: s("txid"),
                inputs: n("inputs"),
                total_sats: n("total_sats"),
                fee_sats: n("fee_sats"),
                quorum: n("quorum"),
                reasons: d
                    .get("reasons")
                    .and_then(Value::as_array)
                    .map(|r| r.iter().filter_map(Value::as_str).map(str::to_string).collect())
                    .unwrap_or_default(),
                ..Batch::default()
            });
            continue;
        }
        let Some(b) = batches.iter_mut().find(|b| b.id == n("batch") && b.id > 0) else { continue };
        match e.event.as_str() {
            "approval_recorded" => {
                b.approvals.push(json!({"approver": s("approver"), "key": s("key"), "seq": e.seq, "time": e.time, "via": e.via}));
                if b.approvals.len() as u64 >= b.quorum {
                    b.state = "approved".to_string();
                }
            }
            "gate_passed" => {
                b.state = if s("stage") == "psbt" { "psbt_allowed" } else { "broadcast_allowed" }.to_string();
                if s("stage") == "broadcast" {
                    b.wtxid = Some(s("wtxid"));
                }
            }
            "psbt_created" => {
                b.state = "psbt_created".to_string();
                b.psbt_sha256 = Some(s("psbt_sha256"));
            }
            "broadcast" => b.state = "broadcast".to_string(),
            "confirmed" => {
                b.state = "confirmed".to_string();
                b.confirmed = Some(json!({"height": n("height"), "block_hash": s("block_hash"), "confirmations": n("confirmations")}));
            }
            "after_checked" => {
                b.state = "verified".to_string();
                b.after = Some(json!({"after_sha256": s("after_sha256"), "by_level": d.get("by_level").cloned().unwrap_or(Value::Null)}));
            }
            "approval_refused" | "gate_refused" | "record_refused" => b.refused_attempts += 1,
            _ => {}
        }
    }
    batches
}

/// Appends entries under the lock, chained to the head it was given.
struct Writer<'a> {
    ctx: &'a Ctx,
    head: Entry,
}

impl Writer<'_> {
    fn append(&mut self, event: &str, data: Value) -> Result<Entry, Fail> {
        let kp = self.ctx.log_key.as_ref().ok_or(Fail::WritesDisabled)?;
        // The time never goes backwards in the log, even if the clock does.
        let t = now_unix().max(parse_rfc3339(&self.head.time).unwrap_or(0));
        let e = Entry::new_signed(
            kp,
            self.head.seq + 1,
            fmt_rfc3339(t),
            self.head.hash.clone(),
            self.ctx.policy.sha256.clone(),
            self.ctx.via,
            event,
            data,
        );
        log::append(&log_path(&self.ctx.dir), &e)?;
        self.head = e.clone();
        Ok(e)
    }
}

fn plan_path(ctx: &Ctx, digest: &str) -> PathBuf {
    ctx.dir.join("plans").join(format!("{digest}.json"))
}

fn load_plan(ctx: &Ctx, digest: &str) -> Result<PlanInfo, Fail> {
    let plan = parse_plan(&read_json(&plan_path(ctx, digest).to_string_lossy())?)?;
    if plan.digest != digest {
        return Err(Fail::Internal(format!("the stored plan {digest} was changed")));
    }
    Ok(plan)
}

fn reasons(rules: &[Rule]) -> Vec<String> {
    rules.iter().filter(|r| !r.ok).map(|r| format!("{}: {}", r.rule, r.detail)).collect()
}

fn rules_json(rules: &[Rule]) -> Value {
    Value::Array(rules.iter().map(Rule::json).collect())
}

fn batch_param(params: &Value) -> Result<u64, Fail> {
    params.get("batch").and_then(Value::as_u64).ok_or(Fail::BadParams("params.batch: a batch number".to_string()))
}

const WRITES: [&str; 4] = ["addbatch", "approve", "gate", "record"];
const READS: [&str; 4] = ["getinfo", "listplan", "exportprogress", "verifylog"];

/// One method of the API (the command line calls the same).
pub fn dispatch(ctx: &Ctx, method: &str, params: &Value) -> Result<Value, Fail> {
    let write = WRITES.contains(&method);
    if !write && !READS.contains(&method) {
        return Err(Fail::NoMethod(method.to_string()));
    }
    if write && !ctx.writes {
        return Err(Fail::WritesDisabled);
    }
    let _lock = Lock::take(&ctx.dir)?;
    let text = std::fs::read_to_string(log_path(&ctx.dir)).map_err(|e| format!("audit.log: {e}"))?;
    let verified = log::verify_text(&text, &ctx.policy.log_key, &ctx.policy.sha256);
    match method {
        "getinfo" => return Ok(getinfo(ctx, &verified)),
        "verifylog" => return Ok(verifylog(ctx, &verified, params)),
        _ => {}
    }
    let entries = verified.map_err(|e| Fail::LogInvalid(format!("seq {}: {}", e.seq, e.why)))?;
    let batches = fold(&entries);
    let head = entries.last().cloned().ok_or(Fail::Internal("empty log".to_string()))?;
    let mut w = Writer { ctx, head };
    match method {
        "listplan" => listplan(ctx, &batches, &entries[0].hash, &w.head, params),
        "exportprogress" => exportprogress(ctx, &batches, &w.head, params),
        "addbatch" => addbatch(ctx, &batches, &mut w, params),
        "approve" => approve(ctx, &batches, &mut w, params, &entries[0].hash),
        "gate" => gate(ctx, &batches, &mut w, params),
        "record" => record(ctx, &batches, &mut w, params),
        _ => Err(Fail::NoMethod(method.to_string())),
    }
}

fn head_json(head: &Entry) -> Value {
    json!({"seq": head.seq, "hash": head.hash, "sig": head.sig, "time": head.time})
}

fn getinfo(ctx: &Ctx, verified: &Result<Vec<Entry>, log::LogError>) -> Value {
    let log = match verified {
        Ok(entries) => {
            let head = entries.last().map(head_json).unwrap_or(Value::Null);
            let id = entries.first().map(|e| e.hash.clone());
            json!({"ok": true, "log_id": id, "entries": entries.len(), "head": head, "batches": fold(entries).len()})
        }
        Err(e) => json!({"ok": false, "error": {"seq": e.seq, "why": e.why}}),
    };
    json!({
        "api": "k3-rpc/0",
        "tool": TOOL,
        "network": ctx.policy.file.policy.network,
        "policy": {"name": ctx.policy.file.policy.name, "sha256": ctx.policy.sha256},
        "log_key": xonly_hex(&ctx.policy.log_key),
        "log": log,
        "writes": ctx.writes,
    })
}

fn verifylog(ctx: &Ctx, verified: &Result<Vec<Entry>, log::LogError>, params: &Value) -> Value {
    match verified {
        Ok(entries) => {
            let mut v = json!({"ok": true, "entries": entries.len(), "head": entries.last().map(head_json)});
            if let Some(export) = params.get("head") {
                match log::check_head(entries, export, &ctx.policy.log_key) {
                    Ok(seq) => v["export_head"] = json!({"ok": true, "seq": seq}),
                    Err(e) => {
                        v["ok"] = json!(false);
                        v["error"] = json!({"seq": e.seq, "why": e.why});
                    }
                }
            }
            v
        }
        Err(e) => json!({"ok": false, "error": {"seq": e.seq, "why": e.why}}),
    }
}

fn plan_view(plan: &PlanInfo) -> Value {
    let j = &plan.json;
    json!({
        "digest": plan.digest,
        "txid": plan.txid.to_string(),
        "network": plan.network,
        "exposure_report": j.get("report").cloned().unwrap_or(Value::Null),
        "total_sats": plan.total_in,
        "fee_sats": plan.fee,
        "feerate_sat_vb": plan.feerate,
        "inputs": plan.inputs.iter().map(|i| json!({
            "outpoint": i.outpoint.to_string(), "value_sats": i.prevout.value.to_sat(), "level": i.level, "address": i.address,
        })).collect::<Vec<_>>(),
        "outputs": plan.outputs.iter().enumerate().map(|(n, o)| json!({
            "vout": n, "address": o.address, "value_sats": o.txout.value.to_sat(), "derivation_index": o.derivation_index,
        })).collect::<Vec<_>>(),
        "kept": j.get("kept").cloned().unwrap_or(json!([])),
        "unsupported": j.get("unsupported").cloned().unwrap_or(json!([])),
        "warnings": j.get("warnings").cloned().unwrap_or(json!([])),
    })
}

fn listplan(ctx: &Ctx, batches: &[Batch], log_id: &str, head: &Entry, params: &Value) -> Result<Value, Fail> {
    let only = params.get("batch").and_then(Value::as_u64);
    let mut out = Vec::new();
    for b in batches.iter().filter(|b| only.is_none_or(|o| o == b.id)) {
        let plan = load_plan(ctx, &b.plan_digest)?;
        out.push(json!({
            "batch": b.id,
            "state": b.state,
            "quorum": b.quorum,
            "approvals": b.approvals.iter().map(|a| a["approver"].clone()).collect::<Vec<_>>(),
            "reasons": b.reasons,
            "plan": plan_view(&plan),
        }));
    }
    if only.is_some() && out.is_empty() {
        return Err(Fail::BadParams("no such batch".to_string()));
    }
    Ok(json!({
        "policy": {"name": ctx.policy.file.policy.name, "sha256": ctx.policy.sha256},
        "log_id": log_id,
        "log_head": {"seq": head.seq, "hash": head.hash},
        "batches": out,
    }))
}

fn addbatch(ctx: &Ctx, batches: &[Batch], w: &mut Writer, params: &Value) -> Result<Value, Fail> {
    let plan_v = params.get("plan").ok_or(Fail::BadParams("params.plan: a k2-plan/0 document".to_string()))?;
    let plan = parse_plan(plan_v).map_err(Fail::BadParams)?;
    if let Some(b) = batches.iter().find(|b| b.plan_digest == plan.digest && b.state != "refused") {
        return Err(Fail::Refused(format!("this plan is batch {} already", b.id), json!({"batch": b.id})));
    }
    let id = batches.len() as u64 + 1;
    let rules = ctx.policy.evaluate(&plan, Stage::Add, now_unix());
    let quorum = ctx.policy.quorum_for(plan.total_in);
    let path = plan_path(ctx, &plan.digest);
    if !path.exists() {
        write_bytes(&path.to_string_lossy(), pretty(plan_v).as_bytes())?;
    }
    let mut data = json!({
        "batch": id,
        "plan_digest": plan.digest,
        "txid": plan.txid.to_string(),
        "inputs": plan.inputs.len(),
        "total_sats": plan.total_in,
        "fee_sats": plan.fee,
        "outputs": plan.outputs.iter().map(|o| json!({"address": o.address, "value_sats": o.txout.value.to_sat()})).collect::<Vec<_>>(),
        "quorum": quorum,
        "rules": rules_json(&rules),
    });
    let why = reasons(&rules);
    if why.is_empty() {
        let e = w.append("batch_added", data)?;
        return Ok(json!({"batch": id, "state": "pending_approval", "quorum": quorum, "approvals": 0, "log_seq": e.seq}));
    }
    data["reasons"] = json!(why);
    let e = w.append("batch_refused", data)?;
    Err(Fail::Refused(
        format!("batch {id} refused by the policy: {}", why.join("; ")),
        json!({"batch": id, "reasons": why, "rules": rules_json(&rules), "log_seq": e.seq}),
    ))
}

fn approve(ctx: &Ctx, batches: &[Batch], w: &mut Writer, params: &Value, log_id: &str) -> Result<Value, Fail> {
    let a = params.get("approval").ok_or(Fail::BadParams("params.approval: a k3-approval/0 document".to_string()))?;
    if a.get("format").and_then(Value::as_str) != Some(approval::FORMAT) {
        return Err(Fail::BadParams("params.approval is not a k3-approval/0 document".to_string()));
    }
    let bid = a.get("batch").and_then(Value::as_u64).ok_or(Fail::BadParams("approval: no batch".to_string()))?;
    let key_hex = a.get("approver_key").and_then(Value::as_str).unwrap_or("");
    let stmt = a.get("statement").and_then(Value::as_str).unwrap_or("");
    let sig = a.get("signature").and_then(Value::as_str).unwrap_or("");
    let check = || -> Result<(String, &Batch, String), String> {
        let b = batches.iter().find(|b| b.id == bid).ok_or("no such batch")?;
        if b.state != "pending_approval" {
            return Err(format!("batch {bid} is {}, not waiting for approvals", b.state));
        }
        let key = xonly(key_hex, "approver key").map_err(|_| "the approver key is not a public key")?;
        let name = ctx.policy.approver_name(&key).ok_or("this key is not an approver of the policy")?.to_string();
        let plan = load_plan(ctx, &b.plan_digest).map_err(|f| f.message())?;
        let expected = approval::statement(&ctx.policy.sha256, log_id, bid, &plan);
        if stmt != expected {
            return Err("the statement signed is not this batch's (another plan, batch, policy, log or amount)".to_string());
        }
        if !approval::verify(&key, sig, &expected) {
            return Err("the signature does not verify".to_string());
        }
        if b.approvals.iter().any(|x| x["key"] == key_hex) {
            return Err(format!("{name} has approved this batch already"));
        }
        Ok((name, b, expected))
    };
    match check() {
        Ok((name, b, expected)) => {
            let count = b.approvals.len() as u64 + 1;
            let e = w.append(
                "approval_recorded",
                json!({"batch": bid, "approver": name, "key": key_hex, "statement_sha256": approval::statement_sha256(&expected),
                       "signature": sig, "count": count, "quorum": b.quorum}),
            )?;
            let state = if count >= b.quorum { "approved" } else { "pending_approval" };
            Ok(json!({"batch": bid, "approver": name, "approvals": count, "quorum": b.quorum, "state": state, "log_seq": e.seq}))
        }
        Err(why) => {
            let e = w.append("approval_refused", json!({"batch": bid, "approver_key": key_hex, "reason": why}))?;
            Err(Fail::Refused(format!("approval refused: {why}"), json!({"batch": bid, "reason": why, "log_seq": e.seq})))
        }
    }
}

fn gate(ctx: &Ctx, batches: &[Batch], w: &mut Writer, params: &Value) -> Result<Value, Fail> {
    let bid = batch_param(params)?;
    let b = batches.iter().find(|b| b.id == bid).ok_or(Fail::BadParams("no such batch".to_string()))?;
    let stage_name = params.get("stage").and_then(Value::as_str).unwrap_or("");
    let (stage, needs, next) = match stage_name {
        "psbt" => (Stage::Psbt, "approved", "psbt_allowed"),
        "broadcast" => (Stage::Broadcast, "psbt_created", "broadcast_allowed"),
        _ => return Err(Fail::BadParams("params.stage: psbt or broadcast".to_string())),
    };
    if b.state == "refused" {
        return Err(Fail::Refused(format!("batch {bid} was refused by the policy"), json!({"batch": bid})));
    }
    let plan = load_plan(ctx, &b.plan_digest)?;
    let mut rules = ctx.policy.evaluate(&plan, stage, now_unix());
    let names: Vec<String> = b.approvals.iter().filter_map(|a| a["approver"].as_str().map(str::to_string)).collect();
    rules.push(Rule {
        rule: "approvals",
        ok: b.approvals.len() as u64 >= b.quorum,
        detail: format!("{} of {} ({})", b.approvals.len(), b.quorum, names.join(", ")),
    });
    rules.push(Rule { rule: "batch state", ok: b.state == needs, detail: format!("batch {bid} is {}, needs {needs}", b.state) });
    let mut extra = json!({});
    if stage == Stage::Broadcast {
        let tx_hex = params.get("tx_hex").and_then(Value::as_str).unwrap_or("");
        let tx: Option<Transaction> = Vec::<u8>::from_hex(tx_hex.trim()).ok().and_then(|raw| deserialize(&raw).ok());
        let same = tx.as_ref().is_some_and(|t| t.compute_txid() == plan.txid);
        rules.push(Rule {
            rule: "transaction is the approved plan's",
            ok: same,
            detail: match &tx {
                Some(t) => format!("txid {}, approved {}", t.compute_txid(), plan.txid),
                None => "params.tx_hex is not a transaction".to_string(),
            },
        });
        let signed = tx.as_ref().is_some_and(|t| t.input.iter().all(|i| !i.witness.is_empty()));
        rules.push(Rule { rule: "every input carries a witness", ok: signed, detail: String::new() });
        let rep = params.get("finalize_report").cloned().unwrap_or(Value::Null);
        let rep_ok = rep.get("ok") == Some(&json!(true))
            && rep.get("txid").and_then(Value::as_str) == Some(plan.txid.to_string().as_str())
            && rep.get("checks").and_then(Value::as_array).is_some_and(|c| !c.is_empty() && c.iter().all(|x| x["ok"] == true));
        rules.push(Rule {
            rule: "finaliser's checks passed (k2 finalize)",
            ok: rep_ok,
            detail: format!("{} checks", rep.get("checks").and_then(Value::as_array).map_or(0, Vec::len)),
        });
        if let Some(t) = &tx {
            extra = json!({"txid": t.compute_txid().to_string(), "wtxid": t.compute_wtxid().to_string(),
                           "tx_sha256": sha256_hex(&serialize(t)), "vsize": t.vsize()});
        }
    }
    let why = reasons(&rules);
    let mut data = json!({"batch": bid, "stage": stage_name, "rules": rules_json(&rules)});
    if let (Some(d), Some(x)) = (data.as_object_mut(), extra.as_object()) {
        d.extend(x.clone());
    }
    if why.is_empty() {
        let e = w.append("gate_passed", data)?;
        return Ok(json!({"batch": bid, "stage": stage_name, "allowed": true, "state": next, "log_seq": e.seq}));
    }
    data["reasons"] = json!(why);
    let e = w.append("gate_refused", data)?;
    Err(Fail::Refused(
        format!("gate {stage_name} refused for batch {bid}: {}", why.join("; ")),
        json!({"batch": bid, "stage": stage_name, "reasons": why, "log_seq": e.seq}),
    ))
}

fn record(ctx: &Ctx, batches: &[Batch], w: &mut Writer, params: &Value) -> Result<Value, Fail> {
    let bid = batch_param(params)?;
    let b = batches.iter().find(|b| b.id == bid).ok_or(Fail::BadParams("no such batch".to_string()))?;
    let event = params.get("event").and_then(Value::as_str).unwrap_or("").to_string();
    let plan = load_plan(ctx, &b.plan_digest)?;
    let txid = plan.txid.to_string();
    let p_txid = params.get("txid").and_then(Value::as_str).unwrap_or("");
    let need = |state: &str| -> Result<(), String> {
        if b.state == state {
            Ok(())
        } else {
            Err(format!("batch {bid} is {}, the event {event} needs {state}", b.state))
        }
    };
    let result: Result<Value, String> = match event.as_str() {
        "psbt_created" => need("psbt_allowed").and_then(|_| {
            let raw = Vec::<u8>::from_hex(params.get("psbt_hex").and_then(Value::as_str).unwrap_or(""))
                .map_err(|_| "params.psbt_hex is not hex".to_string())?;
            let psbt = Psbt::deserialize(&raw).map_err(|_| "not a PSBT version 0".to_string())?;
            if serialize(&psbt.unsigned_tx) != serialize(&plan.tx) {
                return Err("the PSBT's unsigned transaction is not the approved plan's".to_string());
            }
            Ok(json!({"batch": bid, "psbt_sha256": sha256_hex(&raw), "psbt_bytes": raw.len(),
                      "inputs": psbt.inputs.len(), "outputs": psbt.outputs.len()}))
        }),
        "broadcast" => need("broadcast_allowed").and_then(|_| {
            if p_txid != txid {
                return Err(format!("txid {p_txid} is not the approved {txid}"));
            }
            Ok(json!({"batch": bid, "txid": txid}))
        }),
        "confirmed" => need("broadcast").and_then(|_| {
            let height = params.get("height").and_then(Value::as_u64).ok_or("params.height")?;
            let conf = params.get("confirmations").and_then(Value::as_u64).unwrap_or(0);
            let hash = params.get("block_hash").and_then(Value::as_str).unwrap_or("");
            if p_txid != txid || conf == 0 || hash.len() != 64 || Vec::<u8>::from_hex(hash).is_err() {
                return Err("a confirmation needs the approved txid, a block hash and at least 1 confirmation".to_string());
            }
            Ok(json!({"batch": bid, "txid": txid, "height": height, "block_hash": hash, "confirmations": conf}))
        }),
        "after_checked" => need("confirmed").and_then(|_| {
            let after = params.get("after").cloned().unwrap_or(Value::Null);
            if after.get("ok") != Some(&json!(true)) || after.get("txid").and_then(Value::as_str) != Some(txid.as_str()) {
                return Err("the check after (k2 after) did not pass for the approved txid".to_string());
            }
            Ok(json!({"batch": bid, "after_sha256": sha256_hex(canonical_json(&after).as_bytes()),
                      "moved_sats": after.get("moved_sats").cloned().unwrap_or(Value::Null),
                      "fee_sats": after.get("fee_sats").cloned().unwrap_or(Value::Null),
                      "by_level": after.get("by_level").cloned().unwrap_or(Value::Null)}))
        }),
        _ => return Err(Fail::BadParams("params.event: psbt_created, broadcast, confirmed or after_checked".to_string())),
    };
    match result {
        Ok(data) => {
            let e = w.append(&event, data)?;
            Ok(json!({"batch": bid, "event": event, "recorded": true, "log_seq": e.seq}))
        }
        Err(why) => {
            let e = w.append("record_refused", json!({"batch": bid, "event": event, "reason": why}))?;
            Err(Fail::Refused(format!("{event} refused: {why}"), json!({"batch": bid, "reason": why, "log_seq": e.seq})))
        }
    }
}

fn at_rest(after: &Option<Value>, when: &str) -> Value {
    let rows = after.as_ref().and_then(|a| a.get("by_level")).and_then(Value::as_array);
    rows.and_then(|r| r.iter().find(|x| x["level"] == "EXPOSED_AT_REST"))
        .and_then(|x| x.get(when))
        .and_then(|x| x.get("value_sats"))
        .cloned()
        .unwrap_or(Value::Null)
}

fn csv_field(v: &Value) -> String {
    let s = match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if s.contains([',', '"', '\n']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The progress of every batch, bound to the log's signed head (E4).
fn exportprogress(ctx: &Ctx, batches: &[Batch], head: &Entry, params: &Value) -> Result<Value, Fail> {
    let format = params.get("format").and_then(Value::as_str).unwrap_or("json");
    let rows: Vec<Value> = batches
        .iter()
        .map(|b| {
            json!({
                "batch": b.id, "state": b.state, "plan_digest": b.plan_digest, "txid": b.txid, "inputs": b.inputs,
                "total_sats": b.total_sats, "fee_sats": b.fee_sats, "quorum": b.quorum, "approvals": b.approvals,
                "psbt_sha256": b.psbt_sha256, "wtxid": b.wtxid, "confirmed": b.confirmed, "after": b.after,
                "reasons": b.reasons, "refused_attempts": b.refused_attempts,
            })
        })
        .collect();
    let sum = |f: &dyn Fn(&Batch) -> bool| batches.iter().filter(|b| f(b)).map(|b| b.total_sats).sum::<u64>();
    let mut export = json!({
        "format": "k3-progress/0",
        "network": ctx.policy.file.policy.network,
        "policy": {"name": ctx.policy.file.policy.name, "sha256": ctx.policy.sha256},
        "as_of": head.time,
        "log_head": {"seq": head.seq, "hash": head.hash, "sig": head.sig, "log_key": xonly_hex(&ctx.policy.log_key)},
        "batches": rows,
        "totals": {
            "batches": batches.len(),
            "refused": batches.iter().filter(|b| b.state == "refused").count(),
            "sats_moved_and_verified": sum(&|b| b.state == "verified"),
            "sats_confirmed": sum(&|b| b.state == "confirmed" || b.state == "verified"),
            "sats_in_progress": sum(&|b| !matches!(b.state.as_str(), "refused" | "confirmed" | "verified")),
        },
    });
    export["digest"] = json!(format!("sha256:{}", sha256_hex(canonical_json(&export).as_bytes())));
    match format {
        "json" => Ok(export),
        "csv" => {
            let cols = [
                "batch", "state", "txid", "total_sats", "fee_sats", "quorum", "approvals", "approvers", "psbt_sha256",
                "confirmed_height", "at_rest_sats_before", "at_rest_sats_after", "refused_attempts", "reasons", "log_seq",
                "log_head",
            ];
            let mut out = cols.join(",") + "\n";
            for b in batches {
                let approvers: Vec<String> =
                    b.approvals.iter().filter_map(|a| a["approver"].as_str().map(str::to_string)).collect();
                let row = [
                    json!(b.id),
                    json!(b.state),
                    json!(b.txid),
                    json!(b.total_sats),
                    json!(b.fee_sats),
                    json!(b.quorum),
                    json!(b.approvals.len()),
                    json!(approvers.join(" ")),
                    json!(b.psbt_sha256),
                    b.confirmed.as_ref().map(|c| c["height"].clone()).unwrap_or(Value::Null),
                    at_rest(&b.after, "before"),
                    at_rest(&b.after, "after"),
                    json!(b.refused_attempts),
                    json!(b.reasons.join("; ")),
                    json!(head.seq),
                    json!(head.hash),
                ];
                out += &(row.iter().map(csv_field).collect::<Vec<_>>().join(",") + "\n");
            }
            Ok(json!({"format": "csv", "log_head": {"seq": head.seq, "hash": head.hash}, "content": out}))
        }
        _ => Err(Fail::BadParams("params.format: json or csv".to_string())),
    }
}
