//! The migration commands of milestone 2 and the custodian's gate: the files read and written, the
//! messages printed. The operations themselves are bmk-ops', shared with the local API.

use std::io::Write as _;
use std::path::PathBuf;

use bmk_ops::migrate::{PlanFile, PlanRequest};
use clap::Args;
use serde_json::{json, Value};

use crate::{
    fail, read_limited, read_text, shown, Failure, EXIT_FACTS, EXIT_INPUT, EXIT_OUTPUT, EXIT_USAGE, MAX_FACTS_BYTES,
    MAX_LIST_BYTES,
};

/// A check before broadcast (`bmk finalize`) or after it (`bmk after`) failed.
pub(crate) const EXIT_CHECKS: u8 = bmk_ops::EXIT_CHECKS;

fn ops(f: bmk_ops::Failure) -> Failure {
    fail(f.code, f.message)
}

fn json_of(path: &std::path::Path, limit: u64, what: &str, code: u8) -> Result<Value, Failure> {
    let (text, _) = read_text(path, limit, what, code)?;
    bmk_ops::json_text(&text, what, code).map_err(ops)
}

#[derive(Args)]
pub(crate) struct PlanArgs {
    /// The JSON report `bmk scan` wrote for the wallet (its digest is checked).
    #[arg(long, value_name = "PATH")]
    report: PathBuf,
    /// The chain facts that report was computed from; a complete history proves a destination fresh.
    #[arg(long, value_name = "PATH")]
    facts: PathBuf,
    /// Network: bitcoin, testnet, testnet4, signet or regtest.
    #[arg(long, value_name = "NETWORK")]
    network: String,
    /// A public descriptor of the wallet, as given to `bmk scan` (repeatable).
    #[arg(long = "descriptor", value_name = "DESCRIPTOR")]
    descriptors: Vec<String>,
    /// The destination: a ranged, hash-committed descriptor (wpkh, sh(wpkh), wsh, sh(wsh), pkh) that
    /// the same scan derived. tr() is refused.
    #[arg(long, value_name = "DESCRIPTOR")]
    destination: String,
    /// The fee rate, in sat/vB.
    #[arg(long, value_name = "SAT_PER_VB")]
    fee_rate: u64,
    /// The most one transaction may pay, in sats.
    #[arg(long, value_name = "SATS")]
    max_fee: u64,
    /// One transaction per BIP 329 cluster, instead of one for every output.
    #[arg(long)]
    per_cluster: bool,
    /// Move outputs of 1,000 sats or less too (they may carry an inscription or a rune).
    #[arg(long)]
    include_small: bool,
    /// BIP 329 labels (JSON lines): the label of an address or of an output is its cluster.
    #[arg(long, value_name = "PATH")]
    labels: Option<PathBuf>,
    /// Where to write the plan (JSON).
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

pub(crate) fn run_plan(args: PlanArgs) -> Result<(), Failure> {
    bmk_ops::migrate::precheck_plan(&args.network, args.fee_rate).map_err(ops)?;
    let report = json_of(&args.report, MAX_FACTS_BYTES, "report", EXIT_INPUT)?;
    let facts = json_of(&args.facts, MAX_FACTS_BYTES, "facts file", EXIT_FACTS)?;
    let labels = match &args.labels {
        Some(path) => Some(read_text(path, MAX_LIST_BYTES, "labels file", EXIT_INPUT)?.0),
        None => None,
    };
    let result = bmk_ops::migrate::plan(&PlanRequest {
        network: &args.network,
        report: &report,
        facts: &facts,
        descriptors: &args.descriptors,
        destination: &args.destination,
        fee_rate: args.fee_rate,
        max_fee: args.max_fee,
        per_cluster: args.per_cluster,
        include_small: args.include_small,
        labels: labels.as_deref(),
    })
    .map_err(ops)?;
    let mut text = serde_json::to_string_pretty(&result.value).expect("a plan always serializes");
    text.push('\n');
    std::fs::write(&args.out, text)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the plan to {}: {e}", shown(&args.out))))?;
    let mut err = std::io::stderr();
    let _ = writeln!(
        err,
        "plan: {} transaction(s), {} output(s) moving, {} kept; digest {}",
        result.transactions,
        result.moving,
        result.kept,
        result.value["digest"].as_str().unwrap_or_default()
    );
    for w in &result.warnings {
        let _ = writeln!(err, "warning: {w}");
    }
    Ok(())
}

fn read_plan(path: &std::path::Path) -> Result<PlanFile, Failure> {
    bmk_ops::migrate::read_plan(json_of(path, MAX_FACTS_BYTES, "plan", EXIT_INPUT)?).map_err(ops)
}

/// The custodian mode (lot M4): a policy the plan must hold to, approved by its quorum, before
/// anything is written; and the audit log the steps are appended to.
#[derive(Args)]
pub(crate) struct CustodyArgs {
    /// A custodian's policy (custody-policy/1): the plan must hold to it, the policy and the plan
    /// each approved by their quorum, before anything is written.
    #[arg(long, value_name = "PATH")]
    policy: Option<PathBuf>,
    /// The approvals of the policy and of the plan (lines written by bmk-custody approve).
    #[arg(long, value_name = "PATH")]
    approvals: Option<PathBuf>,
    /// The custodian's audit log: each check and each step is appended to it.
    #[arg(long, value_name = "PATH")]
    log: Option<PathBuf>,
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Appends an event to the custodian's log, if one was given.
fn custody_log(c: &CustodyArgs, policy: &bmk_custody::policy::Policy, event: Value) -> Result<(), Failure> {
    let Some(path) = &c.log else { return Ok(()) };
    let current = match std::fs::metadata(path) {
        Ok(_) => read_text(path, MAX_FACTS_BYTES, "log", EXIT_INPUT)?.0,
        Err(_) => String::new(),
    };
    let line = bmk_custody::log::next_line(&current, now(), &policy.digest, &event).map_err(|e| fail(EXIT_INPUT, e))?;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot open the log {}: {e}", shown(path))))?;
    writeln!(f, "{line}").map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the log {}: {e}", shown(path))))
}

/// Holds the plan to the custodian's policy, when one is given: every check, the policy's quorum
/// and the plan's. Refused, nothing is written (the refusal is logged).
fn custody_gate(c: &CustodyArgs, plan: &Value, step: &str) -> Result<Option<bmk_custody::policy::Policy>, Failure> {
    let Some(policy_path) = &c.policy else {
        if c.approvals.is_some() || c.log.is_some() {
            return Err(fail(EXIT_USAGE, "--approvals and --log go with --policy"));
        }
        return Ok(None);
    };
    let approvals_path = c.approvals.as_ref().ok_or_else(|| fail(EXIT_USAGE, "--policy needs --approvals"))?;
    let bytes = read_limited(policy_path, MAX_LIST_BYTES, "policy", EXIT_INPUT)?;
    let approvals = read_text(approvals_path, MAX_LIST_BYTES, "approvals file", EXIT_INPUT)?.0;
    let (policy, e) = bmk_ops::custody::check(&bytes, &approvals, plan, now()).map_err(ops)?;
    let mut err = std::io::stderr();
    for line in bmk_ops::custody::report_lines(&e) {
        let _ = writeln!(err, "{line}");
    }
    custody_log(c, &policy, bmk_ops::custody::checked_event(&e, step))?;
    if !e.ok() {
        return Err(fail(
            EXIT_CHECKS,
            format!("the plan is not allowed by the custodian's policy: nothing written ({step})"),
        ));
    }
    Ok(Some(policy))
}

#[derive(Args)]
pub(crate) struct PsbtArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// The full previous transactions of the plan's inputs, one hex transaction per line (from the
    /// person's node: `bitcoin-cli getrawtransaction TXID`). Every input but a Taproot one needs
    /// its own: a signer proves the amount of a segwit v0 input only with it.
    #[arg(long = "prev-txs", value_name = "PATH")]
    prev_txs: Option<PathBuf>,
    /// The signer: coldcard-q, coldcard-mk4, keystone-3-pro, passport, jade, seedsigner, krux,
    /// sparrow or bitcoin-core. It decides the PSBT version and the QR code written.
    #[arg(long, value_name = "NAME")]
    signer: String,
    /// The directory to write tx-N.psbt (binary), tx-N.psbt.txt (base64) and the QR parts in.
    #[arg(long = "out-dir", value_name = "PATH")]
    out_dir: PathBuf,
    #[command(flatten)]
    custody: CustodyArgs,
}

pub(crate) fn run_psbt(args: PsbtArgs) -> Result<(), Failure> {
    let plan = read_plan(&args.plan)?;
    let custody = custody_gate(&args.custody, &plan.value, "psbt")?;
    let signer = bmk_ops::migrate::signer(&args.signer).map_err(ops)?;
    let prevs = match &args.prev_txs {
        Some(path) => Some(read_text(path, MAX_FACTS_BYTES, "previous transactions file", EXIT_INPUT)?.0),
        None => None,
    };
    let written = bmk_ops::migrate::psbts(&plan, prevs.as_deref(), signer).map_err(ops)?;
    std::fs::create_dir_all(&args.out_dir)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot create {}: {e}", shown(&args.out_dir))))?;
    let write = |name: String, bytes: &[u8]| {
        let path = args.out_dir.join(&name);
        std::fs::write(&path, bytes).map_err(|e| fail(EXIT_OUTPUT, format!("cannot write {}: {e}", shown(&path))))
    };
    for (n, w) in written.iter().enumerate() {
        write(format!("tx-{n}.psbt"), &w.bytes)?;
        write(format!("tx-{n}.psbt.txt"), format!("{}\n", bmk_transport::to_base64(&w.bytes)).as_bytes())?;
        if let Some((kind, parts)) = &w.qr {
            write(format!("tx-{n}.{kind}.txt"), format!("{}\n", parts.join("\n")).as_bytes())?;
        }
        let _ = writeln!(
            std::io::stderr(),
            "tx-{n}: {} input(s), PSBT version 0 for {}, {} bytes",
            w.inputs,
            signer.name(),
            w.bytes.len()
        );
    }
    if let Some(policy) = &custody {
        custody_log(
            &args.custody,
            policy,
            json!({ "kind": "psbts-written", "plan": plan.value["digest"], "signer": signer.name(), "transactions": plan.txs.len() }),
        )?;
    }
    Ok(())
}

/// A signer's answer, from a file: binary, base64 or hex, or the parts of a UR or BBQr code one per
/// line; always given back as a version 0 PSBT.
fn read_answer(path: &std::path::Path) -> Result<bitcoin::psbt::Psbt, Failure> {
    let bytes = crate::read_limited(path, MAX_FACTS_BYTES, "answer", EXIT_INPUT)?;
    bmk_ops::migrate::answer(&bytes).map_err(|e| fail(EXIT_INPUT, format!("answer {} refused: {e}", shown(path))))
}

#[derive(Args)]
pub(crate) struct FinalizeArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// Which transaction of the plan (tx-N).
    #[arg(long, value_name = "N", default_value_t = 0)]
    transaction: usize,
    /// The PSBT `bmk psbt` wrote for it (tx-N.psbt).
    #[arg(long, value_name = "PATH")]
    psbt: PathBuf,
    /// A signer's answer (repeatable, one per cosigner): a PSBT file, base64 or hex, or UR or BBQr
    /// parts one per line.
    #[arg(long = "answer", value_name = "PATH")]
    answers: Vec<PathBuf>,
    /// Where to write the finalized transaction (hex), for `testmempoolaccept` then broadcast.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
    #[command(flatten)]
    custody: CustodyArgs,
}

pub(crate) fn run_finalize(args: FinalizeArgs) -> Result<(), Failure> {
    let plan = read_plan(&args.plan)?;
    if plan.txs.get(args.transaction).is_none() {
        return Err(fail(EXIT_USAGE, format!("the plan has no transaction {}", args.transaction)));
    }
    if args.answers.is_empty() {
        return Err(fail(EXIT_USAGE, "give at least one --answer"));
    }
    let custody = custody_gate(&args.custody, &plan.value, "finalize")?;
    let ours = read_answer(&args.psbt)?;
    let answers = args.answers.iter().map(|a| read_answer(a)).collect::<Result<Vec<_>, _>>()?;
    let mut err = std::io::stderr();
    let done = bmk_ops::migrate::finalize(&plan, args.transaction, &ours, &answers).map_err(ops)?;
    let hex = format!("{}\n", bitcoin::consensus::encode::serialize_hex(&done.tx));
    std::fs::write(&args.out, hex).map_err(|e| fail(EXIT_OUTPUT, format!("cannot write {}: {e}", shown(&args.out))))?;
    let _ = writeln!(
        err,
        "finalized: txid {}, {} checks held, {} signature(s) kept",
        done.tx.compute_txid(),
        done.checks.len(),
        done.signed.len()
    );
    if let Some(policy) = &custody {
        custody_log(
            &args.custody,
            policy,
            json!({
                "kind": "finalized",
                "plan": plan.value["digest"],
                "transaction": args.transaction,
                "txid": done.tx.compute_txid().to_string(),
            }),
        )?;
    }
    for note in &done.ignored {
        let _ = writeln!(err, "ignored: {note}");
    }
    let _ = writeln!(err, "next: bitcoin-cli testmempoolaccept, then sendrawtransaction, on your own node");
    Ok(())
}

#[derive(Args)]
pub(crate) struct AfterArgs {
    /// The plan written by `bmk plan`.
    #[arg(long, value_name = "PATH")]
    plan: PathBuf,
    /// The report `bmk scan` wrote before the migration (the one the plan was made from).
    #[arg(long, value_name = "PATH")]
    before: PathBuf,
    /// A report `bmk scan` wrote after the migration's transactions confirmed.
    #[arg(long, value_name = "PATH")]
    after: PathBuf,
    /// The confirmations each planned output needs.
    #[arg(long = "min-confirmations", value_name = "N", default_value_t = 6)]
    min_confirmations: u64,
}

pub(crate) fn run_after(args: AfterArgs) -> Result<(), Failure> {
    let plan = read_plan(&args.plan)?;
    let before = json_of(&args.before, MAX_FACTS_BYTES, "report before", EXIT_INPUT)?;
    let after = json_of(&args.after, MAX_FACTS_BYTES, "report after", EXIT_INPUT)?;
    let v = bmk_ops::migrate::after(&plan, &before, &after, args.min_confirmations).map_err(ops)?;
    let mut err = std::io::stderr();
    for c in &v.checks {
        let _ = writeln!(err, "{} {}: {}", if c.ok { "ok  " } else { "FAIL" }, c.name, c.detail);
    }
    for l in &v.levels {
        let _ = writeln!(
            err,
            "{}: {} output(s), {} sats before; {} output(s), {} sats after",
            l.level, l.before.0, l.before.1, l.after.0, l.after.1
        );
    }
    for d in &v.deposits_on_migrated_scripts {
        let _ = writeln!(err, "ALERT: {d} was paid to a script the plan migrated: its key is exposed, move it too");
    }
    if v.ok() {
        Ok(())
    } else {
        Err(fail(EXIT_CHECKS, "the migration is not complete or a migrated script received coins"))
    }
}
