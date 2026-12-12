//! The custodian's check (lot M4): a plan held to a policy, with the approvals given, at a time.

use bmk_custody::engine::Evaluation;
use bmk_custody::policy::Policy;
use serde_json::{json, Value};

use crate::{fail, Failure, EXIT_INPUT};

/// The policy read from its file's bytes, and the evaluation of the plan at the Unix time `at`.
pub fn check(policy: &[u8], approvals: &str, plan: &Value, at: u64) -> Result<(Policy, Evaluation), Failure> {
    let policy = bmk_custody::policy::parse(policy).map_err(|e| fail(EXIT_INPUT, e))?;
    let approvals = bmk_custody::approval::parse_file(approvals).map_err(|e| fail(EXIT_INPUT, e))?;
    let evaluation = bmk_custody::engine::evaluate(&policy, &approvals, plan, at).map_err(|e| fail(EXIT_INPUT, e))?;
    Ok((policy, evaluation))
}

/// The log event of a check, made at `step` (psbt, finalize or check).
pub fn checked_event(e: &Evaluation, step: &str) -> Value {
    json!({
        "kind": "plan-checked",
        "step": step,
        "plan": e.plan_digest,
        "ok": e.ok(),
        "approved_by": e.plan_quorum.approved_by,
        "failed": e.checks.iter().filter(|k| !k.ok).map(|k| k.name).collect::<Vec<_>>(),
    })
}

/// The lines `bmk` prints for an evaluation: the failed checks, then the two quorums.
pub fn report_lines(e: &Evaluation) -> Vec<String> {
    let mut out: Vec<String> =
        e.checks.iter().filter(|k| !k.ok).map(|k| format!("FAIL {}: {}", k.name, k.detail)).collect();
    for (what, q) in [("policy", &e.policy_quorum), ("plan", &e.plan_quorum)] {
        out.push(format!(
            "{} {what} approved by {} of {} needed: {}",
            if q.met() { "ok  " } else { "FAIL" },
            q.approved_by.len(),
            q.needed,
            q.approved_by.join(", ")
        ));
    }
    out
}
