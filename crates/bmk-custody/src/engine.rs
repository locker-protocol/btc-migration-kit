//! A plan held to a policy (E1), before its PSBTs are written and before its transactions are
//! broadcast. Every check is reported, held or not; the plan passes only when all hold.

use bitcoin::hex::{DisplayHex, FromHex};
use serde_json::{json, Value};

use crate::approval::{quorum, Approval, Quorum, Subject};
use crate::policy::{in_window, normalize_descriptor, Policy};

/// One check of a plan against the policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

/// The evaluation of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evaluation {
    pub checks: Vec<Check>,
    pub policy_quorum: Quorum,
    pub plan_quorum: Quorum,
    /// The plan's digest, hex.
    pub plan_digest: String,
}

impl Evaluation {
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.ok) && self.policy_quorum.met() && self.plan_quorum.met()
    }
}

/// The 32 bytes of a plan's `digest` member, after checking it is the digest of the plan's content.
pub fn plan_digest(plan: &Value) -> Result<[u8; 32], String> {
    if plan["format"] != "migration-plan/1" {
        return Err("not a migration-plan/1 file".to_string());
    }
    if !bmk_plan::digest_holds(plan) {
        return Err("its digest is not the SHA-256 of its content: it was changed after it was made".to_string());
    }
    <[u8; 32]>::from_hex(plan["digest"].as_str().unwrap_or_default())
        .map_err(|_| "its digest is not 32 bytes of hex".to_string())
}

/// Holds `plan` to `policy` at the Unix time `at`, with the approvals given for the policy and the
/// plan.
pub fn evaluate(policy: &Policy, approvals: &[Approval], plan: &Value, at: u64) -> Result<Evaluation, String> {
    let digest = plan_digest(plan).map_err(|e| format!("plan refused: {e}"))?;
    let mut checks = Vec::new();
    let mut add = |name: &'static str, ok: bool, detail: String| checks.push(Check { name, ok, detail });
    let ctx = &plan["context"];

    let network = ctx["network"].as_str().unwrap_or_default();
    add("the plan is for the policy's network", network == policy.network.to_string(), network.to_string());

    let destination = ctx["destination"].as_str().unwrap_or_default();
    let normal = normalize_descriptor(destination, policy.network);
    let allowed = normal.as_ref().is_ok_and(|d| policy.allowed_destinations.contains(d));
    add(
        "the destination is one the policy allows",
        allowed,
        match &normal {
            Ok(d) => d.clone(),
            Err(e) => format!("{destination:?}: {e}"),
        },
    );

    let rate = ctx["fee_rate_sat_vb"].as_u64().unwrap_or(u64::MAX);
    add(
        "the fee rate is under the policy's",
        rate <= policy.limits.max_feerate_sat_vb,
        format!("{rate} sat/vB, at most {}", policy.limits.max_feerate_sat_vb),
    );

    let mut batch: u64 = 0;
    for (n, t) in plan["transactions"].as_array().into_iter().flatten().enumerate() {
        let moved: u64 = t["inputs"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| i["value_sats"].as_u64().unwrap_or(u64::MAX))
            .fold(0, u64::saturating_add);
        batch = batch.saturating_add(moved);
        add(
            "a transaction moves no more than the policy's limit",
            moved <= policy.limits.max_sats_per_tx,
            format!("transaction {n}: {moved} sats, at most {}", policy.limits.max_sats_per_tx),
        );
        let fee = t["fee_sats"].as_u64().unwrap_or(u64::MAX);
        add(
            "a transaction pays no more fee than the policy's limit",
            fee <= policy.limits.max_fee_sats_per_tx,
            format!("transaction {n}: {fee} sats, at most {}", policy.limits.max_fee_sats_per_tx),
        );
    }
    add(
        "the plan moves no more than the policy's limit per batch",
        batch <= policy.limits.max_sats_per_batch,
        format!("{batch} sats, at most {}", policy.limits.max_sats_per_batch),
    );

    let windows = &policy.limits.windows;
    add(
        "the time is within the policy's hours",
        windows.is_empty() || windows.iter().any(|w| in_window(w, at)),
        format!("Unix time {at}"),
    );

    let policy_quorum = quorum(&Subject::Policy(policy.digest), approvals, &policy.approvers, policy.policy_quorum);
    let plan_quorum = quorum(&Subject::Plan(digest), approvals, &policy.approvers, policy.plan_quorum);
    Ok(Evaluation { checks, policy_quorum, plan_quorum, plan_digest: digest.to_lower_hex_string() })
}

/// The audit log's event for an evaluation made at `step` (`check`, `psbt` or `finalize`): the same
/// from `bmk`, `bmk-custody` and the local API.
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
