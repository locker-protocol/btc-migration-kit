//! The custodian mode (lot M4a and M4b), five test classes: the policy file, the approvals and
//! their quorums, the plan held to the policy, the audit log, and the `bmk-custody` command.

use std::path::PathBuf;
use std::process::Command;
use std::str::FromStr;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_custody::approval::{message, parse_file, quorum, Approval, Subject};
use bmk_custody::engine::evaluate;
use bmk_custody::log::{checkpoint_event, checkpoint_message, head_of, next_line, verify};
use bmk_custody::policy::{in_window, parse, parse_window};
use bmk_custody::sha256;
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// Monday 2026-12-14 09:30 UTC, and Saturday 2026-12-12 00:00 UTC.
const MONDAY_0930: u64 = 1_797_240_600;
const SATURDAY: u64 = 1_797_033_600;

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn xonly(i: u8) -> String {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(i)).x_only_public_key().0.serialize().to_lower_hex_string()
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

fn destination() -> String {
    format!("wpkh({}/0/*)", tpub(2))
}

/// The policy of the tests: regtest, three approvers (keys 11, 12, 13), two for the policy and two
/// for a plan, weekdays 08:00 to 18:00.
fn policy_json() -> Value {
    json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": {
            "max_sats_per_tx": 100_000,
            "max_sats_per_batch": 150_000,
            "max_feerate_sat_vb": 50,
            "max_fee_sats_per_tx": 8_000,
            "windows_utc": ["Mon-Fri 08:00-18:00"],
        },
        "destinations": { "allowed_descriptors": [destination()] },
        "approvals": {
            "policy_quorum": 2,
            "plan_quorum": 2,
            "approvers": [
                { "name": "Treasury", "key": xonly(11) },
                { "name": "Risk", "key": xonly(12) },
                { "name": "Operations", "key": xonly(13) },
            ],
        },
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    (serde_json::to_string_pretty(v).expect("json") + "\n").into_bytes()
}

/// A plan moving `sats` (one output each, script `i` of the wallet), one transaction per cluster
/// when `split`, at `rate` sat/vB, with the context `bmk plan` writes.
fn plan(sats: &[u64], rate: u64, split: bool, network: &str, dest: &str) -> Value {
    let wallet = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", tpub(1))).expect("wallet");
    let candidates: Vec<Candidate> = sats
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let d = wallet.at_derivation_index(i as u32).expect("index");
            Candidate {
                outpoint: OutPoint { txid: Txid::from_byte_array([i as u8 + 1; 32]), vout: 0 },
                value: Amount::from_sat(*v),
                script_pubkey: d.script_pubkey(),
                level: Level::ExposedAtRest,
                descriptor: Some(d),
                cluster: Some(format!("c{i}")),
            }
        })
        .collect();
    let dest = Descriptor::<DescriptorPublicKey>::from_str(dest).expect("destination");
    let options = Options {
        fee_rate: FeeRate::from_sat_per_vb(rate).expect("rate"),
        max_fee: Amount::from_sat(1_000_000),
        grouping: if split { Grouping::OnePerCluster } else { Grouping::OneTransaction },
        include_small: false,
    };
    let p = bmk_plan::plan(&candidates, &Destination { descriptor: dest.clone(), first_fresh_index: 0 }, &options)
        .expect("plan");
    p.to_value_with(json!({
        "network": network,
        "report_digest": "sha256:00",
        "destination": dest.to_string(),
        "first_fresh_index": 0,
        "fee_rate_sat_vb": rate,
        "max_fee_sats": 1_000_000,
    }))
}

fn good_plan() -> Value {
    plan(&[40_000, 30_000], 2, false, "regtest", &destination())
}

fn digest_of(plan: &Value) -> [u8; 32] {
    bmk_custody::engine::plan_digest(plan).expect("digest")
}

/// Approvals of the policy by 11 and 12 and of the plan by 11 and 13.
fn approvals(policy_bytes: &[u8], plan: &Value) -> Vec<Approval> {
    let p = Subject::Policy(sha256(policy_bytes));
    let q = Subject::Plan(digest_of(plan));
    vec![
        Approval::sign(p, &secret(11)),
        Approval::sign(p, &secret(12)),
        Approval::sign(q, &secret(11)),
        Approval::sign(q, &secret(13)),
    ]
}

fn failed(policy_bytes: &[u8], plan: &Value, at: u64) -> Vec<&'static str> {
    let p = parse(policy_bytes).expect("policy");
    let e = evaluate(&p, &approvals(policy_bytes, plan), plan, at).expect("evaluation");
    e.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect()
}

#[test]
fn passing_a_plan_within_the_limits_approved_by_both_quorums_holds_to_the_policy() {
    let b = bytes(&policy_json());
    let p = parse(&b).expect("policy");
    assert_eq!((p.policy_quorum, p.plan_quorum, p.approvers.len()), (2, 2, 3));
    let plan = good_plan();
    let e = evaluate(&p, &approvals(&b, &plan), &plan, MONDAY_0930).expect("evaluation");
    assert!(e.ok(), "{:?}", e.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>());
    assert_eq!(e.policy_quorum.approved_by, vec!["Treasury", "Risk"]);
    assert_eq!(e.plan_quorum.approved_by, vec!["Treasury", "Operations"]);
    assert_eq!(e.plan_digest, plan["digest"].as_str().expect("digest"));
}

#[test]
fn passing_the_log_chains_its_entries_and_an_approver_s_checkpoint_holds() {
    let p = parse(&bytes(&policy_json())).expect("policy");
    let mut log = String::new();
    for (t, kind) in [(100, "plan-checked"), (101, "psbts-written"), (102, "finalized")] {
        log.push_str(&next_line(&log, t, &p.digest, &json!({ "kind": kind })).expect("line"));
        log.push('\n');
    }
    let head = head_of(&log);
    log.push_str(&next_line(&log, 103, &p.digest, &checkpoint_event(&head, &secret(12))).expect("line"));
    log.push('\n');
    let r = verify(&log, &p.approvers);
    assert!(r.ok(), "{:?}", r.problems);
    assert_eq!(r.entries, 4);
    assert_eq!(r.checkpoints, vec![(3, "Risk".to_string())]);
    assert_eq!(r.policies, vec![(0, p.digest.to_lower_hex_string())]);
    assert_eq!(r.head, head_of(&log));
}

#[test]
fn breaking_each_limit_of_the_policy_refuses_the_plan_by_name() {
    let b = bytes(&policy_json());
    let cases: Vec<(Value, u64, &str)> = vec![
        (
            plan(&[120_000], 2, false, "regtest", &destination()),
            MONDAY_0930,
            "a transaction moves no more than the policy's limit",
        ),
        (
            plan(&[80_000, 80_000], 2, true, "regtest", &destination()),
            MONDAY_0930,
            "the plan moves no more than the policy's limit per batch",
        ),
        (plan(&[40_000], 60, false, "regtest", &destination()), MONDAY_0930, "the fee rate is under the policy's"),
        (
            plan(&[40_000, 30_000, 20_000], 45, false, "regtest", &destination()),
            MONDAY_0930,
            "a transaction pays no more fee than the policy's limit",
        ),
        (good_plan(), SATURDAY, "the time is within the policy's hours"),
        (
            plan(&[40_000], 2, false, "regtest", &format!("wpkh({}/0/*)", tpub(9))),
            MONDAY_0930,
            "the destination is one the policy allows",
        ),
        (plan(&[40_000], 2, false, "signet", &destination()), MONDAY_0930, "the plan is for the policy's network"),
    ];
    for (plan, at, name) in cases {
        let f = failed(&b, &plan, at);
        assert_eq!(f, vec![name], "{name}");
    }
    // A plan changed after it was made is refused before any check.
    let mut changed = good_plan();
    changed["transactions"][0]["fee_sats"] = json!(1);
    let p = parse(&b).expect("policy");
    let err = evaluate(&p, &[], &changed, MONDAY_0930).expect_err("changed plan");
    assert!(err.contains("changed after it was made"), "{err}");
}

#[test]
fn breaking_a_quorum_short_a_bad_signature_an_unknown_key_or_a_repeat_does_not_count() {
    let b = bytes(&policy_json());
    let p = parse(&b).expect("policy");
    let plan = good_plan();
    let q = Subject::Plan(digest_of(&plan));
    let one = [Approval::sign(q, &secret(11))];
    assert!(!quorum(&q, &one, &p.approvers, 2).met(), "one of two");
    let twice = [Approval::sign(q, &secret(11)), Approval::sign(q, &secret(11))];
    assert_eq!(quorum(&q, &twice, &p.approvers, 2).approved_by, vec!["Treasury"], "an approver counts once");
    let mut bad = Approval::sign(q, &secret(12));
    bad.signature[5] ^= 1;
    let r = quorum(&q, &[Approval::sign(q, &secret(11)), bad], &p.approvers, 2);
    assert_eq!((r.approved_by.len(), r.invalid, r.met()), (1, 1, false));
    let r = quorum(&q, &[Approval::sign(q, &secret(11)), Approval::sign(q, &secret(99))], &p.approvers, 2);
    assert_eq!((r.unknown_keys, r.met()), (1, false));
    // An approval of the policy never counts for the plan.
    let policy_only = [
        Approval::sign(Subject::Policy(digest_of(&plan)), &secret(11)),
        Approval::sign(Subject::Policy(digest_of(&plan)), &secret(12)),
    ];
    assert!(!quorum(&q, &policy_only, &p.approvers, 2).met());
    // The whole evaluation: the policy approved, the plan by one approver only.
    let mut a = approvals(&b, &plan);
    a.pop();
    let e = evaluate(&p, &a, &plan, MONDAY_0930).expect("evaluation");
    assert!(e.checks.iter().all(|c| c.ok) && !e.ok());
}

#[test]
fn breaking_policy_files_that_say_something_else_than_they_seem_are_refused() {
    let mutate = |f: &dyn Fn(&mut Value)| {
        let mut v = policy_json();
        f(&mut v);
        parse(&bytes(&v)).expect_err("refused")
    };
    type Mutation = Box<dyn Fn(&mut Value)>;
    let cases: Vec<(Mutation, &str)> = vec![
        (Box::new(|v| v["limits"]["max_sats_per_txn"] = json!(1)), "unknown member"),
        (
            Box::new(|v| {
                v["limits"].as_object_mut().expect("o").remove("max_fee_sats_per_tx");
            }),
            "missing",
        ),
        (Box::new(|v| v["approvals"]["plan_quorum"] = json!(4)), "above the 3 approvers"),
        (Box::new(|v| v["approvals"]["policy_quorum"] = json!(0)), "not a positive integer"),
        (Box::new(|v| v["approvals"]["approvers"][2]["key"] = json!(xonly(11))), "one key is one approver"),
        (Box::new(|v| v["approvals"]["approvers"][1]["name"] = json!("Treasury")), "listed twice"),
        (Box::new(|v| v["limits"]["windows_utc"] = json!(["Mon-Fri 18:00-08:00"])), "before the end"),
        (Box::new(|v| v["limits"]["windows_utc"] = json!(["Weekdays 08:00-18:00"])), "expected days and hours"),
        (Box::new(|v| v["limits"]["max_sats_per_tx"] = json!(200_000)), "above max_sats_per_batch"),
        (Box::new(|v| v["destinations"]["allowed_descriptors"] = json!([])), "empty"),
        (Box::new(|v| v["network"] = json!("bitcoin")), "not of the policy's network"),
        (Box::new(|v| v["format"] = json!("custody-policy/2")), "expected custody-policy/1"),
    ];
    for (f, said) in cases {
        let e = mutate(&*f);
        assert!(e.contains(said), "{said}: {e}");
    }
    assert!(parse(b"{not json").expect_err("json").contains("not JSON"));
}

#[test]
fn breaking_a_changed_removed_or_reordered_log_line_and_a_foreign_checkpoint_are_found() {
    let p = parse(&bytes(&policy_json())).expect("policy");
    let mut log = String::new();
    for t in 0..4 {
        log.push_str(&next_line(&log, 100 + t, &p.digest, &json!({ "kind": "plan-checked", "n": t })).expect("line"));
        log.push('\n');
    }
    let lines: Vec<&str> = log.lines().collect();
    let changed = log.replacen("\"n\":1", "\"n\":7", 1);
    assert!(verify(&changed, &p.approvers).problems[0].starts_with("line 3:"), "the next line's prev breaks");
    let removed = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[3]);
    assert!(!verify(&removed, &p.approvers).ok());
    let swapped = format!("{}\n{}\n{}\n{}\n", lines[0], lines[2], lines[1], lines[3]);
    assert!(!verify(&swapped, &p.approvers).ok());
    let spaced = log.replacen("{\"event\"", "{ \"event\"", 1);
    assert!(verify(&spaced, &p.approvers).problems[0].contains("canonical"));
    let mut foreign = log.clone();
    foreign.push_str(&next_line(&log, 200, &p.digest, &checkpoint_event(&head_of(&log), &secret(99))).expect("line"));
    foreign.push('\n');
    assert!(verify(&foreign, &p.approvers).problems[0].contains("no approver holds"));
    let mut stale = log.clone();
    stale.push_str(&next_line(&log, 200, &p.digest, &checkpoint_event(&[7; 32], &secret(11))).expect("line"));
    stale.push('\n');
    assert!(verify(&stale, &p.approvers).problems[0].contains("does not hold"));
    let backwards = {
        let mut l = log.clone();
        l.push_str(&next_line(&log, 50, &p.digest, &json!({ "kind": "x" })).expect("line"));
        l.push('\n');
        l
    };
    assert!(verify(&backwards, &p.approvers).problems[0].contains("before the previous entry"));
}

#[test]
fn neutral_the_order_of_approvals_and_of_the_policy_s_members_changes_no_decision() {
    let b = bytes(&policy_json());
    let p = parse(&b).expect("policy");
    let plan = good_plan();
    let mut a = approvals(&b, &plan);
    let e1 = evaluate(&p, &a, &plan, MONDAY_0930).expect("evaluation");
    a.reverse();
    let e2 = evaluate(&p, &a, &plan, MONDAY_0930).expect("evaluation");
    assert_eq!(e1, e2);
    // Compact JSON, members in another order: the same policy, under another digest.
    let compact = serde_json::to_vec(&policy_json()).expect("json");
    let p2 = parse(&compact).expect("policy");
    assert_eq!(
        (p2.limits.clone(), p2.approvers.clone(), p2.allowed_destinations.clone()),
        (p.limits.clone(), p.approvers.clone(), p.allowed_destinations.clone())
    );
    assert_ne!(p2.digest, p.digest, "the digest is the file's: approvers sign what they read");
    // An approvals file read back gives the same approvals.
    let text: String = approvals(&b, &plan).iter().map(|x| x.to_line() + "\n").collect();
    assert_eq!(parse_file(&text).expect("approvals"), approvals(&b, &plan));
}

#[test]
fn inverse_window_edges_and_signing_read_back() {
    let w = parse_window("Mon-Fri 08:00-18:00").expect("window");
    let monday = MONDAY_0930 - 90 * 60; // 08:00
    assert!(in_window(&w, monday), "the start is in");
    assert!(!in_window(&w, monday - 60), "a minute before is out");
    assert!(!in_window(&w, monday + 10 * 3600), "18:00, the end, is out");
    assert!(in_window(&w, monday + 10 * 3600 - 60), "17:59 is in");
    assert!(!in_window(&w, SATURDAY + 9 * 3600));
    let sat = parse_window("Sat,Sun 00:00-24:00").expect("weekend");
    assert!(in_window(&sat, SATURDAY) && !in_window(&sat, monday));
    let a = Approval::sign(Subject::Plan([3; 32]), &secret(11));
    assert!(a.holds());
    assert_eq!(Approval::from_line(&a.to_line()).expect("line"), a);
    let mut other = a;
    other.subject = Subject::Policy([3; 32]);
    assert!(!other.holds(), "the kind is signed too");
}

#[test]
fn derived_the_messages_signed_are_bip_340_tagged_hashes_and_the_calendar_is_utc() {
    // Values computed independently (Python's hashlib and datetime).
    assert_eq!(
        message(&Subject::Plan([0; 32])).to_lower_hex_string(),
        "5400ecb144c7f0e75bf12e4270588d0210bddc98a071b903be79eb232c8cb7b1"
    );
    assert_eq!(
        message(&Subject::Policy([0; 32])).to_lower_hex_string(),
        "9dd5362bfb9f6e37492977aa3ea2b85499a2b0820ffc93b66446cd21ae707a72"
    );
    assert_eq!(
        checkpoint_message(&[0; 32]).to_lower_hex_string(),
        "80e2db88323bf4bd5f163cb5a49aa2104dae3d8b181d29bee676b44cf427de9e"
    );
    let saturday = parse_window("Sat 00:00-00:01").expect("window");
    assert!(in_window(&saturday, SATURDAY), "2026-12-12 was a Saturday");
    let thursday = parse_window("Thu 00:00-00:01").expect("window");
    assert!(in_window(&thursday, 0), "1970-01-01 was a Thursday");
    let log = format!("{}\n", next_line("", 1, &[0; 32], &json!({ "kind": "x" })).expect("line"));
    assert_eq!(head_of(&log), sha256(log.trim_end().as_bytes()));
}

// ---- The command -----------------------------------------------------------------------------

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("custody-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn key_file(d: &std::path::Path, i: u8) -> String {
    let p = d.join(format!("key-{i}.hex"));
    std::fs::write(&p, [i; 32].to_lower_hex_string()).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    }
    p.display().to_string()
}

fn custody(args: &[&str]) -> (i32, String, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-custody")).args(args).output().expect("run");
    (
        o.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&o.stdout).into_owned(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn passing_the_command_approves_checks_logs_and_verifies_and_refuses_what_it_must() {
    let d = dir("cli");
    let policy = d.join("policy.json");
    std::fs::write(&policy, bytes(&policy_json())).expect("policy");
    let plan_path = d.join("plan.json");
    std::fs::write(&plan_path, serde_json::to_string_pretty(&good_plan()).expect("plan")).expect("plan");
    let approvals = d.join("approvals.jsonl");
    let (pol, pla, app, log) = (
        policy.display().to_string(),
        plan_path.display().to_string(),
        approvals.display().to_string(),
        d.join("audit.log").display().to_string(),
    );
    let (code, out, _) = custody(&["pubkey", "--secret-key-file", &key_file(&d, 11)]);
    assert_eq!((code, out.trim()), (0, xonly(11).as_str()));
    for (what, file, k) in [("--policy", &pol, 11), ("--policy", &pol, 12), ("--plan", &pla, 11)] {
        let (code, _, err) =
            custody(&["approve", what, file, "--secret-key-file", &key_file(&d, k), "--approvals", &app]);
        assert_eq!(code, 0, "{err}");
    }
    let at = MONDAY_0930.to_string();
    let (code, _, err) =
        custody(&["check", "--policy", &pol, "--approvals", &app, "--plan", &pla, "--at", &at, "--log", &log]);
    assert_eq!(code, 7, "one plan approval of two: {err}");
    let (code, _, err) =
        custody(&["approve", "--plan", &pla, "--secret-key-file", &key_file(&d, 13), "--approvals", &app]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) =
        custody(&["check", "--policy", &pol, "--approvals", &app, "--plan", &pla, "--at", &at, "--log", &log]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("held to the policy"), "{err}");
    let (code, _, err) =
        custody(&["log-checkpoint", "--log", &log, "--policy", &pol, "--secret-key-file", &key_file(&d, 12)]);
    assert_eq!(code, 0, "{err}");
    let (code, _, err) =
        custody(&["log-checkpoint", "--log", &log, "--policy", &pol, "--secret-key-file", &key_file(&d, 99)]);
    assert_eq!(code, 3, "a key no approver holds: {err}");
    let (code, _, err) = custody(&["log-verify", "--log", &log, "--policy", &pol]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("3 entries") && err.contains("1 checkpoint(s) by approvers"), "{err}");
    // A key file others can read is refused, and its key never shown.
    let loose = d.join("loose.hex");
    std::fs::write(&loose, [11u8; 32].to_lower_hex_string()).expect("key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&loose, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        let (code, out, err) = custody(&["pubkey", "--secret-key-file", &loose.display().to_string()]);
        assert_eq!(code, 3);
        assert!(!out.contains("0b0b") && !err.contains("0b0b0b"), "{err}");
    }
    // The log changed by hand: found.
    let text = std::fs::read_to_string(&log).expect("log").replacen("\"ok\":false", "\"ok\":true", 1);
    std::fs::write(&log, text).expect("log");
    let (code, _, err) = custody(&["log-verify", "--log", &log, "--policy", &pol]);
    assert_eq!(code, 7, "{err}");
}
