//! The local API (lot M4c), five test classes, against the `bmk-api` server: its authentication and
//! its refusals, the methods held to the migration vectors of M2g, the custodian's gate and log
//! through the API, its published schema, and its two transports.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use serde_json::{json, Value};

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// A running server, stopped when dropped.
struct Served {
    child: Child,
    addr: String,
    credential: String,
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn start(d: &Path, transport: &[&str], log: Option<&Path>) -> Served {
    let cookie = d.join(format!("cookie-{}", transport.join("").replace(['/', ':', '.'], "")));
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bmk-api"));
    cmd.args(transport).args(["--cookie-file", &cookie.display().to_string()]);
    if let Some(l) = log {
        cmd.args(["--log", &l.display().to_string()]);
    }
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("start bmk-api");
    let mut line = String::new();
    BufReader::new(child.stdout.take().expect("stdout")).read_line(&mut line).expect("listening line");
    let addr = line.trim().strip_prefix("listening on ").expect("listening on ...").to_string();
    let credential = std::fs::read_to_string(&cookie).expect("cookie").trim().to_string();
    Served { child, addr, credential }
}

/// Sends raw bytes to the server and returns (status, body).
fn raw(s: &Served, request: &[u8]) -> (u16, Vec<u8>) {
    let mut out = Vec::new();
    if s.addr.starts_with('/') {
        #[cfg(unix)]
        {
            let mut c = std::os::unix::net::UnixStream::connect(&s.addr).expect("connect");
            c.write_all(request).expect("write");
            c.read_to_end(&mut out).expect("read");
        }
    } else {
        let mut c = TcpStream::connect(&s.addr).expect("connect");
        c.write_all(request).expect("write");
        c.read_to_end(&mut out).expect("read");
    }
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").expect("an HTTP answer");
    let status =
        String::from_utf8_lossy(&out[..split]).split_whitespace().nth(1).and_then(|c| c.parse().ok()).expect("status");
    (status, out[split + 4..].to_vec())
}

fn post(s: &Served, body: &str, auth: Option<&str>) -> (u16, Vec<u8>) {
    let auth = auth.map(|a| format!("Authorization: Basic {}\r\n", STANDARD.encode(a))).unwrap_or_default();
    let req = format!(
        "POST / HTTP/1.1\r\nHost: x\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    raw(s, req.as_bytes())
}

fn rpc(s: &Served, method: &str, params: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 7, "method": method, "params": params }).to_string();
    let (status, out) = post(s, &body, Some(&s.credential));
    assert_eq!(status, 200);
    let v: Value = serde_json::from_slice(&out).expect("JSON-RPC answer");
    assert_eq!(v["id"], 7);
    v
}

fn result(s: &Served, method: &str, params: Value) -> Value {
    let v = rpc(s, method, params);
    assert!(v.get("error").is_none(), "{method}: {}", v["error"]);
    v["result"].clone()
}

fn vectors() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json");
    serde_json::from_str(&std::fs::read_to_string(p).expect("vectors")).expect("JSON")
}

fn case(id: &str) -> Value {
    vectors()["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect(id).clone()
}

fn texts(v: &Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

fn plan_params(c: &Value) -> Value {
    json!({
        "network": "regtest",
        "report": c["report"],
        "facts": c["facts"],
        "descriptors": c["descriptors"],
        "destination": c["destination"],
        "fee_rate": c["plan_args"]["fee_rate_sat_vb"],
        "max_fee": c["plan_args"]["max_fee_sats"],
        "per_cluster": c["plan_args"]["per_cluster"],
        "include_small": c["plan_args"]["include_small"],
        "labels": c["plan_args"]["labels"],
    })
}

fn prev_txs(c: &Value) -> String {
    texts(&c["prev_txs"]).iter().map(|t| format!("{t}\n")).collect()
}

#[test]
fn passing_getinfo_names_the_kit_its_methods_and_that_it_writes_nothing_without_a_log() {
    let d = dir("info");
    let s = start(&d, &["--listen", "127.0.0.1:0"], None);
    let info = result(&s, "getinfo", Value::Null);
    assert_eq!(info["name"], "btc-migration-kit");
    assert_eq!(info["bip362"], "0.8.1");
    assert_eq!(info["methods"], json!(bmk_api::METHODS));
    assert_eq!(info["writes_log"], false);
}

#[test]
fn derived_the_whole_migration_through_the_api_gives_the_vectors_outputs_byte_for_byte() {
    let d = dir("flow");
    let s = start(&d, &["--listen", "127.0.0.1:0"], None);
    let c = case("wpkh-at-rest");
    let mut descriptors = texts(&c["descriptors"]);
    descriptors.push(c["destination"].as_str().expect("destination").to_string());
    let r = result(&s, "scan", json!({ "network": "regtest", "descriptors": descriptors, "facts": c["facts"] }));
    assert_eq!(r["report"], c["report"], "the report");
    let p = result(&s, "plan", plan_params(&c));
    assert_eq!(p["plan"], c["plan"]["text"], "the plan");
    let w = result(&s, "psbt", json!({ "plan": p["plan"], "prev_txs": prev_txs(&c), "signer": c["signer"] }));
    assert_eq!(w["psbts"][0]["base64"], c["psbts"][0]["base64"], "the PSBT");
    let f = result(
        &s,
        "finalize",
        json!({ "plan": p["plan"], "psbt": w["psbts"][0]["base64"], "answers": c["answers"][0] }),
    );
    assert_eq!(f["hex"], c["finalized"][0]["hex"], "the transaction");
    assert_eq!(f["txid"], c["finalized"][0]["txid"]);
    let a = result(&s, "after", json!({ "plan": p["plan"], "before": c["report"], "after": c["after"]["report"] }));
    assert_eq!(a["ok"], true);
    // The QR parts of a signer that reads them: the Jade case.
    let j = case("wpkh-at-rest-jade");
    let w = result(&s, "psbt", json!({ "plan": j["plan"]["text"], "prev_txs": prev_txs(&j), "signer": "jade" }));
    assert_eq!(w["psbts"][0]["qr"], j["psbts"][0]["qr"]);
}

#[test]
fn breaking_no_cookie_a_wrong_one_and_malformed_requests_are_refused_before_any_method() {
    let d = dir("refusals");
    let s = start(&d, &["--listen", "127.0.0.1:0"], None);
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "getinfo" }).to_string();
    assert_eq!(post(&s, &body, None).0, 401);
    assert_eq!(post(&s, &body, Some("__cookie__:00")).0, 401);
    assert_eq!(raw(&s, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").0, 405);
    assert_eq!(raw(&s, b"POST /other HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n").0, 404);
    assert_eq!(raw(&s, b"POST / HTTP/1.1\r\nHost: x\r\n\r\n").0, 411);
    assert_eq!(raw(&s, b"POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 999999999999\r\n\r\n").0, 413);
    let code = |v: Value| v["error"]["code"].as_i64().expect("an error");
    let (_, out) = post(&s, "{not json", Some(&s.credential));
    assert_eq!(code(serde_json::from_slice(&out).expect("json")), bmk_api::PARSE_ERROR);
    let (_, out) = post(&s, r#"{"jsonrpc":"1.0","id":1,"method":"getinfo"}"#, Some(&s.credential));
    assert_eq!(code(serde_json::from_slice(&out).expect("json")), bmk_api::INVALID_REQUEST);
    assert_eq!(code(rpc(&s, "sign", json!({}))), bmk_api::METHOD_NOT_FOUND);
    assert_eq!(code(rpc(&s, "getinfo", json!({ "x": 1 }))), bmk_api::INVALID_PARAMS);
    assert_eq!(code(rpc(&s, "scan", json!({ "network": "regtest" }))), bmk_api::INVALID_PARAMS);
    // The kit's refusals keep their exit code and message.
    let partial = case("partial-history");
    let v = rpc(&s, "plan", plan_params(&partial));
    assert_eq!(code(v.clone()), -32004);
    assert!(partial["plan"]["stderr"]
        .as_str()
        .expect("stderr")
        .contains(v["error"]["message"].as_str().expect("message")));
    let wrong = case("answer-wrong-key");
    let v = rpc(
        &s,
        "finalize",
        json!({ "plan": wrong["plan"]["text"], "psbt": wrong["psbts"][0]["base64"], "answers": wrong["answers"][0] }),
    );
    assert_eq!(code(v), -32007);
    // A server that would listen beyond this machine does not start.
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--listen", "0.0.0.0:0", "--cookie-file", &d.join("c").display().to_string()])
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(2));
    assert!(!d.join("c").exists(), "no cookie written when refused");
}

#[test]
fn neutral_the_same_call_answers_the_same_and_a_server_without_log_writes_nothing() {
    let d = dir("neutral");
    let s = start(&d, &["--listen", "127.0.0.1:0"], None);
    let c = case("wpkh-at-rest");
    assert_eq!(rpc(&s, "plan", plan_params(&c)), rpc(&s, "plan", plan_params(&c)));
    let (policy, approvals) = custody(&c, &[11, 12]);
    let r = result(&s, "custody_check", json!({ "policy": policy, "approvals": approvals, "plan": c["plan"]["text"] }));
    assert_eq!(r["ok"], true);
    let v = rpc(&s, "custody_export", json!({ "plan": c["plan"]["text"], "before": c["report"], "policy": policy }));
    assert_eq!(v["error"]["code"], bmk_api::INVALID_PARAMS, "an export needs a server with a log");
    let files: Vec<String> = std::fs::read_dir(&d)
        .expect("dir")
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files.len(), 1, "the cookie only: {files:?}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(d.join(&files[0])).expect("cookie").permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the cookie is its owner's only");
    }
    let again = start(&d, &["--listen", "127.0.0.1:0"], None);
    assert_ne!(again.credential, s.credential, "a new cookie at each start");
}

/// A policy for the plan of `c` (regtest, any hour, its destination), approvers 11 and 12 both
/// needed, and the approvals of the policy by both and of the plan by `plan_approvers`.
fn custody(c: &Value, plan_approvers: &[u8]) -> (String, String) {
    let sk = |i: u8| SecretKey::from_slice(&[i; 32]).expect("key");
    let key = |i: u8| {
        Keypair::from_secret_key(&Secp256k1::new(), &sk(i)).x_only_public_key().0.serialize().to_lower_hex_string()
    };
    let policy = serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 1_000_000, "max_feerate_sat_vb": 10,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [c["destination"]] },
        "approvals": { "policy_quorum": 2, "plan_quorum": 2,
                       "approvers": [{ "name": "A", "key": key(11) }, { "name": "B", "key": key(12) }] },
    }))
    .expect("policy");
    let plan: Value = serde_json::from_str(c["plan"]["text"].as_str().expect("plan")).expect("plan");
    let digest = bmk_custody::engine::plan_digest(&plan).expect("digest");
    let policy_digest = bmk_custody::sha256(policy.as_bytes());
    let mut lines = vec![
        Approval::sign(Subject::Policy(policy_digest), &sk(11)).to_line(),
        Approval::sign(Subject::Policy(policy_digest), &sk(12)).to_line(),
    ];
    lines.extend(plan_approvers.iter().map(|i| Approval::sign(Subject::Plan(digest), &sk(*i)).to_line()));
    (policy, lines.join("\n") + "\n")
}

#[test]
fn inverse_with_a_log_the_gate_and_the_check_append_to_it_and_log_verify_reads_them_back() {
    let d = dir("log");
    let log = d.join("audit.log");
    let s = start(&d, &["--listen", "127.0.0.1:0"], Some(&log));
    assert_eq!(result(&s, "getinfo", Value::Null)["writes_log"], true);
    let c = case("wpkh-at-rest");
    let (policy, one) = custody(&c, &[11]);
    let v = rpc(
        &s,
        "psbt",
        json!({ "plan": c["plan"]["text"], "prev_txs": prev_txs(&c), "signer": "bitcoin-core", "policy": policy, "approvals": one }),
    );
    assert_eq!(v["error"]["code"], -32007, "one plan approval of two: nothing returned");
    assert!(v.get("result").is_none());
    let (_, both) = custody(&c, &[11, 12]);
    let w = result(
        &s,
        "psbt",
        json!({ "plan": c["plan"]["text"], "prev_txs": prev_txs(&c), "signer": "bitcoin-core", "policy": policy, "approvals": both }),
    );
    assert_eq!(w["psbts"][0]["base64"], c["psbts"][0]["base64"], "the gate changes no byte of the PSBT");
    let r = result(&s, "custody_check", json!({ "policy": policy, "approvals": both, "plan": c["plan"]["text"] }));
    assert_eq!(r["ok"], true);
    let kinds: Vec<String> = std::fs::read_to_string(&log)
        .expect("log")
        .lines()
        .map(|l| serde_json::from_str::<Value>(l).expect("line")["event"]["kind"].as_str().expect("kind").to_string())
        .collect();
    assert_eq!(kinds, ["plan-checked", "plan-checked", "psbts-written", "plan-checked"], "the refusal is logged too");
    let first: Value =
        serde_json::from_str(std::fs::read_to_string(&log).expect("log").lines().next().expect("line")).expect("json");
    assert_eq!(first["event"]["ok"], false);
    let v = result(&s, "log_verify", json!({ "policy": policy }));
    assert_eq!((v["ok"].clone(), v["entries"].clone()), (json!(true), json!(4)));
    // The entries as the log holds them, each check with the step it was made at.
    let events = v["events"].as_array().expect("events");
    let seen: Vec<(Value, Value, Value)> =
        events.iter().map(|e| (e["seq"].clone(), e["event"]["kind"].clone(), e["event"]["step"].clone())).collect();
    assert_eq!(
        seen,
        [
            (json!(0), json!("plan-checked"), json!("psbt")),
            (json!(1), json!("plan-checked"), json!("psbt")),
            (json!(2), json!("psbts-written"), Value::Null),
            (json!(3), json!("plan-checked"), json!("check")),
        ]
    );
    assert_eq!(events[0]["event"]["ok"], false);
    // The export of the batch (M4e), tied to the log's head, and logged.
    let x = result(
        &s,
        "custody_export",
        json!({ "plan": c["plan"]["text"], "before": c["report"], "after": c["after"]["report"], "policy": policy }),
    );
    let doc: Value = serde_json::from_str(x["json"].as_str().expect("json")).expect("JSON");
    assert_eq!(doc["log"]["head"], v["head"]);
    assert_eq!(doc["after_check"]["ok"], true);
    assert_eq!(x["csv"].as_str().expect("csv").lines().count(), 5);
    let v = result(&s, "log_verify", json!({ "policy": policy }));
    assert_eq!(v["entries"], 5, "the export is logged");
}

#[cfg(unix)]
#[test]
fn inverse_the_unix_socket_answers_as_the_loopback_address_does() {
    let d = dir("unix");
    let sock = d.join("api.sock");
    let u = start(&d, &["--socket", &sock.display().to_string()], None);
    let t = start(&d, &["--listen", "127.0.0.1:0"], None);
    let c = case("wpkh-at-rest");
    assert_eq!(result(&u, "plan", plan_params(&c)), result(&t, "plan", plan_params(&c)));
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(std::fs::metadata(&sock).expect("socket").permissions().mode() & 0o777, 0o600);
}

#[test]
fn derived_the_published_schema_lists_exactly_the_methods_and_parameters_served() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schema/bmk-api-1.json");
    let schema: Value = serde_json::from_str(&std::fs::read_to_string(p).expect("schema")).expect("JSON");
    let methods: Vec<&str> =
        schema["methods"].as_array().expect("methods").iter().filter_map(|m| m["name"].as_str()).collect();
    assert_eq!(methods, bmk_api::METHODS);
    let server = bmk_api::Server::default();
    for m in schema["methods"].as_array().expect("methods") {
        let name = m["name"].as_str().expect("name");
        for p in m["params"].as_array().expect("params") {
            let param = p["name"].as_str().expect("param");
            let r = bmk_api::call(name, &json!({ param: Value::Null }), &server).result;
            if let Err(e) = r {
                assert!(!e.message.contains("unknown parameter"), "{name}: {param} documented but not read");
            }
        }
        let r = bmk_api::call(name, &json!({ "not_a_parameter": 1 }), &server).result;
        assert!(r.is_err_and(|e| e.message.contains("unknown parameter")), "{name} accepts an undocumented parameter");
    }
}

/// The policy text of `windows`, approvers 11 and 12, and the approvals of it by `approvers`.
fn policy_with(windows: &[&str], approvers: &[u8]) -> (String, String) {
    let sk = |i: u8| SecretKey::from_slice(&[i; 32]).expect("key");
    let key = |i: u8| {
        Keypair::from_secret_key(&Secp256k1::new(), &sk(i)).x_only_public_key().0.serialize().to_lower_hex_string()
    };
    let c = case("wpkh-at-rest");
    let policy = serde_json::to_string_pretty(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1_000_000, "max_sats_per_batch": 2_000_000, "max_feerate_sat_vb": 10,
                    "max_fee_sats_per_tx": 10_000, "windows_utc": windows },
        "destinations": { "allowed_descriptors": [c["destination"]] },
        "approvals": { "policy_quorum": 2, "plan_quorum": 2,
                       "approvers": [{ "name": "A", "key": key(11) }, { "name": "B", "key": key(12) }] },
    }))
    .expect("policy");
    let digest = bmk_custody::sha256(policy.as_bytes());
    let lines: Vec<String> =
        approvers.iter().map(|i| Approval::sign(Subject::Policy(digest), &sk(*i)).to_line()).collect();
    (policy, lines.join("\n") + "\n")
}

#[test]
fn passing_custody_policy_reads_the_limits_hours_and_approvers_and_counts_the_policy_quorum() {
    let server = bmk_api::Server::default();
    let windows = ["Mon-Fri 08:00-18:00", "Mon,Wed,Sun 09:00-10:30"];
    let (policy, both) = policy_with(&windows, &[11, 12]);
    let r = bmk_api::call("custody_policy", &json!({ "policy": policy, "approvals": both }), &server)
        .result
        .expect("policy");
    assert_eq!(r["digest"], bmk_custody::sha256(policy.as_bytes()).to_lower_hex_string());
    assert_eq!(r["network"], "regtest");
    assert_eq!(r["limits"]["windows_utc"], json!(windows), "the hours read back as the policy writes them");
    assert_eq!(r["limits"]["max_sats_per_batch"], 2_000_000);
    let names: Vec<&str> =
        r["approvers"].as_array().expect("approvers").iter().filter_map(|a| a["name"].as_str()).collect();
    assert_eq!(names, ["A", "B"]);
    assert_eq!(r["policy_quorum"]["met"], true);
    assert_eq!(r["plan_quorum_needed"], 2);
}

#[test]
fn breaking_custody_policy_refuses_a_text_that_is_no_policy_and_counts_one_approval_short() {
    let server = bmk_api::Server::default();
    let c = case("wpkh-at-rest");
    let e =
        bmk_api::call("custody_policy", &json!({ "policy": c["plan"]["text"] }), &server).result.expect_err("a plan");
    assert_eq!(e.code, -32003);
    let (policy, one) = policy_with(&[], &[11]);
    let r = bmk_api::call("custody_policy", &json!({ "policy": policy, "approvals": one }), &server)
        .result
        .expect("policy");
    assert_eq!(
        (r["policy_quorum"]["met"].clone(), r["policy_quorum"]["approved_by"].clone()),
        (json!(false), json!(["A"]))
    );
    let e = bmk_api::call("custody_policy", &json!({ "policy": policy, "approvals": "not an approval\n" }), &server)
        .result
        .expect_err("approvals");
    assert_eq!(e.code, -32003);
}

#[cfg(unix)]
#[test]
fn breaking_a_log_the_server_cannot_append_to_returns_nothing_and_a_log_it_cannot_read_stops_it_at_start() {
    use std::os::unix::fs::PermissionsExt;
    let d = dir("log-ro");
    let out = Command::new(env!("CARGO_BIN_EXE_bmk-api"))
        .args(["--listen", "127.0.0.1:0", "--cookie-file", &d.join("c").display().to_string()])
        .args(["--log", &d.display().to_string()])
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(5), "a directory for a log: {}", String::from_utf8_lossy(&out.stderr));
    let log = d.join("audit.log");
    std::fs::write(&log, "").expect("log");
    let s = start(&d, &["--listen", "127.0.0.1:0"], Some(&log));
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o400)).expect("read-only");
    let c = case("wpkh-at-rest");
    let (policy, both) = custody(&c, &[11, 12]);
    let v = rpc(
        &s,
        "psbt",
        json!({ "plan": c["plan"]["text"], "prev_txs": prev_txs(&c), "signer": "bitcoin-core", "policy": policy, "approvals": both }),
    );
    assert_eq!(v["error"]["code"], -32005, "{v}");
    assert!(v.get("result").is_none(), "no PSBT when its check could not be logged");
    assert_eq!(std::fs::read_to_string(&log).expect("log"), "");
    assert_eq!(result(&s, "getinfo", Value::Null)["writes_log"], true, "a call with nothing to log still answers");
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o600)).expect("writable again");
    assert!(result(&s, "custody_check", json!({ "policy": policy, "approvals": both, "plan": c["plan"]["text"] }))
        ["ok"]
        .as_bool()
        .expect("ok"));
    assert_eq!(std::fs::read_to_string(&log).expect("log").lines().count(), 1, "writable again, the check is logged");
}

#[test]
fn inverse_a_log_cut_inside_its_last_line_takes_no_line_and_a_whole_one_takes_the_next_seq() {
    let c = case("wpkh-at-rest");
    let (policy, _) = custody(&c, &[11]);
    let p = bmk_custody::policy::parse(policy.as_bytes()).expect("policy");
    let events: bmk_api::LogEvents = Some((p, vec![json!({ "kind": "plan-checked" }), json!({ "kind": "exported" })]));
    assert_eq!(bmk_api::log_lines("anything", 1, &None).expect("nothing to log"), Vec::<String>::new());
    let lines = bmk_api::log_lines("", 7, &events).expect("lines");
    assert_eq!(lines.len(), 2);
    let whole = lines.join("\n") + "\n";
    let cut = &whole[..whole.len() - 3];
    let e = bmk_api::log_lines(cut, 8, &events).expect_err("a cut log");
    assert!(e.contains("not complete"), "{e}");
    let next = bmk_api::log_lines(&whole, 8, &events).expect("next");
    let seq: Vec<u64> =
        next.iter().map(|l| serde_json::from_str::<Value>(l).expect("json")["seq"].as_u64().expect("seq")).collect();
    assert_eq!(seq, [2, 3]);
    let report = bmk_custody::log::verify(&(whole + &next.join("\n") + "\n"), &[]);
    assert!(report.ok(), "{:?}", report.problems);
}
