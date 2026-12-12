//! The custodian's window (lot M4d), its native side, five test classes, on Tauri's mock runtime:
//! the page's calls go through the `rpc` command as the window sends them, answered by the kit in
//! the same process, with and without an audit log; and the window's configuration held to the
//! page (its CSP, its commands, its rights).

use std::path::{Path, PathBuf};

use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bmk_custody::approval::{Approval, Subject};
use bmk_desktop::Custody;
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
use tauri::Manager as _;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("window-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn case(id: &str) -> Value {
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(root().join("vectors/migration/migration-vectors-1.json")).expect("vectors"),
    )
    .expect("JSON");
    v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == id).expect(id).clone()
}

/// The window, on the mock runtime, and its webview.
fn window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(mock_context(noop_assets())).expect("app");
    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("webview");
    (app, webview)
}

/// What the page's `invoke(cmd, args)` gets: the value, or the error object.
fn invoke(webview: &tauri::WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<Value, Value> {
    tauri::test::get_ipc_response(
        webview,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" }.parse().expect("url"),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().expect("JSON"))
}

fn rpc(webview: &tauri::WebviewWindow<MockRuntime>, method: &str, params: Value) -> Result<Value, Value> {
    invoke(webview, "rpc", json!({ "method": method, "params": params }))
}

/// A policy for the plan of `c` (regtest, approvers 11 and 12, both needed) and the approvals of
/// the policy and the plan by both.
fn custody(c: &Value) -> (String, String) {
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
    let mut lines = Vec::new();
    for i in [11, 12] {
        lines.push(Approval::sign(Subject::Policy(policy_digest), &sk(i)).to_line());
        lines.push(Approval::sign(Subject::Plan(digest), &sk(i)).to_line());
    }
    (policy, lines.join("\n") + "\n")
}

#[test]
fn passing_the_page_s_calls_reach_the_kit_in_this_process_and_give_the_vectors_plan() {
    let (_app, w) = window();
    let info = rpc(&w, "getinfo", json!({})).expect("getinfo");
    assert_eq!(info["name"], "btc-migration-kit");
    assert_eq!(info["writes_log"], false, "no audit log chosen yet");
    let c = case("wpkh-at-rest");
    let plan = rpc(
        &w,
        "plan",
        json!({
            "network": "regtest", "report": c["report"], "facts": c["facts"], "descriptors": c["descriptors"],
            "destination": c["destination"], "fee_rate": c["plan_args"]["fee_rate_sat_vb"],
            "max_fee": c["plan_args"]["max_fee_sats"],
        }),
    )
    .expect("plan");
    assert_eq!(plan["plan"], c["plan"]["text"], "the plan the vectors give, to the byte");
}

#[cfg(unix)]
#[test]
fn breaking_an_unknown_method_a_log_that_cannot_be_read_and_one_that_cannot_be_written_return_nothing() {
    use std::os::unix::fs::PermissionsExt;
    let (app, w) = window();
    assert_eq!(rpc(&w, "no_such_method", json!({})).expect_err("refused")["code"], -32601);
    let d = dir("breaking");
    let custody_state = app.state::<Custody>();
    assert!(custody_state.set_log(&d).is_err(), "a directory is no log");
    assert_eq!(custody_state.log(), None);
    let log = d.join("audit.log");
    std::fs::write(&log, "").expect("log");
    custody_state.set_log(&log).expect("a log");
    std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o400)).expect("read-only");
    let c = case("wpkh-at-rest");
    let (policy, approvals) = custody(&c);
    let e = rpc(&w, "custody_check", json!({ "policy": policy, "approvals": approvals, "plan": c["plan"]["text"] }))
        .expect_err("not logged");
    assert_eq!(e["code"], -32005, "{e}");
    assert_eq!(std::fs::read_to_string(&log).expect("log"), "", "nothing appended");
}

#[test]
fn neutral_without_a_log_the_window_writes_nothing_and_a_check_answers_the_same() {
    let (_app, w) = window();
    let d = dir("neutral");
    let c = case("wpkh-at-rest");
    let (policy, approvals) = custody(&c);
    let params = json!({ "policy": policy, "approvals": approvals, "plan": c["plan"]["text"], "at": 1_797_000_000 });
    let a = rpc(&w, "custody_check", params.clone()).expect("check");
    let b = rpc(&w, "custody_check", params).expect("check");
    assert_eq!(a, b);
    assert_eq!(a["ok"], true);
    assert_eq!(std::fs::read_dir(&d).expect("dir").count(), 0);
    let e = rpc(&w, "log_verify", json!({ "policy": policy })).expect_err("no log");
    assert_eq!(e["code"], -32602, "{e}");
}

#[test]
fn inverse_with_a_log_chosen_the_check_is_appended_and_log_verify_reads_it_back() {
    let (app, w) = window();
    let d = dir("inverse");
    let log = d.join("audit.log");
    app.state::<Custody>().set_log(&log).expect("a new log");
    assert_eq!(rpc(&w, "getinfo", json!({})).expect("getinfo")["writes_log"], true);
    let c = case("wpkh-at-rest");
    let (policy, approvals) = custody(&c);
    rpc(&w, "custody_check", json!({ "policy": policy, "approvals": approvals, "plan": c["plan"]["text"] }))
        .expect("check");
    assert_eq!(std::fs::read_to_string(&log).expect("log").lines().count(), 1);
    let v = rpc(&w, "log_verify", json!({ "policy": policy })).expect("verify");
    assert_eq!((v["ok"].clone(), v["entries"].clone()), (json!(true), json!(1)));
    assert_eq!(v["events"][0]["event"]["step"], "check");
}

#[test]
fn derived_the_window_s_configuration_is_held_to_its_page_its_commands_and_its_rights() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let conf: Value =
        serde_json::from_str(&std::fs::read_to_string(here.join("tauri.conf.json")).expect("conf")).expect("JSON");
    let page = std::fs::read_to_string(root().join("desktop/ui/index.html")).expect("page");
    let meta = page
        .split("http-equiv=\"Content-Security-Policy\" content=\"")
        .nth(1)
        .and_then(|s| s.split('"').next())
        .expect("meta CSP");
    assert_eq!(conf["app"]["security"]["csp"], meta, "the window's CSP is the page's");
    assert_eq!(conf["build"]["frontendDist"], "../ui");
    assert_eq!(conf["app"]["withGlobalTauri"], true, "the page calls window.__TAURI__.core.invoke");
    assert_eq!(
        (conf["app"]["windows"][0]["minWidth"].clone(), conf["app"]["windows"][0]["minHeight"].clone()),
        (json!(1100), json!(700))
    );
    // The commands the page invokes are exactly the window's.
    let app_js = std::fs::read_to_string(root().join("desktop/ui/app.js")).expect("app.js");
    let mut invoked: Vec<String> = Vec::new();
    for marker in ["tauri('", "invoke('"] {
        for part in app_js.split(marker).skip(1) {
            let name = part.split('\'').next().expect("name").to_string();
            if !invoked.contains(&name) {
                invoked.push(name);
            }
        }
    }
    invoked.sort();
    let mut commands = bmk_desktop::COMMANDS.to_vec();
    commands.sort_unstable();
    assert_eq!(invoked, commands);
    // The page's rights: the core's defaults, nothing of a plugin.
    let cap: Value =
        serde_json::from_str(&std::fs::read_to_string(here.join("capabilities/default.json")).expect("capability"))
            .expect("JSON");
    assert_eq!(cap["permissions"], json!(["core:default"]));
    // The window's own code opens no socket and runs no program.
    for f in ["src/lib.rs", "src/main.rs"] {
        let text = std::fs::read_to_string(here.join(f)).expect("source");
        for banned in ["TcpStream", "TcpListener", "UdpSocket", "Command::new", "reqwest", "unsafe "] {
            assert!(!text.contains(banned), "{f} uses {banned}");
        }
    }
}
