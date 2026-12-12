//! The custodian's window of the migration kit (lot M4d): the page of `desktop/ui` in a desktop
//! window, and three commands behind it.
//!
//! - `rpc`: a call of the kit's local API ([`bmk_api::local::call`]) in this process, with the
//!   audit log the custodian chose; its events are appended to it, and a call whose events cannot
//!   be appended returns nothing, as with `bmk` and `bmk-api`.
//! - `choose_log`: the custodian opens an existing audit log or names a new one.
//! - `save_text`: what the kit wrote (a plan, a PSBT, a transaction, an export) saved where the
//!   custodian says.
//!
//! The window holds no key: approvals are signed with `bmk-custody`, transactions on the signers.
//! It connects nowhere; the page's CSP lets it reach its own files and these commands only.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};
use tauri::{AppHandle, Runtime, State};
use tauri_plugin_dialog::DialogExt;

/// The commands the page may call: `desktop/ui/app.js` calls these and no other.
pub const COMMANDS: [&str; 3] = ["rpc", "choose_log", "save_text"];

/// What the window keeps between calls: the audit log chosen, if any.
#[derive(Default)]
pub struct Custody {
    log: Mutex<Option<PathBuf>>,
}

impl Custody {
    /// Takes `path` as the audit log, once it reads: a log that cannot be read is refused.
    pub fn set_log(&self, path: &Path) -> Result<(), String> {
        bmk_api::local::read_log(path)?;
        *self.log.lock().map_err(|_| "the window's state is poisoned".to_string())? = Some(path.to_path_buf());
        Ok(())
    }

    /// The audit log chosen.
    pub fn log(&self) -> Option<PathBuf> {
        self.log.lock().ok().and_then(|l| l.clone())
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// A call of the kit's API, answered here: its result, or its error as `{ code, message }`.
pub fn answer(custody: &Custody, method: &str, params: &Value) -> Result<Value, Value> {
    bmk_api::local::call(method, params, custody.log().as_deref(), now())
        .map_err(|e| json!({ "code": e.code, "message": e.message }))
}

#[tauri::command(async)]
fn rpc(method: String, params: Value, custody: State<'_, Custody>) -> Result<Value, Value> {
    answer(&custody, &method, &params)
}

/// Opens an existing audit log (`create` false) or names a new one (`create` true); returns its
/// path, or nothing when the custodian closes the dialog.
#[tauri::command(async)]
fn choose_log<R: Runtime>(
    app: AppHandle<R>,
    create: bool,
    custody: State<'_, Custody>,
) -> Result<Option<String>, String> {
    let dialog = app.dialog().file().set_title(if create { "A new audit log" } else { "The audit log" });
    let picked = if create {
        dialog.set_file_name("audit.log").blocking_save_file()
    } else {
        dialog.add_filter("Audit log", &["log", "jsonl", "txt"]).blocking_pick_file()
    };
    let Some(picked) = picked else { return Ok(None) };
    let path = picked.into_path().map_err(|e| format!("not a file on this computer: {e}"))?;
    custody.set_log(&path)?;
    Ok(Some(path.display().to_string()))
}

/// Saves `text` under the name the custodian chooses (`name` proposed); returns the path, or
/// nothing when the dialog is closed.
#[tauri::command(async)]
fn save_text<R: Runtime>(app: AppHandle<R>, name: String, text: String) -> Result<Option<String>, String> {
    let Some(picked) = app.dialog().file().set_file_name(&name).blocking_save_file() else { return Ok(None) };
    let path = picked.into_path().map_err(|e| format!("not a file on this computer: {e}"))?;
    std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
    Ok(Some(path.display().to_string()))
}

/// The application on `builder`: its state, its dialog and its three commands (the tests give
/// Tauri's mock builder).
pub fn setup<R: Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder
        .plugin(tauri_plugin_dialog::init())
        .manage(Custody::default())
        .invoke_handler(tauri::generate_handler![rpc, choose_log, save_text])
}

/// Opens the window.
pub fn run() {
    setup(tauri::Builder::default()).run(tauri::generate_context!()).expect("the custodian's window could not start");
}
