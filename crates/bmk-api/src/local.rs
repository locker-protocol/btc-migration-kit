//! The audit log on this machine, for the two programs that answer the API here: the `bmk-api`
//! server and the custodian's desktop window (`desktop/`). The one module of the library that
//! touches a file: it reads the log it is given and appends to it, and does nothing else
//! (`crates/bmk-cli/tests/no_network.rs` holds it to that).

use std::io::Write as _;
use std::path::Path;

use serde_json::Value;

use crate::{log_failure, log_lines, LogEvents, RpcError, Server};

/// The log's text; a log not made yet is empty.
pub fn read_log(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read the log: {e}")),
    }
}

/// Appends a call's events to the log, all of them in one write, or none.
pub fn append(path: &Path, events: &LogEvents, now: u64) -> Result<(), String> {
    if events.is_none() {
        return Ok(());
    }
    let lines = log_lines(&read_log(path)?, now, events)?;
    let mut block = lines.join("\n");
    block.push('\n');
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut f| f.write_all(block.as_bytes()))
        .map_err(|e| format!("cannot append to the log: {e}"))
}

/// One call answered on this machine at the Unix time `now`, with the audit log when there is one:
/// the call reads it (`log_verify`, `custody_export`) and its events are appended to it. When they
/// cannot be, the call returns nothing (-32005), as `bmk` writes nothing then.
pub fn call(method: &str, params: &Value, log: Option<&Path>, now: u64) -> Result<Value, RpcError> {
    let log_text = match log {
        Some(p) => Some(read_log(p).map_err(|e| log_failure(&e))?),
        None => None,
    };
    let server = Server { writes_log: log.is_some(), log_text, now };
    let answer = crate::call(method, params, &server);
    if let Some(p) = log {
        append(p, &answer.log_event, now).map_err(|e| log_failure(&e))?;
    }
    answer.result
}
