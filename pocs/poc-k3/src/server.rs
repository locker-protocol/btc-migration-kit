//! The local API: JSON-RPC 2.0 over HTTP/1.1 on 127.0.0.1 only, a free port
//! the system picks unless one is given. Authentication by a cookie file, as
//! Bitcoin Core does: a random token written (mode 0600) into the data
//! directory at start, sent as `Authorization: Bearer <token>`. The Host header
//! must name 127.0.0.1 or localhost with the port (a page that rebinds a DNS
//! name to 127.0.0.1 is refused). No CORS header is ever sent. Read-only unless
//! started with `--writes`. One request at a time; `stop` ends the server.
//!
//! The methods are `custody::dispatch`'s, the same the command line calls.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use bitcoin::hex::DisplayHex;
use serde_json::{json, Value};

use crate::custody::{dispatch, Ctx};
use crate::util::{random_bytes, write_json, write_private};

const MAX_HEAD: usize = 16 * 1024;
const MAX_BODY: usize = 1024 * 1024;

pub fn serve(ctx: &Ctx, port: u16) -> Result<(), String> {
    let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| format!("bind 127.0.0.1:{port}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let token = random_bytes(32)?.to_lower_hex_string();
    let cookie = ctx.dir.join("api.cookie");
    let info = ctx.dir.join("api.json");
    write_private(&cookie.to_string_lossy(), token.as_bytes())?;
    write_json(
        &info.to_string_lossy(),
        &json!({"url": format!("http://127.0.0.1:{port}/"), "port": port, "pid": std::process::id(),
                "writes": ctx.writes, "cookie_file": cookie.to_string_lossy()}),
    )?;
    eprintln!(
        "k3 serve: JSON-RPC on http://127.0.0.1:{port}/ ({}), cookie in {}",
        if ctx.writes { "writes allowed" } else { "read-only" },
        cookie.display()
    );
    for conn in listener.incoming() {
        let Ok(mut s) = conn else { continue };
        let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
        let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
        match handle(ctx, &mut s, &token, port) {
            Ok(true) => break,
            Ok(false) => {}
            Err(e) => eprintln!("k3 serve: {e}"),
        }
    }
    let _ = std::fs::remove_file(&cookie);
    let _ = std::fs::remove_file(&info);
    eprintln!("k3 serve: stopped");
    Ok(())
}

fn respond(s: &mut TcpStream, status: u16, body: &Value) -> Result<(), String> {
    let text = format!("{}\n", serde_json::to_string(body).unwrap_or_default());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        _ => "Error",
    };
    write!(
        s,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
    .map_err(|e| e.to_string())
}

fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

/// One request; `Ok(true)` when the server should stop.
fn handle(ctx: &Ctx, s: &mut TcpStream, token: &str, port: u16) -> Result<bool, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break p;
        }
        if buf.len() > MAX_HEAD {
            respond(s, 431, &json!({"error": "headers too large"}))?;
            return Ok(false);
        }
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(false);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next().unwrap_or("").split_whitespace();
    let (method, path) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let (mut length, mut auth, mut host, mut expect) = (None, "", "", false);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "content-length" => length = v.trim().parse::<usize>().ok(),
                "authorization" => auth = v.trim(),
                "host" => host = v.trim(),
                "expect" => expect = v.trim().eq_ignore_ascii_case("100-continue"),
                _ => {}
            }
        }
    }
    if host != format!("127.0.0.1:{port}") && host != format!("localhost:{port}") {
        respond(s, 403, &json!({"error": "the Host header must be 127.0.0.1 or localhost with the port"}))?;
        return Ok(false);
    }
    if path != "/" {
        respond(s, 404, &json!({"error": "the API answers on / only"}))?;
        return Ok(false);
    }
    if method != "POST" {
        respond(s, 405, &json!({"error": "POST a JSON-RPC 2.0 request"}))?;
        return Ok(false);
    }
    if !same(auth.as_bytes(), format!("Bearer {token}").as_bytes()) {
        respond(s, 401, &json!({"error": "send Authorization: Bearer <the token in api.cookie>"}))?;
        return Ok(false);
    }
    let Some(length) = length.filter(|l| *l <= MAX_BODY) else {
        respond(s, 413, &json!({"error": "a Content-Length of at most 1 MiB is needed"}))?;
        return Ok(false);
    };
    if expect {
        s.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").map_err(|e| e.to_string())?;
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < length {
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(length);
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        respond(s, 400, &rpc_error(Value::Null, -32700, "parse error"))?;
        return Ok(false);
    };
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let Some(name) = req.get("method").and_then(Value::as_str) else {
        respond(s, 200, &rpc_error(id, -32600, "invalid request: no method"))?;
        return Ok(false);
    };
    if name == "stop" {
        respond(s, 200, &json!({"jsonrpc": "2.0", "id": id, "result": {"stopping": true}}))?;
        return Ok(true);
    }
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let reply = match dispatch(ctx, name, &params) {
        Ok(r) => {
            eprintln!("k3 serve: {name}: ok");
            json!({"jsonrpc": "2.0", "id": id, "result": r})
        }
        Err(f) => {
            eprintln!("k3 serve: {name}: error {}", f.code());
            json!({"jsonrpc": "2.0", "id": id, "error": {"code": f.code(), "message": f.message(), "data": f.data()}})
        }
    };
    respond(s, 200, &reply)?;
    Ok(false)
}
