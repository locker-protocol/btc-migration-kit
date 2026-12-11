//! A minimal JSON-RPC client of Bitcoin Core (HTTP/1.0 POST, cookie authentication), for the
//! utxo-set mode (`scantxoutset`) and the watch-only wallet mode (wallet calls under
//! `/wallet/<name>`).
//!
//! The cookie is read from the file the user names (Bitcoin Core's `.cookie`, or any file holding
//! `user:password`), kept in memory only for the `Authorization` header, and never written to an
//! error, a log or the facts. An answer longer than [`MAX_RESPONSE`] is refused.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use serde_json::{json, Value};

use crate::{resolve, Reach};

/// Longest RPC answer accepted, in bytes.
pub const MAX_RESPONSE: u64 = 64 << 20;
/// Longest cookie file read, in bytes (Bitcoin Core writes 75).
const MAX_COOKIE: u64 = 1024;

pub struct Rpc {
    addr: String,
    sock: SocketAddr,
    auth: String,
    /// Calls made.
    pub calls: u64,
    /// Whether the address connected to is not a loopback address.
    pub remote: bool,
    /// How long one call may take (a `scantxoutset` reads the whole UTXO set).
    pub timeout: Duration,
}

impl Rpc {
    /// `url` is `http://host:port`; `cookie` a file holding `user:password` on its first line.
    pub fn new(url: &str, cookie: &Path, reach: Reach) -> Result<Self, String> {
        let rest = url.strip_prefix("http://").ok_or("the RPC URL must start with http://")?;
        let addr = rest.trim_end_matches('/');
        if addr.is_empty() || addr.contains('/') {
            return Err("the RPC URL must be http://host:port".to_string());
        }
        let sock = resolve(addr, reach)?;
        let mut bytes = Vec::new();
        std::fs::File::open(cookie)
            .and_then(|f| f.take(MAX_COOKIE + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("cannot read the RPC cookie file: {}", e.kind()))?;
        let text = String::from_utf8(bytes).map_err(|_| "the RPC cookie file is not text".to_string())?;
        let line = text.lines().next().unwrap_or_default().trim();
        if text.len() as u64 > MAX_COOKIE || !line.contains(':') {
            return Err("the RPC cookie file does not hold user:password".to_string());
        }
        Ok(Rpc {
            addr: addr.to_string(),
            sock,
            auth: STANDARD.encode(line),
            calls: 0,
            remote: !sock.ip().is_loopback(),
            timeout: Duration::from_secs(600),
        })
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    /// One call; the node's error is returned as its code and message.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        self.call_at("/", method, params)
    }

    /// One call to the wallet `wallet` (`/wallet/<name>`); the name must be letters, digits, `-`
    /// and `_` ([`valid_wallet_name`]).
    pub fn call_wallet(&mut self, wallet: &str, method: &str, params: Value) -> Result<Value, String> {
        if !valid_wallet_name(wallet) {
            return Err("a wallet name may hold only letters, digits, - and _ (1 to 64)".to_string());
        }
        self.call_at(&format!("/wallet/{wallet}"), method, params)
    }

    fn call_at(&mut self, path: &str, method: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "1.0", "id": self.calls + 1, "method": method, "params": params}).to_string();
        let mut s = TcpStream::connect_timeout(&self.sock, Duration::from_secs(5))
            .map_err(|e| format!("connect {}: {e}", self.addr))?;
        s.set_read_timeout(Some(self.timeout)).map_err(|e| e.to_string())?;
        s.set_write_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
        write!(
            s,
            "POST {path} HTTP/1.0\r\nHost: {}\r\nAuthorization: Basic {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.addr,
            self.auth,
            body.len()
        )
        .map_err(|e| format!("{method}: {e}"))?;
        self.calls += 1;
        let mut buf = Vec::new();
        (&mut s).take(MAX_RESPONSE + 1).read_to_end(&mut buf).map_err(|e| format!("{method}: {e}"))?;
        if buf.len() as u64 > MAX_RESPONSE {
            return Err(format!("{method}: the answer is longer than {MAX_RESPONSE} bytes; refused"));
        }
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| format!("{method}: no HTTP header"))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status == 401 || status == 403 {
            return Err(format!("{method}: the node refused the cookie (HTTP {status})"));
        }
        let v: Value = serde_json::from_slice(&buf[split + 4..])
            .map_err(|_| format!("{method}: HTTP {status}, the answer is not JSON"))?;
        if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
            let code = e.get("code").and_then(Value::as_i64).unwrap_or(0);
            let message = e.get("message").and_then(Value::as_str).unwrap_or("").chars().take(200).collect::<String>();
            return Err(format!("{method}: error {code}: {message}"));
        }
        if status != 200 {
            return Err(format!("{method}: HTTP {status}"));
        }
        Ok(v.get("result").cloned().unwrap_or(Value::Null))
    }
}

/// Whether `name` is a wallet name the kit uses: 1 to 64 letters, digits, `-` and `_`, so that it
/// goes into a URL path as it is.
pub fn valid_wallet_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}
