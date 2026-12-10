//! A minimal Electrum protocol client: JSON-RPC 2.0 over TCP, one JSON value per line, with batch
//! requests. A reply line longer than [`MAX_LINE`] is refused: a hostile server cannot make the
//! client hold an unbounded line in memory.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Script};
use bmk_core::facts::ChainTip;
use serde_json::{json, Value};

use crate::{resolve, Reach};

/// Calls per batch request.
const BATCH: usize = 100;

/// Longest reply line accepted, in bytes (a batch of 100 raw transactions of 400 kB fits).
pub const MAX_LINE: u64 = 64 << 20;

pub struct Electrum {
    writer: TcpStream,
    reader: BufReader<TcpStream>,
    next_id: u64,
    /// Calls sent (each call of a batch counts).
    pub calls: u64,
    /// Bytes received.
    pub bytes_in: u64,
    /// Whether the address connected to is not a loopback address.
    pub remote: bool,
}

impl Electrum {
    pub fn connect(addr: &str, reach: Reach) -> Result<Self, String> {
        let sock = resolve(addr, reach)?;
        let stream =
            TcpStream::connect_timeout(&sock, Duration::from_secs(5)).map_err(|e| format!("connect {addr}: {e}"))?;
        stream.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
        stream.set_write_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
        let reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
        let remote = !sock.ip().is_loopback();
        let mut client = Electrum { writer: stream, reader, next_id: 1, calls: 0, bytes_in: 0, remote };
        client.call("server.version", json!(["btc-migration-kit", "1.4"]))?;
        Ok(client)
    }

    /// The next reply, skipping server notifications (they carry a method and no id).
    fn read_reply(&mut self) -> Result<Value, String> {
        loop {
            let mut raw = Vec::new();
            let n = (&mut self.reader)
                .take(MAX_LINE + 1)
                .read_until(b'\n', &mut raw)
                .map_err(|e| format!("electrum read: {e}"))?;
            if n == 0 {
                return Err("the electrum server closed the connection".to_string());
            }
            if n as u64 > MAX_LINE {
                return Err(format!("an electrum reply is longer than {MAX_LINE} bytes; refused"));
            }
            let line = String::from_utf8(raw).map_err(|_| "an electrum reply is not UTF-8".to_string())?;
            self.bytes_in += n as u64;
            let v: Value = serde_json::from_str(&line).map_err(|e| format!("electrum reply is not JSON: {e}"))?;
            let notification = v.is_object() && v.get("method").is_some() && v.get("id").is_none();
            if !notification {
                return Ok(v);
            }
        }
    }

    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        Ok(self.batch(&[(method.to_string(), params)])?.remove(0))
    }

    /// Sends the calls in batches and returns their results in order.
    pub fn batch(&mut self, calls: &[(String, Value)]) -> Result<Vec<Value>, String> {
        let mut out = Vec::with_capacity(calls.len());
        for chunk in calls.chunks(BATCH) {
            let first = self.next_id;
            let requests: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, (m, p))| json!({"jsonrpc": "2.0", "id": first + i as u64, "method": m, "params": p}))
                .collect();
            self.next_id += chunk.len() as u64;
            self.calls += chunk.len() as u64;
            let text = if requests.len() == 1 { requests[0].to_string() } else { Value::Array(requests).to_string() };
            self.writer
                .write_all(text.as_bytes())
                .and_then(|_| self.writer.write_all(b"\n"))
                .map_err(|e| format!("electrum write: {e}"))?;
            let replies = match self.read_reply()? {
                Value::Array(a) => a,
                v => vec![v],
            };
            let mut by_id = BTreeMap::new();
            for r in replies {
                let id = r.get("id").and_then(Value::as_u64).ok_or("electrum reply without a numeric id")?;
                by_id.insert(id, r);
            }
            for i in 0..chunk.len() as u64 {
                let r = by_id.remove(&(first + i)).ok_or("electrum batch reply misses a call")?;
                if let Some(err) = r.get("error").filter(|e| !e.is_null()) {
                    return Err(format!("electrum error for {}: {err}", chunk[i as usize].0));
                }
                out.push(r.get("result").cloned().unwrap_or(Value::Null));
            }
        }
        Ok(out)
    }

    /// The server's tip, from `blockchain.headers.subscribe`.
    pub fn tip(&mut self) -> Result<ChainTip, String> {
        let v = self.call("blockchain.headers.subscribe", json!([]))?;
        let height = v.get("height").and_then(Value::as_u64).ok_or("headers.subscribe: no height")?;
        let hex = v.get("hex").and_then(Value::as_str).ok_or("headers.subscribe: no header")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "headers.subscribe: header is not hex")?;
        let header: bitcoin::block::Header =
            bitcoin::consensus::deserialize(&bytes).map_err(|_| "headers.subscribe: not a block header")?;
        Ok(ChainTip { height: height as u32, hash: header.block_hash() })
    }
}

impl Electrum {
    /// The block header at `height` (`blockchain.block.header`).
    pub fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        let v = self.call("blockchain.block.header", json!([height]))?;
        let hex = v.as_str().ok_or("block.header: not hex")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "block.header: not hex")?;
        bitcoin::consensus::deserialize(&bytes).map_err(|_| "block.header: not a block header".to_string())
    }

    /// The software the server names in `server.version`.
    pub fn software(&mut self) -> Result<String, String> {
        let v = self.call("server.version", json!(["btc-migration-kit", "1.4"]))?;
        Ok(v.get(0).and_then(Value::as_str).unwrap_or("unknown").to_string())
    }
}

/// The Electrum script hash: SHA-256 of the `scriptPubKey`, bytes reversed, hex.
pub fn scripthash(script: &Script) -> String {
    let mut h = sha256::Hash::hash(script.as_bytes()).to_byte_array();
    h.reverse();
    h.to_lower_hex_string()
}

/// Waits until the server's tip is `hash` (or returns the current tip when `hash` is `None`).
pub fn wait_tip(addr: &str, reach: Reach, hash: Option<BlockHash>, timeout: Duration) -> Result<ChainTip, String> {
    let start = Instant::now();
    loop {
        let tip = Electrum::connect(addr, reach)?.tip()?;
        match hash {
            None => return Ok(tip),
            Some(h) if h == tip.hash => return Ok(tip),
            Some(h) => {
                if start.elapsed() > timeout {
                    return Err(format!(
                        "the electrum server is at {} ({}) and not at {h} after {}s",
                        tip.height,
                        tip.hash,
                        timeout.as_secs()
                    ));
                }
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}
