//! A minimal client of Bitcoin Core's REST interface (`-rest=1`): HTTP/1.0 GET
//! on a local address, no credentials. Only the endpoints the index reads.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::encode::{Decodable, VarInt};
use bitcoin::{BlockHash, TxOut};
use serde_json::Value;

use crate::{resolve, Reach};

/// Longest REST answer accepted, in bytes.
pub const MAX_RESPONSE: u64 = 64 << 20;

pub struct Rest {
    addr: String,
    reach: Reach,
    /// Requests made.
    pub requests: u64,
    /// Body bytes received.
    pub bytes_in: u64,
    /// Whether any request went to an address that is not a loopback address.
    pub remote: bool,
}

impl Rest {
    /// `url` is `http://host:port` (a trailing slash is allowed).
    pub fn new(url: &str, reach: Reach) -> Result<Self, String> {
        let rest = url.strip_prefix("http://").ok_or("the REST URL must start with http://")?;
        let addr = rest.trim_end_matches('/');
        if addr.is_empty() || addr.contains('/') {
            return Err("the REST URL must be http://host:port".to_string());
        }
        resolve(addr, reach)?;
        Ok(Rest { addr: addr.to_string(), reach, requests: 0, bytes_in: 0, remote: false })
    }

    pub fn addr(&self) -> &str {
        &self.addr
    }

    fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let sock = resolve(&self.addr, self.reach)?;
        self.remote |= !sock.ip().is_loopback();
        let mut s = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
            .map_err(|e| format!("connect {}: {e}", self.addr))?;
        s.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
        write!(s, "GET {path} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", self.addr)
            .map_err(|e| format!("GET {path}: {e}"))?;
        // A block is at most 4 MB; its spent outputs less: 64 MiB bounds a hostile answer.
        let mut buf = Vec::new();
        (&mut s).take(MAX_RESPONSE + 1).read_to_end(&mut buf).map_err(|e| format!("GET {path}: {e}"))?;
        if buf.len() as u64 > MAX_RESPONSE {
            return Err(format!("GET {path}: the answer is longer than {MAX_RESPONSE} bytes; refused"));
        }
        self.requests += 1;
        let split =
            buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| format!("GET {path}: no HTTP header"))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let body = buf[split + 4..].to_vec();
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 200 {
            let text = String::from_utf8_lossy(&body[..body.len().min(200)]).trim().to_string();
            return Err(format!("GET {path}: HTTP {status}: {text}"));
        }
        for line in head.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-length") {
                    let n: usize = v.trim().parse().map_err(|_| format!("GET {path}: bad Content-Length"))?;
                    if n != body.len() {
                        return Err(format!("GET {path}: {} bytes received, {n} announced", body.len()));
                    }
                }
            }
        }
        self.bytes_in += body.len() as u64;
        Ok(body)
    }

    /// The node's best chain: (chain name, height, best block hash).
    pub fn chain_info(&mut self) -> Result<(String, u32, BlockHash), String> {
        let body = self.get("/rest/chaininfo.json")?;
        let v: Value = serde_json::from_slice(&body).map_err(|_| "chaininfo.json is not JSON")?;
        let chain = v.get("chain").and_then(Value::as_str).ok_or("chaininfo: no chain")?.to_string();
        let height = v.get("blocks").and_then(Value::as_u64).ok_or("chaininfo: no blocks")? as u32;
        let best = v.get("bestblockhash").and_then(Value::as_str).ok_or("chaininfo: no bestblockhash")?;
        let best = BlockHash::from_str(best).map_err(|_| "chaininfo: bad bestblockhash")?;
        Ok((chain, height, best))
    }

    /// The hash of the block at `height` on the node's best chain.
    pub fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        let body = self.get(&format!("/rest/blockhashbyheight/{height}.hex"))?;
        let text = String::from_utf8(body).map_err(|_| "blockhashbyheight: not text")?;
        BlockHash::from_str(text.trim()).map_err(|_| format!("blockhashbyheight {height}: not a block hash"))
    }

    /// The serialized block.
    pub fn block(&mut self, hash: &BlockHash) -> Result<Vec<u8>, String> {
        self.get(&format!("/rest/block/{hash}.bin"))
    }

    /// The outputs the block's transactions spend (`/rest/spenttxouts`, Bitcoin
    /// Core 30 and later), serialized.
    pub fn spent_txouts(&mut self, hash: &BlockHash) -> Result<Vec<u8>, String> {
        self.get(&format!("/rest/spenttxouts/{hash}.bin"))
    }
}

/// Parses `/rest/spenttxouts/<hash>.bin`: a count of transactions (coinbase
/// included), then for each one the outputs its inputs spend (none for the
/// coinbase).
pub fn parse_spent_txouts(bytes: &[u8]) -> Result<Vec<Vec<TxOut>>, String> {
    let mut r: &[u8] = bytes;
    let n = VarInt::consensus_decode(&mut r).map_err(|_| "spenttxouts: bad count")?.0;
    let mut out = Vec::with_capacity(n.min(100_000) as usize);
    for i in 0..n {
        let outs = Vec::<TxOut>::consensus_decode(&mut r).map_err(|_| format!("spenttxouts: bad entry {i}"))?;
        out.push(outs);
    }
    if !r.is_empty() {
        return Err("spenttxouts: trailing bytes".to_string());
    }
    Ok(out)
}
