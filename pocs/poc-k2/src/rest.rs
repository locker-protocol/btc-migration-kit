//! A minimal client for Bitcoin Core's REST interface (`-rest=1`), which needs
//! no credentials: the transactions a PSBT spends (`/rest/tx`, which needs
//! `-txindex=1` for confirmed transactions), whether outputs are still unspent
//! (`/rest/getutxos/checkmempool`).
//! HTTP/1.0, so the node never answers in chunks.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use bitcoin::consensus::encode::deserialize;
use bitcoin::{OutPoint, Transaction, Txid};
use serde_json::Value;

pub struct Rest {
    addr: String,
}

impl Rest {
    pub fn new(url: &str) -> Result<Self, String> {
        let rest = url.strip_prefix("http://").ok_or("the REST URL must start with http://")?;
        let addr = rest.trim_end_matches('/');
        if addr.is_empty() || addr.contains('/') {
            return Err("the REST URL must be http://host:port".to_string());
        }
        Ok(Rest { addr: addr.to_string() })
    }

    fn get(&self, path: &str) -> Result<Vec<u8>, String> {
        let sock = self
            .addr
            .to_socket_addrs()
            .map_err(|e| format!("REST address {}: {e}", self.addr))?
            .next()
            .ok_or_else(|| format!("REST address {}: nothing to connect to", self.addr))?;
        let mut s = TcpStream::connect_timeout(&sock, Duration::from_secs(5))
            .map_err(|e| format!("connect {}: {e}", self.addr))?;
        s.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
        write!(s, "GET {path} HTTP/1.0\r\nHost: {}\r\nConnection: close\r\n\r\n", self.addr)
            .map_err(|e| format!("GET {path}: {e}"))?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).map_err(|e| format!("GET {path}: {e}"))?;
        let split =
            buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| format!("GET {path}: no HTTP header"))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let body = buf[split + 4..].to_vec();
        let status: u16 = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if status != 200 {
            let text = String::from_utf8_lossy(&body[..body.len().min(200)]).trim().to_string();
            return Err(format!("GET {path}: HTTP {status}: {text}"));
        }
        Ok(body)
    }

    /// A transaction by id; its bytes must hash to that id.
    pub fn tx(&self, txid: &Txid) -> Result<Transaction, String> {
        let body = self.get(&format!("/rest/tx/{txid}.bin"))?;
        let tx: Transaction = deserialize(&body).map_err(|e| format!("transaction {txid}: {e}"))?;
        if tx.compute_txid() != *txid {
            return Err(format!("the node returned another transaction for {txid}"));
        }
        Ok(tx)
    }

    /// For each outpoint, whether it is unspent (mempool spends included).
    pub fn unspent(&self, outpoints: &[OutPoint]) -> Result<Vec<bool>, String> {
        let list: Vec<String> = outpoints.iter().map(|o| format!("{}-{}", o.txid, o.vout)).collect();
        let body = self.get(&format!("/rest/getutxos/checkmempool/{}.json", list.join("/")))?;
        let v: Value = serde_json::from_slice(&body).map_err(|e| format!("getutxos: {e}"))?;
        let bitmap = v.get("bitmap").and_then(Value::as_str).ok_or("getutxos: no bitmap")?;
        if bitmap.len() != outpoints.len() {
            return Err("getutxos: bitmap of another length".to_string());
        }
        Ok(bitmap.chars().map(|c| c == '1').collect())
    }
}
