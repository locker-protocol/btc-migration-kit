//! Light mode from an Esplora server (Blockstream's electrs in its Esplora flavour, or the backend
//! of a mempool instance): the same scan as [`crate::light`], over Esplora's HTTP interface.
//!
//! The server indexes by script, so the facts say `history: partial` (BIP 362, "Classification
//! Under Partial History"): the kit gives `EXPOSED_AT_REST` where the listed transactions show it and
//! `UNDETERMINED` otherwise. Each script is asked by its script hash (`/scripthash/<hash>`: the
//! SHA-256 of the script in its natural byte order, not reversed as the Electrum protocol's is; a
//! reversed hash names no script, and the server answers an empty history for it), so no address
//! is ever formed; its confirmed history is read page by page
//! (`/txs/chain`, then `/txs/chain/<last txid>`) until a page comes back empty, never cut at a page
//! size the server might not share. Every listed transaction is fetched raw and checked against its
//! txid, then checked against the header of the block the server names for it by a Merkle proof
//! (`/tx/<txid>/merkle-proof`, the header read by height and checked against its hash). The
//! server's genesis block must be the network's, and its tip is read again at the end: a tip that
//! moved fails the reading.
//!
//! Transport: an `http://` address is read with the standard library's sockets, as the other
//! sources do. The kit holds no TLS code: an `https://` address is read by the system's `curl`,
//! run without a shell, its configuration files ignored (`-q`), with no redirect, a bound on every
//! answer, and the address the kit checked pinned (`--resolve`), so the name is not resolved twice.
//!
//! A public instance sees every script the wallet asks about, and its operator can link them: the
//! address is refused unless the caller allows a remote server, and the facts then say so. A
//! server can also leave a transaction out: a Merkle proof shows that a transaction is in a block,
//! never that no other one is. Only a full index of the chain (full mode) closes that.

use std::collections::BTreeSet;
use std::io::Read;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::{DisplayHex, FromHex};
use bitcoin::{BlockHash, Network, ScriptBuf, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::network_name;
use bmk_inputs::descriptors::ParsedDescriptor;
use serde_json::{json, Value};

use crate::script_scan::{branch_proves, scan, History, ScriptIndex};
use crate::{resolve, Provenance, Reach};

/// Longest answer accepted, in bytes (a page of 25 transactions in JSON, a raw transaction).
pub const MAX_RESPONSE: u64 = 64 << 20;
/// Most history entries read for one script: beyond, the reading fails (use full mode).
pub const MAX_HISTORY: usize = 100_000;
/// Times a request refused for load (HTTP 429 or 503) is tried again, waiting twice as long each time.
pub const MAX_RETRIES: u32 = 4;
/// Longest address accepted (the facts' `provenance.server` holds at most 256 bytes).
pub const MAX_URL: usize = 200;

/// How the requests travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transport {
    /// The standard library's sockets, HTTP/1.0 (`http://` only).
    Socket,
    /// The system's `curl` (the default for `https://`).
    Curl,
}

/// Esplora's script hash: the SHA-256 of the `scriptPubKey`, hex, in its natural byte order (the
/// Electrum protocol's, [`crate::electrum::scripthash`], is the same hash reversed).
pub fn esplora_scripthash(script: &bitcoin::Script) -> String {
    sha256::Hash::hash(script.as_bytes()).to_byte_array().to_lower_hex_string()
}

/// An Esplora address, `http(s)://host[:port][/prefix]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EsploraUrl {
    pub https: bool,
    /// The host as written (an IPv6 address keeps its brackets).
    pub host: String,
    pub port: u16,
    /// The path before every route (`/api` for a mempool instance), without a trailing slash.
    pub prefix: String,
}

impl EsploraUrl {
    /// `host:port`, as [`resolve`] takes it.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    fn scheme(&self) -> &'static str {
        if self.https {
            "https"
        } else {
            "http"
        }
    }

    fn default_port(&self) -> bool {
        self.port == if self.https { 443 } else { 80 }
    }

    /// The `Host` header's value.
    fn host_header(&self) -> String {
        if self.default_port() {
            self.host.clone()
        } else {
            self.authority()
        }
    }
}

impl std::fmt::Display for EsploraUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}{}", self.scheme(), self.host_header(), self.prefix)
    }
}

/// Parses an Esplora address. No user name, password, query or fragment; the path holds only
/// letters, digits and `-._~/`.
pub fn parse_url(url: &str) -> Result<EsploraUrl, String> {
    if url.len() > MAX_URL {
        return Err(format!("the Esplora address is longer than {MAX_URL} characters"));
    }
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err("the Esplora address must start with http:// or https://".to_string());
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let prefix = path.trim_end_matches('/').to_string();
    if !prefix.chars().all(|c| c.is_ascii_alphanumeric() || "-._~/".contains(c)) || prefix.contains("//") {
        return Err("the Esplora address's path may hold only letters, digits and -._~/".to_string());
    }
    if prefix.split('/').any(|seg| seg == "." || seg == "..") {
        return Err("the Esplora address's path may not hold . or ..".to_string());
    }
    let (host, port) = if let Some(r) = authority.strip_prefix('[') {
        let end = r.find(']').ok_or("the Esplora address has an unclosed [")?;
        let ip = &r[..end];
        ip.parse::<std::net::Ipv6Addr>().map_err(|_| "the Esplora address's [...] is not an IPv6 address")?;
        (format!("[{ip}]"), &r[end + 1..])
    } else {
        match authority.find(':') {
            Some(i) => (authority[..i].to_string(), &authority[i..]),
            None => (authority.to_string(), ""),
        }
    };
    let host_ok = host.starts_with('[')
        || (!host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'));
    if !host_ok {
        return Err("the Esplora address's host may hold only letters, digits, - and .".to_string());
    }
    let port = match port {
        "" => {
            if https {
                443
            } else {
                80
            }
        }
        p => p
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .filter(|p| *p != 0)
            .ok_or("the Esplora address's port is not a port number")?,
    };
    Ok(EsploraUrl { https, host, port, prefix })
}

/// A client of an Esplora server.
pub struct Esplora {
    url: EsploraUrl,
    reach: Reach,
    transport: Transport,
    /// Longest answer accepted, in bytes ([`MAX_RESPONSE`] by default).
    pub max_response: u64,
    /// The first wait before a request refused for load is tried again (1 s by default).
    pub retry_delay: Duration,
    /// Requests answered (each try counts).
    pub requests: u64,
    /// Body bytes received.
    pub bytes_in: u64,
    /// Requests tried again after HTTP 429 or 503.
    pub retries: u64,
    /// Whether any request went to an address that is not a loopback address.
    pub remote: bool,
}

impl Esplora {
    /// `transport` defaults to sockets for `http://` and `curl` for `https://`.
    pub fn new(url: &str, reach: Reach, transport: Option<Transport>) -> Result<Self, String> {
        let url = parse_url(url)?;
        let transport = transport.unwrap_or(if url.https { Transport::Curl } else { Transport::Socket });
        if url.https && transport == Transport::Socket {
            return Err("the kit holds no TLS code: an https:// address is read through curl".to_string());
        }
        resolve(&url.authority(), reach)?;
        Ok(Esplora {
            url,
            reach,
            transport,
            max_response: MAX_RESPONSE,
            retry_delay: Duration::from_secs(1),
            requests: 0,
            bytes_in: 0,
            retries: 0,
            remote: false,
        })
    }

    pub fn url(&self) -> &EsploraUrl {
        &self.url
    }

    pub fn transport(&self) -> Transport {
        self.transport
    }

    /// The body of `GET <prefix><path>`, an answer of status 200; a refusal for load is tried
    /// again up to [`MAX_RETRIES`] times.
    fn get(&mut self, path: &str) -> Result<Vec<u8>, String> {
        let mut wait = self.retry_delay;
        let mut tries = 0;
        loop {
            let sock = resolve(&self.url.authority(), self.reach)?;
            self.remote |= !sock.ip().is_loopback();
            let full = format!("{}{path}", self.url.prefix);
            let (status, body) = match self.transport {
                Transport::Socket => self.get_socket(sock, &full)?,
                Transport::Curl => self.get_curl(sock, &full)?,
            };
            self.requests += 1;
            if (status == 429 || status == 503) && tries < MAX_RETRIES {
                tries += 1;
                self.retries += 1;
                std::thread::sleep(wait);
                wait *= 2;
                continue;
            }
            if status != 200 {
                let text: String = String::from_utf8_lossy(&body[..body.len().min(200)])
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                return Err(format!("GET {path}: HTTP {status}: {}", text.trim()));
            }
            self.bytes_in += body.len() as u64;
            return Ok(body);
        }
    }

    fn get_socket(&self, sock: SocketAddr, path: &str) -> Result<(u16, Vec<u8>), String> {
        let mut s = TcpStream::connect_timeout(&sock, Duration::from_secs(10))
            .map_err(|e| format!("connect {}: {e}", self.url.authority()))?;
        s.set_read_timeout(Some(Duration::from_secs(120))).map_err(|e| e.to_string())?;
        use std::io::Write;
        write!(
            s,
            "GET {path} HTTP/1.0\r\nHost: {}\r\nUser-Agent: btc-migration-kit\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            self.url.host_header()
        )
        .map_err(|e| format!("GET {path}: {e}"))?;
        let mut buf = Vec::new();
        // The header's few hundred bytes on top of the longest body.
        let cap = self.max_response + 16 * 1024;
        (&mut s).take(cap + 1).read_to_end(&mut buf).map_err(|e| format!("GET {path}: {e}"))?;
        if buf.len() as u64 > cap {
            return Err(format!("GET {path}: the answer is longer than {} bytes; refused", self.max_response));
        }
        let split =
            buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| format!("GET {path}: no HTTP header"))?;
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let mut body = buf[split + 4..].to_vec();
        let status: u16 = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("GET {path}: no HTTP status"))?;
        let mut length = None;
        let mut chunked = false;
        for line in head.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                if k.eq_ignore_ascii_case("content-length") {
                    length = Some(v.parse::<usize>().map_err(|_| format!("GET {path}: bad Content-Length"))?);
                } else if k.eq_ignore_ascii_case("transfer-encoding") && v.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                }
            }
        }
        if chunked {
            body = dechunk(&body).ok_or_else(|| format!("GET {path}: a chunked answer that does not parse"))?;
        } else if let Some(n) = length {
            if n != body.len() {
                return Err(format!("GET {path}: {} bytes received, {n} announced", body.len()));
            }
        }
        if body.len() as u64 > self.max_response {
            return Err(format!("GET {path}: the answer is longer than {} bytes; refused", self.max_response));
        }
        Ok((status, body))
    }

    fn get_curl(&self, sock: SocketAddr, path: &str) -> Result<(u16, Vec<u8>), String> {
        let url = format!("{}://{}{path}", self.url.scheme(), self.url.host_header());
        let mut cmd = Command::new("curl");
        // -q first: no .curlrc. No redirect, no other protocol, bounded in time and size.
        cmd.args(["-q", "-sS", "--globoff", "--max-redirs", "0", "--connect-timeout", "10", "--max-time", "120"])
            .args(["--proto", if self.url.https { "=https" } else { "=http" }])
            .args(["--max-filesize", &self.max_response.to_string()])
            .args(["-A", "btc-migration-kit", "-o", "-", "-w", "\n%{http_code}"]);
        if self.url.host.parse::<IpAddr>().is_err() && !self.url.host.starts_with('[') {
            // The address checked by `resolve`, so curl does not resolve the name again.
            let ip = match sock.ip() {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            };
            cmd.args(["--resolve", &format!("{}:{}:{ip}", self.url.host, self.url.port)]);
        }
        cmd.arg(&url).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().map_err(|e| {
            format!("an https:// address is read through curl, which could not be run: {e}; install curl or use a local http:// Esplora")
        })?;
        let mut out = Vec::new();
        let cap = self.max_response + 8;
        let read = child.stdout.take().ok_or("curl: no output")?.take(cap + 1).read_to_end(&mut out);
        if let Err(e) = read {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("GET {path}: reading curl's output: {e}"));
        }
        if out.len() as u64 > cap {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("GET {path}: the answer is longer than {} bytes; refused", self.max_response));
        }
        let mut err = String::new();
        if let Some(mut e) = child.stderr.take() {
            let _ = (&mut e).take(4096).read_to_string(&mut err);
        }
        let status = child.wait().map_err(|e| format!("curl: {e}"))?;
        if !status.success() {
            let code = status.code().unwrap_or(-1);
            if code == 63 {
                return Err(format!("GET {path}: the answer is longer than {} bytes; refused", self.max_response));
            }
            return Err(format!("GET {path}: curl failed ({code}): {}", err.lines().next().unwrap_or("").trim()));
        }
        let cut = out.iter().rposition(|b| *b == b'\n').ok_or_else(|| format!("GET {path}: curl gave no status"))?;
        let status: u16 = std::str::from_utf8(&out[cut + 1..])
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .ok_or_else(|| format!("GET {path}: curl gave no status"))?;
        out.truncate(cut);
        Ok((status, out))
    }

    fn get_json(&mut self, path: &str) -> Result<Value, String> {
        let body = self.get(path)?;
        serde_json::from_slice(&body).map_err(|_| format!("GET {path}: not JSON"))
    }

    fn get_text(&mut self, path: &str) -> Result<String, String> {
        let body = self.get(path)?;
        let text = String::from_utf8(body).map_err(|_| format!("GET {path}: not text"))?;
        Ok(text.trim().to_string())
    }

    /// The hash of the block at `height` on the server's chain.
    pub fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        let text = self.get_text(&format!("/block-height/{height}"))?;
        BlockHash::from_str(&text).map_err(|_| format!("block-height {height}: not a block hash"))
    }

    /// The server's tip: its hash, then the height of the block of that hash.
    pub fn tip(&mut self) -> Result<ChainTip, String> {
        let text = self.get_text("/blocks/tip/hash")?;
        let hash = BlockHash::from_str(&text).map_err(|_| "tip: not a block hash")?;
        let v = self.get_json(&format!("/block/{hash}"))?;
        if v.get("id").and_then(Value::as_str) != Some(text.as_str()) {
            return Err("tip: the block the server describes is not the tip it named".to_string());
        }
        let height = v.get("height").and_then(Value::as_u64).ok_or("tip: no height")?;
        let height = u32::try_from(height).map_err(|_| "tip: height out of range")?;
        Ok(ChainTip { height, hash })
    }

    fn history(&mut self, s: &ScriptBuf, tip_height: u32) -> Result<History, String> {
        let sh = esplora_scripthash(s);
        let mut h = History::default();
        let mut seen: BTreeSet<Txid> = BTreeSet::new();
        let mut last: Option<Txid> = None;
        loop {
            let path = match last {
                None => format!("/scripthash/{sh}/txs/chain"),
                Some(t) => format!("/scripthash/{sh}/txs/chain/{t}"),
            };
            let page = self.get_json(&path)?;
            let page = page.as_array().ok_or("history: not a list")?;
            if page.is_empty() {
                return Ok(h);
            }
            for e in page {
                let txid = e.get("txid").and_then(Value::as_str).ok_or("history: an entry without txid")?;
                let txid = Txid::from_str(txid).map_err(|_| "history: a bad txid")?;
                if !seen.insert(txid) {
                    // A tip that moved shifts the pages; anything else is a server that loops.
                    return Err(format!("history: the server lists {txid} twice for one script; run again"));
                }
                let status = e.get("status").ok_or("history: an entry without status")?;
                let confirmed = status.get("confirmed").and_then(Value::as_bool).ok_or("history: no confirmed flag")?;
                let height = status.get("block_height").and_then(Value::as_u64);
                match (confirmed, height) {
                    (true, Some(height)) if height >= 1 && height <= u64::from(tip_height) => {
                        h.confirmed.push((txid, height as u32))
                    }
                    (true, None) => return Err("history: a confirmed entry without block_height".to_string()),
                    // In the mempool, or in a block above the tip read at the start.
                    _ => h.unconfirmed += 1,
                }
                last = Some(txid);
            }
            if seen.len() > MAX_HISTORY {
                return Err(format!(
                    "history: a script with more than {MAX_HISTORY} transactions; read it in full mode"
                ));
            }
        }
    }
}

/// Decodes a body sent with `Transfer-Encoding: chunked`.
fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let line_end = b.windows(2).position(|w| w == b"\r\n")?;
        let size_text = std::str::from_utf8(&b[..line_end]).ok()?;
        let size = usize::from_str_radix(size_text.split(';').next()?.trim(), 16).ok()?;
        b = &b[line_end + 2..];
        if size == 0 {
            return Some(out);
        }
        if b.len() < size + 2 || &b[size..size + 2] != b"\r\n" {
            return None;
        }
        out.extend_from_slice(&b[..size]);
        b = &b[size + 2..];
    }
}

impl ScriptIndex for Esplora {
    fn histories(&mut self, scripts: &[&ScriptBuf], tip_height: u32) -> Result<Vec<History>, String> {
        scripts.iter().map(|s| self.history(s, tip_height)).collect()
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        txids.iter().map(|t| self.get(&format!("/tx/{t}/raw"))).collect()
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        let hash = self.hash_at(height)?;
        let hex = self.get_text(&format!("/block/{hash}/header"))?;
        let bytes = Vec::<u8>::from_hex(&hex).map_err(|_| format!("header {hash}: not hex"))?;
        let header: bitcoin::block::Header =
            bitcoin::consensus::deserialize(&bytes).map_err(|_| format!("header {hash}: not a block header"))?;
        if header.block_hash() != hash {
            return Err(format!("the header the server gives for block {hash} is another block's"));
        }
        Ok(header)
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let v = self.get_json(&format!("/tx/{txid}/merkle-proof"))?;
        let at = v.get("block_height").and_then(Value::as_u64).ok_or("merkle-proof: no block_height")?;
        if at != u64::from(height) {
            return Err(format!(
                "the server puts {txid} at height {height} in the history and at {at} in its Merkle proof"
            ));
        }
        let pos = v.get("pos").and_then(Value::as_u64).ok_or("merkle-proof: no pos")?;
        let branch = v
            .get("merkle")
            .and_then(Value::as_array)
            .ok_or("merkle-proof: no merkle")?
            .iter()
            .map(|h| {
                let mut b =
                    <[u8; 32]>::from_hex(h.as_str().unwrap_or_default()).map_err(|_| "merkle-proof: bad hash")?;
                b.reverse(); // hex is in display order
                Ok(b)
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(branch_proves(txid, pos, &branch, header))
    }
}

pub struct EsploraOptions {
    pub esplora: String,
    pub reach: Reach,
    pub network: Network,
    pub gap_limit: u32,
    pub neighbours: bool,
    /// `None`: sockets for `http://`, `curl` for `https://`.
    pub transport: Option<Transport>,
}

/// Writes the facts; returns a one-line summary.
pub fn facts(parsed: &[ParsedDescriptor], o: &EsploraOptions) -> Result<(Value, String), String> {
    let mut es = Esplora::new(&o.esplora, o.reach, o.transport)?;
    facts_from(&mut es, parsed, o.network, o.gap_limit, o.neighbours)
}

/// [`facts`] with a client already made (its bounds set by the caller).
pub fn facts_from(
    es: &mut Esplora,
    parsed: &[ParsedDescriptor],
    network: Network,
    gap_limit: u32,
    neighbours: bool,
) -> Result<(Value, String), String> {
    let genesis = es.hash_at(0)?;
    if genesis != bitcoin::constants::genesis_block(network).block_hash() {
        return Err(format!(
            "the Esplora server's chain is not {}: its genesis block is {genesis}",
            network_name(network)
        ));
    }
    let tip = es.tip()?;
    let found = scan(&mut *es, parsed, gap_limit, neighbours, tip.height)?;
    // Pages read at several moments: a tip that moved may have shifted them.
    if es.tip()? != tip {
        return Err("the Esplora server's tip moved during the scan; run again".to_string());
    }
    let server = es.url().to_string();
    let provenance = Provenance {
        mode: "light",
        server_kind: "esplora",
        server: server.clone(),
        software: None,
        remote: es.remote,
        scripts_asked: (found.wallet_scripts + found.neighbour_scripts) as u64,
        neighbour_scripts_asked: found.neighbour_scripts as u64,
        merkle_proofs_checked: found.merkle_checked,
        unconfirmed_ignored: found.unconfirmed,
    };
    let source = format!(
        "light mode: Esplora server {server}{}, indexed by script, so the history is partial. \
         {} wallet scripts asked{}; {} requests, {} bytes received{}; {} unconfirmed history entries ignored. \
         The server saw every script asked{}.",
        if es.transport() == Transport::Curl { " (read through curl)" } else { "" },
        found.wallet_scripts,
        if neighbours {
            format!(
                ", and {} neighbour scripts (other encodings and wrappers of their keys and scripts), {} with history",
                found.neighbour_scripts, found.neighbours_with_history
            )
        } else {
            ", no neighbour scripts".to_string()
        },
        es.requests,
        es.bytes_in,
        if es.retries > 0 { format!(", {} tried again after a refusal for load", es.retries) } else { String::new() },
        found.unconfirmed,
        if es.remote { ", and it is not on this machine: its operator can link them" } else { "" }
    );
    let summary = format!(
        "esplora: tip {} ({}); {} wallet scripts, {} neighbour scripts, {} transactions listed and checked by Merkle proof, {} unspent outputs; {} requests",
        tip.height,
        tip.hash,
        found.wallet_scripts,
        found.neighbour_scripts,
        found.transactions.len(),
        found.utxos.len(),
        es.requests
    );
    let facts = json!({
        "format": "chain-facts/1",
        "network": network_name(network),
        "tip": {"height": tip.height, "hash": tip.hash.to_string()},
        "history": "partial",
        "bip360_active": false,
        "source": source,
        "provenance": provenance.to_json(),
        "utxos": found.utxos,
        "transactions": found.transactions,
    });
    Ok((facts, summary))
}
