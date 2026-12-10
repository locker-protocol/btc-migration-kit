//! A small blocking client for the Esplora HTTP API (Blockstream's esplora and
//! mempool.space serve the same paths). Requests are paced, and retried on
//! HTTP 429, 5xx and transport errors. Every request is counted, so that a
//! report can say exactly what left the machine.

use std::cell::{Cell, RefCell};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::Value;

pub struct Esplora {
    /// Base URL, for example `https://mempool.space/signet/api`.
    pub base: String,
    agent: ureq::Agent,
    gap: Duration,
    last: Cell<Option<Instant>>,
    /// Requests sent (retries included).
    pub requests: Cell<u64>,
    /// Response bytes received.
    pub bytes: Cell<u64>,
    /// Paths asked, in order (what the server saw).
    pub asked: RefCell<Vec<String>>,
}

impl Esplora {
    pub fn new(base: &str, gap_ms: u64) -> Esplora {
        // K0_IP=v4 skips IPv6: on a network where IPv6 routes nowhere, each new
        // connection would otherwise wait for the connect timeout first.
        let family = match std::env::var("K0_IP").as_deref() {
            Ok("v4") => ureq::config::IpFamily::Ipv4Only,
            _ => ureq::config::IpFamily::Any,
        };
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(120)))
            .timeout_connect(Some(Duration::from_secs(8)))
            .ip_family(family)
            .http_status_as_error(false)
            .user_agent("bmk-poc-k0")
            .build()
            .into();
        Esplora {
            base: base.trim_end_matches('/').to_string(),
            agent,
            gap: Duration::from_millis(gap_ms),
            last: Cell::new(None),
            requests: Cell::new(0),
            bytes: Cell::new(0),
            asked: RefCell::new(Vec::new()),
        }
    }

    /// The host name of the base URL.
    pub fn host(&self) -> String {
        let rest = self.base.split("://").nth(1).unwrap_or(&self.base);
        rest.split('/').next().unwrap_or(rest).to_string()
    }

    fn pace(&self) {
        if let Some(t) = self.last.get() {
            let elapsed = t.elapsed();
            if elapsed < self.gap {
                sleep(self.gap - elapsed);
            }
        }
        self.last.set(Some(Instant::now()));
    }

    pub fn get_bytes(&self, path: &str) -> Result<Vec<u8>, String> {
        let url = format!("{}{}", self.base, path);
        self.asked.borrow_mut().push(path.to_string());
        let mut wait = Duration::from_secs(2);
        let mut last_err = String::new();
        for _ in 0..6 {
            self.pace();
            self.requests.set(self.requests.get() + 1);
            match self.agent.get(&url).call() {
                Ok(mut resp) => {
                    let status = resp.status().as_u16();
                    if status == 200 {
                        let body = resp
                            .body_mut()
                            .with_config()
                            .limit(64 << 20)
                            .read_to_vec()
                            .map_err(|e| format!("{url}: {e}"))?;
                        self.bytes.set(self.bytes.get() + body.len() as u64);
                        return Ok(body);
                    }
                    let text = resp.body_mut().with_config().limit(4096).read_to_string().unwrap_or_default();
                    if status == 429 || status >= 500 {
                        last_err = format!("{url}: HTTP {status}");
                    } else {
                        let short: String = text.chars().take(160).collect();
                        return Err(format!("{url}: HTTP {status}: {short}"));
                    }
                }
                Err(e) => last_err = format!("{url}: {e}"),
            }
            sleep(wait);
            wait = (wait * 2).min(Duration::from_secs(60));
        }
        Err(last_err)
    }

    pub fn get_text(&self, path: &str) -> Result<String, String> {
        let bytes = self.get_bytes(path)?;
        String::from_utf8(bytes).map(|s| s.trim().to_string()).map_err(|_| format!("{path}: not UTF-8"))
    }

    pub fn get_json(&self, path: &str) -> Result<Value, String> {
        let bytes = self.get_bytes(path)?;
        serde_json::from_slice(&bytes).map_err(|e| format!("{}{path}: not JSON: {e}", self.base))
    }
}
