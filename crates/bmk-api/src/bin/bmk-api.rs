//! `bmk-api`: serves the kit's local API (lot M4c) on this machine.
//!
//!   bmk-api --listen 127.0.0.1:PORT --cookie-file PATH [--log PATH]
//!   bmk-api --socket PATH --cookie-file PATH [--log PATH]        (Unix)
//!
//! JSON-RPC 2.0 over HTTP/1.1 POST to `/`, one request per connection, with HTTP basic
//! authentication by the cookie, as Bitcoin Core's RPC: at start the server writes
//! `__cookie__:<64 hex>` (32 random bytes) into the cookie file, readable by its owner only, and a
//! client sends it as `Authorization: Basic base64(__cookie__:<hex>)`. On a system without
//! `/dev/urandom` the cookie file must exist and is read instead. Only a loopback address is
//! accepted for `--listen` (port 0 picks a free one); the address bound is printed as
//! `listening on <address>` on the standard output.
//!
//! Read-only unless `--log` is given: the server then appends the custodian's events to that
//! audit log, and only to it. It connects nowhere and runs no program. Methods and parameters:
//! `schema/bmk-api-1.json`. Exit codes: 2 usage, 3 the cookie could not be made, 5 the address or
//! the socket could not be bound.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::process::ExitCode;
use std::time::Duration;

use bitcoin::base64::engine::general_purpose::STANDARD;
use bitcoin::base64::Engine as _;
use bitcoin::hex::DisplayHex as _;
use bmk_api::{handle, Server};

/// The largest request body: a facts file of 256 MiB as JSON text, and the rest of the call.
const MAX_BODY: usize = 300 << 20;
const MAX_HEADER: usize = 16 << 10;

struct Failure(u8, String);

fn args(items: &[String]) -> Result<BTreeMap<String, String>, Failure> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < items.len() {
        let k = items[i].strip_prefix("--").ok_or_else(|| Failure(2, "an argument must start with --".into()))?;
        let v = items.get(i + 1).ok_or_else(|| Failure(2, format!("--{k} needs a value")))?;
        if !matches!(k, "listen" | "socket" | "cookie-file" | "log") {
            return Err(Failure(2, format!("unknown argument --{k}")));
        }
        if out.insert(k.to_string(), v.clone()).is_some() {
            return Err(Failure(2, format!("--{k} is given twice")));
        }
        i += 2;
    }
    Ok(out)
}

/// Writes a new cookie (or, without /dev/urandom, reads the one the file holds) and returns the
/// credential `__cookie__:<hex>`.
fn cookie(path: &str) -> Result<String, Failure> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut random = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|e| Failure(3, format!("cannot read /dev/urandom: {e}")))?;
        let credential = format!("__cookie__:{}", random.to_lower_hex_string());
        let _ = std::fs::remove_file(path);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| Failure(3, format!("cannot write the cookie file: {e}")))?;
        writeln!(f, "{credential}").map_err(|e| Failure(3, format!("cannot write the cookie file: {e}")))?;
        Ok(credential)
    }
    #[cfg(not(unix))]
    {
        let text =
            std::fs::read_to_string(path).map_err(|e| Failure(3, format!("cannot read the cookie file: {e}")))?;
        let credential = text.lines().next().unwrap_or_default().trim().to_string();
        if credential.len() < 32 || !credential.contains(':') {
            return Err(Failure(3, "the cookie file must hold user:secret, a secret of 32 characters at least".into()));
        }
        Ok(credential)
    }
}

/// An HTTP request: its method, its headers in lower case, its body.
type Request = (String, BTreeMap<String, String>, Vec<u8>);
/// An HTTP status and its reason.
type Status = (u16, &'static str);

/// One HTTP request, or the status to answer.
fn read_request(stream: &mut dyn Read) -> Result<Request, Status> {
    let mut reader = BufReader::new(stream);
    let mut head = Vec::new();
    loop {
        let mut line = Vec::new();
        let n = (&mut reader).take(MAX_HEADER as u64).read_until(b'\n', &mut line).map_err(|_| (400, "Bad Request"))?;
        if n == 0 {
            return Err((400, "Bad Request"));
        }
        head.extend_from_slice(&line);
        if head.len() > MAX_HEADER {
            return Err((431, "Request Header Fields Too Large"));
        }
        if line == b"\r\n" || line == b"\n" {
            break;
        }
    }
    let text = String::from_utf8(head).map_err(|_| (400, "Bad Request"))?;
    let mut lines = text.lines();
    let request_line = lines.next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let (method, path) = (parts.next().unwrap_or_default().to_string(), parts.next().unwrap_or_default());
    if method != "POST" {
        return Err((405, "Method Not Allowed"));
    }
    if path != "/" {
        return Err((404, "Not Found"));
    }
    let mut headers = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let length: usize = headers.get("content-length").and_then(|v| v.parse().ok()).ok_or((411, "Length Required"))?;
    if length > MAX_BODY {
        return Err((413, "Payload Too Large"));
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).map_err(|_| (400, "Bad Request"))?;
    Ok((method, headers, body))
}

fn respond(stream: &mut dyn Write, status: u16, reason: &str, body: &[u8]) {
    let _ = write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Serves one connection.
fn serve<S: Read + Write>(stream: &mut S, credential: &str, log: Option<&str>) {
    let (_, headers, body) = match read_request(stream) {
        Ok(r) => r,
        Err((status, reason)) => return respond(stream, status, reason, b""),
    };
    let expected = format!("Basic {}", STANDARD.encode(credential));
    if headers.get("authorization").map(String::as_str) != Some(expected.as_str()) {
        return respond(stream, 401, "Unauthorized", b"");
    }
    let log_text = log.map(|p| std::fs::read_to_string(p).unwrap_or_default());
    let server = Server { writes_log: log.is_some(), log_text, now: now() };
    let (response, events) = handle(&body, &server);
    if let (Some(path), Some((policy, events))) = (log, events) {
        let mut text = std::fs::read_to_string(path).unwrap_or_default();
        for event in events {
            if let Ok(line) = bmk_custody::log::next_line(&text, now(), &policy.digest, &event) {
                let appended = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .and_then(|mut f| writeln!(f, "{line}"));
                if appended.is_err() {
                    eprintln!("error: cannot append to the log");
                    break;
                }
                text.push_str(&line);
                text.push('\n');
            }
        }
    }
    respond(stream, 200, "OK", response.to_string().as_bytes());
}

fn run(argv: &[String]) -> Result<(), Failure> {
    let a = args(argv)?;
    let cookie_path = a.get("cookie-file").ok_or_else(|| Failure(2, "--cookie-file is required".into()))?;
    let log = a.get("log").map(String::as_str);
    match (a.get("listen"), a.get("socket")) {
        (Some(addr), None) => {
            let sock: SocketAddr = addr
                .parse()
                .map_err(|_| Failure(2, "--listen takes an IP address and a port, such as 127.0.0.1:8339".into()))?;
            if !sock.ip().is_loopback() {
                return Err(Failure(
                    2,
                    "--listen takes a loopback address only (127.0.0.1 or ::1): the API serves this machine".into(),
                ));
            }
            let credential = cookie(cookie_path)?;
            let listener = TcpListener::bind(sock).map_err(|e| Failure(5, format!("cannot listen on {sock}: {e}")))?;
            let bound = listener.local_addr().map_err(|e| Failure(5, e.to_string()))?;
            println!("listening on {bound}");
            let _ = std::io::stdout().flush();
            for stream in listener.incoming() {
                let Ok(mut s) = stream else { continue };
                if !s.peer_addr().is_ok_and(|p| p.ip().is_loopback()) {
                    continue;
                }
                let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                serve(&mut s, &credential, log);
            }
            Ok(())
        }
        (None, Some(path)) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                use std::os::unix::net::UnixListener;
                let credential = cookie(cookie_path)?;
                let listener =
                    UnixListener::bind(path).map_err(|e| Failure(5, format!("cannot bind the socket: {e}")))?;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| Failure(5, format!("cannot restrict the socket to its owner: {e}")))?;
                println!("listening on {path}");
                let _ = std::io::stdout().flush();
                for stream in listener.incoming() {
                    let Ok(mut s) = stream else { continue };
                    let _ = s.set_read_timeout(Some(Duration::from_secs(60)));
                    serve(&mut s, &credential, log);
                }
                Ok(())
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err(Failure(2, "--socket is for Unix systems; use --listen 127.0.0.1:PORT".into()))
            }
        }
        _ => Err(Failure(2, "give --listen 127.0.0.1:PORT or --socket PATH (one of them)".into())),
    }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    match run(&argv) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure(code, m)) => {
            eprintln!("error: {m}");
            ExitCode::from(code)
        }
    }
}
