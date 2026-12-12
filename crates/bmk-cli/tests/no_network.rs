//! No network access but the sources crate's, proven two ways, five test classes: no networking crate
//! in `Cargo.lock`; and in the sources, no socket API and no way to run another program (such as
//! `curl` or `bitcoin-cli`) in any crate but `bmk-sources`, and no I/O at all in the library crates.
//! `bmk-sources` opens sockets with the standard library, and runs one program, `curl`, from one
//! file, for an `https://` Esplora: the kit holds no TLS code. `bmk-api` listens on this machine in
//! its server only.

use std::path::{Path, PathBuf};

/// Crates that open network connections, or exist only to serve them.
const DENY_EXACT: &[&str] = &[
    "reqwest",
    "hyper",
    "h2",
    "h3",
    "tokio",
    "mio",
    "ureq",
    "minreq",
    "bitreq",
    "curl",
    "curl-sys",
    "isahc",
    "surf",
    "attohttpc",
    "electrum-client",
    "esplora-client",
    "bitcoincore-rpc",
    "bitcoincore-rpc-json",
    "corepc-client",
    "bitcoind",
    "jsonrpc",
    "jsonrpsee",
    "socket2",
    "native-tls",
    "openssl",
    "openssl-sys",
    "rustls",
    "async-std",
    "async-io",
    "async-net",
    "smol",
    "tungstenite",
    "async-tungstenite",
    "quinn",
    "libp2p",
    "zmq",
    "zmq-sys",
    "nng",
    "nng-sys",
    "bdk_electrum",
    "bdk_esplora",
    "bdk_bitcoind_rpc",
    "bdk_kyoto",
    "kyoto-cbf",
    "nakamoto",
    "electrsd",
    "corepc-node",
    "tonic",
    "axum",
    "warp",
    "tiny_http",
    "websocket",
    "ws",
    "lettre",
    "ssh2",
];
const DENY_PREFIX: &[&str] = &[
    "tokio-",
    "hyper-",
    "reqwest-",
    "electrum",
    "esplora",
    "bitcoincore-rpc",
    "corepc-",
    "jsonrpsee-",
    "tungstenite-",
    "rustls-",
    "hickory-",
    "trust-dns-",
    "quinn-",
    "libp2p-",
    "zmq-",
    "nng-",
    "actix-",
    "nakamoto-",
    "arti-",
    "tor-",
];

/// Banned in every crate: sockets, and running another program.
const SOCKET_AND_PROCESS_APIS: &[&str] = &[
    "std::net",
    "std::os::unix::net",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "ToSocketAddrs",
    "UnixStream",
    "UnixListener",
    "UnixDatagram",
    "std::process",
    "process::Command",
    "Command::new",
];
/// The one process API allowed, in the command line: its exit code.
const ALLOWED: &[&str] = &["std::process::ExitCode"];
/// Banned in the library crates, which perform no I/O.
const IO_APIS: &[&str] = &["std::fs", "std::io", "std::env", "std::process", "std::net", "File::"];

const LIBRARIES: [&str; 9] = [
    "bmk-core",
    "bmk-inputs",
    "bmk-scan",
    "bmk-plan",
    "bmk-psbt",
    "bmk-transport",
    "bmk-finalize",
    "bmk-wasm",
    "bmk-ops",
];
/// Every crate of the workspace but `bmk-sources`: the libraries and the command lines.
const NO_NETWORK: [&str; 11] = [
    "bmk-core",
    "bmk-inputs",
    "bmk-scan",
    "bmk-plan",
    "bmk-psbt",
    "bmk-transport",
    "bmk-finalize",
    "bmk-wasm",
    "bmk-cli",
    "bmk-custody",
    "bmk-ops",
];
/// Crates whose library performs no I/O, with a command in `src/bin/` that does.
const LIBRARY_WITH_COMMAND: [&str; 1] = ["bmk-custody"];
/// The one file of `bmk-sources` allowed to run a program, and the one program it runs.
const CURL_FILE: &str = "esplora.rs";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Package names of a `Cargo.lock` file.
fn lock_packages(lock: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_package = false;
    for line in lock.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[[package]]";
            continue;
        }
        if in_package {
            if let Some(rest) = line.strip_prefix("name") {
                if let Some(value) = rest.trim_start().strip_prefix('=') {
                    names.push(value.trim().trim_matches('"').to_string());
                }
            }
        }
    }
    names
}

fn networking(names: &[String]) -> Vec<String> {
    names
        .iter()
        .filter(|n| DENY_EXACT.contains(&n.as_str()) || DENY_PREFIX.iter().any(|p| n.starts_with(p)))
        .cloned()
        .collect()
}

/// The socket and process APIs a source text uses, once the allowed ones are
/// set aside.
fn banned_uses(text: &str) -> Vec<&'static str> {
    let cleaned = ALLOWED.iter().fold(text.to_string(), |t, allowed| t.replace(allowed, ""));
    SOCKET_AND_PROCESS_APIS.iter().copied().filter(|api| cleaned.contains(api)).collect()
}

/// The I/O APIs a library source uses (none is allowed there).
fn library_io_uses(text: &str) -> Vec<&'static str> {
    IO_APIS.iter().copied().filter(|api| text.contains(api)).collect()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn sources_of(krate: &str) -> Vec<(PathBuf, String)> {
    let mut files = Vec::new();
    rust_sources(&workspace_root().join("crates").join(krate).join("src"), &mut files);
    files.into_iter().map(|f| (f.clone(), std::fs::read_to_string(&f).expect("source"))).collect()
}

#[test]
fn passing_cargo_lock_holds_no_networking_crate() {
    let lock = std::fs::read_to_string(workspace_root().join("Cargo.lock")).expect("Cargo.lock");
    let names = lock_packages(&lock);
    assert!(names.iter().any(|n| n == "bmk-core"), "the lock file was not parsed");
    assert!(names.iter().any(|n| n == "bitcoin"));
    let found = networking(&names);
    assert!(found.is_empty(), "networking crates in Cargo.lock: {found:?}");
}

#[test]
fn breaking_a_networking_crate_in_a_lock_file_is_caught() {
    for name in [
        "reqwest",
        "tokio",
        "hyper",
        "ureq",
        "bitreq",
        "electrum-client",
        "esplora-client",
        "bitcoincore-rpc",
        "bitcoind",
        "tokio-util",
        "hyper-util",
        "corepc-client",
        "jsonrpsee",
        "jsonrpsee-http-client",
        "hickory-resolver",
        "trust-dns-resolver",
        "async-io",
        "async-net",
        "quinn",
        "quinn-proto",
        "libp2p",
        "libp2p-tcp",
        "zmq",
        "zmq-sys",
        "nng",
        "bdk_kyoto",
        "tonic",
        "actix-web",
    ] {
        let lock = format!("version = 4\n\n[[package]]\nname = \"bitcoin\"\nversion = \"0.32.102\"\n\n[[package]]\nname = \"{name}\"\nversion = \"1.0.0\"\n");
        assert_eq!(networking(&lock_packages(&lock)), vec![name.to_string()], "{name}");
    }
}

#[test]
fn breaking_every_banned_api_in_a_source_is_caught() {
    let cases: [(&str, &str); 12] = [
        ("use std::net::TcpStream;", "std::net"),
        ("let s = TcpStream::connect(addr)?;", "TcpStream"),
        ("let l = TcpListener::bind(a)?;", "TcpListener"),
        ("let u = UdpSocket::bind(a)?;", "UdpSocket"),
        ("fn f<A: ToSocketAddrs>(a: A) {}", "ToSocketAddrs"),
        ("use std::os::unix::net::UnixDatagram;", "std::os::unix::net"),
        ("let s = UnixStream::connect(p)?;", "UnixStream"),
        ("let l = UnixListener::bind(p)?;", "UnixListener"),
        ("use std::process::{Command, ExitCode};", "std::process"),
        ("let out = Command::new(\"curl\").output()?;", "Command::new"),
        ("let c = std::process::Command::new(\"bitcoin-cli\");", "process::Command"),
        ("std::process::exit(1);", "std::process"),
    ];
    for (source, api) in cases {
        assert!(banned_uses(source).contains(&api), "{source}");
    }
    // In a library, even the exit code is I/O.
    for (source, api) in [
        ("use std::fs::File;", "std::fs"),
        ("let f = File::open(p)?;", "File::"),
        ("std::io::stdin().read_line(&mut s)?;", "std::io"),
        ("let v = std::env::var(\"X\");", "std::env"),
        ("use std::process::ExitCode;", "std::process"),
        ("use std::net::Ipv4Addr;", "std::net"),
    ] {
        assert!(library_io_uses(source).contains(&api), "{source}");
    }
}

#[test]
fn neutral_spacing_and_extra_fields_do_not_change_the_parse() {
    let a = "[[package]]\nname = \"tokio\"\nversion = \"1\"\n";
    let b = "  [[package]]\n  name=\"tokio\"\n  source = \"registry+https://github.com/rust-lang/crates.io-index\"\n  version = \"1\"\n";
    assert_eq!(lock_packages(a), lock_packages(b));
    // A dependency list line naming a crate is not a package of its own.
    let c = "[[package]]\nname = \"bmk-cli\"\ndependencies = [\n \"tokio\",\n]\n";
    assert_eq!(lock_packages(c), vec!["bmk-cli".to_string()]);
    // The exit code alone is the allowed use of std::process.
    assert!(banned_uses("use std::process::ExitCode;\nfn main() -> std::process::ExitCode { todo!() }").is_empty());
}

#[test]
fn inverse_names_and_sources_that_only_resemble_networking_are_not_flagged() {
    let names: Vec<String> = [
        "hyperloglog",
        "tokiolike",
        "minreqs",
        "bitcoin",
        "miniscript",
        "serde_json",
        "wsh",
        "zmqtt",
        "nngram",
        "quinnipiac",
        "actix",
        "bitcoin_hashes",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    assert!(networking(&names).is_empty());
    for source in
        ["let processed = 1;", "// the network named in the facts", "use bitcoin::Network;", "fn commands() {}"]
    {
        assert!(banned_uses(source).is_empty(), "{source}");
        assert!(library_io_uses(source).is_empty(), "{source}");
    }
}

#[test]
fn derived_package_count_agrees_and_sources_use_no_banned_api() {
    let lock = std::fs::read_to_string(workspace_root().join("Cargo.lock")).expect("Cargo.lock");
    let headers = lock.lines().filter(|l| l.trim() == "[[package]]").count();
    assert_eq!(lock_packages(&lock).len(), headers);
    let mut count = 0;
    for krate in NO_NETWORK {
        for (file, text) in sources_of(krate) {
            count += 1;
            let found = banned_uses(&text);
            assert!(found.is_empty(), "{} uses {found:?}", file.display());
            let in_command = file.components().any(|c| c.as_os_str() == "bin");
            if LIBRARIES.contains(&krate) || (LIBRARY_WITH_COMMAND.contains(&krate) && !in_command) {
                let found = library_io_uses(&text);
                assert!(found.is_empty(), "{} uses {found:?}", file.display());
            }
        }
    }
    assert!(count >= 15, "sources not found");
    // Every crate of the workspace is either checked here or is bmk-sources.
    let mut crates: Vec<String> = std::fs::read_dir(workspace_root().join("crates"))
        .expect("crates")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    crates.sort();
    let mut known: Vec<String> = NO_NETWORK.iter().map(|s| s.to_string()).collect();
    known.push("bmk-sources".to_string());
    known.push("bmk-api".to_string());
    known.sort();
    assert_eq!(crates, known, "a crate is missing from this test");
}

#[test]
fn derived_the_api_crate_listens_in_its_server_only_never_connects_and_its_library_does_no_io() {
    // bmk-api (M4c) serves the local API: its server (src/bin) listens on a loopback address or a
    // Unix socket; it connects nowhere and runs no program. Its library performs no I/O but in
    // src/local.rs, which reads and appends the audit log (files only: no socket, no program, no
    // environment), for the server and the desktop window (M4d).
    let mut server_listens = false;
    let mut log_module = false;
    for (file, text) in sources_of("bmk-api") {
        let in_server = file.components().any(|c| c.as_os_str() == "bin");
        if in_server {
            server_listens |= text.contains("TcpListener::bind") && text.contains("UnixListener::bind");
            for banned in ["connect(", "ToSocketAddrs", "UdpSocket", "Command::new", "process::Command"] {
                assert!(!text.contains(banned), "{} uses {banned}", file.display());
            }
        } else if file.file_name().is_some_and(|n| n == "local.rs") {
            log_module = true;
            assert!(banned_uses(&text).is_empty(), "{} uses {:?}", file.display(), banned_uses(&text));
            let io: Vec<&str> =
                library_io_uses(&text).into_iter().filter(|api| !matches!(*api, "std::fs" | "std::io")).collect();
            assert!(io.is_empty(), "{} uses {io:?}", file.display());
        } else {
            assert!(banned_uses(&text).is_empty(), "{} uses {:?}", file.display(), banned_uses(&text));
            assert!(library_io_uses(&text).is_empty(), "{} uses {:?}", file.display(), library_io_uses(&text));
        }
    }
    assert!(server_listens, "the server was expected to listen on TCP and on a Unix socket");
    assert!(log_module, "the audit log's module was expected in the library");
}

#[test]
fn derived_the_sources_crate_runs_one_program_curl_from_one_file() {
    let mut runs = Vec::new();
    for (file, text) in sources_of("bmk-sources") {
        let found: Vec<&str> =
            banned_uses(&text).into_iter().filter(|api| api.contains("process") || api.contains("Command")).collect();
        if !found.is_empty() {
            runs.push((file.file_name().expect("name").to_string_lossy().into_owned(), text));
        }
    }
    assert_eq!(runs.len(), 1, "files that run a program: {:?}", runs.iter().map(|r| &r.0).collect::<Vec<_>>());
    let (name, text) = &runs[0];
    assert_eq!(name, CURL_FILE);
    assert_eq!(text.matches("Command::new(").count(), 1, "one program");
    assert!(text.contains("Command::new(\"curl\")"), "and that program is curl");
    assert!(!text.contains(".arg(\"sh\")") && !text.contains("\"/bin/sh\""), "never through a shell");
    // -q first, so that no .curlrc applies; no redirect is followed.
    assert!(text.contains("[\"-q\", "), "curl runs with -q first");
    assert!(text.contains("\"--max-redirs\", \"0\""), "curl follows no redirect");
}

#[test]
fn inverse_the_sources_crate_opens_sockets_and_the_scanner_never_links_it() {
    // bmk-sources (M1b) is the kit's one crate that opens a socket, with the standard library only;
    // the scanner `bmk` must not depend on it, directly or through the lock file.
    let manifest = std::fs::read_to_string(workspace_root().join("crates/bmk-cli/Cargo.toml")).expect("manifest");
    assert!(!manifest.contains("bmk-sources"), "bmk-cli depends on bmk-sources");
    let lock = std::fs::read_to_string(workspace_root().join("Cargo.lock")).expect("Cargo.lock");
    let cli = lock.split("[[package]]").find(|p| p.contains("name = \"bmk-cli\"")).expect("bmk-cli in the lock");
    assert!(!cli.contains("\"bmk-sources\""), "bmk-cli links bmk-sources");
    let uses_net = sources_of("bmk-sources").iter().any(|(_, text)| banned_uses(text).contains(&"std::net"));
    assert!(uses_net, "bmk-sources was expected to open sockets");
}

#[test]
fn derived_cargo_deny_bans_every_exact_name_of_this_test() {
    // deny.toml repeats DENY_EXACT so that `cargo deny check` refuses the same crates; the two lists
    // must not drift apart.
    let deny = std::fs::read_to_string(workspace_root().join("deny.toml")).expect("deny.toml");
    let missing: Vec<&str> =
        DENY_EXACT.iter().copied().filter(|n| !deny.contains(&format!("{{ name = \"{n}\" }}"))).collect();
    assert!(missing.is_empty(), "deny.toml does not ban {missing:?}");
    let listed = deny.matches("{ name = \"").count();
    assert_eq!(listed, DENY_EXACT.len(), "deny.toml bans a crate this test does not know");
}
