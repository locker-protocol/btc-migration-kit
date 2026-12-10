//! `k4-sign`: minisign test keys for POC-K4. Test keys only, never a release key.
//!
//! ```text
//! k4-sign keygen --dir DIR --name NAME
//!     DIR/NAME.pub (minisign public key) and DIR/NAME.key (secret key, unencrypted, mode 0600).
//! k4-sign sign --key KEY --file FILE --trusted-comment TEXT [--out SIG]
//!     FILE.minisig by default: a prehashed (BLAKE2b-512) Ed25519 signature, the minisign format.
//! k4-sign verify --pub PUB --file FILE [--sig SIG] [--comment TEXT]
//!     Verifies with two implementations, the `minisign` crate and `minisign-verify` (separate
//!     code, no shared dependency): both must accept. With --comment, the signed (trusted)
//!     comment must equal TEXT. Prints the key id and the trusted comment.
//! ```
//!
//! Exit codes: 0 done or signature valid; 1 signature refused; 2 usage or file error.

use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const TEST_KEY_COMMENT: &str = "POC-K4 TEST KEY, never a release key";

enum Failure {
    Refused(String),
    Usage(String),
}

fn usage(msg: impl Into<String>) -> Failure {
    Failure::Usage(msg.into())
}

struct Opts {
    pairs: Vec<(String, String)>,
}

impl Opts {
    fn parse(args: &[String]) -> Result<Self, Failure> {
        let mut pairs = Vec::new();
        let mut it = args.iter();
        while let Some(flag) = it.next() {
            let Some(name) = flag.strip_prefix("--") else {
                return Err(usage(format!("unexpected argument {flag}")));
            };
            let value = it.next().ok_or_else(|| usage(format!("--{name} needs a value")))?;
            pairs.push((name.to_string(), value.clone()));
        }
        Ok(Opts { pairs })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.pairs.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    fn need(&self, name: &str) -> Result<&str, Failure> {
        self.get(name).ok_or_else(|| usage(format!("--{name} is required")))
    }

    fn only(&self, allowed: &[&str]) -> Result<(), Failure> {
        for (n, _) in &self.pairs {
            if !allowed.contains(&n.as_str()) {
                return Err(usage(format!("unknown option --{n}")));
            }
        }
        Ok(())
    }
}

fn read(path: &Path) -> Result<Vec<u8>, Failure> {
    fs::read(path).map_err(|e| usage(format!("cannot read {}: {e}", path.display())))
}

fn read_text(path: &Path) -> Result<String, Failure> {
    fs::read_to_string(path).map_err(|e| usage(format!("cannot read {}: {e}", path.display())))
}

fn create_new(path: &Path, mode: u32) -> Result<File, Failure> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(mode);
    #[cfg(not(unix))]
    let _ = mode;
    o.open(path).map_err(|e| usage(format!("cannot create {} (it must not exist): {e}", path.display())))
}

fn keygen(o: &Opts) -> Result<(), Failure> {
    o.only(&["dir", "name"])?;
    let dir = PathBuf::from(o.need("dir")?);
    let name = o.need("name")?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        return Err(usage("--name: letters, digits, '-' and '_' only"));
    }
    fs::create_dir_all(&dir).map_err(|e| usage(format!("cannot create {}: {e}", dir.display())))?;
    let kp = minisign::KeyPair::generate_unencrypted_keypair()
        .map_err(|e| usage(format!("key generation failed: {e}")))?;
    let pk_box = kp.pk.to_box().map_err(|e| usage(format!("public key encoding failed: {e}")))?;
    let sk_box = kp.sk.to_box(Some(TEST_KEY_COMMENT)).map_err(|e| usage(format!("secret key encoding failed: {e}")))?;
    let key_id = key_id(kp.pk.keynum());
    let pub_path = dir.join(format!("{name}.pub"));
    let key_path = dir.join(format!("{name}.key"));
    create_new(&key_path, 0o600)?
        .write_all(sk_box.into_string().as_bytes())
        .map_err(|e| usage(format!("cannot write {}: {e}", key_path.display())))?;
    create_new(&pub_path, 0o644)?
        .write_all(pk_box.into_string().as_bytes())
        .map_err(|e| usage(format!("cannot write {}: {e}", pub_path.display())))?;
    println!("key {name}: id {key_id}, public key {}", pub_path.display());
    Ok(())
}

fn key_id(keynum: &[u8]) -> String {
    // minisign prints the 8-byte key number as a little-endian u64 in upper-case hex.
    keynum.iter().rev().map(|b| format!("{b:02X}")).collect()
}

fn sign(o: &Opts) -> Result<(), Failure> {
    o.only(&["key", "file", "trusted-comment", "out"])?;
    let key = PathBuf::from(o.need("key")?);
    let file = PathBuf::from(o.need("file")?);
    let comment = o.need("trusted-comment")?;
    if comment.contains('\n') || comment.contains('\r') {
        return Err(usage("--trusted-comment must be one line"));
    }
    let out = match o.get("out") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(format!("{}.minisig", file.display())),
    };
    let sk_box = minisign::SecretKeyBox::from_string(&read_text(&key)?)
        .map_err(|e| usage(format!("not a minisign secret key: {e}")))?;
    let sk = sk_box.into_unencrypted_secret_key().map_err(|e| usage(format!("cannot open the secret key: {e}")))?;
    let pk = minisign::PublicKey::from_secret_key(&sk).map_err(|e| usage(format!("cannot derive the public key: {e}")))?;
    let data = read(&file)?;
    let untrusted = format!("signature from {TEST_KEY_COMMENT}, key id {}", key_id(pk.keynum()));
    let sig = minisign::sign(Some(&pk), &sk, Cursor::new(&data), Some(comment), Some(&untrusted))
        .map_err(|e| usage(format!("signing failed: {e}")))?;
    create_new(&out, 0o644)?
        .write_all(sig.into_string().as_bytes())
        .map_err(|e| usage(format!("cannot write {}: {e}", out.display())))?;
    println!("signed {} with key id {}: {}", file.display(), key_id(pk.keynum()), out.display());
    Ok(())
}

fn verify(o: &Opts) -> Result<(), Failure> {
    o.only(&["pub", "file", "sig", "comment"])?;
    let pub_path = PathBuf::from(o.need("pub")?);
    let file = PathBuf::from(o.need("file")?);
    let sig_path = match o.get("sig") {
        Some(p) => PathBuf::from(p),
        None => PathBuf::from(format!("{}.minisig", file.display())),
    };
    let pub_text = read_text(&pub_path)?;
    let sig_text = read_text(&sig_path)?;
    let data = read(&file)?;

    // First implementation: the minisign crate (the one that signed).
    let pk = minisign::PublicKeyBox::from_string(&pub_text)
        .and_then(|b| b.into_public_key())
        .map_err(|e| usage(format!("not a minisign public key: {e}")))?;
    let sig_box =
        minisign::SignatureBox::from_string(&sig_text).map_err(|e| usage(format!("not a minisign signature: {e}")))?;
    if !sig_box.is_prehashed() {
        return Err(Failure::Refused("legacy (not prehashed) signature refused".into()));
    }
    let a = minisign::verify(&pk, &sig_box, Cursor::new(&data), true, false, false);

    // Second implementation: minisign-verify, separate code with no dependency.
    let pk2 = minisign_verify::PublicKey::decode(&pub_text).map_err(|e| usage(format!("not a public key: {e}")))?;
    let sig2 = minisign_verify::Signature::decode(&sig_text).map_err(|e| usage(format!("not a signature: {e}")))?;
    let b = pk2.verify(&data, &sig2, false);

    match (&a, &b) {
        (Ok(()), Ok(())) => {}
        (Err(e), Err(_)) => return Err(Failure::Refused(format!("signature refused by both implementations: {e}"))),
        _ => {
            return Err(Failure::Refused(format!(
                "the two implementations disagree (minisign: {}, minisign-verify: {})",
                if a.is_ok() { "valid" } else { "refused" },
                if b.is_ok() { "valid" } else { "refused" }
            )))
        }
    }
    let trusted = sig2.trusted_comment();
    let trusted_a = sig_box.trusted_comment().map_err(|e| usage(format!("no trusted comment: {e}")))?;
    if trusted != trusted_a {
        return Err(Failure::Refused("the two implementations read different trusted comments".into()));
    }
    if let Some(expect) = o.get("comment") {
        if trusted != expect {
            return Err(Failure::Refused(format!("trusted comment differs: got \"{trusted}\"")));
        }
    }
    println!("valid signature of {} by key id {} (both implementations)", file.display(), key_id(pk.keynum()));
    println!("trusted comment: {trusted}");
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: k4-sign keygen|sign|verify [options] (see the source header)");
        return ExitCode::from(2);
    };
    let result = Opts::parse(rest).and_then(|o| match cmd.as_str() {
        "keygen" => keygen(&o),
        "sign" => sign(&o),
        "verify" => verify(&o),
        other => Err(usage(format!("unknown command {other}"))),
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(Failure::Refused(m)) => {
            eprintln!("k4-sign: REFUSED: {m}");
            ExitCode::from(1)
        }
        Err(Failure::Usage(m)) => {
            eprintln!("k4-sign: {m}");
            ExitCode::from(2)
        }
    }
}
