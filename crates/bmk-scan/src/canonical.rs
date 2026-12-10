//! Canonical JSON for the report digest: object keys sorted by their UTF-8
//! bytes, no whitespace, strings escaped as `serde_json` does. For the value
//! types a report holds (strings, unsigned integers, booleans, null, arrays and
//! objects) this matches RFC 8785.

use std::fmt::Write;

use serde_json::Value;

fn write_string(out: &mut String, s: &str) {
    out.push_str(&serde_json::to_string(s).expect("a string always serializes"));
}

fn write_value(out: &mut String, v: &Value) {
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => {
            let _ = write!(out, "{n}");
        }
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, k);
                out.push(':');
                write_value(out, &map[k]);
            }
            out.push('}');
        }
    }
}

/// The canonical form of `v`.
pub fn canonical_json(v: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, v);
    out
}

/// The digest of a report: SHA-256 of the canonical form of the report with its
/// `digest` member removed, written `sha256:<hex>`.
pub fn report_digest(report: &Value) -> String {
    let mut copy = report.clone();
    if let Value::Object(map) = &mut copy {
        map.remove("digest");
    }
    let hash = bmk_core::hashes::sha256(canonical_json(&copy).as_bytes());
    let mut hex = String::with_capacity(64);
    for b in hash {
        let _ = write!(hex, "{b:02x}");
    }
    format!("sha256:{hex}")
}
