//! The report as a PDF (requirement A4, PDF part; lot M1c): the same facts as the JSON report,
//! for a reader who does not read JSON. Deterministic: the same report gives the same bytes, on
//! any machine. No date, no document id, no compression, no embedded font (Helvetica and Courier,
//! two of the fourteen standard fonts), objects in a fixed order, cross-reference offsets
//! computed. Text outside printable ASCII is written as `?`.
//!
//! The PDF is built from the report's JSON value, after checking that its `digest` is the SHA-256
//! of its canonical form: a report edited by hand is refused, so that the PDF never states facts
//! the scan did not write. The digest is printed on the first page.

use std::fmt::Write as _;

use serde_json::Value;

use crate::canonical::report_digest;

/// Lines per page (A4, 10-point lines between the margins).
const LINES_PER_PAGE: usize = 70;
/// Characters per line in the monospaced body.
const COLUMNS: usize = 92;

/// Why a report cannot be turned into a PDF.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PdfError(pub String);

impl core::fmt::Display for PdfError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PdfError {}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "-".to_string(),
        other => other.to_string(),
    }
}

/// Printable ASCII only, PDF string escapes applied.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            ' '..='~' => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

/// Splits a long line at spaces, or hard at `COLUMNS` when a word is longer.
fn wrap(line: &str, indent: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for word in line.split(' ') {
        let mut word = word.to_string();
        while word.chars().count() > COLUMNS - indent.len() {
            let head: String = word.chars().take(COLUMNS - indent.len()).collect();
            word = word.chars().skip(COLUMNS - indent.len()).collect();
            if !current.is_empty() {
                out.push(std::mem::take(&mut current));
            }
            out.push(format!("{indent}{head}"));
        }
        let extra = if current.is_empty() { 0 } else { 1 };
        if current.chars().count() + extra + word.chars().count() > COLUMNS {
            out.push(std::mem::take(&mut current));
        }
        if current.is_empty() {
            current = if out.is_empty() { word } else { format!("{indent}{word}") };
        } else {
            current.push(' ');
            current.push_str(&word);
        }
    }
    if !current.is_empty() || out.is_empty() {
        out.push(current);
    }
    out
}

/// The body lines of the report.
fn lines_of(report: &Value) -> Result<Vec<String>, PdfError> {
    let get = |path: &[&str]| -> Value {
        let mut v = report;
        for p in path {
            v = &v[*p];
        }
        v.clone()
    };
    if report.get("format").and_then(Value::as_str) != Some("exposure-report/1") {
        return Err(PdfError("not an exposure-report/1 document".to_string()));
    }
    let mut l = Vec::new();
    let mut push = |s: String| l.extend(wrap(&s, "    "));
    push(format!(
        "{} {}, BIP 362 {}",
        text(&get(&["tool", "name"])),
        text(&get(&["tool", "version"])),
        text(&get(&["standard", "bip362"]))
    ));
    push(format!("Report digest: {}", text(&get(&["digest"]))));
    push(format!(
        "Network: {}. Facts read at height {} ({}), history {}.",
        text(&get(&["network"])),
        text(&get(&["facts", "tip", "height"])),
        text(&get(&["facts", "tip", "hash"])),
        text(&get(&["facts", "history"]))
    ));
    push(format!("Facts file SHA-256: {}", text(&get(&["facts", "sha256"]))));
    if let Some(p) = report["facts"].get("provenance").filter(|p| !p.is_null()) {
        push(format!(
            "Facts from: {} mode, {} {}{}; {} script(s) asked, {} Merkle proof(s) checked.",
            text(&p["mode"]),
            text(&p["server_kind"]),
            text(&p["server"]),
            if p["remote"] == Value::Bool(true) { ", on another machine" } else { "" },
            text(&p["scripts_asked"]),
            text(&p["merkle_proofs_checked"])
        ));
    }
    push(String::new());
    push(text(&get(&["notice"])));
    push(String::new());
    push("Totals per level (outputs, satoshis, action):".to_string());
    if let Some(map) = report["summary"]["by_level"].as_object() {
        for (level, t) in map {
            push(format!(
                "  {level:<17} {:>8} {:>20}  {}",
                text(&t["outputs"]),
                text(&t["value_sats"]),
                text(&t["action"])
            ));
        }
    }
    push(format!(
        "  {:<17} {:>8} {:>20}",
        "TOTAL",
        text(&get(&["summary", "total", "outputs"])),
        text(&get(&["summary", "total", "value_sats"]))
    ));
    push(String::new());
    push("Outputs:".to_string());
    for o in report["outputs"].as_array().into_iter().flatten() {
        push(format!("{}  {} sats", text(&o["outpoint"]), text(&o["value_sats"])));
        push(format!("  {}  {}  {}", text(&o["script_type"]), text(&o["level"]), text(&o["action"])));
        if let Some(a) = o.get("address").filter(|a| !a.is_null()) {
            push(format!("  address {}", text(a)));
        }
        for e in o["evidence"].as_array().into_iter().flatten() {
            let mut parts = vec![text(&e["rule"])];
            for k in ["via", "txid", "height", "count", "table", "tip_height"] {
                if let Some(v) = e.get(k).filter(|v| !v.is_null()) {
                    parts.push(format!("{k} {}", text(v)));
                }
            }
            push(format!("  evidence: {}", parts.join(", ")));
        }
        for a in o["attributes"].as_array().into_iter().flatten() {
            push(format!("  attribute: {} {}", text(&a["kind"]), a.get("via").map(text).unwrap_or_default()));
        }
    }
    let warnings = report["warnings"].as_array().cloned().unwrap_or_default();
    if !warnings.is_empty() {
        push(String::new());
        push("Warnings:".to_string());
        for w in &warnings {
            push(format!("- {}", text(w)));
        }
    }
    Ok(l)
}

/// The PDF of a report given as its JSON value. Refuses a value whose digest does not match.
pub fn report_pdf(report: &Value) -> Result<Vec<u8>, PdfError> {
    let stated = report.get("digest").and_then(Value::as_str).unwrap_or_default();
    if report_digest(report) != stated {
        return Err(PdfError(
            "the report's digest is not the SHA-256 of its content: it was changed after the scan; refused".to_string(),
        ));
    }
    let lines = lines_of(report)?;
    let pages: Vec<&[String]> = lines.chunks(LINES_PER_PAGE).collect();
    let n = pages.len();
    // Objects: 1 catalog, 2 pages, 3 Helvetica-Bold, 4 Courier, then per page: page, content.
    let mut objects: Vec<String> = Vec::new();
    objects.push("<< /Type /Catalog /Pages 2 0 R >>".to_string());
    let kids: Vec<String> = (0..n).map(|i| format!("{} 0 R", 5 + 2 * i)).collect();
    objects.push(format!("<< /Type /Pages /Kids [{}] /Count {n} >>", kids.join(" ")));
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>".to_string());
    objects.push("<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>".to_string());
    for (i, page) in pages.iter().enumerate() {
        let mut content = String::new();
        let _ = writeln!(content, "BT /F1 12 Tf 50 800 Td (Exposure report, page {} of {n}) Tj ET", i + 1);
        let _ = writeln!(content, "BT /F2 8 Tf 10 TL 50 780 Td");
        for line in page.iter() {
            let _ = writeln!(content, "({}) Tj T*", escape(line));
        }
        content.push_str("ET\n");
        objects.push(format!(
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {} 0 R >>",
            6 + 2 * i
        ));
        objects.push(format!("<< /Length {} >>\nstream\n{content}endstream", content.len()));
    }
    let mut out = String::from("%PDF-1.4\n");
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        let _ = write!(out, "{} 0 obj\n{body}\nendobj\n", i + 1);
    }
    let xref = out.len();
    let _ = write!(out, "xref\n0 {}\n0000000000 65535 f \n", objects.len() + 1);
    for o in &offsets {
        let _ = writeln!(out, "{o:010} 00000 n ");
    }
    let _ = write!(out, "trailer\n<< /Size {} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n", objects.len() + 1);
    Ok(out.into_bytes())
}
