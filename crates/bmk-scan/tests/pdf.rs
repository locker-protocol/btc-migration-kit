//! The PDF report (lot M1c), five test classes.
use bitcoin::Network;
use bmk_core::facts_json::parse_facts;
use bmk_inputs::addresses::parse_address_list;
use bmk_scan::canonical::report_digest;
use bmk_scan::pdf::report_pdf;
use bmk_scan::{scan, Declarations, FactsInfo, ScanInput, ScanOptions};
use serde_json::{json, Value};

const G: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn report(outputs: usize) -> Value {
    let pk = bitcoin::CompressedPublicKey::from_slice(&<Vec<u8> as bitcoin::hex::FromHex>::from_hex(G).expect("hex"))
        .expect("key");
    let addr = bitcoin::Address::p2wpkh(&pk, Network::Regtest);
    let spk = addr.script_pubkey().to_hex_string();
    let utxos: Vec<Value> = (0..outputs)
        .map(|i| json!({"outpoint": format!("{}:{i}", "11".repeat(32)), "script_pubkey": spk, "value_sats": 1000 + i, "height": 50}))
        .collect();
    let facts = json!({
        "format": "chain-facts/1", "network": "regtest", "tip": {"height": 100, "hash": "00".repeat(32)},
        "history": "complete", "bip360_active": false, "source": "test (parenthesis) and \\ backslash, caf\u{e9}", "utxos": utxos,
    });
    let parsed = parse_facts(&facts.to_string()).expect("facts");
    let info = FactsInfo { meta: parsed.meta.clone(), sha256: "00".repeat(32) };
    let entries = parse_address_list(&addr.to_string(), Network::Regtest, "address list 1").expect("addresses");
    scan(
        &[ScanInput::Addresses { entries, file_sha256: "00".repeat(32) }],
        &Declarations::default(),
        &parsed.index,
        &info,
        &ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
    .to_value()
}

fn xref_consistent(pdf: &[u8]) -> bool {
    let text = String::from_utf8(pdf.to_vec()).expect("ASCII");
    let start: usize = text
        .rsplit("startxref\n")
        .next()
        .and_then(|t| t.lines().next())
        .and_then(|n| n.parse().ok())
        .expect("startxref");
    if !text[start..].starts_with("xref\n") {
        return false;
    }
    text[start..].lines().skip(3).take_while(|l| l.ends_with(" n ")).all(|l| {
        let off: usize = l[..10].parse().expect("offset");
        text[off..].split_once(" 0 obj").is_some_and(|(n, _)| n.chars().all(|c| c.is_ascii_digit()))
    })
}

#[test]
fn passant_a_report_becomes_a_pdf_with_its_digest_and_its_outputs() {
    let r = report(3);
    let pdf = report_pdf(&r).expect("pdf");
    let text = String::from_utf8(pdf.clone()).expect("ASCII only");
    assert!(text.starts_with("%PDF-1.4\n") && text.ends_with("%%EOF\n"));
    assert!(text.contains(r["digest"].as_str().expect("digest")));
    assert_eq!(text.matches("EXPOSED_ON_SPEND  SWEEP_WHEN_SPENDING").count(), 3);
    assert!(xref_consistent(&pdf));
}

#[test]
fn cassant_a_report_changed_after_the_scan_is_refused() {
    let mut r = report(1);
    r["outputs"][0]["level"] = json!("NOT_EXPOSED");
    assert!(report_pdf(&r).expect_err("refused").0.contains("digest"));
    let mut other = report(1);
    other["format"] = json!("something/1");
    other["digest"] = json!(report_digest(&other));
    assert!(report_pdf(&other).is_err());
}

#[test]
fn neutre_the_same_report_gives_the_same_bytes_whatever_its_json_layout() {
    let r = report(2);
    let compact: Value = serde_json::from_str(&serde_json::to_string(&r).expect("json")).expect("parse");
    let pretty: Value = serde_json::from_str(&serde_json::to_string_pretty(&r).expect("json")).expect("parse");
    assert_eq!(report_pdf(&compact).expect("a"), report_pdf(&pretty).expect("b"));
}

#[test]
fn inverse_a_different_report_gives_a_different_pdf() {
    let a = report_pdf(&report(1)).expect("a");
    let b = report_pdf(&report(2)).expect("b");
    assert_ne!(a, b);
}

#[test]
fn derive_many_outputs_span_pages_and_special_characters_are_escaped() {
    let r = report(60);
    let pdf = report_pdf(&r).expect("pdf");
    let text = String::from_utf8(pdf.clone()).expect("ASCII only");
    let pages = text.matches("/Type /Page ").count();
    assert!(pages >= 3, "{pages} pages");
    assert!(text.contains(&format!("/Count {pages}")));
    assert!(xref_consistent(&pdf));
    // The source text is not printed, but every string is escaped: no unbalanced parenthesis.
    for line in text.lines().filter(|l| l.ends_with(") Tj T*")) {
        let body = &line[1..line.len() - 7];
        assert!(!body.replace("\\(", "").replace("\\)", "").replace("\\\\", "").contains(['(', ')']), "{line}");
    }
}
