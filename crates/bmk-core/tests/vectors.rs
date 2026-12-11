//! BIP 362 test vectors.
//!
//! * The vectors written in `bip-0362.md` and the rows of its Appendix A are
//!   copied in `vectors/bip362-0.8.1-text.json` (used under CC0-1.0) and always
//!   run.
//! * The reference implementation's `test_vectors.json` is not copied into this
//!   repository, nor is `bip-0362.md`. The two tests that read them are marked
//!   `#[ignore]` with the reason, so that a plain `cargo test` lists them as
//!   ignored, never as passed. Run them with
//!   `BIP362_REFERENCE_VECTORS=<test_vectors.json> BIP362_TEXT=<bip-0362.md>
//!   cargo test -- --include-ignored`; run that way, a missing variable fails
//!   the test. The reference vectors are those of the reference repository at
//!   BIP 362 version 0.8.0, which 0.8.1 left unchanged ("no test vector
//!   changes").

mod common;

use std::collections::BTreeSet;

use bmk_core::facts::History;
use bmk_core::vectors::{run_reference_vectors, run_text_vectors};
use bmk_core::{EvidenceIndex, Level};
use common::*;

const TEXT_VECTORS: &str = include_str!("../../../vectors/bip362-0.8.1-text.json");
const REFERENCE_VECTORS: &str = include_str!("../../../vectors/reference/test_vectors.json");

#[test]
fn derived_bip362_document_script_vectors() {
    let (run, _) = run_text_vectors(TEXT_VECTORS).expect("vectors file");
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
    assert_eq!(run.script, 11);
    say(&format!("BIP 362 document script vectors: {} of {} pass", run.script - run.failures.len(), run.script));
}

/// One scenario per history condition of the BIP document, built from the
/// condition alone: (id, condition as written in the BIP, facts, script).
fn history_scenarios() -> Vec<(&'static str, &'static str, EvidenceIndex, bitcoin::ScriptBuf)> {
    let g = x32(G_X);
    let g2 = x32(G2_X);
    let k = key02(G_X);
    let ms = multisig(2, &[&key02(G_X), &key02(G2_X)]);
    let leaf_a = leaf(checksig_leaf(&g2), vec![[0x5a; 32]]);
    let root_a = *leaf_a.node_hashes().last().unwrap();
    let mut out = Vec::new();

    let mut f = complete();
    spends(&mut f, &p2pkh(&k), 2);
    f.publish_key(&k, false, None);
    out.push(("history-01", "P2PKH script, one or more confirmed spends, balance remains", f, p2pkh(&k)));

    let mut f = complete();
    spends(&mut f, &p2wsh(&ms), 1);
    f.reveal_script(&ms, None);
    out.push(("history-02", "P2WSH script, one or more confirmed spends, balance remains", f, p2wsh(&ms)));

    let mut f = partial();
    spends(&mut f, &p2pkh(&k), 0);
    out.push(("history-03", "P2PKH script, no confirmed spend, retrieved history truncated", f, p2pkh(&k)));

    let mut f = complete();
    spends(&mut f, &p2pkh(&k), 0);
    out.push(("history-04", "P2PKH script, no confirmed spend, derived condition checked and not met", f, p2pkh(&k)));

    out.push(("history-05", "P2TR script, no transactions at all", partial(), p2tr(&g)));

    out.push((
        "history-06",
        "P2MR script, no confirmed spend, derived condition checked and not met",
        complete(),
        p2mr(&root_a),
    ));

    // The P2MR output's own spend revealed the leaf (by a P2MR-form witness).
    let mut f = complete();
    let spend = tx(
        vec![input(
            vec![],
            vec![checksig_leaf(&g2), {
                let mut c = vec![0xc1];
                c.extend([0x5a; 32]);
                c
            }],
        )],
        vec![output(p2wpkh(&k))],
    );
    f.add_transaction(&spend, &[Some(p2mr(&root_a).as_script())], Some(txref(1, 10))).unwrap();
    out.push((
        "history-07",
        "P2MR script, a confirmed spend revealed a leaf and Merkle path giving its root",
        f,
        p2mr(&root_a),
    ));

    // A P2TR script-path spend (control block 33 + 32m bytes) reveals the same leaf and path.
    let mut f = complete();
    let mut control = vec![0xc0];
    control.extend(g);
    control.extend([0x5a; 32]);
    let spend = tx(vec![input(vec![], vec![checksig_leaf(&g2), control])], vec![output(p2wpkh(&k))]);
    f.add_transaction(&spend, &[Some(p2tr(&g).as_script())], Some(txref(2, 11))).unwrap();
    out.push((
        "history-08",
        "P2MR script, no confirmed spend, a confirmed P2TR script-path spend revealed a leaf and path giving its root",
        f,
        p2mr(&root_a),
    ));

    let mut f = complete();
    f.publish_key(&key02(G2_X), false, None);
    out.push((
        "history-09",
        "P2MR script, no confirmed spend, a key in one of its leaves is a published key, derived condition checked and not met",
        f,
        p2mr(&root_a),
    ));

    let mut f = complete();
    f.reveal_leaf(&leaf_a, Some(txref(3, 12)));
    out.push((
        "history-10",
        "P2PKH script, no confirmed spend, its key was revealed in a leaf by a confirmed P2MR spend",
        f,
        p2pkh(&key02(G2_X)),
    ));

    out.push((
        "history-11",
        "Hash-committed script (e.g. P2SH), aggregate statistics unavailable, history incomplete",
        partial(),
        p2sh(&ms),
    ));

    let mut f = partial();
    spends(&mut f, &p2mr(&root_a), 1);
    out.push(("history-12", "P2MR script, positive spend count, spends not examined", f, p2mr(&root_a)));

    let mut f = partial();
    spends(&mut f, &p2pkh(&k), 0);
    let funding = tx(vec![input(push(&k), vec![])], vec![output(p2wpkh(&key02(G3_X)))]);
    f.add_transaction(&funding, &[Some(bitcoin::Script::from_bytes(&[0x51]))], Some(txref(4, 13))).unwrap();
    out.push((
        "history-13",
        "P2PKH script, zero spend count from an address-indexed source, its key published in a transaction the implementation examined",
        f,
        p2pkh(&k),
    ));
    out
}

#[test]
fn derived_bip362_document_history_conditions() {
    let (_, conditions) = run_text_vectors(TEXT_VECTORS).expect("vectors file");
    assert_eq!(conditions.len(), 13);
    let scenarios = history_scenarios();
    let mut covered = BTreeSet::new();
    for condition in &conditions {
        let (_, text, facts, script) = scenarios
            .iter()
            .find(|(id, ..)| *id == condition.id)
            .unwrap_or_else(|| panic!("no scenario for {}", condition.id));
        assert_eq!(*text, condition.condition, "{}: the scenario was written for another condition", condition.id);
        assert_eq!(level(script, facts), condition.expected, "{}: {}", condition.id, condition.condition);
        covered.insert(condition.id.clone());
    }
    assert_eq!(covered.len(), 13);
    say(&format!("BIP 362 document history conditions: {} of 13 realized and pass", covered.len()));
}

/// The value of an environment variable a test cannot run without.
fn required(variable: &str, what: &str) -> String {
    std::env::var(variable).unwrap_or_else(|_| {
        panic!("{variable} is not set: it is the path to {what}, which this repository does not copy (README, section BIP 362 version and test vectors)")
    })
}

#[test]
fn derived_bip362_reference_vectors() {
    // Embedded since M1b (vectors/reference, CC0 1.0): a fresh clone runs them with no variable.
    let run = run_reference_vectors(REFERENCE_VECTORS).expect("reference vectors");
    assert_eq!(run.total(), 145, "the embedded file no longer holds the 145 vectors");
    assert!(run.failures.is_empty(), "{} failures:\n{}", run.failures.len(), run.failures.join("\n"));
    let expected_ids: BTreeSet<String> =
        (1..=11).map(|i| format!("script-{i:02}")).chain((1..=13).map(|i| format!("history-{i:02}"))).collect();
    assert_eq!(run.document_ids, expected_ids, "the reference vectors no longer cover the BIP document vectors");
    assert_eq!(run.appendix_a, 4);
    say(&format!(
        "BIP 362 reference vectors: {} of {} pass ({} script, {} history, {} classification, {} extraction), \
         plus {} classification targets and {} Appendix A rows; {} BIP document vectors covered",
        run.total(),
        run.total(),
        run.script,
        run.history,
        run.classification,
        run.extraction,
        run.targets,
        run.appendix_a,
        run.document_ids.len()
    ));
}

#[test]
fn derived_bip362_document_appendix_a() {
    let (run, _) = run_text_vectors(TEXT_VECTORS).expect("vectors file");
    assert!(run.failures.is_empty(), "{:#?}", run.failures);
    assert_eq!(run.appendix_a, 4);
    for level in Level::ALL {
        let copied: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
        let row = copied["appendix_a"].as_array().unwrap().iter().find(|r| r["level"] == level.as_str()).unwrap();
        assert_eq!(row["action"], level.action().as_str());
    }
    say(&format!("BIP 362 document Appendix A: {} of 4 rows agree", run.appendix_a));
}

#[test]
fn breaking_a_vectors_file_of_another_version_or_with_a_wrong_row_fails() {
    let mut altered: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
    altered["bip362_version"] = serde_json::json!("0.7.0");
    let (run, _) = run_text_vectors(&altered.to_string()).unwrap();
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    let mut altered: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
    altered["appendix_a"][1]["action"] = serde_json::json!("MIGRATE");
    let (run, _) = run_text_vectors(&altered.to_string()).unwrap();
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    let mut altered: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
    altered["appendix_a"].as_array_mut().unwrap().pop();
    let (run, _) = run_text_vectors(&altered.to_string()).unwrap();
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
    let mut altered: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
    altered["script_vectors"][2]["expected"] = serde_json::json!("EXPOSED_AT_REST");
    let (run, _) = run_text_vectors(&altered.to_string()).unwrap();
    assert_eq!(run.failures.len(), 1, "{:?}", run.failures);
}

/// Reads the script block and history table of the "Test Vectors" section of
/// `bip-0362.md`, as (id, description or condition, hex or empty, level), then
/// the rows of Appendix A, as (`appendix-a`, level, empty, action key).
fn document_rows(text: &str) -> Vec<(String, String, String, String)> {
    let section = text.split("\n### Test Vectors\n").nth(1).expect("Test Vectors section");
    let section = section.split("\n## ").next().unwrap();
    let block = section.split("```").nth(1).expect("script block");
    let mut rows = Vec::new();
    let mut description = String::new();
    let mut hex = String::new();
    for line in block.lines() {
        let line = line.trim();
        if let Some(d) = line.strip_prefix("# ") {
            description = d.replace(" \u{2014} ", ", ");
            hex.clear();
        } else if let Some(level) = line.strip_prefix("=> ") {
            rows.push((
                format!("script-{:02}", rows.len() + 1),
                description.clone(),
                hex.to_lowercase(),
                level.to_string(),
            ));
        } else if !line.is_empty() {
            hex.push_str(line);
        }
    }
    let table = section.split("| Condition | Required level |\n").nth(1).expect("history table");
    let mut n = 0;
    for line in table.lines().skip(1) {
        if !line.starts_with('|') {
            break;
        }
        let cells: Vec<&str> = line.split('|').collect();
        n += 1;
        rows.push((
            format!("history-{n:02}"),
            cells[1].trim().to_string(),
            String::new(),
            cells[2].trim().trim_matches('`').to_string(),
        ));
    }
    let appendix = text.split("\n## Appendix A").nth(1).expect("Appendix A");
    let appendix = appendix.split("\n## ").next().unwrap();
    let table = appendix.split("| Level | Action key |").nth(1).expect("Appendix A table");
    for line in table.lines().skip(2) {
        if !line.starts_with('|') {
            break;
        }
        let cells: Vec<&str> = line.split('|').collect();
        rows.push((
            "appendix-a".to_string(),
            cells[1].trim().trim_matches('`').to_string(),
            String::new(),
            cells[2].trim().trim_matches('`').to_string(),
        ));
    }
    rows
}

#[test]
#[ignore = "needs BIP362_TEXT, the path to bip-0362.md of bitcoin/bips pull request 2294; run with -- --include-ignored"]
fn derived_copied_vectors_match_bip_document() {
    let path = required("BIP362_TEXT", "bip-0362.md of bitcoin/bips pull request 2294");
    let text = std::fs::read_to_string(&path).expect("read BIP362_TEXT");
    let rows = document_rows(&text);
    let copied: serde_json::Value = serde_json::from_str(TEXT_VECTORS).unwrap();
    let mut expected = Vec::new();
    for v in copied["script_vectors"].as_array().unwrap() {
        expected.push((
            v["id"].as_str().unwrap().to_string(),
            v["description"].as_str().unwrap().to_string(),
            v["script_pubkey"].as_str().unwrap().to_string(),
            v["expected"].as_str().unwrap().to_string(),
        ));
    }
    for v in copied["history_vectors"].as_array().unwrap() {
        expected.push((
            v["id"].as_str().unwrap().to_string(),
            v["condition"].as_str().unwrap().to_string(),
            String::new(),
            v["expected"].as_str().unwrap().to_string(),
        ));
    }
    for v in copied["appendix_a"].as_array().unwrap() {
        expected.push((
            "appendix-a".to_string(),
            v["level"].as_str().unwrap().to_string(),
            String::new(),
            v["action"].as_str().unwrap().to_string(),
        ));
    }
    assert_eq!(rows, expected);
    let version = text.lines().find_map(|l| l.trim().strip_prefix("Version:")).map(str::trim);
    assert_eq!(version, Some(bmk_core::BIP362_VERSION), "the BIP text is of another version");
    say(&format!("BIP 362 document at {path}: {} vectors and Appendix A rows match the copy", rows.len()));
}

#[test]
fn neutral_text_vectors_ignore_history_coverage() {
    // The script vectors are levels "with no derived disclosure": a structural
    // level does not depend on history coverage.
    let (run, _) = run_text_vectors(TEXT_VECTORS).unwrap();
    assert!(run.failures.is_empty());
    let p2pk_genesis = p2pk(&h(GENESIS_KEY));
    assert_eq!(level(&p2pk_genesis, &index(History::Partial)), Level::ExposedAtRest);
    assert_eq!(level(&p2pk_genesis, &index(History::Complete)), Level::ExposedAtRest);
}
