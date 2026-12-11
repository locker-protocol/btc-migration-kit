//! docs/API-STABILITY.md against the code, five test classes: every public type of `bmk-core`,
//! `bmk-inputs` and `bmk-scan` is listed there, and carries `#[non_exhaustive]` exactly when the
//! page says so.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const CRATES: [&str; 3] = ["bmk-core", "bmk-inputs", "bmk-scan"];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    kind: String,
    non_exhaustive: bool,
    public_fields: bool,
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Top-level `pub enum` and `pub struct` items of a source text, with whether the attribute block
/// just above them (attributes, doc comments, comments) holds `#[non_exhaustive]`, and whether the
/// item has a public field.
fn items(text: &str) -> BTreeMap<String, Item> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = BTreeMap::new();
    for (i, line) in lines.iter().enumerate() {
        let Some(rest) = line.strip_prefix("pub enum ").or_else(|| line.strip_prefix("pub struct ")) else { continue };
        let kind = if line.starts_with("pub enum") { "enum" } else { "struct" };
        let name: String = rest.chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        let mut non_exhaustive = false;
        for above in lines[..i].iter().rev() {
            let t = above.trim();
            if t.starts_with("#[") || t.starts_with("//") {
                non_exhaustive |= t == "#[non_exhaustive]";
            } else {
                break;
            }
        }
        let public_fields = if rest.contains("(pub ") {
            true
        } else if rest.trim_end().ends_with('{') {
            lines[i + 1..].iter().take_while(|l| !l.starts_with('}')).any(|l| l.trim_start().starts_with("pub "))
        } else {
            false
        };
        out.insert(name, Item { kind: kind.to_string(), non_exhaustive, public_fields });
    }
    out
}

fn sources(krate: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![root().join("crates").join(krate).join("src")];
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(&dir).expect("src dir").flatten() {
            let p = e.path();
            if p.is_dir() && p.file_name().is_some_and(|n| n != "bin") {
                stack.push(p);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(std::fs::read_to_string(&p).expect("source"));
            }
        }
    }
    out
}

/// (crate, type) -> item, over the three library crates.
fn code() -> BTreeMap<(String, String), Item> {
    let mut out = BTreeMap::new();
    for krate in CRATES {
        for text in sources(krate) {
            for (name, item) in items(&text) {
                out.insert((krate.to_string(), name), item);
            }
        }
    }
    out
}

/// (crate, type) -> (kind, marking) from the page's table.
fn page(text: &str) -> BTreeMap<(String, String), (String, String)> {
    let mut out = BTreeMap::new();
    for line in text.lines().filter(|l| l.starts_with("| `bmk-")) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let unquote = |s: &str| s.trim_matches('`').to_string();
        out.insert((unquote(cells[1]), unquote(cells[2])), (cells[3].to_string(), cells[4].to_string()));
    }
    out
}

fn doc() -> String {
    std::fs::read_to_string(root().join("docs/API-STABILITY.md")).expect("docs/API-STABILITY.md")
}

#[test]
fn passing_every_type_the_page_marks_non_exhaustive_carries_the_attribute() {
    let code = code();
    let marked: Vec<_> = page(&doc()).into_iter().filter(|(_, (_, m))| m == "non_exhaustive").collect();
    assert!(marked.len() > 40, "the page lists the growing types");
    for (key, _) in marked {
        assert!(code.get(&key).is_some_and(|i| i.non_exhaustive), "{key:?} lacks #[non_exhaustive]");
    }
}

#[test]
fn breaking_a_missing_attribute_or_a_listed_type_that_does_not_exist_is_caught() {
    let text = "/// A thing.\n#[derive(Debug)]\npub struct Grows {\n    pub a: u8,\n}\n";
    assert!(!items(text)["Grows"].non_exhaustive, "an attribute block without it");
    let unknown = page("| `bmk-core` | `NoSuchType` | struct | non_exhaustive | none |\n");
    let code = code();
    assert!(unknown.keys().all(|k| !code.contains_key(k)), "a type the code does not define");
}

#[test]
fn neutral_doc_comments_derives_and_private_items_do_not_change_the_reading() {
    let a = "#[non_exhaustive]\n/// Doc.\n#[derive(Clone)]\n// note\npub enum E {\n    A,\n}\n";
    let b = "/// Doc.\n#[derive(Clone)]\n#[non_exhaustive]\npub enum E {\n    A,\n}\n";
    assert_eq!(items(a), items(b));
    let private = "pub(crate) struct Hidden {\n    pub a: u8,\n}\nstruct Inner;\n";
    assert!(items(private).is_empty());
}

#[test]
fn inverse_every_type_the_page_keeps_exhaustive_or_opaque_does_not_carry_it() {
    let code = code();
    for (key, (_, marking)) in page(&doc()) {
        let item = code.get(&key).unwrap_or_else(|| panic!("{key:?} is not in the code"));
        match marking.as_str() {
            "exhaustive" => assert!(!item.non_exhaustive, "{key:?} is listed exhaustive"),
            "opaque" => assert!(!item.non_exhaustive && !item.public_fields, "{key:?} is listed opaque"),
            "non_exhaustive" => {}
            other => panic!("{key:?}: unknown marking {other}"),
        }
    }
    // The level-deciding enums stay exhaustive: a new variant must break every consumer's build.
    for t in ["Level", "Evidence", "Disclosure", "Lookup", "ScriptType"] {
        assert!(!code[&("bmk-core".to_string(), t.to_string())].non_exhaustive, "{t}");
    }
}

#[test]
fn derived_the_page_lists_every_public_type_of_the_three_crates_with_its_kind() {
    let code = code();
    let page = page(&doc());
    let missing: Vec<_> = code.keys().filter(|k| !page.contains_key(*k)).collect();
    assert!(missing.is_empty(), "public types the page does not list: {missing:?}");
    let extra: Vec<_> = page.keys().filter(|k| !code.contains_key(*k)).collect();
    assert!(extra.is_empty(), "types the page lists and the code does not define: {extra:?}");
    for (key, (kind, _)) in &page {
        assert_eq!(&code[key].kind, kind, "{key:?}");
    }
}
