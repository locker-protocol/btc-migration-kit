//! The documentation held to the tools (lot M5c), five test classes: every command line in a code
//! block of the README and of docs/ names a subcommand and options the tool itself documents; every
//! subcommand appears somewhere; the API reference names exactly the schema's methods and parameters.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

const FACTS_HELP: &str = include_str!("../../bmk-sources/src/bin/help.txt");
const CUSTODY_SOURCE: &str = include_str!("../../bmk-custody/src/bin/bmk-custody.rs");
const API_SOURCE: &str = include_str!("../../bmk-api/src/bin/bmk-api.rs");
const TOOLS: [&str; 4] = ["bmk", "bmk-facts", "bmk-custody", "bmk-api"];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn documents() -> Vec<(String, String)> {
    let mut files = vec![root().join("README.md")];
    for e in std::fs::read_dir(root().join("docs")).expect("docs") {
        let p = e.expect("entry").path();
        if p.extension().is_some_and(|x| x == "md") {
            files.push(p);
        }
    }
    files.sort();
    files.into_iter().map(|p| (p.display().to_string(), std::fs::read_to_string(&p).expect("doc"))).collect()
}

/// Splits a shell line into words: quotes group, a backslash at the end of a line continues it.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut any = false;
    for c in line.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                any = true;
            }
            (None, c) if c.is_whitespace() => {
                if any || !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                    any = false;
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if any || !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The command lines of the kit's tools in the code blocks of `text`, joined over `\` continuations.
fn commands(text: &str) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    let mut in_block = false;
    let mut pending = String::new();
    for line in text.lines() {
        if line.trim_start().starts_with("```") {
            in_block = !in_block;
            pending.clear();
            continue;
        }
        if !in_block {
            continue;
        }
        let line = line.split("  #").next().unwrap_or(line);
        pending.push_str(line.trim_end().trim_end_matches('\\'));
        pending.push(' ');
        if line.trim_end().ends_with('\\') {
            continue;
        }
        let mut w = words(&pending);
        pending.clear();
        if let Some(first) = w.first_mut() {
            *first = first.trim_start_matches("target/release/").to_string();
        }
        if w.first().is_some_and(|f| TOOLS.contains(&f.as_str())) {
            out.push(w);
        }
    }
    out
}

/// The options a tool documents for a subcommand, and whether the subcommand exists.
fn documented(tool: &str, sub: Option<&str>) -> Option<BTreeSet<String>> {
    let flags = |text: &str| -> BTreeSet<String> {
        text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
            .filter(|w| w.starts_with("--") && w.len() > 2)
            .map(str::to_string)
            .collect()
    };
    match tool {
        "bmk" => {
            let sub = sub?;
            let o = Command::new(env!("CARGO_BIN_EXE_bmk")).args([sub, "--help"]).output().expect("bmk");
            o.status.success().then(|| flags(&String::from_utf8_lossy(&o.stdout)))
        }
        "bmk-facts" => {
            let sub = sub?;
            let mut block = String::new();
            let mut inside = false;
            for line in FACTS_HELP.lines() {
                if let Some(rest) = line.strip_prefix("  bmk-facts ") {
                    inside = rest.split_whitespace().next() == Some(sub);
                }
                if line.starts_with("INPUTS") {
                    inside = false;
                }
                if inside {
                    block.push_str(line);
                    block.push('\n');
                }
            }
            if block.is_empty() {
                return None;
            }
            let mut f = flags(&block);
            if block.contains("INPUTS") {
                f.extend(["--descriptor", "--descriptor-file", "--xpub", "--addresses"].map(String::from));
            }
            Some(f)
        }
        "bmk-custody" | "bmk-api" => {
            let source = if tool == "bmk-custody" { CUSTODY_SOURCE } else { API_SOURCE };
            let header: Vec<&str> = source.lines().take_while(|l| l.starts_with("//!") || l.is_empty()).collect();
            let mut block = String::new();
            let mut inside = false;
            for line in header {
                let body = line.trim_start_matches("//!").trim_start();
                if let Some(rest) = body.strip_prefix(&format!("{tool} ")) {
                    inside = match sub {
                        Some(s) => rest.split_whitespace().next() == Some(s),
                        None => true,
                    };
                } else if !body.starts_with("--") && !body.starts_with('[') {
                    inside = false;
                }
                if inside {
                    block.push_str(body);
                    block.push('\n');
                }
            }
            (!block.is_empty()).then(|| flags(&block))
        }
        _ => None,
    }
}

/// The problems of one command line: an unknown subcommand, or options the tool does not document.
fn problems(w: &[String]) -> Vec<String> {
    let tool = w[0].as_str();
    let sub = if tool == "bmk-api" { None } else { w.get(1).map(String::as_str) };
    let Some(known) = documented(tool, sub) else {
        return vec![format!("{tool} {}: no such subcommand", sub.unwrap_or_default())];
    };
    w.iter()
        .filter(|x| x.starts_with("--") && x.len() > 2)
        .map(|x| x.split('=').next().unwrap_or(x).to_string())
        .filter(|f| !known.contains(f))
        .map(|f| format!("{tool} {}: {f} is not an option of this command", sub.unwrap_or_default()))
        .collect()
}

#[test]
fn passing_every_command_line_of_the_docs_uses_subcommands_and_options_the_tools_document() {
    let mut found = Vec::new();
    let mut count = 0;
    for (file, text) in documents() {
        for w in commands(&text) {
            count += 1;
            for p in problems(&w) {
                found.push(format!("{file}: {p}: {}", w.join(" ")));
            }
        }
    }
    assert!(count >= 40, "only {count} command lines found");
    assert!(found.is_empty(), "{}", found.join("\n"));
}

#[test]
fn breaking_a_made_up_option_or_subcommand_is_caught() {
    let w = words("bmk plan --report r.json --fees 3");
    assert_eq!(problems(&w), ["bmk plan: --fees is not an option of this command"]);
    assert_eq!(problems(&words("bmk migrate --plan p")), ["bmk migrate: no such subcommand"]);
    assert_eq!(
        problems(&words("bmk-facts esplora --esplora x --electrum y")).len(),
        1,
        "--electrum is light's, not esplora's"
    );
    assert_eq!(problems(&words("bmk-custody export --plan p --secret-key-file k")).len(), 1);
    assert_eq!(problems(&words("bmk-api --listen 127.0.0.1:0 --port 1")).len(), 1);
}

#[test]
fn neutral_continuations_quotes_and_comments_do_not_change_a_command() {
    let one = commands("```\nbmk plan --report 'a b.json' --fee-rate 2  # a comment\n```\n");
    let split = commands("```\nbmk plan \\\n  --report \"a b.json\" \\\n  --fee-rate 2\n```\n");
    assert_eq!(one, split);
    assert_eq!(one[0], ["bmk", "plan", "--report", "a b.json", "--fee-rate", "2"]);
    assert!(commands("bmk plan --report r.json\n").is_empty(), "outside a code block, prose");
}

#[test]
fn inverse_every_subcommand_of_the_tools_appears_in_the_docs() {
    let used: BTreeSet<(String, String)> = documents()
        .iter()
        .flat_map(|(_, t)| commands(t))
        .filter_map(|w| Some((w[0].clone(), w.get(1)?.clone())))
        .collect();
    let o = Command::new(env!("CARGO_BIN_EXE_bmk")).arg("--help").output().expect("bmk");
    let help = String::from_utf8_lossy(&o.stdout).to_string();
    let bmk_subs: Vec<String> = help
        .lines()
        .skip_while(|l| !l.starts_with("Commands:"))
        .skip(1)
        .take_while(|l| l.starts_with("  "))
        .filter_map(|l| l.split_whitespace().next().map(str::to_string))
        .filter(|s| s != "help")
        .collect();
    assert!(bmk_subs.len() >= 7, "{bmk_subs:?}");
    let custody_subs = ["pubkey", "approve", "check", "log-checkpoint", "log-verify", "export"];
    let missing: Vec<String> = bmk_subs
        .iter()
        .map(|s| ("bmk".to_string(), s.clone()))
        .chain(custody_subs.iter().map(|s| ("bmk-custody".to_string(), s.to_string())))
        .filter(|k| !used.contains(k))
        .map(|(t, s)| format!("{t} {s}"))
        .collect();
    assert!(missing.is_empty(), "no example in the docs: {missing:?}");
}

#[test]
fn derived_the_api_reference_names_exactly_the_schema_s_methods_and_their_parameters() {
    let schema: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(root().join("schema/bmk-api-1.json")).expect("schema"))
            .expect("JSON");
    let api = std::fs::read_to_string(root().join("docs/API.md")).expect("API.md");
    let headings: Vec<&str> = api.lines().filter_map(|l| l.strip_prefix("### `")?.strip_suffix('`')).collect();
    let methods: Vec<&str> =
        schema["methods"].as_array().expect("methods").iter().filter_map(|m| m["name"].as_str()).collect();
    assert_eq!(headings, methods);
    for m in schema["methods"].as_array().expect("methods") {
        let name = m["name"].as_str().expect("name");
        let section =
            api.split(&format!("### `{name}`")).nth(1).expect("section").split("\n### ").next().expect("text");
        for p in m["params"].as_array().expect("params") {
            let param = p["name"].as_str().expect("param");
            assert!(section.contains(&format!("| `{param}` |")), "{name}: {param} missing from docs/API.md");
        }
    }
}
