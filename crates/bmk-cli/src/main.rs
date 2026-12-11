//! `bmk`: the exposure scanner's command line.
//!
//! It reads local files only and opens no network connection: the chain facts
//! come from a JSON file (`--facts`). Exit codes:
//!
//! * 0: the report was written;
//! * 1: internal error;
//! * 2: usage error (bad or missing arguments);
//! * 3: an input (descriptor, extended key, address list, declaration) was refused;
//! * 4: the facts file was refused, or describes another network;
//! * 5: the report could not be written;
//! * 6: `vectors`: a test vector failed;
//! * 7: `finalize` or `after`: a check before or after the broadcast failed.
//!
//! No message repeats a secret: a command line that cannot be read is shown
//! back only when no argument looks like private key material or a recovery
//! phrase, and a file path that does is not shown in errors.

#![forbid(unsafe_code)]

mod migrate;

use std::ffi::OsString;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use bitcoin::hex::DisplayHex;
use bitcoin::Network;
use bmk_core::facts_json::{parse_facts, parse_network};
use bmk_core::vectors::{run_reference_vectors, run_text_vectors};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections};
use bmk_inputs::disclosure::{parse_disclosed_xpub, parse_signed_message};
use bmk_inputs::secrets::{arguments_hold_secret, find_secret};
use bmk_inputs::xpub::parse_xpub;
use bmk_scan::report::Report;
use bmk_scan::{scan, Declarations, FactsInfo, ScanInput, ScanOptions, MAX_GAP_LIMIT};
use clap::{Args, Parser, Subcommand};

const EXIT_INTERNAL: u8 = 1;
const EXIT_USAGE: u8 = 2;
const EXIT_INPUT: u8 = 3;
const EXIT_FACTS: u8 = 4;
const EXIT_OUTPUT: u8 = 5;
const EXIT_VECTORS: u8 = 6;

const MAX_FACTS_BYTES: u64 = 256 << 20;
const MAX_LIST_BYTES: u64 = 64 << 20;
const MAX_MESSAGE_BYTES: u64 = 1 << 20;

const TEXT_VECTORS: &str = include_str!("../../../vectors/bip362-0.8.1-text.json");
const REFERENCE_VECTORS: &str = include_str!("../../../vectors/reference/test_vectors.json");

#[derive(Parser)]
#[command(
    name = "bmk",
    version,
    about = "Classifies Bitcoin outputs under BIP 362 (output public key exposure). Offline: reads local files only.",
    after_help = "Exit codes: 0 report written, 1 internal error, 2 usage error, 3 input refused, \
                  4 facts refused or for another network, 5 report not written, 6 a test vector failed, \
                  7 a check before or after broadcast failed."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Classify the unspent outputs of descriptors, extended public keys or address lists.
    Scan(ScanArgs),
    /// Run the BIP 362 test vectors.
    Vectors(VectorsArgs),
    /// Write the PDF of a report (the same report always gives the same bytes; a report whose digest
    /// does not match is refused).
    ReportPdf(ReportPdfArgs),
    /// Plan the migration of the exposed outputs of a report to fresh hash-committed destinations.
    Plan(migrate::PlanArgs),
    /// Write the PSBT of each transaction of a plan for a signer, with its QR parts.
    Psbt(migrate::PsbtArgs),
    /// Verify the signers' answers and hold the finalized transaction to the plan before broadcast.
    Finalize(migrate::FinalizeArgs),
    /// Verify on chain, from a report before and a report after, that the migration happened.
    After(migrate::AfterArgs),
}

#[derive(Args)]
struct ReportPdfArgs {
    /// The JSON report written by `bmk scan`.
    #[arg(long, value_name = "PATH")]
    report: PathBuf,
    /// Where to write the PDF.
    #[arg(long, value_name = "PATH")]
    out: PathBuf,
}

#[derive(Args)]
struct ScanArgs {
    /// Chain facts file (format chain-facts/1, see docs/FACTS-FORMAT.md).
    #[arg(long, value_name = "PATH")]
    facts: PathBuf,
    /// Network: bitcoin, testnet, testnet4, signet or regtest.
    #[arg(long, value_name = "NETWORK")]
    network: String,
    /// A public output descriptor (repeatable).
    #[arg(long = "descriptor", value_name = "DESCRIPTOR")]
    descriptors: Vec<String>,
    /// A file of descriptors, one per line, or Bitcoin Core listdescriptors output (repeatable).
    #[arg(long = "descriptor-file", value_name = "PATH")]
    descriptor_files: Vec<PathBuf>,
    /// An extended public key, BIP 32 or SLIP-132, optionally with a [fingerprint/path] origin (repeatable).
    #[arg(long = "xpub", value_name = "KEY")]
    xpubs: Vec<String>,
    /// A file of addresses, one per line (repeatable).
    #[arg(long = "addresses", value_name = "PATH")]
    address_files: Vec<PathBuf>,
    /// Consecutive unused scripts to derive past the last used one, per ranged descriptor (1 to 100000).
    #[arg(long, value_name = "N", default_value_t = 20)]
    gap_limit: u32,
    /// Declare an extended public key as given to a third party (repeatable).
    #[arg(long = "disclosed-xpub", value_name = "KEY")]
    disclosed_xpubs: Vec<String>,
    /// Declare a published BIP 137 signed message, armored (repeatable).
    #[arg(long = "signed-message", value_name = "PATH")]
    signed_messages: Vec<PathBuf>,
    /// Where to write the JSON report; standard output when absent or "-".
    #[arg(long, value_name = "PATH")]
    out: Option<PathBuf>,
}

#[derive(Args)]
struct VectorsArgs {
    /// Path to test_vectors.json of the BIP 362 reference implementation.
    #[arg(long, value_name = "PATH")]
    reference: Option<PathBuf>,
}

struct Failure {
    code: u8,
    message: String,
}

fn fail(code: u8, message: impl Into<String>) -> Failure {
    Failure { code, message: message.into() }
}

/// A path as error messages show it: not at all when it looks like a secret.
fn shown(path: &Path) -> String {
    let text = path.to_string_lossy();
    if find_secret(&text).is_some() {
        "(path not shown: it looks like private key material or a recovery phrase)".to_string()
    } else {
        path.display().to_string()
    }
}

fn read_limited(path: &Path, limit: u64, what: &str, code: u8) -> Result<Vec<u8>, Failure> {
    let file = File::open(path).map_err(|e| fail(code, format!("cannot open the {what} {}: {e}", shown(path))))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| fail(code, format!("cannot read the {what} {}: {e}", shown(path))))?;
    if bytes.len() as u64 > limit {
        return Err(fail(code, format!("the {what} {} is larger than {limit} bytes", shown(path))));
    }
    Ok(bytes)
}

fn read_text(path: &Path, limit: u64, what: &str, code: u8) -> Result<(String, String), Failure> {
    let bytes = read_limited(path, limit, what, code)?;
    let sha = bmk_core::hashes::sha256(&bytes).to_lower_hex_string();
    let text =
        String::from_utf8(bytes).map_err(|_| fail(code, format!("the {what} {} is not UTF-8 text", shown(path))))?;
    Ok((text, sha))
}

fn input_error(e: impl std::fmt::Display) -> Failure {
    fail(EXIT_INPUT, format!("input refused: {e}"))
}

fn print_summary(report: &Report, out: &str) {
    let mut err = std::io::stderr();
    let s = &report.summary;
    let _ = writeln!(err, "{} {}, BIP 362 {}", report.tool.name, report.tool.version, report.standard.bip362);
    let _ = writeln!(
        err,
        "facts: {} at height {} ({}), history {}",
        report.network, report.facts.tip.height, report.facts.tip.hash, report.facts.history
    );
    let _ = writeln!(err, "outputs: {} ({} sats)", s.total.outputs, s.total.value_sats);
    for (level, t) in &s.by_level {
        let meaning = match level.as_str() {
            "EXPOSED_ON_SPEND" => "  (no exposure found on chain up to the tip)",
            _ => "",
        };
        let _ = writeln!(
            err,
            "  {level:<17} {:>7} outputs {:>18} sats  action {}{meaning}",
            t.outputs, t.value_sats, t.action
        );
    }
    if s.out_of_band_disclosure.outputs > 0 {
        let _ = writeln!(
            err,
            "  declared off-chain disclosure (not from the chain, level unchanged): {} outputs, {} sats",
            s.out_of_band_disclosure.outputs, s.out_of_band_disclosure.value_sats
        );
    }
    for w in &report.warnings {
        let _ = writeln!(err, "warning: {w}");
    }
    let _ = writeln!(err, "report: {out} (digest {})", report.digest);
}

fn run_scan(args: ScanArgs) -> Result<(), Failure> {
    let network: Network = parse_network(&args.network)
        .ok_or_else(|| fail(EXIT_USAGE, "--network must be bitcoin, testnet, testnet4, signet or regtest"))?;
    if args.gap_limit == 0 || args.gap_limit > MAX_GAP_LIMIT {
        return Err(fail(EXIT_USAGE, format!("--gap-limit must be from 1 to {MAX_GAP_LIMIT}")));
    }
    if args.descriptors.is_empty()
        && args.descriptor_files.is_empty()
        && args.xpubs.is_empty()
        && args.address_files.is_empty()
    {
        return Err(fail(EXIT_USAGE, "give at least one --descriptor, --descriptor-file, --xpub or --addresses"));
    }

    let mut inputs = Vec::new();
    for d in &args.descriptors {
        let label = format!("descriptor {}", inputs.len() + 1);
        let parsed = parse_descriptor(d, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Descriptor { parsed });
    }
    // Descriptor files are read together: a Coldcard multisig setup file covers the multisig
    // sections of a Coldcard export given with it, and must agree with them.
    let mut files = Vec::new();
    let mut labels = Vec::new();
    let mut digests = Vec::new();
    for (k, path) in args.descriptor_files.iter().enumerate() {
        let label = format!("descriptor file {}", inputs.len() + k + 1);
        let (text, file_sha256) = read_text(path, MAX_LIST_BYTES, "descriptor file", EXIT_INPUT)?;
        files.push(parse_descriptor_file_noting(&text, network, &label).map_err(input_error)?);
        labels.push(label);
        digests.push(file_sha256);
    }
    let uncovered = resolve_cosigner_sections(&files, &labels).map_err(input_error)?;
    for ((file, file_sha256), left_out) in files.into_iter().zip(digests).zip(uncovered) {
        inputs.push(ScanInput::DescriptorFile { parsed: file.descriptors, file_sha256, left_out });
    }
    for x in &args.xpubs {
        let label = format!("extended public key {}", inputs.len() + 1);
        let parsed = parse_xpub(x, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Xpub { parsed });
    }
    for path in &args.address_files {
        let label = format!("address list {}", inputs.len() + 1);
        let (text, file_sha256) = read_text(path, MAX_LIST_BYTES, "address list", EXIT_INPUT)?;
        let entries = parse_address_list(&text, network, &label).map_err(input_error)?;
        inputs.push(ScanInput::Addresses { entries, file_sha256 });
    }

    let mut declarations = Declarations::default();
    for (i, x) in args.disclosed_xpubs.iter().enumerate() {
        let d = parse_disclosed_xpub(x, network, &format!("disclosed extended public key {}", i + 1))
            .map_err(input_error)?;
        declarations.xpubs.push(d);
    }
    for (i, path) in args.signed_messages.iter().enumerate() {
        let (text, _) = read_text(path, MAX_MESSAGE_BYTES, "signed message", EXIT_INPUT)?;
        let m = parse_signed_message(&text, network, &format!("signed message {}", i + 1)).map_err(input_error)?;
        declarations.signed_messages.push(m);
    }

    let bytes = read_limited(&args.facts, MAX_FACTS_BYTES, "facts file", EXIT_FACTS)?;
    let sha256 = bmk_core::hashes::sha256(&bytes).to_lower_hex_string();
    let text = String::from_utf8(bytes).map_err(|_| fail(EXIT_FACTS, "the facts file is not UTF-8 text"))?;
    let parsed = parse_facts(&text).map_err(|e| fail(EXIT_FACTS, format!("facts refused: {e}")))?;
    let info = FactsInfo::new(parsed.meta.clone(), sha256);
    let options = ScanOptions::new(network, args.gap_limit);
    let report = scan(&inputs, &declarations, &parsed.index, &info, &options).map_err(|e| match e {
        bmk_scan::ScanError::NetworkMismatch { .. } => fail(EXIT_FACTS, format!("facts refused: {e}")),
        bmk_scan::ScanError::GapLimitZero | bmk_scan::ScanError::GapLimitTooLarge => fail(EXIT_USAGE, e.to_string()),
        bmk_scan::ScanError::Input(e) => input_error(e),
        // ScanError is non-exhaustive: a refusal this version does not know is an internal error.
        other => fail(EXIT_INTERNAL, other.to_string()),
    })?;

    let json = report.to_json_pretty();
    let destination = match args.out.as_deref() {
        Some(path) if path != Path::new("-") => {
            std::fs::write(path, json.as_bytes())
                .map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the report to {}: {e}", shown(path))))?;
            shown(path)
        }
        _ => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(json.as_bytes())
                .and_then(|_| stdout.flush())
                .map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the report to standard output: {e}")))?;
            "standard output".to_string()
        }
    };
    print_summary(&report, &destination);
    Ok(())
}

fn run_vectors(args: VectorsArgs) -> Result<(), Failure> {
    let mut err = std::io::stderr();
    let (run, conditions) = run_text_vectors(TEXT_VECTORS).map_err(|e| fail(EXIT_INTERNAL, e))?;
    let _ = writeln!(
        err,
        "BIP 362 {} document: {} script vectors and {} Appendix A rows run, {} failures; its {} history conditions are \
         realized as scenarios by the test suite",
        bmk_core::BIP362_VERSION,
        run.script,
        run.appendix_a,
        run.failures.len(),
        conditions.len()
    );
    let mut failures = run.failures;
    // The reference implementation's 145 vectors, embedded (vectors/reference, CC0 1.0); --reference
    // runs another copy instead.
    let (label, text) = match args.reference {
        Some(path) => {
            let bytes = read_limited(&path, MAX_LIST_BYTES, "vector file", EXIT_USAGE)?;
            (
                "reference vectors",
                String::from_utf8(bytes).map_err(|_| fail(EXIT_USAGE, "the vector file is not UTF-8 text"))?,
            )
        }
        None => ("reference vectors, embedded (commit 148e9618)", REFERENCE_VECTORS.to_string()),
    };
    let r = run_reference_vectors(&text).map_err(|e| fail(EXIT_USAGE, format!("vector file refused: {e}")))?;
    let _ = writeln!(
        err,
        "{label}: {} run ({} script, {} history, {} classification, {} extraction), {} classification \
         targets, {} Appendix A rows, {} failures",
        r.total(),
        r.script,
        r.history,
        r.classification,
        r.extraction,
        r.targets,
        r.appendix_a,
        r.failures.len()
    );
    failures.extend(r.failures);
    for f in &failures {
        let _ = writeln!(err, "FAIL {f}");
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(fail(EXIT_VECTORS, format!("{} vector check(s) failed", failures.len())))
    }
}

fn run_report_pdf(args: ReportPdfArgs) -> Result<(), Failure> {
    let (text, _) = read_text(&args.report, MAX_FACTS_BYTES, "report", EXIT_INPUT)?;
    let value: serde_json::Value = serde_json::from_str(&text)
        .map_err(|e| fail(EXIT_INPUT, format!("the report is not JSON (line {}, column {})", e.line(), e.column())))?;
    let pdf = bmk_scan::pdf::report_pdf(&value).map_err(|e| fail(EXIT_INPUT, format!("report refused: {e}")))?;
    std::fs::write(&args.out, &pdf)
        .map_err(|e| fail(EXIT_OUTPUT, format!("cannot write the PDF to {}: {e}", shown(&args.out))))?;
    let _ = writeln!(std::io::stderr(), "PDF: {} ({} bytes)", shown(&args.out), pdf.len());
    Ok(())
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    let cli = match Cli::try_parse_from(&arguments) {
        Ok(cli) => cli,
        Err(e) => {
            if !e.use_stderr() {
                // Help or version, on standard output.
                let _ = e.print();
                return ExitCode::SUCCESS;
            }
            // The parser's message quotes the argument it could not use.
            let texts: Vec<String> = arguments.iter().skip(1).map(|a| a.to_string_lossy().into_owned()).collect();
            if arguments_hold_secret(&texts) {
                let _ = writeln!(
                    std::io::stderr(),
                    "error: the command line cannot be read, and an argument looks like private key material or a \
                     recovery phrase, so it is not repeated here; see bmk --help"
                );
            } else {
                let _ = e.print();
            }
            return ExitCode::from(EXIT_USAGE);
        }
    };
    let result = match cli.command {
        Command::Scan(args) => run_scan(args),
        Command::Vectors(args) => run_vectors(args),
        Command::ReportPdf(args) => run_report_pdf(args),
        Command::Plan(args) => migrate::run_plan(args),
        Command::Psbt(args) => migrate::run_psbt(args),
        Command::Finalize(args) => migrate::run_finalize(args),
        Command::After(args) => migrate::run_after(args),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(f) => {
            let _ = writeln!(std::io::stderr(), "error: {}", f.message);
            ExitCode::from(f.code)
        }
    }
}
