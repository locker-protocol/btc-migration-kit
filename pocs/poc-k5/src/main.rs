//! POC-K5: a BIP 360 (P2MR) output built from a script tree and spent through one
//! leaf, on a regtest node that validates P2MR (the public branch `p2mr-regtest` of
//! `jeanpablojp/bitcoin`), with the construction checked against the BIP 360
//! vectors of bitcoin/bips.
//!
//! Every command is offline: it reads files and arguments and prints JSON or text.
//! `smoke.sh` talks to the node through `docker exec` and feeds the answers back.
//!
//! ```text
//! k5 vectors DIR                       check the three vector files in DIR
//! k5 describe                          the trees, addresses and control blocks
//! k5 compare-node-tree FILE            tree 1 against the node's createp2mraddress answer
//! k5 fund TXID:VOUT SATS               spend the miner's coinbase output to the P2MR outputs
//! k5 spend TXID:VOUT SATS VARIANT      spend a tree 1 output through leaf B
//!                                      (good, wrong-key, control-byte, bad-path, unsigned)
//! k5 spend-depth-zero TXID:VOUT SATS signed|unsigned
//!                                      spend the depth-zero output of tree 0
//! k5 spend-placeholder TXID:VOUT SATS  spend tree 3 through its placeholder leaf, unsigned
//! k5 verify TXHEX SPKHEX SATS          this POC's verifier on input 0
//! k5 inspect FILE                      replay raw blocks (hex, one per line) through the kit
//! ```

#![forbid(unsafe_code)]

mod p2mr;
mod regtest;
mod vectors;
mod verify;

use std::path::Path;
use std::process::ExitCode;
use std::str::FromStr;

use bitcoin::OutPoint;

fn outpoint(s: &str) -> Result<OutPoint, String> {
    OutPoint::from_str(s).map_err(|e| format!("outpoint: {e}"))
}

fn sats(s: &str) -> Result<u64, String> {
    s.parse::<u64>().map_err(|e| format!("amount: {e}"))
}

fn print(v: serde_json::Value) {
    println!("{}", serde_json::to_string_pretty(&v).expect("JSON"));
}

fn run(args: &[String]) -> Result<bool, String> {
    let arg = |i: usize| args.get(i).map(String::as_str).ok_or_else(|| "missing argument (see src/main.rs)".to_string());
    match arg(0)? {
        "vectors" => {
            let dir = Path::new(arg(1)?);
            let mut ok = true;
            for f in ["p2mr_construction.json", "p2mr_pqc_construction.json"] {
                let (t, n) = vectors::construction(&dir.join(f))?;
                println!("{f}: {n} vectors, {} checks passed, {} failed", t.passed, t.failures.len());
                for line in &t.failures {
                    println!("  FAIL {line}");
                }
                ok &= t.failures.is_empty();
            }
            let (t, inputs, invalid) = vectors::spending(&dir.join("p2mr_spending.json"))?;
            println!(
                "p2mr_spending.json: {inputs} spent inputs and {invalid} invalid spends, {} checks passed, {} failed",
                t.passed,
                t.failures.len()
            );
            for line in &t.failures {
                println!("  FAIL {line}");
            }
            ok &= t.failures.is_empty();
            Ok(ok)
        }
        "describe" => {
            print(regtest::describe());
            Ok(true)
        }
        "compare-node-tree" => {
            let text = std::fs::read_to_string(arg(1)?).map_err(|e| e.to_string())?;
            let node: serde_json::Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
            for line in regtest::compare_node_tree(&node)? {
                println!("same {line}");
            }
            Ok(true)
        }
        "fund" => {
            print(regtest::fund(outpoint(arg(1)?)?, sats(arg(2)?)?)?);
            Ok(true)
        }
        "spend" => {
            let variant = regtest::Variant::parse(arg(3)?).ok_or("variant: good, wrong-key, control-byte, bad-path, unsigned")?;
            print(regtest::spend(outpoint(arg(1)?)?, sats(arg(2)?)?, variant)?);
            Ok(true)
        }
        "spend-depth-zero" => {
            let signed = match arg(3)? {
                "signed" => true,
                "unsigned" => false,
                other => return Err(format!("{other:?}: signed or unsigned")),
            };
            print(regtest::spend_depth_zero(outpoint(arg(1)?)?, sats(arg(2)?)?, signed)?);
            Ok(true)
        }
        "spend-placeholder" => {
            print(regtest::spend_placeholder(outpoint(arg(1)?)?, sats(arg(2)?)?)?);
            Ok(true)
        }
        "verify" => {
            println!("{}", regtest::verify_hex(arg(1)?, arg(2)?, sats(arg(3)?)?)?);
            Ok(true)
        }
        "inspect" => {
            let text = std::fs::read_to_string(arg(1)?).map_err(|e| e.to_string())?;
            print(regtest::inspect(&text)?);
            Ok(true)
        }
        other => Err(format!("unknown command {other:?} (see src/main.rs)")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("k5: {e}");
            ExitCode::from(2)
        }
    }
}
