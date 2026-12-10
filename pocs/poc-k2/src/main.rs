//! `k2`: POC-K2, a migration signed offline, on regtest.
//!
//! Plan from an exposure report, unsigned PSBT v0, animated UR QR (text parts
//! and PNG frames, read back by a QR reader), external signers, finalisation
//! with the checks before broadcast, and the check after. It never sees a
//! private key: signing is done by the signers the smoke test calls.

mod after;
mod plan;
mod probes;
mod psbtx;
mod rest;
mod urqr;
mod util;

use std::process::ExitCode;

use util::Args;

const USAGE: &str = "usage:
  k2 plan --report PATH --facts PATH --descriptor-file PATH --dest-descriptor DESC --out PATH
          [--feerate SAT_PER_VB] [--max-fee SATS] [--gap-limit N]
  k2 psbt --plan PATH --rest http://HOST:PORT --out PATH
  k2 ur-encode --psbt PATH --out-parts PATH [--frames-dir DIR] [--ur-type crypto-psbt|psbt] [--fragment N] [--extra N]
  k2 ur-frames --parts PATH --frames-dir DIR
  k2 ur-scan --frames-dir DIR --out PATH
  k2 ur-decode --parts PATH --out PATH [--drop N,N]
  k2 finalize --plan PATH --unsigned PATH --signed PATH --out-tx PATH --out-report PATH
  k2 after --plan PATH --before PATH --after PATH --txid TXID --out PATH
  k2 probes --keys keys-public.json --out-dir DIR
  k2 psbt-version --psbt PATH
  k2 tamper --psbt IN --out OUT --what output|tap-sig      (test helper)
  k2 ur-bound-probe [--count N] [--bounded-only]";

fn run(args: &[String]) -> Result<(), String> {
    let (cmd, rest) = args.split_first().ok_or(USAGE)?;
    let a = Args::parse(rest, &["bounded-only"])?;
    match cmd.as_str() {
        "plan" => plan::run(&a),
        "psbt" => psbtx::build(&a),
        "ur-encode" => urqr::encode(&a),
        "ur-frames" => urqr::frames(&a),
        "ur-scan" => urqr::scan(&a),
        "ur-decode" => urqr::decode(&a),
        "finalize" => psbtx::finalize(&a),
        "after" => after::run(&a),
        "tamper" => psbtx::tamper(&a),
        "probes" => probes::run(&a),
        "psbt-version" => {
            let bytes = util::read_bytes(a.get("psbt")?)?;
            let v = psbtx::psbt_version(&bytes).ok_or("not a PSBT")?;
            println!("{v}");
            Ok(())
        }
        "ur-bound-probe" => urqr::bound_probe(&a),
        _ => Err(USAGE.to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("k2: {e}");
            ExitCode::from(1)
        }
    }
}
