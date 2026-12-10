# POC-K2: a migration signed offline

Prototype, not part of the kit's workspace. It uses `bmk-inputs` by path, runs the kit's own
`bmk scan` built from the kit's sources (`--locked`), and changes no crate of the kit. On the
regtest node of POC-K1 it walks one migration from end to end:

1. **Scan before.** A wallet of the run (BIP 84 and BIP 86 descriptors of a test phrase) holds
   four outputs: a P2TR key-path output, two outputs on a P2WPKH script already spent from (its
   key is on the chain) and an untouched P2WPKH output. POC-K1's full mode writes the chain facts
   (local index over Core's REST interface, history complete); `bmk scan` classifies them:
   three `EXPOSED_AT_REST`, one `EXPOSED_ON_SPEND`.
2. **Plan** (`k2 plan`). Exposed outputs first (`EXPOSED_AT_REST`, then `UNDETERMINED`), scripts by
   value; every output of a selected script spent together (BIP 362, Appendix A);
   `EXPOSED_ON_SPEND` outputs kept, since moving them to another hash-committed output gains
   nothing and costs a fee. One fresh P2WPKH destination per migrated script, taken from a scanned
   `wpkh()` descriptor: fresh means inside the scanned gap window, no history in the facts, key not
   among the published keys, and it needs facts with complete history. A `tr()` destination is
   refused. Fee from a weight estimate (2 sat/vB, cap given), taken from the largest output; every
   input replaceable; the txid is fixed by the plan, as every input is segwit.
3. **PSBT v0** (`k2 psbt`). Inputs checked unspent (`/rest/getutxos/checkmempool`), each previous
   transaction read from the node (`/rest/tx`, `-txindex`), hashed against its txid and checked
   against the plan's amount and script; `WITNESS_UTXO` and `NON_WITNESS_UTXO` on every input, so a
   signer can prove each amount; BIP 32 and Taproot derivations filled from the descriptors
   (miniscript `update_input_with_descriptor`, which checks the scripts again), outputs too.
4. **Animated UR QR** (`k2 ur-encode`, `ur-scan`, `ur-decode`). The PSBT as a CBOR byte string,
   `ur:crypto-psbt`, 120-byte fragments, the pure parts then twice as many mixed fountain parts
   (a display that loops keeps making them); written as text parts and as PNG frames (QR, error
   correction L, upper case for the alphanumeric mode). The frames are read back by a QR reader
   (`rqrr`) and the text compared; the decoder is fed the frames with two of them never seen, and
   the fountain rebuilds the PSBT byte for byte. Each part is bounded before the decoder sees it.
5. **Two signers.** Bitcoin Core's wallet signs with `walletprocesspsbt` (sign, no finalisation).
   With `K2_EXTERNAL_SIGNER` set, an external air-gapped signer reads the request parts and answers
   with UR parts of the signed PSBT; the answer goes through PNG frames and the QR reader too, one
   frame lost, and is decoded by the kit's decoder (another fountain implementation than the
   request's).
6. **Finalise and check before broadcast** (`k2 finalize`, 18 checks). It keeps nothing of a
   signer's PSBT but signatures, and only after checking them: the unsigned transaction must be
   byte-identical to the plan's; each ECDSA signature (BIP 143, `SIGHASH_ALL` only) and Schnorr
   signature (BIP 341, `DEFAULT` or `ALL`) is verified against a sighash recomputed from the plan's
   prevouts, then copied into the kit's own unsigned PSBT; miniscript finalises it and its
   interpreter checks every input again; then the txid, each output (script and amount), the
   inputs and sequences, the fee (equal to the plan's, under its cap) and the fee rate are compared
   with the plan. Two tampered answers are refused: one output 1,000 sats lower ("the signer
   returned another transaction"), one bit flipped in the key-path signature. Both signers'
   transactions pass `testmempoolaccept`: same txid, two different witnesses.
7. **Broadcast, mine, check after** (`k2 after`, 11 checks). The external signer's transaction
   (Core's without one) is broadcast and mined; POC-K1 and `bmk scan` run again; the planned
   outputs are there with their amounts, confirmed; the old outputs are gone; no output is left on
   a migrated script; the kept output did not move; the totals per level are compared.

## Replay

```
K2_DATA=/some/work/dir [K2_EXTERNAL_SIGNER="sh /path/to/signer.sh"] [K2_OWN_NODE=1] sh pocs/poc-k2/smoke.sh
```

Needs cargo, Docker, jq and python3 (standard library only). It builds `k2`, the kit's `bmk` and
POC-K1's `k1` (both `--locked`) into `pocs/poc-k2/target`, uses the node `poc-k1-bitcoind` when it
runs (else, or with `K2_OWN_NODE=1`, starts its own, see below), plays the scenario with a new run
name and every step above, and ends with `POC-K2 smoke: PASS`. 15 to 30 seconds once built and
once the local index exists; the first index sync of the K1 chain takes about a minute.

`K2_EXTERNAL_SIGNER` is a command called as

```
$K2_EXTERNAL_SIGNER sign  KEYS_SECRET REQUEST_PARTS RESPONSE_PARTS REPORT
$K2_EXTERNAL_SIGNER probe KEYS_SECRET PROBES_DIR REPORT
```

Parts files hold one UR part per line. `KEYS_SECRET` is the run's test material
(`keys-secret.json`: the BIP 39 phrase and a single key, regtest only). `probe` runs the probe
PSBTs (below) through the signer and exits 0 only when each behaves as the signer's own rules
say. The signer used for this POC was an air-gapped wallet's own signing code, called from outside
this repository; none of its code is here.

Pieces, one by one: `k2-testkeys`; `python3 -I scenario/node.py fund|core-sign|core-v2|accept|send|
mine|confirmations` (bitcoin-cli inside the node's container, the host never reads the cookie);
`k2 plan|psbt|ur-encode|ur-frames|ur-scan|ur-decode|finalize|after|probes|psbt-version|tamper|
ur-bound-probe` (see `src/main.rs`).

## Probes

`k2 probes` writes small PSBTs from public keys only, each input spending a synthetic previous
transaction (never broadcast): P2WPKH at receive indexes 0, 4 and 5 and on the change chain;
P2TR key path with `SIGHASH_DEFAULT` and with `SIGHASH_ALL`; P2SH-P2WPKH (BIP 49); P2PKH (BIP 44);
P2WPKH on coin type 1; P2WSH 1-of-2 multisig; P2TR script path under an unspendable internal key;
P2WPKH asking `SIGHASH_NONE` and `ALL|ANYONECANPAY`; a full previous transaction that is not the
one spent; two inputs at receive indexes 0 and 1; a key imported alone; and the control PSBT as an
animated `ur:crypto-psbt` and as `ur:psbt`. The smoke test adds the plan's transaction as Bitcoin
Core writes it by default (PSBT v2). What each probe should give belongs to the signer under test.

## Containers

The node is POC-K1's `poc-k1-bitcoind` (Bitcoin Core 32.1, `-rest=1 -txindex=1`, RPC and REST on
127.0.0.1:47443), left running for the next POCs. Each run creates the wallets `k2-<run>-signer`
and, once, `k2-miner` (101 blocks mined to it on first use). When that node is not running, or with
`K2_OWN_NODE=1`, `containers.sh up` starts `poc-k2-bitcoind` (same image, 127.0.0.1:47543, volume
`poc-k2-cookie`, network `poc-k2-net`); `sh containers.sh down` removes them. That path was run
once on a fresh chain (45 seconds) and its container removed.

## Last runs (2026-12-09)

* Plan: 2 scripts, 3 outputs, 0.95 BTC, 1 output kept; destinations at receive indexes 2 and 3;
  fee 534 sats for 267 vB estimated, 266 vB actual.
* PSBT v0 of 1,380 to 1,571 bytes (the previous transactions' sizes vary from run to run): 12 to
  14 fragments, 36 to 38 parts, QR frames of 53 modules a side; complete after 14 to 17 parts
  with frames 1 and 3 lost.
* The external signer read the pure parts, signed the three inputs and answered `ur:crypto-psbt`
  in 9 or 10 fragments of 200 bytes (27 to 30 parts, frames of 73 modules); the kit's decoder
  rebuilt it after 11 to 13 parts with frame 2 lost. Its answer kept every field and only added
  signatures; Core's answer rewrote each `NON_WITNESS_UTXO` without its witness (same txid),
  which is why the finaliser compares by txid and keeps only signatures.
* After: `EXPOSED_AT_REST` 3 outputs, 0.95 BTC, to 0; `EXPOSED_ON_SPEND` 1 output, 0.2 BTC, to 3
  outputs, 1.14999466 BTC.
* Four full replays passed: Core only, with the external signer on K1's node (twice), and on the
  POC's own fresh node.

## Facts checked on the node and in the crates

* Bitcoin Core 32.1 writes PSBT version 2 by default: `createpsbt`, `walletcreatefundedpsbt` and
  `converttopsbt` show `psbt_version (default=2)`, and a `createpsbt` without it decodes as version
  2. `walletprocesspsbt` keeps the version it is given (v0 in, v0 out). A signer that reads only v0
  therefore needs the PSBT written by something else, or a conversion: `k2` writes v0, and refuses
  v2 by name (rust-bitcoin 0.32 reads v0 only).
* `ur` 0.5.2, `qrcode` 0.15.0, `rqrr` 0.11.0 and `bbqr` 0.6.0 are the current versions on
  crates.io. The `ur` fountain decoder believes the fragment count a part announces: a mixed part
  (sequence above the count) makes `choose_fragments` build vectors as long as that count and
  remove items from one of them as many times as the degree its own seed draws. Measured with one
  hostile frame of about 100 characters: 100,000 announced, 4 ms and 5 MB; 1,000,000, 35 seconds
  of CPU and 32 MB; 10,000,000, 0.19 s and 285 MB (the time depends on the degree, which a sender
  picks by choosing the sequence and checksum). `k2` refuses any part announcing more than 10,000
  fragments before the decoder sees it, in microseconds (`k2 ur-bound-probe`). A first part
  announcing a huge count also locks the decoder on that sequence until it is reset.

## What breaks or is missing

* Inputs: P2WPKH and P2TR key path only; no P2PKH, P2SH-P2WPKH, P2WSH, multisig or script path.
* One transaction for the whole plan, which links the migrated scripts on chain; the plan says so,
  and nothing offers one transaction per script yet. No change output; the fee comes off the
  largest output.
* Fee from a fixed rate given on the command line; no `estimatesmartfee`, no scenarios.
* Freshness of a destination is checked against confirmed facts only: an unconfirmed payment to it
  would not be seen. The facts must cover the destination's descriptor (same scan).
* The plan digest is SHA-256 of serde_json's compact text with sorted keys, not RFC 8785.
* The node is reached through REST (no credentials) and `docker exec bitcoin-cli`; there is no RPC
  client in `k2`. Broadcast and mining are done by the script, not by `k2`.
* QR frames are perfect images; no camera, no blur, no partial frames. No BBQr, no single-frame QR.
* PSBT v2 is refused, not converted. `ur:psbt` is written on request but the external signer of
  this POC reads only `ur:crypto-psbt`.
* `k2-testkeys` (a phrase per run, its descriptors, one single key) sits in the same crate as `k2`;
  `k2` itself never reads `keys-secret.json`.

## What the lots need

* **M2a** (planner): the order and the kept outputs as here; one transaction per cluster as an
  option with its cost; fee scenarios and cap; destination freshness against the mempool too;
  change and dust rules; a canonical plan digest; the plan state per batch.
* **M2b** (PSBT): write v0 by default, read v0 and v2 (`psbt-v2` crate), convert for the signer;
  keep `NON_WITNESS_UTXO` on segwit v0 inputs (a signer proves each amount with it); compare a
  signer's previous transactions by txid, not by bytes.
* **M2c** (transport): read `crypto-psbt` and `psbt`, write what the signer expects (here
  `crypto-psbt`); bound the announced fragment count before the decoder (measured above), fuzz the
  decoder, reset it on a foreign sequence; emit enough mixed parts for lost frames; camera tests;
  BBQr.
* **M2d** (checks): the finaliser's rule, signatures only and verified, then the comparison with
  the plan, as here; the same for multisig with C3 per signature.
* **M2e** (after): this comparison of two reports, plus watching the old scripts (F3).
* **M2f** (signer bench): Core 32 with `walletprocesspsbt` works on v0; the external signer used
  here signs P2WPKH and P2TR key path on its own derivation window only (receive chain, coin type
  0 even on test networks) and answers `crypto-psbt`; the bench should list, per signer, PSBT
  version, UR type, script types, paths and sighash types, from probes like `k2 probes`.

## Files

`Cargo.toml` (own workspace, own `Cargo.lock`), `smoke.sh`, `containers.sh`, `README.md`,
`src/`: `main.rs` (commands), `plan.rs`, `psbtx.rs` (PSBT, finaliser and checks, tamper helper),
`urqr.rs` (UR, QR frames, reader, bound), `after.rs`, `probes.rs`, `rest.rs`, `util.rs`,
`bin/k2-testkeys.rs`; `scenario/node.py` (the node's side: funding, Core signing, mempool test,
broadcast, mining).
