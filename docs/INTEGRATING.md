# Integrating the kit

For the authors of wallets, signers and services who want to show their users which outputs have a
public key on chain, or to move them. Three ways in, from the lightest:

## 1. The WebAssembly module, in a page or an extension

`wasm/pkg/` holds the classification core (`bmk-core`, `bmk-inputs`, `bmk-scan`) built for the web,
with its manifest of SHA-256 sums; `node wasm/build.mjs --check` rebuilds it from the sources and
compares it byte for byte. It exports four functions, each taking and returning JSON text:

| Function | What it does |
| --- | --- |
| `kit_info()` | the module's name and version, the BIP versions the kit follows, and whether libsecp256k1 was built with its small tables |
| `parse_addresses(address_list, network)` | an address list read with the kit's rules (comments, refusal of secrets, the network, duplicates kept once) |
| `classify_address(facts_json, address, network)` | one address's outputs classified by `bmk-core` alone (level, action, script type, evidence count, P2MR flag); the address is read without the kit's input checks |
| `scan_address_list(facts_json, address_list, network)` | the report of an address list, byte for byte the one `bmk scan` writes |

The module opens no connection: the page brings the facts (see [FACTS-FORMAT.md](FACTS-FORMAT.md)),
from the user's own node or from a server the user chose. The address-check page in `web/` is one
such page, and its reader of a public Esplora (`web/esplora-facts.js`) one way to get facts.

## 2. The Rust crates

Each crate is one concern, without I/O unless its name says otherwise:

| Crate | What it holds |
| --- | --- |
| `bmk-core` | the BIP 362 rules, the facts format, the vectors |
| `bmk-inputs` | descriptors, extended public keys, address lists, wallet exports, refusal of secrets |
| `bmk-scan` | the report: derivation, classification, canonical digest, PDF |
| `bmk-plan` | the migration plan and the check after it |
| `bmk-psbt` | PSBT versions 0 and 2, conversion for each signer |
| `bmk-transport` | files, base64, UR and BBQr QR parts, every decoder bounded |
| `bmk-finalize` | signatures verified, the transaction held to the plan |
| `bmk-custody` | the custodian's policy, approvals, audit log and exports |
| `bmk-ops` | the command line's operations on values in memory |
| `bmk-sources` | the chain sources of `bmk-facts` (it opens sockets, and runs `curl` for an `https://` Esplora) |
| `bmk-api` | the local API (its server listens on this machine) |

The crates are not on crates.io yet: depend on the repository at a commit you checked. What a
release may change without breaking you is written in [API-STABILITY.md](API-STABILITY.md).

A short reading order: `bmk_ops::scan::run` for a report from texts; `bmk_ops::migrate::plan`,
`psbts`, `answer`, `finalize` and `after` for the migration; `bmk_custody` for the custodian's mode.
Each refusal carries the exit code the command line gives it and a message that names no path and
repeats no input.

## 3. The local API, from any language

`bmk-api` serves the same functions as JSON-RPC on the same machine, with a cookie file as Bitcoin
Core: see [API.md](API.md).

## What to hold your integration to

* **The BIP 362 vectors**: `bmk vectors` runs the vectors of the BIP's text and the 145 of its
  reference implementation; `bench/differential/diff.py` compares any report with the reference's
  levels under the same facts.
* **The migration vectors**: [vectors/migration/](../vectors/migration/README.md) holds thirteen
  complete migrations, each step's inputs and outputs, checked by the reference implementation of
  BIP 362 and by Bitcoin Core. An integration that writes the same plan, PSBTs and transactions
  from the same inputs agrees with the kit.
* **PSBTs** are version 0 by default, with the derivations of every input and of the destination;
  a signer's answer is read in any of its forms and only its signatures are kept, each verified
  against a sighash computed from the plan.

## Licence

MIT or Apache-2.0, at your choice ([LICENSE-MIT](../LICENSE-MIT), [LICENSE-APACHE](../LICENSE-APACHE)).
The vectors of the reference implementation are CC0 ([vectors/reference/](../vectors/reference/README.md)).
