# Threat model (first draft)

Version covered: 0.1.0-dev, the offline core of the exposure scanner. This draft will be revised
with every version, and first when live data sources arrive.

## What the tool does

It reads public wallet data (output descriptors, extended public keys, address lists, Bitcoin Core
`listdescriptors` exports), a JSON file of chain facts, and optional declarations of off-chain
disclosure. It classifies each unspent output under BIP 362 and writes a JSON report. It holds no
key, signs nothing, opens no network connection and runs no other program.

## Assets

1. **The correctness of each level.** The worst failure is a level that understates exposure, for
   example `EXPOSED_ON_SPEND` for an output whose key is on the chain: it would tell a holder that
   nothing is urgent when it is.
2. **The confidentiality of the user's wallet data.** Descriptors and extended public keys link
   every address of a wallet; address lists and reports link addresses and amounts.
3. **The integrity and reproducibility of the report.** A reviewer must be able to recompute the
   same report, byte for byte, from the same inputs and facts.
4. **The reader's understanding.** Wording must not suggest more than the chain shows.

## Adversaries and failure sources

| Threat | Effect | What this version does | What remains |
| --- | --- | --- | --- |
| Wrong or partial chain facts (a source hides a spend, a published key or a revealed script) | Levels lower than the truth | Fail-closed rule: without `history: complete`, hash-committed outputs with no positive evidence are `UNDETERMINED`. `complete` also asserts that every confirmed spend of the scanned P2PKH, P2WPKH, P2SH and P2WSH scripts is counted, and the spends of listed transactions are counted whether or not they published a key. Every raw transaction's id is recomputed; heights above the tip, entries listed twice, malformed entries, and listed transactions that contradict the unspent outputs, each other or the per-script counts refuse the whole file, with the location. The report carries the facts file's SHA-256 and tip. | The tool cannot verify offline that transactions are confirmed, in the best chain, or that a `complete` claim is true. A Merkle proof shows a transaction exists, never that another does not. Since M1b, `bmk-facts` writes facts from the user's own node (full mode) and adds the records of a chain-wide index (tables); cross-checking two sources is a later lot. |
| Hostile input files (descriptors, address lists, facts, signed messages) | Crash, memory exhaustion, endless run, wrong parse | Strict parsers: unknown or repeated JSON members refused, nesting limited by `serde_json`, file sizes capped (facts 256 MiB, lists 64 MiB, messages 1 MiB), transactions decoded by rust-bitcoin with its allocation limits. The gap limit is capped at 100,000; derivation stops at the last unhardened index with a warning; only scripts holding unspent outputs are kept in memory. Randomized tests run the script decoder and classifier on tens of thousands of generated scripts. | A facts file that marks ever further scripts as used makes a ranged descriptor derive that far, up to the last unhardened index: a long run, not a wrong level. Coverage-guided fuzzing: the targets of the facts parser, the input parsers (Coldcard files included) and the classifier ran 20 minutes each under AddressSanitizer on 2026-12-10 (39.1, 14.7 and 22.8 million inputs), with no crash; longer and continuous runs are a later lot. |
| A secret pasted by mistake (private key material, a recovery phrase) | Secret written to a terminal, a log or a report | Extended private keys and WIF keys are detected before parsing and refused, anywhere in an input; so is what looks like a recovery phrase (12 or more words of 3 to 8 letters in a row) where a descriptor, an extended key, an address or a signature is expected. Error messages are fixed texts with at most a position; no parser's own message is shown, since it may quote the input; facts errors name a location, never a value. A command line that cannot be read is shown back only when no argument looks like a secret; a path that does is not shown. | Detection is by form: a phrase of fewer than 12 words, or in a script other than ASCII letters, is not named as a secret, but it is not repeated either. Comment lines and the text of a signed message are prose and are not checked for a phrase. |
| Supply chain (a dependency or a binary is altered) | Anything | `Cargo.lock` pins 99 packages (with those of the WebAssembly module and of milestone 2), all listed in it; a test fails if a networking crate enters it, another if a source file outside `bmk-sources` uses a socket API or runs another program, if `bmk-sources` runs any program but `curl` or from any file but its Esplora source, or if a library crate performs I/O. No build script of ours. | `cargo-deny` runs in the CI (licences, advisories, the banned networking crates), and the WebAssembly module is rebuilt there and compared byte for byte; `cargo-vet`, reproducible builds of the command-line tools and signed releases by several maintainers are later milestones. |
| Network observer | Linking the user's addresses | The scanner (`bmk`) opens no connection. `bmk-facts` connects only to the server named, only on this machine unless `--allow-remote` is given; a remote server is then recorded in the facts, the report warns, and the Esplora source prints a warning before it starts. | A remote server, or an observer of plain `http://` traffic, sees every script asked. Tor or another proxy is the user's choice: `curl` honours its proxy variables for an `https://` Esplora, but the kit resolves the name once itself, to check whether the server is on this machine. |
| Misreading the report | False assurance | `EXPOSED_ON_SPEND` is described as "no exposure found on chain"; a fixed notice says what levels do not cover; no score; `NOT_EXPOSED` is never assigned; attributes never change a level. Tests check that the tool's prose carries no word of assurance. | `bmk report-pdf` (M1c) renders the report as a PDF after checking its digest, with the same levels and notice; user documentation is a later lot. |
| Consensus changes (soft fork, BIP 360 activation, post-quantum leaf versions) | Levels that no longer match the rules in force | The rules implemented are stated (BIP 362 0.8.1, BIP 360 0.13.0); the P2MR pre-activation flag is reported; reports carry the tool and standard versions. | Re-release when the rules change; BIP 362 itself notes that an older implementation can report `EXPOSED_AT_REST` where newer rules give another level. |

## What the tool trusts

* The facts file: that its transactions are confirmed in the best chain up to the stated tip, that
  its unspent outputs are unspent there, and that `history: complete` is true.
* Its libraries: `bitcoin` (rust-bitcoin) and the libsecp256k1 C library it wraps, `miniscript`,
  `serde_json`, `clap`; for an `https://` Esplora, the system's `curl` and its TLS library.
* The operating system, the file system and the Rust toolchain that built it.

## What the tool never does

* Receive, derive, store or print a private key, an extended private key or a recovery phrase.
* Sign anything.
* Open a network connection from the scanner (`bmk`), send telemetry, or run another program.
  `bmk-facts` connects to the one server the user names (see below), and runs one program, `curl`,
  only for an `https://` Esplora.
* Use unconfirmed transactions, stale blocks or the mempool for a level.
* Write any file other than the paths the user gives (`--out`; `bmk-facts` also keeps its index in
  `--index-dir`).

## What a report cannot say

BIP 362 levels describe the chain only. A key disclosed in an unconfirmed or replaced transaction,
on a fork, in another protocol, or through an extended public key given to a third party is not
visible on chain. The user can declare the last case (`--disclosed-xpub`) and published signed
messages (`--signed-message`); the report then adds an attribute labelled as not derived from the
chain, without changing the level.

## Data at rest

The report contains addresses, amounts and key fingerprints. It is the user's file: the tool does
not encrypt it and keeps no copy. Labels in the report are generic (`descriptor 1`, `address list
1`); file paths are not recorded, so that a report can be shared without them.

## Sources of facts (`bmk-facts`)

* **Privacy.** An Electrum or Esplora server learns every script it is asked about, neighbour scripts
  included, and can link them into one wallet. `bmk-facts` connects only to the address given, and only to a
  loopback address unless `--allow-remote` is given; the facts then record that a remote server
  saw the scripts, and the report warns. Full mode asks the node about no script: it reads whole
  blocks. The utxo-set mode asks the node about every wallet script (`scantxoutset`).
* **Integrity.** A light-mode server could invent or hide history. Every transaction it lists is
  checked against the header of its block by a Merkle proof, a 64-byte transaction (which a proof
  cannot tell from an inner node) is refused, and the server's genesis block must be the network's.
  The Esplora source does the same: each transaction fetched raw and checked against its txid, then
  against the header the server gives for its height (a header checked against its own hash), the
  height of the history and of the proof compared, and the tip read again at the end. A history is
  read page by page until an empty page, never cut at a page size; a page that repeats a
  transaction fails the reading.
  Hidden history cannot be detected by a script-indexed source: that is why its facts are partial
  and give `UNDETERMINED`, never `EXPOSED_ON_SPEND`. Headers are not checked against proof of work;
  a user who needs that runs the full mode against their own node.
* **Tables of a chain-wide index.** Each table is checked against the `SHA256SUMS` of its directory
  before any lookup; a record is evidence of exposure, the absence of a record is no evidence.
* **The node's watch-only wallet.** The wallet mode sends every wallet script to the user's own node
  and leaves them in a wallet there (no private key: a wallet holding keys is refused). Its
  history starts at the birthday the user gives: a transaction before it is not seen, which the
  facts state; a birthday after the node's tip is refused, since Bitcoin Core would not apply it.
  The node is trusted as in full mode; its Merkle proofs (`gettxoutproof`) are checked against its
  headers all the same.
* **Node credentials.** The utxo-set mode reads the node's RPC cookie from the file named on the
  command line, keeps it in memory for the `Authorization` header only, and never writes it to an
  error, a log or the facts (a test feeds a refused cookie and checks the error); the wallet mode
  reads it the same way. Both send every wallet script to the node, as the light mode does to its
  server; the facts record it.
* **TLS through `curl`.** The kit holds no TLS code. An `https://` Esplora is read by the system's
  `curl`, started without a shell, with `-q` first (no `.curlrc`), `--proto =https`, no redirect,
  a time limit and a size limit, and the address the kit resolved pinned with `--resolve` (the name
  is not resolved a second time). Certificates are checked by `curl` against the system's
  authorities. The kit trusts that `curl`: a replaced `curl` on the user's machine sees what it
  carries, as any program of that machine could.
* **Load.** A server that answers HTTP 429 or 503 is asked again four times, waiting 1, 2, 4 and 8
  seconds; then the reading fails and nothing is written.
* **Bounds.** A reply longer than 64 MiB (Electrum line, REST, RPC or Esplora answer) is refused; a
  script with more than 100,000 transactions in its history fails an Esplora reading (full mode
  reads it).

## Custodian mode (`bmk-custody`)

* **Approver keys.** `bmk-custody` reads an approver's secret key from a file only its owner can
  read (refused otherwise), to sign an approval or a log checkpoint; the key is never printed and
  moves no coin. `bmk` verifies approvals with public keys only.
* **The policy's trust anchor.** A policy lists its own approvers, so a quorum of its approvers'
  signatures proves only that whoever wrote it agreed. The set of approvers, or the policy's digest,
  must be known out of band; the log records the digest in force at each entry, and
  `bmk-custody log-verify` lists every change.
* **The gate.** With `--policy`, `bmk psbt` and `bmk finalize` refuse unless every limit holds at
  the time of the run and both quorums are met; without `--policy`, nothing of the custodian mode
  runs. The time is the machine's clock: whoever controls the clock controls the hours check.
* **The log.** Alteration detectable, not unalterable: a line changed, removed, inserted or
  reordered breaks the chain at that place, but whoever holds the file can rewrite it whole from
  some line on. Checkpoints signed by other approvers, and heads published elsewhere (an external
  anchoring is a later lot), are what show such a rewrite.

## The local API (`bmk-api`)

* **Reach.** It listens on a loopback address (any other is refused at start) or on a Unix socket
  readable by its owner only, and drops a connection from any other address. It connects nowhere
  and runs no program (a test checks its sources).
* **Authentication.** HTTP basic authentication by a cookie of 32 random bytes written at each start
  into a file only its owner can read, as Bitcoin Core does: any process of the same user can read
  it, and so call the API; another user cannot. Without `/dev/urandom` the cookie file must be made
  by the user.
* **What a call can do.** Compute and return, as the command line does on the same texts. It never
  holds a key and never broadcasts. The one state it changes is the custodian's audit log, and only
  when started with `--log`; a call whose events cannot be appended to it returns nothing.
* **Bounds.** One request per connection, headers of 16 KiB and bodies of 300 MiB at most, a read
  timeout of 60 seconds; requests are served one at a time, so a slow or large call delays the next
  (a local denial of service by a process of the same user, which could stop the server anyway).

## The custodian's window (`desktop/`)

* **What it holds.** No key: approvals and checkpoints are signed with `bmk-custody`, transactions
  on the signers. It reads the files the custodian opens and writes only where the custodian saves,
  and the audit log the custodian chose.
* **Reach.** The page calls the kit through three commands of its own (`rpc`, `choose_log`,
  `save_text`), answered in the same process: no socket is opened, no program run (a test checks
  its sources). Its CSP allows its own files and those commands only, no inline script or style;
  everything it shows is set as text, never read as HTML. Its rights are Tauri's core defaults and
  no plugin's.
* **Trust.** The window shows what the kit answers; what it shows is only as good as the files
  opened. The policy's approvers must still be known by other means ([docs/CUSTODY.md](docs/CUSTODY.md)),
  and the log's head published elsewhere.

## Open items

* Continuous fuzzing (bounded runs only so far: 20 minutes per target, `fuzz/`); reproducible, signed builds (POC-K4; lot M1d).
* A policy for reporting vulnerabilities.
