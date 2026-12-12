# btc-migration-kit

An offline exposure scanner for Bitcoin outputs, following
[BIP 362](https://github.com/bitcoin/bips/pull/2294), "Output Public Key Exposure Classification".
This is version 0.1.0-dev: the offline core (lot M1a), the sources of chain facts (M1b), and the
Coldcard export, the PDF report and the differential bench (M1c).

## What it does

* Reads public wallet data: output descriptors (BIP 380 to 386, multipath `<0;1>` included, and
  the top-level `addr()`, `raw()` (BIP 385), `combo()` (BIP 384) and `rawtr()` (BIP 394) that
  watch-only and migrated wallets hold), extended public keys (BIP 32, or SLIP-132 `ypub`, `zpub`
  and their testnet forms), address lists, Bitcoin Core `listdescriptors` exports, the Coldcard
  generic export, and the Coldcard multisig setup file. From the generic export, each single-key
  section (`bip44`, `bip49`, `bip84`, `bip86`) is checked against what it states (its key's
  fingerprint, its `desc`, its first address); its multisig sections (`bip45`, `bip48_1`,
  `bip48_2`) give only the device's cosigner key, so a multisig setup file given with it supplies
  the wallet (a `sortedmulti` descriptor, checked against its policy, format and paths) and must
  list that same key for the device, or the input is refused; without one, the report warns that
  the section was not scanned. Ranged descriptors are derived up to a gap limit.
* Reads the chain facts from a JSON file that states the tip it was read at
  ([docs/FACTS-FORMAT.md](docs/FACTS-FORMAT.md)).
* Gives each unspent output one of the four BIP 362 levels, with the action key of BIP 362
  Appendix A, the evidence that established the level (the rule, and the transaction id and height
  where the key was published or the script revealed), and attributes that never change the
  level: an off-chain disclosure declared by the user, and the flag of a witness version 2 output
  before BIP 360 activates.
* Writes a JSON report ([schema/exposure-report-1.schema.json](schema/exposure-report-1.schema.json))
  with totals per level (count and value), the facts' tip, the tool version and a digest; and,
  from that report once its digest is checked, a PDF whose bytes depend on the report alone
  (`bmk report-pdf`).

| Level | When | Action |
| --- | --- | --- |
| `EXPOSED_AT_REST` | A public key the output depends on is on the chain: in its `scriptPubKey` (P2PK, bare multisig, P2TR), or published elsewhere under a hash the output commits to, or its script was revealed, or the same `scriptPubKey` was spent from. | `MIGRATE` |
| `EXPOSED_ON_SPEND` | The output commits only to a hash, and the facts were checked against every confirmed transaction up to the tip: no exposure found on chain. | `SWEEP_WHEN_SPENDING` |
| `NOT_EXPOSED` | Reserved for output types that require a post-quantum signature on every path. No type qualifies today, so it is never assigned. | `NONE` |
| `UNDETERMINED` | The data establish no other level (partial history, unknown output type, invalid key). | `MIGRATE` |

## The address-check page

`web/` holds a static page for a person without the command line: paste addresses, and the kit's
WebAssembly module classifies them in the browser, in three steps (the addresses, the check, the
results).

* **On this computer**, by default: only the addresses are read. An address that shows its key
  (P2PK, Taproot) is `EXPOSED_AT_REST` at once; for the others the page says that only the chain
  can tell. Nothing is sent.
* **From a server**, only when the person chooses one and ticks that it will see the addresses:
  one of the public Esplora servers the page lists (mempool.space, blockstream.info, btcscan.org,
  mempool.bitaroo.net, mempool.ninja). The page reads each address's statistics, unspent outputs
  and a few transactions at one tip, writes `chain-facts/1` facts (`history: partial`) and the
  module classifies them as `bmk scan` would; the facts and the report can be downloaded. An
  address the server does not give (public servers refuse an address with very many outputs) is
  left out of the facts and shown from the address alone, and so is one whose statistics do not
  add up; if no address can be read, or the tip, a block or a transaction cannot, nothing is
  concluded.
* **Then the move.** Under the check, the page says how to move coins whose key is visible, in the
  person's own wallet, the page touching no coin and no key: a new SegWit address (`bc1q...`), never
  used, and not a Taproot one, whose key shows once it is paid; everything at once; the new address
  checked. The results of a key already visible lead there. Planning the move and preparing the
  transactions for an offline signer is the kit's next milestone.
* **Which servers.** `node web/servers.mjs --check` reads every candidate server as the page would
  (the page's CORS permission on every answer, every route, the example addresses) and passes those
  within one block of the common tip that give the examples the counts the others give; it fails
  unless the page lists exactly those. On 2026-12-11 it kept five of the eighteen tried: the others
  gave no answer or a rate limit, no CORS permission, no route or no valid certificate, a tip of
  another chain, or counted no spent output at all, which would read as no spend. Two more answer
  but are left out on purpose (`EXCLUDED`: a second domain of mempool.space, and a server run by a
  directory of coin mixers).

The page exists in 16 languages, written by hand in `web/i18n/<lang>.json` (English is the
reference; Arabic and Hebrew run right to left); `node web/i18n/check.mjs` holds every language to
the English keys, placeholders and plural forms, and to the repository's typography rules.
`node web/build.mjs` writes `web/dist/` from `web/template.html`: one finished HTML page per
language (English at the root, the others under `/<lang>/`), each with its canonical address, the
alternates of the 15 others, structured data and its texts, so that the page reads without
running anything; then the module from `wasm/pkg/` (its SHA-256 is checked by the page before it
runs), a sitemap, `robots.txt`, the picture a shared link shows and the icon a phone keeps (both
drawn by `web/og.mjs` and committed), and a manifest of SHA-256. The same sources give the same
bytes. Its
Content-Security-Policy opens the page's own files and the two servers only; the fonts (Inter,
SIL Open Font License) and the icons (Lucide, ISC) are files of the page, nothing is fetched from
elsewhere. `node --test web/page.test.mjs` holds the 16 pages to the module and to each other;
`web/smoke.mjs` drives them in a headless Chrome on the developer's machine (`CHROME_BIN=...`;
`SMOKE_SHOTS=<dir>` keeps screenshots, `SMOKE_LIVE=1` adds one reading from mempool.space).

## Migrating (milestone 2, in progress)

From the report of a scan, the kit plans the migration of the outputs whose key is visible, writes
the unsigned transactions for the person's own signers, checks what the signers return, and checks
the result on chain. It never holds a key.

```
bmk plan --report report.json --facts facts.json --network bitcoin \
  --descriptor 'wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)' \
  --destination 'wpkh([fp/84h/0h/1h]xpub.../0/*)' --fee-rate 4 --max-fee 20000 --out plan.json
bmk psbt --plan plan.json --prev-txs prev.txt --signer coldcard-q --out-dir psbt/
# sign psbt/tx-0.psbt (or its QR parts) on the signer, then:
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex
# bitcoin-cli testmempoolaccept, then sendrawtransaction, on your own node; once confirmed:
bmk after --plan plan.json --before report.json --after report-after.json
```

* `bmk plan` (crate `bmk-plan`): outputs at `EXPOSED_AT_REST` first, then `UNDETERMINED`, scripts by
  value, every output of a script together; outputs at `EXPOSED_ON_SPEND`, small ones (1,000 sats or
  less, which may carry an inscription) and those no descriptor derives stay. One fresh destination
  per migrated script, from a ranged hash-committed descriptor the same scan derived; `tr()` is
  refused, since a Taproot output shows its key once paid. Freshness comes from the facts: a
  complete history, no history and no published key at each index taken. The fee is computed on
  an upper bound of the signed weight, under a cap. BIP 329 labels give clusters: a transaction
  that links several is reported, and `--per-cluster` makes one transaction per cluster. The plan
  is JSON with its SHA-256.
* `bmk psbt` (crates `bmk-psbt`, `bmk-transport`): PSBT version 0 by default (Bitcoin Core 32
  writes version 2, which part of the signers do not read), the full previous transaction of every
  input but a Taproot one so that the signer can prove each amount, the derivations of the inputs
  and of the destination; base64 and the QR parts the signer reads (UR `crypto-psbt` or BBQr).
  Every QR decoder is bounded before it allocates.
* `bmk finalize` (crate `bmk-finalize`): nothing of an answer is kept but its signatures, each
  verified against a sighash recomputed from the plan, multisig included; then the transaction is
  held to the plan before anything is broadcast: once its scriptSigs and witnesses are set aside it
  is the plan's unsigned transaction (inputs, sequences, outputs), its fee is under the cap, and,
  when every input is segwit, its txid is the one the plan fixed before signing (a P2SH-wrapped
  input counted with the push of its redeem script; a legacy input's scriptSig holds its signature,
  so no txid is fixed then, and `bmk after` finds its outputs by script and amount).
* `bmk after`: the planned outputs arrived and are confirmed, the spent ones are gone, the kept ones
  did not move, the totals per level before and after, and an alert for any payment to a migrated
  script.
* End-to-end vectors: `vectors/migration/` (lot M2g), thirteen cases from the facts to the check
  after the migration (P2WPKH, P2PKH, P2SH-P2WPKH, P2TR, 2-of-3 P2WSH, and the refusals), replayed
  byte for byte by the tests, checked against the reference implementation of BIP 362 in the CI,
  and against Bitcoin Core in the regtest bench (its own finalizer, and as a software signer).
* Not yet: the signer bench on real devices (Coldcard, Keystone, Passport, Jade, SeedSigner, Krux).

## Custodian mode (milestone 4, in progress)

For a custodian, the migration runs under a policy and leaves a trail (crate `bmk-custody`, lots
M4a and M4b; study of 2026-12-08, section 4.7).

```
bmk-custody pubkey --secret-key-file approver.key           # an approver's x-only key, for the policy
bmk-custody approve --policy policy.json --secret-key-file approver.key --approvals approvals.jsonl
bmk-custody approve --plan plan.json --secret-key-file approver.key --approvals approvals.jsonl
bmk psbt ... --policy policy.json --approvals approvals.jsonl --log audit.log
bmk finalize ... --policy policy.json --approvals approvals.jsonl --log audit.log
bmk-custody log-checkpoint --log audit.log --policy policy.json --secret-key-file approver.key
bmk-custody log-verify --log audit.log --policy policy.json
bmk-custody export --plan plan.json --before report.json --after report-after.json --policy policy.json \
  --log audit.log --out-json export.json --out-csv export.csv
```

* **The policy** (`custody-policy/1`, JSON; the study proposed TOML, but the kit already reads JSON
  and a policy is not worth a second parser in a tool meant to be audited): the network, the most
  one transaction and one batch may move, the highest fee rate and fee, the hours a plan may run
  (`Mon-Fri 08:00-18:00`, UTC), the destination descriptors allowed, and the approvers (a name and an
  x-only key each) with two quorums: one for the policy itself, one for each plan. Every member is
  required and no other is read. The policy counts only once a quorum of its own approvers has signed
  the SHA-256 of its file; who those approvers are must be known out of band, since a policy cannot
  vouch for itself: the log records the digest of the policy in force at each entry, so a change of
  policy shows.
* **Approvals**: BIP 340 signatures over a tagged hash of the policy's or the plan's digest, the
  kind signed too, so an approval of one never counts for the other. `bmk-custody approve` signs
  with an approver's key (32 bytes of hex in a file only its owner can read); never a wallet key.
* **The gate**: with `--policy`, `bmk psbt` writes no PSBT and `bmk finalize` no transaction unless
  the plan holds to every limit, at the time of the run, and both quorums are met; every check is
  printed, and a refusal is logged. `bmk` itself still holds no key: it only verifies signatures.
* **The log** (E2): JSON lines appended only, each with the SHA-256 of the line before it and the
  policy's digest; checkpoints signed by an approver vouch for everything before them;
  `bmk-custody log-verify` redoes the chain and names the first line that breaks it. The word is
  "alteration detectable", not "unalterable": whoever holds the file can rewrite it whole from some
  line on; a checkpoint signed by someone else, or a head published elsewhere, is what shows it.
* **The local API** (M4c, `bmk-api`): JSON-RPC 2.0 over HTTP on a loopback address
  (`--listen 127.0.0.1:PORT`) or a Unix socket (`--socket PATH`), with HTTP basic authentication by
  a cookie the server writes at each start (`__cookie__:<64 hex>`, readable by its owner only), as
  Bitcoin Core does. Its methods are the command line's (`scan`, `plan`, `psbt`, `finalize`,
  `after`, `custody_policy`, `custody_check`, `log_verify`, `custody_export`, and `getinfo`), on the
  texts the command line would read
  from its files, through the same code (crate `bmk-ops`): the whole migration of the M2g vectors
  through the API gives their outputs byte for byte. `psbt` and `finalize` take the custodian's
  policy and approvals as the command line does. Read-only unless the server is started with
  `--log`; it then appends the custodian's events, refusals included, to that log and to nothing
  else, and a call whose events cannot be appended returns nothing (error -32005), as `bmk` then
  writes nothing. It connects nowhere. Schema: `schema/bmk-api-1.json` (OpenRPC).
* **Exports for reporting** (M4e): one batch as JSON (`custody-export/1`) and CSV, each output moved
  (its level before, its destination and, with the report after, where it arrived and with how many
  confirmations) and each output kept with its reason, the totals per level before and after, the
  check after the migration, the digests of the policy, the plan and the reports, and the head of
  the audit log, which must verify; the JSON carries its own digest, every CSV row the plan's digest
  and the log's head, and no CSV field can be read as a spreadsheet formula. The export is logged.
  Through the API: `custody_export`.
* **The window** (M4d, `desktop/`): the custodian mode step by step in a desktop window (Tauri):
  the policy and its approvers, the plan opened or made and held to the policy, the PSBTs as files
  or animated QR codes for nine signers, the signers' answers finalized, the check after, the
  export, and the audit log read entry by entry. Every step is a call of the local API, made in
  the window's own process with the audit log the custodian opens; the window holds no key and
  connects nowhere. See [desktop/README.md](desktop/README.md).
* Not yet: signed builds of the window (M5b); the follow-up of a pilot custodian (P5).

## What it does not do

* **No keys.** It never receives, derives or prints a private key of a wallet, an extended private
  key or a recovery phrase. The one key any of its commands reads is a custodian approver's, by
  `bmk-custody`, to sign approvals and log checkpoints: it moves no coin. Input that carries private key material (an extended private key or a WIF key)
  is refused before parsing, and so is what looks like a recovery phrase (12 or more words of 3 to 8
  letters in a row) where a descriptor, an extended key, an address or a signature is expected.
  Error messages are fixed texts: they name the input and at most a position in it, never repeat
  it, and never show a parser's own message, which may quote it. A command line that cannot be read
  is shown back only when no argument looks like a secret, and a file path that does is not shown.
  Comment lines and the text of a signed message are prose: they are not checked for a phrase, and
  are never repeated either.
* **No signing of a transaction.** `bmk psbt` writes unsigned PSBTs for the person's own signers,
  and `bmk finalize` only verifies the signatures they return. (`bmk-custody` signs a custodian's
  approvals and log checkpoints, never a transaction.)
* **No network in the scanner.** `bmk scan` opens no connection: no node, no server, no telemetry.
  Tests prove it: no networking crate in `Cargo.lock`; no socket API and no way to run another
  program (`std::process` beyond the exit code) in its sources; no I/O at all in the three library
  crates. The facts it reads are written by `bmk-facts` (crate `bmk-sources`, the kit's only crate
  with sockets, the standard library's), which connects only to the server named on its command
  line, and only on this machine unless `--allow-remote` is given; the facts and the report then
  say that a remote server saw the wallet's scripts.
* **No score**, and no wording beyond what the chain shows: `EXPOSED_ON_SPEND` reads "no exposure
  found on chain", never more. Levels do not cover keys disclosed in unconfirmed transactions, on
  forks or through extended public keys given to third parties (see
  [THREAT-MODEL.md](THREAT-MODEL.md)).
* **No index of published keys is queried over a network** (BIP 362, "Indexer Blind Spots"): the
  scanner knows only the keys, scripts, leaves and index records the facts file lists. Facts from
  an address-indexed source (an Electrum server) miss keys published only in P2PK or bare multisig
  outputs, or inside other scripts; such facts say `history: partial`, and hash-committed outputs
  without positive evidence are then `UNDETERMINED`, never `EXPOSED_ON_SPEND`. The tables of a
  chain-wide index (`btc-exposure-index`) are read locally, after checking their digests, and add
  evidence only where they hold a record.
* Not yet: an Esplora source (version 0.2, with a warning for any public instance), the speed
  target for 100,000 addresses, `musig()` key expressions (BIP 390), BIP 322 signed messages.

## Documentation

* [docs/GUIDE.md](docs/GUIDE.md): checking your addresses, from a fresh checkout to a report;
* [docs/MIGRATING.md](docs/MIGRATING.md): moving the outputs a report shows, with your own signer;
* [docs/CUSTODY.md](docs/CUSTODY.md): the custodian mode (policy, approvals, audit log, exports);
* [docs/INTEGRATING.md](docs/INTEGRATING.md): for wallets and services (the WebAssembly module, the
  crates, the API, the vectors to hold an integration to);
* [docs/API.md](docs/API.md): the local API's reference;
* [docs/FACTS-FORMAT.md](docs/FACTS-FORMAT.md) and [docs/API-STABILITY.md](docs/API-STABILITY.md);
  [THREAT-MODEL.md](THREAT-MODEL.md).

## Build and run

Rust 1.92 or later.

```
cargo build --release
target/release/bmk scan --network regtest \
    --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt \
    --out report.json
```

Other inputs (each option can be repeated):

```
bmk scan --network bitcoin --facts facts.json --descriptor "wpkh([d34db33f/84h/0h/0h]xpub.../<0;1>/*)"
bmk scan --network bitcoin --facts facts.json --xpub zpub... --gap-limit 20
bmk scan --network bitcoin --facts facts.json --descriptor-file listdescriptors.json
bmk scan --network bitcoin --facts facts.json --xpub xpub... \
    --disclosed-xpub xpub... --signed-message message.txt
bmk scan --network bitcoin --facts facts.json --descriptor-file coldcard-export.json \
    --descriptor-file coldcard-multisig.txt
bmk report-pdf --report report.json --out report.pdf
bmk vectors                                   # BIP 362 text vectors and the 145 reference vectors
```

Facts from a source you run (lot M1b; inputs as for `bmk scan`):

```
bmk-facts full  --rest http://127.0.0.1:8332 --index-dir index/ --network bitcoin --xpub zpub... --out facts.json
bmk-facts light --electrum 127.0.0.1:50001 --network bitcoin --descriptor-file wallet.json --out facts.json
bmk-facts esplora --esplora http://127.0.0.1:3000 --network bitcoin --descriptor-file wallet.json --out facts.json
bmk-facts wallet --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --descriptor-file wallet.json --birthday 2021-06-01 --out facts.json
bmk-facts utxos --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --out facts.json
bmk-facts tables --tables btc-exposure-index-975019/ --facts facts-at-975019.json --out facts.json
bmk-facts index-tables --index-dir index/ --network bitcoin --out tables/ [--height H]
bmk-facts filter-build --index-dir index/ --network bitcoin --out filter.bmkbf [--height H] [--fp-bits 8|16]
bmk-facts filter-build --index-dir index/ --network bitcoin --from F --out update.bmkbf
bmk-facts filter-manifest --dir published/ --file base.bmkbf --file update.bmkbf --secret-key-file key.hex
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json --need
bmk-facts filter --filter filter.bmkbf --facts facts.json --need
bmk-facts filter --filter filter.bmkbf --facts facts.json --blocks-dir blocks/ --out facts-filter.json
```

* `full`: Bitcoin Core 30 or later with `-rest=1`. A local index of every block of the best chain
  (`/rest/block`, `/rest/spenttxouts`), kept in `--index-dir`; complete history, every confirmed
  spend counted; blocks reorganised away are dropped at each run. The node is never asked about a
  script.
* `light`: an Electrum server. Partial history. Every listed transaction is checked against its
  block header by a Merkle proof; a 64-byte transaction is refused; the server's genesis block
  must be the network's; the neighbour scripts (other encodings and wrappers of the same keys and
  scripts) are asked too (`--no-neighbours` to skip them). Unconfirmed history is never a fact.
* `esplora`: the same light mode from an Esplora server (electrs in its Esplora flavour, the backend
  of a mempool instance: give its API path, such as `http://127.0.0.1:8999/api`). Each script is
  asked by its script hash, so no address is formed; its confirmed history is read page by page
  until a page comes back empty; every listed transaction is fetched raw, checked against its
  txid and against its block header by a Merkle proof (`/tx/<txid>/merkle-proof`, the header read
  by height and checked against its hash); the tip is read again at the end. An `http://` address
  is read with the standard library's sockets; the kit holds no TLS code, so an `https://` address
  is read by the system's `curl` (run without a shell, `-q` so that no `.curlrc` applies, no
  redirect, every answer bounded, the address the kit checked pinned with `--resolve`). A public
  instance needs `--allow-remote`: it sees every script asked, and its operator can link them. On
  the regtest scenarios, its facts are those electrs gives, byte for byte in what they list.
* `wallet`: the same light mode from a watch-only wallet of your own Bitcoin Core (25 or later),
  rescanned from a birthday (`genesis`, a date or a Unix time). Each batch of scripts the scan asks
  about is imported into a wallet without private keys (`--wallet`, `bmk-facts-watch` by default;
  created if absent, a wallet holding keys is refused) as `raw()` descriptors with the birthday as
  timestamp, and the node rescans from it (`-blockfilterindex=1` makes that fast); a script already
  in the wallet with that birthday or an earlier one is not imported again. That is one rescan per
  batch the scan asks about: 24 on the first reading of the regtest scenarios' 19 descriptors, none
  on the second; importing ranged descriptors whole, for one rescan, is left for later. The histories come from
  the wallet's transactions, the spent outputs' scripts from the node's undo data
  (`getrawtransaction` with verbosity 2), each transaction is checked by the node's Merkle proof
  (`gettxoutproof`): no transaction index needed, but the blocks from the birthday must not be
  pruned. A birthday after the node's tip is refused (Bitcoin Core would not apply it). Partial
  history: nothing before the birthday is seen. The wallet stays on the node. On the regtest
  scenarios, its facts are those electrs gives.
* `utxos`: Bitcoin Core's UTXO set (`scantxoutset` over RPC, with the node's cookie file, which is
  read only for the request header and never shown). The unspent outputs at the node's tip, in
  one pass over the UTXO set per batch of scripts, without an index; no history, so hash-committed
  outputs come out `UNDETERMINED`. A script counts as used when it holds an unspent output.
* `tables`: adds the records of a chain-wide index to facts read at the tables' height, after
  checking each table against the `SHA256SUMS` of its directory.
* `index-tables`: writes, from the local index of `full`, the three tables of a chain-wide index in
  the format of [btc-exposure-index](https://github.com/duncan0k/btc-exposure-index) (section 5 of
  its extraction rules), at the index's tip or at `--height`, with their `SHA256SUMS`: every key
  hash and script hash published or revealed on the indexed chain and funded there as the matching
  type, read from the outputs each input really spends. `tables` reads them as it reads the
  published ones. On a regtest chain with a reorganisation, the three files are byte for byte those
  of btc-exposure-index's scanner (`regtest/tables-diff.sh`). btc-exposure-index stays the reference
  for its snapshot at block 975,019; a mainnet rebuild with this command has not been compared yet.
* `filter-build`: writes the compact filter of the same commitments, from block 0 to the index's
  tip or to `--height`, for a person without a node: a binary fuse filter (Graf and Lemire, 2022)
  whose cells hold an 8-bit (or 16-bit) fingerprint and the height of a block that publishes the
  commitment, with every block hash so that the block read to confirm a hit can be checked. No
  false negative; a false positive (one in 256 with 8 bits) is shown by reading that one block.
  The format is described in `crates/bmk-sources/src/filter.rs`. It also holds the leaf and
  branch hashes funded as P2MR roots, which the tables' format leaves out.
* `filter`: looks up the unspent outputs of facts (from `light` or `utxos`) in a compact filter, on
  this machine, and confirms each hit by reading the one block the filter names; the key, script or
  leaf that block publishes is added to the facts, with its transaction. `--need` prints the blocks
  to read (`<height> <hash>`), to fetch into `--blocks-dir` by any means, for example
  `curl -o blocks/<hash>.bin https://mempool.space/api/block/<hash>/raw`: only block hashes leave
  the machine, and the kit opens no connection of its own (`--rest` reads them from a node). A block
  is used only if it hashes to the filter's hash, has the filter's parent, and its Merkle root and
  witness commitment hold. A false positive adds nothing.
* Updates and the publisher's signature: `filter-build --from F` writes an update, the commitments
  held from block F on (published and funded as the matching type), anchored on the hash of block
  F-1; a commitment published long before the output that pays it enters the update of that
  payment, with the height of the block that published it. `filter-manifest` lists a base and its
  updates (each file's range, last block hash, size and SHA-256) in `manifest.json` and signs it
  with a BIP 340 key (`manifest.json.sig`; the key file must be readable by its owner only, and the
  key is never printed). `filter --manifest ... --publisher-key KEY` checks the signature against
  the key given, then each file's size and SHA-256, then each header against the manifest, then that
  the files form one chain (base from block 0, each update anchored on the file before it), before
  any lookup. After a reorganisation, a publisher signs a new manifest with new updates from the
  fork point; an update of a replaced block does not chain. `--filter` also takes a base and its
  updates, unsigned, in order.

* `--xpub` with a plain `xpub` scans the four usual single-key types (`pkh`, `sh(wpkh)`, `wpkh`,
  `tr`); a `ypub` scans `sh(wpkh)` and a `zpub` scans `wpkh`; each covers the receive and change
  chains. Multisig keys (`Ypub`, `Zpub`) need the wallet's descriptor.
* `--gap-limit` (default 20, at most 100,000) is the number of consecutive unused scripts derived
  after the last used one; "used" means the facts show an unspent output or some history for the
  script. Derivation stops at the last unhardened index, with a warning. Only the scripts that hold
  unspent outputs are kept in memory.
* `--disclosed-xpub` declares an extended public key as given to a third party: outputs whose keys
  are its non-hardened descendants get an `out_of_band_disclosure` attribute. The match is made on
  the extended keys of descriptor and `--xpub` inputs. A key given alone (a descriptor with a plain
  public key) or an address carries no derivation, so its outputs are marked only when the same
  script is also derived from an extended key input of the scan. A script that several inputs yield
  is reported once, under the first of them, with the declarations of all of them.
  `--signed-message` reads an armored BIP 137 signed message, recovers its key, checks it against
  the stated address, and marks the outputs that commit to that key. Neither changes a level.
* The report goes to standard output when `--out` is absent or `-`; a short summary goes to
  standard error.

Exit codes: 0 report written; 1 internal error; 2 usage error; 3 an input was refused; 4 the
facts file was refused or describes another network; 5 the report could not be written; 6
(`vectors`) a test vector failed.

## Example

`examples/` holds a synthetic regtest wallet of six outputs, each meeting one rule: a P2WPKH output
whose key was published by spending a P2PKH output of the same key (`EXPOSED_AT_REST`, by the
derived condition), a P2WPKH output with nothing found (`EXPOSED_ON_SPEND`), a P2PKH output already
spent from (`EXPOSED_AT_REST`, by the spend count), a P2TR output (`EXPOSED_AT_REST`, structural),
a P2MR output before BIP 360 activation (`EXPOSED_ON_SPEND`, with the pre-activation flag), and a
P2WSH output whose witness script was revealed by a P2SH-P2WSH spend of the same script
(`EXPOSED_AT_REST`). A test regenerates these files from code and checks that they are current
(`BMK_WRITE_EXAMPLES=1 cargo test -p bmk-cli` rewrites them).

## BIP 362 version and test vectors

* Implemented: **BIP 362 version 0.8.1**, the text of bitcoin/bips pull request 2294 at commit
  `89b9ef8ea23564372654097ddc5e0618172a7a8d` (8 December 2026). P2MR follows BIP 360 version
  0.13.0 (bitcoin/bips commit `c1adae92`, 9 December 2026), where a one-leaf tree runs its
  script like any other; the levels are the same as under the version before it.
* `vectors/bip362-0.8.1-text.json` holds the vectors written in `bip-0362.md` itself: 11 script
  vectors and 13 history conditions, and the level and action key columns of its Appendix A. They
  come from the bips repository and are copied under the BIP's licence (BSD-2-Clause OR CC0-1.0;
  the test vectors are additionally CC0-1.0), used here under CC0-1.0. The history conditions carry
  no data; the test suite builds one scenario per condition.
* The reference implementation's `test_vectors.json`
  ([duncan0k/pubkey-exposure-classification](https://github.com/duncan0k/pubkey-exposure-classification),
  commit `148e96180470a113fe326ba62279c3f39c648874`: 14 script, 20 history, 75 classification and
  36 extraction vectors, 60 more classification targets inside them) is copied unchanged in
  `vectors/reference/`, with that repository's `LICENSE` and a `SHA256SUMS`; it is used under
  CC0-1.0, which the licence offers and under which it places the vectors. At that commit the reference implementation's
  `bip-0362.md` says **version 0.8.0**; its author moved the repository to 0.8.1 on 9 December 2026
  (commit `735bb6f`) without changing a rule or a vector, as the 0.8.1 changelog reads "no test
  vector changes". Both implementations apply the spend-count rule: a positive count of confirmed
  spends of outputs with the same `scriptPubKey` establishes `EXPOSED_AT_REST` for a P2PKH, P2WPKH,
  P2SH or P2WSH output, whether or not the spend published a key.
* `cargo test` and `bmk vectors` run the embedded reference vectors with nothing outside the
  repository. The one test that reads a file outside it (`bip-0362.md`, from the path in
  `BIP362_TEXT`, to check that the copied text vectors still match it) is marked `#[ignore]` with
  its reason: a plain `cargo test` lists it as ignored, never as passed;
  `cargo test -- --include-ignored` runs it, and then a missing variable fails the test. The rules that a review found tested only by the reference
  vectors (keys in whole witness elements, in a coinbase `scriptSig`, in the 32-byte witness
  arguments of a P2MR script-path spend and in revealed scripts, and the Appendix A action keys)
  also have tests that need nothing outside the repository.
* With both sources, every vector passes: 11 of 11 script vectors, 13 of 13 history conditions
  and 4 of 4 Appendix A rows of the BIP text, 145 of 145 reference vectors and their 60
  classification targets.
* Where BIP 362 leaves a choice open, this implementation follows the conventions of the reference
  implementation, so both give the same level for the same bytes: script decoding stops at the
  first incomplete push; a P2PK output is one 33- or 65-byte push and `OP_CHECKSIG`, whatever the
  push opcode; bare multisig is `m`, exactly `n` key pushes of 33 or 65 bytes, `n` and
  `OP_CHECKMULTISIG` with `m <= n <= 16`, and is `EXPOSED_AT_REST` with any valid key; P2PK, bare
  multisig and P2TR outputs without a valid key are `UNDETERMINED`; valid SEC keys count in output
  pushes, `scriptSig` pushes, whole witness elements and pushes of revealed scripts; P2TR output
  keys, control block internal keys, 32-byte pushes of revealed leaves and 32-byte witness
  arguments of script-path spends count as x-only keys; no other 32-byte item does.
* Under the consensus rules implemented, no leaf can require a post-quantum signature, so every
  revealed leaf discloses the P2MR outputs it matches (BIP 362, post-quantum leaf exception).

## Tests

Test names start with their class:

* `passing`: the rule fires where it must;
* `breaking`: bad or hostile input is refused or classed `UNDETERMINED`, never given a wrong level;
* `neutral`: what must not change does not;
* `inverse`: the opposite case, where the rule must not fire;
* `derived`: a property derived from another source agrees (the BIP 362 vectors, rust-bitcoin, the
  test vectors of BIP 84, 86, 49, 384, 385, 386 and 394, phrases of the BIP 39 test vectors, an
  independent big-integer computation, a recomputed digest).

Every classifier rule has its five, in `crates/bmk-core/tests/rules.rs`; the two attributes, which
the scan attaches, in `crates/bmk-scan/tests/scan.rs` (the P2MR flag also in the core); the facts
parser, the inputs, the gap limit, the report, the command line and the no-network proof have
theirs.

```
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check                                  # deny.toml: licences, sources, banned crates, advisories
BIP362_TEXT=/path/to/bip-0362.md cargo test -- --include-ignored
KIT_REGTEST_DATA=/tmp/kit-regtest KIT_REFERENCE_DIR=/path/to/pubkey-exposure-classification \
    sh regtest/run.sh                             # the nine regtest scenarios, in containers
KIT_DIFF_DATA=/tmp/kit-tables-diff BTC_INDEXER=/path/to/btc-exposure-index/btc-indexer/target/release/btc-indexer \
    sh regtest/tables-diff.sh                     # index-tables against btc-exposure-index's scanner
python3 -I bench/differential/diff.py --reference /path/to/pubkey-exposure-classification vectors
python3 -I bench/differential/diff.py --reference /path/to/pubkey-exposure-classification \
    migration vectors/migration/migration-vectors-1.json
```

The differential bench (`bench/differential/diff.py`) runs the reference implementation of BIP 362
(Python, loaded from a checkout, nothing installed) next to the kit: on the 145 reference vectors
(same counts by kind, every vector passing in both), and on every output of a report, where the
reference classifies the same script under the same evidence: the regtest reports, and any report
written from real facts (`diff.py --reference DIR facts FACTS.json REPORT.json`), and every report
of the migration vectors (`diff.py --reference DIR migration FILE`). Any difference
fails. Facts that carry records of a chain-wide index are not compared: the reference does not
model them.

Properties over generated inputs (`proptest`) cover the parsers and the classifier; the same entry
points are libFuzzer targets in `fuzz/` (`cargo +nightly fuzz run facts_json -- -max_total_time=1200`; the
three ran 20 minutes each on 2026-12-10, with no crash), outside the
workspace.

## Layout

* `crates/bmk-core`: BIP 362 levels, key encodings, script recognition, evidence extraction from
  transactions, the `ChainFacts` trait, an in-memory index, the JSON facts parser, the classifier,
  the vector runners. No I/O, no network, `#![forbid(unsafe_code)]`.
* `crates/bmk-inputs`: descriptors (with `addr()`, `raw()`, `rawtr()` and `combo()`), extended
  public keys, address lists, `listdescriptors` exports, declared disclosures, detection of private
  keys and recovery phrases. No I/O.
* `crates/bmk-scan`: the scan (gap limit, matching, attributes) and the report, with its canonical
  JSON digest. No I/O.
* `crates/bmk-cli`: the `bmk` command. It reads and writes files, and opens no connection.
* `crates/bmk-plan`, `crates/bmk-psbt`, `crates/bmk-transport`, `crates/bmk-finalize`: the
  migration of milestone 2 (the plan and the check after it, PSBT versions, files and QR codes,
  signatures and the checks before broadcast). No I/O.
* `crates/bmk-ops`: the operations of the command line on values in memory (scan, plan, PSBTs,
  finalization, the check after, the custodian's check), shared by `bmk` and the local API. No I/O.
* `crates/bmk-api`: the local API's methods (no I/O but the audit log's module, `local`, which
  reads and appends that one file) and its server, `bmk-api`, which listens on this machine only.
* `desktop/`: the custodian's window (M4d): its page (`desktop/ui`, no framework, no CDN), its
  native side (`desktop/src-tauri`, a Cargo workspace of its own, since Tauri brings an async
  runtime and a web view the kit's workspace refuses), and its development server and proofs
  (`desktop/dev`).
* `crates/bmk-custody`: the custodian mode (policy, approvals, the gate's engine, the audit log),
  its library without I/O, and the `bmk-custody` command, which signs with an approver's key.
* `crates/bmk-sources`: the `bmk-facts` command and its sources (Electrum, Esplora, Bitcoin Core
  REST, RPC and watch-only wallet, index tables); the only crate with sockets, and the only one that runs `curl` (for
  an `https://` Esplora).
* `crates/bmk-wasm` and `wasm/`: the classification core (bmk-core, bmk-inputs, bmk-scan) as a
  WebAssembly module for a browser page: an address list scanned against a facts document, the
  report byte for byte the one `bmk scan` writes. `node wasm/build.mjs` checks the pinned tools
  (rustc 1.92.0 with `wasm32-unknown-unknown`, the wasm-bindgen CLI 0.2.130 and wasm-opt 117 of
  wasm-pack's cache, and for libsecp256k1, built with its small tables, the clang of the official
  LLVM 23.1.2 release, which `wasm/fetch-llvm.sh` fetches and checks by its SHA-256), builds with every source root remapped, refuses a module that names a path of the
  machine, and writes `wasm/pkg/` with `manifest.json` (each artifact's size and SHA-256);
  `node wasm/build.mjs --check` rebuilds from a copy of the sources in a temporary folder and
  compares byte for byte; `node --test wasm/module.test.mjs` holds the module to `bmk scan`. The
  crate is a member of the workspace on purpose: built by a path from outside it, the module would
  change with the folder it is built in.
* `regtest/`: the scenarios of the study played on Bitcoin Core (its index, its UTXO set and a
  watch-only wallet), electrs and an Esplora server in containers, and the
  comparison of `index-tables` with btc-exposure-index's scanner on the same chain.
* `web/`: the address-check page, a static page that runs the WebAssembly module in the browser
  (see "The address-check page" above).
* `bench/differential/`: the kit against the reference implementation of BIP 362.
* `fuzz/`: libFuzzer targets (nightly, outside the workspace).
* `schema/`, `vectors/` (`reference/`: the 145 vectors of the reference implementation;
  `migration/`: the end-to-end migration vectors),
  `examples/`, `docs/` (`API-STABILITY.md`: which public types may grow without a breaking release,
  and why the others may not).

## Licence

Licensed under either of the MIT licence ([LICENSE-MIT](LICENSE-MIT)) or the Apache License,
Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE)), at your option. Unless you explicitly state
otherwise, any contribution intentionally submitted for inclusion in the work by you, as defined in
the Apache-2.0 licence, shall be dual licensed as above, without any additional terms or
conditions.

`vectors/bip362-0.8.1-text.json` reproduces test vectors of BIP 362, available under BSD-2-Clause
OR CC0-1.0 (the vectors additionally under CC0-1.0).
