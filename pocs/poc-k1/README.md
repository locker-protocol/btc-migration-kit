# POC-K1: the scan with a node (custodians' mode)

Prototype, not part of the kit's workspace. It uses `bmk-core` and `bmk-inputs` by path and
changes no crate of the kit. On regtest, a Bitcoin Core node and an Electrum server (electrs)
run in two containers; eight scenarios are played on fresh wallets; two sources write
`chain-facts/1` files for the same watch-only wallet, and the kit's own `bmk scan`, built from
the kit's sources and unchanged, classifies them:

1. **Light mode** (`k1 light`): the Electrum adapter. For every script of the wallet, derived
   with the kit's `Deriver` and the scan's gap limit rule, it asks
   `blockchain.scripthash.get_history`, keeps the confirmed entries at or below the tip, fetches
   the raw transactions and their parents, and lists them in the facts with their prevout
   scripts: the kit extracts the keys, scripts and leaves and counts the spends itself. Unspent
   outputs come from the confirmed history only. For the scripts that hold unspent outputs it
   also asks for **neighbour scripts**: the other encodings and wrappers of the same keys (P2PK
   and P2PKH under the six SEC encodings, P2WPKH and P2SH-P2WPKH under the two compressed ones,
   an untweaked P2TR) and of the same script (P2SH, P2WSH, P2SH-P2WSH). `history: partial`.
2. **Full mode** (`k1 full`): a minimal local index of its own, read from Bitcoin Core's REST
   interface: `/rest/blockhashbyheight`, `/rest/block/<hash>.bin` and `/rest/spenttxouts/<hash>.bin`
   (Core 30 and later). Every block of the best chain from 0 to the tip is replayed through the
   kit's `extract` and `EvidenceIndex`; every confirmed spend is counted per script; the node's
   spent outputs are checked against the outputs replayed. The facts carry the wallet's unspent
   outputs, its per-script transaction and spend counts, and the raw transactions that published
   a matching key, script or leaf (the kit extracts that evidence again). `history: complete`.
   The index keeps the list of block hashes it was built from; each sync compares it with the
   node's best chain, drops the blocks reorganised away and replays from the stored chain only.

The public index tool (`duncan0k/btc-exposure-index`, commit `2a0f4b05`, 2026-11-18) does not
support regtest: `btc-indexer/src/main.rs` reads block files with the mainnet record magic
`f9beb4d9` written into the scanner (line 2027) and the mainnet SegWit activation height (line
2516); its own regtest test rewrites the magic in copies of the block files and needs Bitcoin
Core 28.1 with `-blocksxor=0`. Its tables hold hashes only: no spend counts, no publishing
transaction. Hence the index of our own over REST, as the task allowed.

## Replay

```
K1_DATA=/some/work/dir sh pocs/poc-k1/smoke.sh
```

Needs cargo, Docker, jq and python3 (standard library only). It builds `k1` and the kit's `bmk`
(into `pocs/poc-k1/target/kit`, with `--locked`), starts the containers if absent, plays the
scenarios with a new run name, writes facts before the reorganisation (both modes) and after it
(three modes), scans them, and checks every output with `scenarios/check.py`. About 52 seconds
once built (first build: 45 seconds for `bmk`; first image pull: 357 MB).

Pieces, one by one: `sh containers.sh up|status|down`; `python3 -I scenarios/build.py build|reorg
--out DIR`; `k1 light`, `k1 full`, `k1 index-sync`, `k1 electrum-tip` (see `src/main.rs`);
`python3 -I scenarios/check.py DIR`.

## Containers (kept running for POC-K2)

| Container | Image | Host port (127.0.0.1) | Notes |
| --- | --- | --- | --- |
| `poc-k1-bitcoind` | `bitcoin/bitcoin:32.1` (arm64) | 47443: RPC and REST | `-regtest -rest=1 -txindex=1 -acceptnonstdtxn=1 -persistmempool=0 -fallbackfee=0.0002`, cookie in the volume `poc-k1-cookie` |
| `poc-k1-electrs` | `getumbrel/electrs:v0.12.0` (arm64) | 47401: Electrum | `--network regtest --wait-duration-secs 1`; reads blocks through Core's REST (electrs 0.12 "bindex", Core 31 or later) |

Network `poc-k1-net`, volume `poc-k1-cookie`; the chain and the wallets live in the anonymous
data volume the image declares (`/home/bitcoin/.bitcoin`). RPC from the host: `docker exec poc-k1-bitcoind
bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie ...` (the host never reads the cookie). The
wallet `k1-miner` holds the coins; each run adds `k1-<run>-signer`, `-other` and `-custody`. The
last run leaves one unconfirmed transaction in the mempool on purpose (scenario 8); the next
mined block confirms it. Removal: `sh pocs/poc-k1/containers.sh down`.

## The scenarios and their levels

The scanned wallet is a watch-only Bitcoin Core wallet: the signer's eight HD descriptors
(`pkh`, `sh(wpkh)`, `wpkh`, `tr`, receive and change, ranged) and eleven single descriptors.
Its `listdescriptors` export is the scan input. The keys, scripts and leaves that expose
scenarios 3 to 6 are published by spends of **another** wallet, which is never scanned. Last run
of 2026-12-08 (`run-20261208233332`, the third full pass, all three identical in levels), tip 276:

| # | Output | Full mode (local index) | Light mode (Electrum) | Light mode, no neighbour scripts |
| --- | --- | --- | --- | --- |
| 1 | P2PK | `AT_REST`: structural | `AT_REST`: structural | `AT_REST`: structural |
| 1 | bare multisig 1-of-2 | `AT_REST`: structural | `AT_REST`: structural | `AT_REST`: structural |
| 2 | P2PKH spent from, funded again | `AT_REST`: own spend count, published key | `AT_REST`: own spend count, published key | `AT_REST`: own spend count, published key |
| 3 | P2WPKH of a key spent as P2PKH | `AT_REST`: published key hash | `AT_REST`: published key hash (neighbour P2PKH) | `UNDETERMINED` |
| 4 | P2SH-P2WPKH of a key spent as P2WPKH | `AT_REST`: P2SH-P2WPKH wrapped key hash | `AT_REST`: same (neighbour P2WPKH) | `UNDETERMINED` |
| 4 | P2WPKH, never spent in a block | `ON_SPEND` | `UNDETERMINED` | `UNDETERMINED` |
| 4 | P2SH-P2WPKH, never spent | `ON_SPEND` | `UNDETERMINED` | `UNDETERMINED` |
| 5 | P2SH-P2WSH of a 2-of-3 script spent as P2WSH | `AT_REST`: P2SH-P2WSH wrapped script | `AT_REST`: same (neighbour P2WSH) | `UNDETERMINED` |
| 6 | P2TR, key path | `AT_REST`: structural | `AT_REST`: structural | `AT_REST`: structural |
| 6 | witness v2 output whose root a revealed P2TR leaf gives | `AT_REST`: revealed leaf Merkle path, + flag | `UNDETERMINED`, + flag | `UNDETERMINED`, + flag |
| 6 | P2WPKH of a key published only in that leaf | `AT_REST`: published key hash | `UNDETERMINED` | `UNDETERMINED` |
| 7 | witness v2, 32 bytes, nothing revealed | `ON_SPEND`, + flag | `UNDETERMINED`, + flag | `UNDETERMINED`, + flag |
| 7 | witness v16 | `UNDETERMINED`: unrecognized | `UNDETERMINED`: unrecognized | `UNDETERMINED`: unrecognized |
| 8 | P2WPKH whose only spend was reorganised away | `ON_SPEND` | `UNDETERMINED` | `UNDETERMINED` |

`AT_REST` is `EXPOSED_AT_REST`, `ON_SPEND` is `EXPOSED_ON_SPEND`; "+ flag" is the P2MR
pre-activation attribute. 14 outputs, 8 scenarios, three modes: every level as expected. Fed the
light report in place of the full one, the checker reports seven failures (the history and six
outputs) and exits 1.

Scenario 8 in detail: a transaction spending the output and a second one was confirmed in block
275; the facts taken then (both modes) show the output spent (absent from both reports), the
spend counted by the index and listed by electrs. The block was invalidated, a branch of two
blocks confirmed a conflicting spend of the second output only, and the block was reconsidered
(status `valid-fork`). After: the index reported "1 stored block, height 275, no longer on the
node's best chain; dropped", electrs dropped the spend from the history, no facts file lists it,
and the output is back, not exposed. Then a spend of the fresh P2WPKH output of scenario 4 was
left in the mempool: both modes still report that output unspent at its level (the light facts
note "1 unconfirmed history entries ignored"). electrs's own
`blockchain.scripthash.listunspent` returns nothing for that script while the spend waits
(checked by hand on an earlier run), which is why the adapter computes unspent outputs from the
confirmed history.

## What the run showed

* The kit's `bmk scan` and the `chain-facts/1` format took the facts of both sources unchanged;
  no crate of the kit was modified.
* Light mode: 175 wallet scripts (gap limit 20), 232 neighbour scripts, 446 Electrum calls,
  22 transactions listed. Without neighbours: 210 calls, 16 transactions; scenarios 3, 4 and 5
  fall to `UNDETERMINED`. With them they are found; a key or a root revealed only inside a
  Taproot leaf of an unscanned output (scenario 6) is not, as the plan predicted.
* Full mode: 375 transactions replayed, 119 spent outputs checked against the node's undo data,
  16 commitment lookups for the 14 outputs, 5 evidence transactions listed; facts of 9,651
  bytes (light mode: 22,306). A sync reads 3 REST objects per new block (hash, block, spent
  outputs); after the reorganisation it read 2 blocks with 9 requests.
* REST sidesteps the block file obfuscation of Core 28 and later: the node runs with its default
  `-blocksxor`.

## What breaks or is missing

* The index replays the whole chain in memory at every query and keeps every raw transaction:
  fine for 276 regtest blocks, impossible on mainnet. A rollback rebuilds from the stored chain;
  per-block undo is not written.
* The light mode trusts the server for "confirmed at this height": no Merkle proof
  (`blockchain.transaction.get_merkle`), no header chain check, one server only.
* The gap limit loop of the scan is private to `bmk-scan`, so `derive.rs` repeats it; if the two
  diverge, the facts no longer cover the scripts the scan looks up.
* The provenance of the facts (source kind, server, neighbour queries, ignored mempool entries)
  is free text in `source`, as in POC-K0.
* The neighbour list is the prototype's choice (17 scripts per key, 3 per script); nothing yet
  bounds it for a wallet with many keys.
* `scantxoutset`, `--at-height` pinning, scenario 9 (declared xpub, BIP 137 message) and Esplora
  are not here.

## What the lots need

* **M1b**: a sources crate with the Electrum adapter (light mode, confirmed history only, never
  `listunspent`, neighbour scripts, Merkle proofs, warning for any non-local server) and the
  Core REST source (full mode); a public "derive with the gap limit against a source" function
  shared with the scan; structured provenance in the facts and the report; the eight scenarios
  as integration tests (these containers, or `corepc-node` and `electrsd`), five classes.
* **K2** (contribution to the index): the REST path shown here (`/rest/spenttxouts`, no block
  files, no `-blocksxor=0`), the best-chain hash list for reorganisations, per-script spend
  counts, and the publishing transaction (or its height and position) for each commitment, so
  that a complete facts file can cite its evidence. Regtest support (record magic, SegWit
  height) would let the index run these scenarios.
* **M1c**: scenario 9.

## Files

`Cargo.toml` (own workspace, own `Cargo.lock`), `containers.sh`, `smoke.sh`, `README.md`,
`src/`: `main.rs` (commands), `electrum.rs` (client), `rest.rs` (REST client, spent outputs
parser), `index.rs` (store, sync, reorganisations, replay), `derive.rs` (gap limit, neighbour
scripts), `light.rs`, `full.rs`; `scenarios/build.py` (the eight scenarios), `scenarios/check.py`.
