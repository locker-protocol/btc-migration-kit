# Checking your addresses

This guide takes you from a fresh checkout to a report that says, for each unspent output of your
wallet, whether the chain already shows the public key it depends on. It uses two programs:

* `bmk-facts` reads the chain from a source **you choose** and writes a facts file;
* `bmk scan` reads that file and your wallet's public data, and writes the report. It opens no
  connection at all.

Nothing here ever asks for a private key, an extended private key or a recovery phrase: give one
by mistake and the input is refused before it is parsed, without being repeated.

## 1. Install

Rust 1.92 or later, then from the repository's root:

```
cargo build --release
```

The two programs are `target/release/bmk` and `target/release/bmk-facts`. Check the build with
the BIP 362 vectors:

```
target/release/bmk vectors
```

## 2. Gather your wallet's public data

`bmk scan` and `bmk-facts` take the same inputs, each option repeatable:

* `--descriptor 'wpkh([fingerprint/84h/0h/0h]xpub.../<0;1>/*)'`: an output descriptor;
* `--descriptor-file FILE`: Bitcoin Core's `listdescriptors` export, a Coldcard generic export or
  a Coldcard multisig setup file;
* `--xpub zpub...`: an extended public key (a plain `xpub` scans the four usual single-key types);
* `--addresses FILE`: one address per line, `#` starts a comment.

Ranged inputs are derived up to the gap limit (`--gap-limit`, default 20).

## 3. Read the chain: choose a mode

Each mode of `bmk-facts` contacts **only the address you give it**, and only on this machine
unless you add `--allow-remote`. Whatever server answers learns what it is asked. The table says
what each mode sends, and what you get back.

| Mode | Source | What it sends | History | What it gives |
| --- | --- | --- | --- | --- |
| `full` | your Bitcoin Core with `-rest=1` | block requests only: the node is never asked about a script | complete | every level, including `EXPOSED_ON_SPEND` |
| `light` | an Electrum server (electrs, Fulcrum) | the hash of every script of your wallet, and of its neighbour scripts (other encodings of the same keys; `--no-neighbours` to skip them) | partial | outputs without evidence come out `UNDETERMINED` |
| `esplora` | an Esplora server (electrs in its Esplora flavour, a mempool instance) | the same as `light`, over HTTP; an `https://` address goes through your system's `curl` | partial | the same as `light` |
| `wallet` | your Bitcoin Core over RPC: a watch-only wallet it keeps, rescanned from a birthday | every script of your wallet, to your own node, kept in that wallet | partial: nothing before the birthday | the same as `light` |
| `utxos` | your Bitcoin Core over RPC (`scantxoutset`, with the node's cookie file) | every script of your wallet, to your own node | none | hash-committed outputs come out `UNDETERMINED` |
| `tables` | the tables of a chain-wide index, on disk | nothing: the files are read locally, after checking their `SHA256SUMS` | adds index records to facts read at the tables' height | evidence where the index holds a record |

`bmk-facts index-tables --index-dir index/ --network bitcoin --out tables/` writes such tables
yourself, from the local index of `full`, in the format of btc-exposure-index (`--height H` for a
height of the indexed chain); `tables` then reads them like the published ones.
`bmk-facts filter-build --index-dir index/ --network bitcoin --out filter.bmkbf` writes the compact
filter of the same commitments, for a person without a node. Such a person then runs:

```
bmk-facts light --electrum 127.0.0.1:50001 --network bitcoin --descriptor-file wallet.json --out facts.json
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json --need > blocks.txt
while read height hash; do curl -s -o "blocks/$hash.bin" "https://mempool.space/api/block/$hash/raw"; done < blocks.txt
bmk-facts filter --manifest published/manifest.json --publisher-key KEY --facts facts.json \
    --blocks-dir blocks/ --out facts-filter.json
bmk scan --network bitcoin --facts facts-filter.json --descriptor-file wallet.json --out report.json
```

`published/` holds the publisher's manifest, its signature and the files it lists, downloaded from
wherever they are offered; `KEY` is the publisher's key, obtained from the publisher, never from the
manifest itself. The filter is looked up on your machine; the server that gives the blocks learns
which blocks you asked for, never an address. A key or script found that way makes the output `EXPOSED_AT_REST`; the
absence of a hit changes nothing, so outputs without other evidence stay `UNDETERMINED`.

Examples:

```
bmk-facts full  --rest http://127.0.0.1:8332 --index-dir index/ --network bitcoin --xpub zpub... --out facts.json
bmk-facts light --electrum 127.0.0.1:50001 --network bitcoin --addresses my-addresses.txt --out facts.json
bmk-facts esplora --esplora http://127.0.0.1:8999/api --network bitcoin --addresses my-addresses.txt --out facts.json
bmk-facts wallet --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --birthday 2021-06-01 --out facts.json
bmk-facts utxos --rpc http://127.0.0.1:8332 --rpc-cookie ~/.bitcoin/.cookie --network bitcoin --xpub zpub... --out facts.json
bmk-facts tables --tables btc-exposure-index-975019/ --facts facts-at-975019.json --out facts.json
```

For `wallet`, give the day the wallet was created, or an earlier one: a transaction before the
birthday is not seen. The first reading rescans the chain from that day once per batch of scripts
the scan asks about (each pass takes minutes with `-blockfilterindex=1`, much longer without, and a
wallet of several descriptors makes tens of them); later readings import only new scripts. The node keeps
the scripts in its wallet (`bmk-facts-watch` by default, `--wallet NAME` to choose); it holds no
private key, and you can delete its folder from the node's `wallets` directory.

If you point `light`, `esplora`, `utxos` or `wallet` at a server you do not run, add `--allow-remote`: the
facts file and the report then say that a remote server saw your wallet's scripts. Prefer a server
you run: an address list sent to someone else's server tells it which addresses belong together.
A public Esplora (for example `https://mempool.space/api`) works the same way, with that warning
printed; it may also refuse you for load after a few hundred requests (the kit waits and asks again
four times, then stops and writes nothing). A server can also leave a transaction out: a Merkle
proof shows that a transaction is in a block, never that no other one is. Only `full` closes that.

The facts format is described in [FACTS-FORMAT.md](FACTS-FORMAT.md).

## 4. Scan

```
bmk scan --network bitcoin --facts facts.json --xpub zpub... --out report.json
bmk report-pdf --report report.json --out report.pdf
```

`bmk scan` reads local files only. A short summary goes to standard error; the report is a JSON
document ([its schema](../schema/exposure-report-1.schema.json)), and `bmk report-pdf` writes a
PDF whose bytes depend on the report alone.

To try it without a node, scan the synthetic example shipped with the kit:

```
target/release/bmk scan --network regtest \
    --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt \
    --out report.json
```

## 5. Read the report

Each unspent output gets one level of BIP 362, with the action key of its Appendix A and the
evidence behind it:

| Level | What it means | Action |
| --- | --- | --- |
| `EXPOSED_AT_REST` | the chain shows a public key this output depends on, or its script, or a spend of the same script | `MIGRATE` |
| `EXPOSED_ON_SPEND` | complete history was checked up to the tip: no exposure found on chain | `SWEEP_WHEN_SPENDING` |
| `NOT_EXPOSED` | reserved by BIP 362 for output types no current type qualifies for: never assigned | `NONE` |
| `UNDETERMINED` | the facts establish no other level (partial history, unknown type, invalid key) | `MIGRATE` |

What the levels do not say: `EXPOSED_ON_SPEND` means "no exposure found on chain", nothing more.
A key given to a third party with an extended public key, or seen in an unconfirmed or replaced
transaction, or on a fork, is outside what any facts file shows. You can declare such disclosures
(`--disclosed-xpub`, `--signed-message`): the report marks the outputs concerned without changing
their level. See [THREAT-MODEL.md](../THREAT-MODEL.md).

## 6. What to do next

The report is a list of outputs and their levels; it moves no funds. Read the evidence of each
`EXPOSED_AT_REST` output (the rule, and the transaction and height where the key was published or
the script revealed) before you decide anything. To move them, see [MIGRATING.md](MIGRATING.md);
a custodian, [CUSTODY.md](CUSTODY.md).
