# Chain facts format, `chain-facts/1`

The scanner opens no network connection. Everything it knows about the chain comes from one JSON
document, the facts file, given with `--facts`. This page specifies that document. The parser is
`crates/bmk-core/src/facts_json.rs`; its tests are `crates/bmk-core/tests/facts.rs`.

A facts file describes the best chain up to one block, the tip, and says so. Later versions will
write such files from a local Bitcoin Core node or Electrum server; today they are written by hand
or by other tools. The scanner cannot check offline that the facts are true: see
[THREAT-MODEL.md](../THREAT-MODEL.md).

## Top level

| Member | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | string | yes | Always `"chain-facts/1"`. |
| `network` | string | yes | `bitcoin`, `testnet`, `testnet4`, `signet` or `regtest`. Must equal the scan's `--network`. |
| `tip` | object | yes | `{"height": <integer>, "hash": "<64 hex>"}`: the block the facts were read at. The hash is written as block explorers write it (big-endian). |
| `history` | string | yes | `complete` or `partial`, see below. |
| `bip360_active` | boolean | yes | Whether BIP 360 (P2MR) is active at the tip. It changes no level; it sets the pre-activation flag of witness version 2, 32-byte outputs. |
| `source` | string | no | Free text on how the facts were produced (at most 4096 bytes). Copied into the report. |
| `utxos` | array | no | Unspent outputs at the tip. |
| `scripts` | array | no | Per-script history counts. |
| `published_keys` | array | no | Public keys published in confirmed transactions. |
| `revealed_scripts` | array | no | Redeem scripts and witness scripts revealed by confirmed spends. |
| `revealed_leaves` | array | no | Leaves and Merkle paths revealed by confirmed P2TR or P2MR script-path spends. |
| `transactions` | array | no | Raw confirmed transactions; the scanner extracts their evidence itself. |
| `indexed_commitments` | array | no | Records of a chain-wide index of published keys (since M1b), see below. |
| `provenance` | object | no | Where the facts come from (since M1b), see below. Copied into the report. |

Unknown members are refused, at every level, so that a misspelt member never passes unnoticed; so
is a member given twice in one object. Every refusal names its location, such as
`scripts[0].spend_count` (or a line and column when there is no member to name), in fixed words:
it never repeats a value of the file, nor a member name that is not a short plain identifier.

### `history`

`complete` asserts two things, for every script the scan will look up:

* the derived condition of BIP 362 was checked against every confirmed transaction up to the tip:
  any published key, revealed script or revealed leaf whose hash matches one of those scripts is in
  the file;
* every confirmed spend of an output with a P2PKH, P2WPKH, P2SH or P2WSH script is counted, in
  `scripts[].spend_count` or by a transaction listed in `transactions[]`; a script with neither
  then has no confirmed spend. A spend confirmed under earlier rules may publish no key and reveal
  no script (a native segwit spend confirmed before SegWit activated, with an empty witness), and
  BIP 362 0.8.1 still makes a positive count establish `EXPOSED_AT_REST` for these four types.

Only then can a hash-committed output (P2PKH, P2WPKH, P2SH, P2WSH, P2MR) be `EXPOSED_ON_SPEND`.

`partial` says that the history examined may miss transactions, as with an address-indexed source
(Electrum, Esplora) or a truncated history. Hash-committed outputs then get `EXPOSED_AT_REST` when
the evidence establishes it (a positive spend count, or a matching key, script or leaf), and
`UNDETERMINED` otherwise. This is BIP 362's fail-closed rule.

## Entries

### `utxos[]`

| Member | Type | Meaning |
| --- | --- | --- |
| `outpoint` | string | `<txid>:<output index>`. Each outpoint at most once. |
| `script_pubkey` | string | Hex. |
| `value_sats` | integer | At most 21,000,000 BTC; the sum of all entries too. |
| `height` | integer | Height of the block that created the output, not above the tip. |

Only the outputs whose `scriptPubKey` the scan derives or lists are reported; the report warns
about the others.

### `scripts[]`

| Member | Type | Meaning |
| --- | --- | --- |
| `script_pubkey` | string | Hex. Each script at most once. |
| `tx_count` | integer, optional | Confirmed transactions that fund or spend this script. Used for the gap limit. |
| `spend_count` | integer, optional | Confirmed spends of outputs with this script (Esplora's `chain_stats.spent_txo_count`). A positive count establishes `EXPOSED_AT_REST` for P2PKH, P2WPKH, P2SH and P2WSH, never for P2MR. |
| `first_spend` | object, optional | `{"txid", "height"}` of the first confirmed spend; only with a positive `spend_count`. |

The transactions listed in `transactions[]` are counted too (see below). A `tx_count` or
`spend_count` lower than what the listed transactions show for the script is refused, and so is a
`first_spend` above the height of a listed spend of the script, or naming a listed transaction that
does not spend it, or at another height than that transaction. Without a `scripts[]` entry, the
counts are those of the listed transactions, and the first spend is the earliest listed one (by
height, then transaction id).

A script counts as used, for the gap limit, when it has an unspent output, a positive
`tx_count` or a positive `spend_count`.

### `published_keys[]`

| Member | Type | Meaning |
| --- | --- | --- |
| `key` | string | Hex: 33 bytes (compressed), 65 bytes (uncompressed or hybrid) or 32 bytes (x-only). Any other length is refused. |
| `txid`, `height` | optional, together | The confirmed transaction that published it. |

A key that is not a point on secp256k1 is not a public key: it is ignored, counted, and reported
as a warning. A valid key stands for both points with its x-coordinate: the scanner matches the
six SEC encodings of those points.

The same key may be listed several times, published by several transactions; the earliest
transaction is cited. An entry identical to an earlier one in every member (key, `txid` and
`height`) is refused. The same holds for `revealed_scripts[]` and `revealed_leaves[]`.

### `revealed_scripts[]`

| Member | Type | Meaning |
| --- | --- | --- |
| `script` | string | Hex (it may be empty). |
| `txid`, `height` | optional, together | The confirmed spend that revealed it. |

The scanner matches `HASH160(S)` and `HASH160(0x0020 || SHA256(S))` against P2SH outputs and
`SHA256(S)` against P2WSH outputs. The keys the script pushes count as published.

### `revealed_leaves[]`

| Member | Type | Meaning |
| --- | --- | --- |
| `leaf_version` | integer | Even, 0 to 254. |
| `script` | string | Hex leaf script. |
| `path` | array | At most 128 hashes of 32 bytes (hex), from the leaf towards the root. |
| `txid`, `height` | optional, together | The confirmed spend that revealed it. |

The scanner matches the leaf hash and every branch hash computed along the path (not the sibling
hashes) against P2MR roots. Keys the leaf pushes, 32-byte x-only pushes included, count as
published.

### `transactions[]`

| Member | Type | Meaning |
| --- | --- | --- |
| `txid` | string | Must equal the id computed from `hex`. Each transaction at most once. |
| `height` | integer | Height of the confirming block, not above the tip. |
| `hex` | string | The serialized transaction, witness included. Trailing bytes are refused. |
| `prevout_scripts` | array | One entry per input: the `scriptPubKey` it spends, hex; `null` only for a coinbase input. |

The scanner extracts, following BIP 362 ("Terminology"): keys in output pushes, `scriptSig`
pushes (a coinbase's included) and whole witness elements; P2TR output keys and control block
internal keys; 32-byte witness arguments of P2TR and P2MR script-path spends, read as x-only keys;
redeem scripts (the last `scriptSig` item whose `HASH160` matches the spent P2SH hash), witness
scripts (the last witness item, when its `SHA256` matches the spent P2WSH program, natively or
nested in P2SH), and leaves of P2TR and P2MR script-path spends (annex set aside, control block of
`33 + 32m` or `1 + 32m` bytes, `m` at most 128, lowest bit set for P2MR); and the keys pushed by
the revealed scripts and leaves. It never executes a script or checks a signature. A malformed
transaction refuses the whole file, so that missing evidence is never mistaken for absent evidence.

It also counts spends: every non-coinbase input is a confirmed spend of an output with the script
its `prevout_scripts` entry gives, whether or not the spend published a key or revealed a script.
These counts, and the transactions that fund or spend each script, enter the per-script counts
described under `scripts[]`.

The listed transactions must agree with the rest of the file. The file is refused, with the
location, when a listed transaction spends an outpoint of `utxos[]`; when two inputs spend the same
outpoint; when an input spends an output of another listed transaction but its `prevout_scripts`
entry differs from that output's script, or its height is below that transaction's; and when an
entry of `utxos[]` names an output of a listed transaction with another script, value or height,
or an output that transaction does not have.

### `indexed_commitments[]`

A record of a chain-wide index of published keys and revealed scripts, in the format of
`btc-exposure-index` (its tables of sorted 20- and 32-byte records): the commitment was disclosed
on chain at or below the index's height; the index does not say where.

| Member | Type | Meaning |
| --- | --- | --- |
| `lookup` | string | `key_hash`, `wrapped_key_hash`, `script_hash`, `wrapped_script_hash` or `script_sha256`. |
| `hash` | string | The 20-byte value (32 for `script_sha256`), hex, as the output script carries it. |
| `table` | string | `pubkey_hash_index.bin` (key hashes and P2SH-P2WPKH hashes), `script_hash_index_20.bin` (P2SH programs of revealed scripts) or `script_hash_index_32.bin` (P2WSH programs); it must be the table of the lookup's kind. |
| `index_height` | integer | The height the index was built at, not above the tip. |

A record establishes `EXPOSED_AT_REST` (evidence `derived_index_record`). The absence of a record
establishes nothing: the index checks the derived condition only within limits it documents, so
facts written from tables say `history: partial` unless another source examined every transaction.
P2MR roots are never answered by these tables. `bmk-facts tables` writes these records after
checking every table against its `SHA256SUMS`, and only for facts read at the tables' height.

### `provenance`

| Member | Type | Meaning |
| --- | --- | --- |
| `mode` | string | `light`, `full`, `utxo-set` or `tables`. |
| `server_kind` | string | `electrum`, `esplora`, `bitcoin-core-wallet`, `bitcoin-core-rest`, `bitcoin-core-rpc`, `index-tables` (at most 256 bytes). |
| `server` | string | The address asked, or the tables' directory (at most 256 bytes). |
| `software` | string or null | What the server says it runs (at most 256 bytes); null for an Esplora server, which does not say. |
| `remote` | boolean | Whether the server is on another machine. The scan then warns that it saw the scripts. |
| `scripts_asked` | integer | Scripts the server was asked about (0 when nothing about the wallet left the machine). |
| `neighbour_scripts_asked` | integer | Of those, neighbour scripts; not above `scripts_asked`. |
| `merkle_proofs_checked` | integer | Listed transactions checked against their block header by a Merkle proof. |
| `unconfirmed_ignored` | integer | History entries left out because they were not confirmed at the tip. An Esplora server is asked for its confirmed history only, so it counts only entries above the tip. |

A provenance changes no level.

## Rules for producers

* Only transactions confirmed in the best chain up to the tip. Never the mempool, never a stale
  block. BIP 362 forbids using them for a level.
* Write `history: "complete"` only when every confirmed transaction up to the tip was examined for
  the scripts the scan will look up, and every confirmed spend of their P2PKH, P2WPKH, P2SH and
  P2WSH scripts is counted (`scripts[].spend_count`) or listed (`transactions[]`). When in doubt,
  `partial`: the cost is `UNDETERMINED` where `EXPOSED_ON_SPEND` would have been right, never the
  reverse.
* Give `txid` and `height` whenever known: the report cites them as evidence.
* Heights above the tip, values above 21 million bitcoin and malformed hex are refused with the
  location of the problem (for example `transactions[2].txid`). So are an outpoint listed twice in
  `utxos[]`, a script listed twice in `scripts[]`, a transaction listed twice in `transactions[]`,
  an entry of `published_keys[]`, `revealed_scripts[]` or `revealed_leaves[]` identical to an
  earlier one in every member, and the contradictions described under `scripts[]` and
  `transactions[]`.

## Example

A small synthetic file is in [`examples/regtest-facts.json`](../examples/regtest-facts.json). Its
shape:

```json
{
  "format": "chain-facts/1",
  "network": "regtest",
  "tip": { "height": 300, "hash": "000000000000000000000000000000000000000000000000000000000000012c" },
  "history": "complete",
  "bip360_active": false,
  "source": "synthetic regtest example, not chain data",
  "utxos": [
    { "outpoint": "<txid>:0", "script_pubkey": "0014...", "value_sats": 150000, "height": 250 }
  ],
  "scripts": [
    { "script_pubkey": "76a9...88ac", "tx_count": 4, "spend_count": 2,
      "first_spend": { "txid": "<txid>", "height": 120 } }
  ],
  "transactions": [
    { "txid": "<txid>", "height": 100, "hex": "0200...", "prevout_scripts": ["76a9...88ac"] }
  ]
}
```

The report records the SHA-256 of the facts file, so a report can always be tied to the exact
facts it was computed from.
