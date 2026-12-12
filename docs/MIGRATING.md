# Migrating your outputs

This guide takes you from a report of `bmk scan` (see [GUIDE.md](GUIDE.md)) to outputs moved to
fresh addresses and checked on chain. The kit plans the transactions, writes them unsigned for your
own signer, checks what the signer returns, and checks the result once confirmed. It never holds a
key, never signs, and never broadcasts: you sign on your signer and broadcast from your own node.

Moving an output to a fresh address puts it behind a key the chain has never shown: until it is
spent, the chain shows only a hash of that key. What this does not do: the old key stays shown, and
the fresh address shows its own key the day it is spent.

## 1. What you need

* The report of your wallet, and the facts file it was read from, with a **complete** history
  (`bmk-facts full`): a destination can be proven fresh only from the whole chain.
* A destination: a ranged descriptor of your wallet that hides its key behind a hash (`wpkh`,
  `sh(wpkh)`, `wsh`, `sh(wsh)` or `pkh`), scanned in the same report so that the facts cover its
  window. `tr()` is refused: a Taproot output shows its key as soon as it is paid.
* The full previous transaction of each output to move, from your node
  (`bitcoin-cli getrawtransaction TXID`), except for Taproot outputs: a signer proves each amount
  with it.

## 2. Plan

```
bmk scan --network bitcoin --facts facts.json \
  --descriptor 'wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)' \
  --descriptor 'wpkh([fp/84h/0h/1h]xpub.../0/*)' --out report.json
bmk plan --report report.json --facts facts.json --network bitcoin \
  --descriptor 'wpkh([fp/84h/0h/0h]xpub.../<0;1>/*)' \
  --destination 'wpkh([fp/84h/0h/1h]xpub.../0/*)' --fee-rate 4 --max-fee 20000 --out plan.json
```

What moves and in what order: outputs at `EXPOSED_AT_REST` first, then `UNDETERMINED`, every output
of one script together (spending one shows the key of the others). What stays: outputs at
`EXPOSED_ON_SPEND`, outputs of 1,000 sats or less (they may carry an inscription; `--include-small`
moves them) and outputs no descriptor derives. Each migrated script gets its own fresh destination
index, checked in the facts: no history and no published key. The fee is computed on an upper bound
of the signed weight, and no transaction pays more than `--max-fee`.

With BIP 329 labels (`--labels labels.jsonl`), a transaction that spends outputs of several labels
links them: the plan warns, and `--per-cluster` makes one transaction per label instead.

The plan is a JSON file with its own digest: a changed plan is refused by every later step. Read it
before going on: the outputs moved, the outputs kept and why, each fee.

## 3. Write the PSBTs for your signer

```
bmk psbt --plan plan.json --prev-txs prev.txt --signer coldcard-q --out-dir psbt/
```

`prev.txt` holds the previous transactions, one hex transaction per line. For each transaction of
the plan, `psbt/` receives `tx-N.psbt` (binary), `tx-N.psbt.txt` (base64) and, for a signer that
reads QR codes, the parts to show it:

| `--signer` | What it reads |
| --- | --- |
| `coldcard-q`, `krux` | BBQr parts (`tx-N.bbqr.txt`) |
| `keystone-3-pro`, `passport`, `jade`, `seedsigner`, `sparrow` | UR `crypto-psbt` parts (`tx-N.ur.txt`) |
| `coldcard-mk4`, `bitcoin-core` | the file |

Every PSBT is version 0 (Bitcoin Core writes version 2, which part of the signers do not read), with
the derivations of the inputs and of the destination, so that the signer can recognise the change
as yours. For Keystone, Passport, Jade and SeedSigner the QR format is the vendors' documented one,
not yet tried on the devices themselves.

## 4. Sign, then finalize

Sign `tx-N.psbt` on your signer, and bring its answer back: a file, base64, hex, or the UR or BBQr
parts it shows, one per line. Then:

```
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex
```

Nothing of the answer is kept but its signatures, and each one is verified against a sighash the kit
computes from the plan; with several cosigners, give one `--answer` each. The transaction is then
held to the plan: its inputs, sequences and outputs are the plan's, its fee is under the cap, and,
when every input is segwit, its txid is the one the plan fixed before signing. Any difference
refuses it, and nothing is written.

## 5. Broadcast from your own node

```
bitcoin-cli testmempoolaccept "[\"$(cat tx.hex)\"]"
bitcoin-cli sendrawtransaction "$(cat tx.hex)"
```

## 6. Check after the migration

Once the transactions have confirmations, read the facts again, scan the same wallet, and compare:

```
bmk after --plan plan.json --before report.json --after report-after.json --min-confirmations 6
```

It checks that each planned output arrived with its script and amount and enough confirmations,
that each spent output is gone, that each kept output did not move and kept its level, gives the
totals per level before and after, and raises an alert for any payment to a script the plan
migrated: that address shows its key, move what it receives too. Run it again later to watch those
scripts.

## Trying it without a node

The kit's end-to-end vectors ([vectors/migration/](../vectors/migration/README.md)) hold thirteen
complete migrations on synthetic facts with test keys, each step's inputs and outputs: replay one by
hand to see every file the commands read and write.
