# End-to-end migration vectors

`migration-vectors-1.json` (format `bmk-migration-vectors/1`) holds the whole migration of
milestone 2, case by case: what a person gives the kit, and what the kit writes at each step. Another
implementation can replay the inputs and compare its outputs; the kit replays them in its tests.

## What a case holds

| Member | What it is |
| --- | --- |
| `id`, `class`, `description` | The case, its test class (`PASSING`, `BREAKING`, `NEUTRAL`, `INVERSE`) and what it shows. |
| `network` | `regtest`. |
| `descriptors`, `destination` | The wallet's public descriptors and the destination's, as given to `bmk scan` and `bmk plan`. |
| `facts` | The chain facts (`chain-facts/1`), as the exact bytes of the file: the report records its SHA-256. |
| `report` | The exposure report `bmk scan` writes from them (`exposure-report/1`), exact bytes. |
| `plan_args` | The plan's options: fee rate, fee cap, one transaction per cluster, small outputs, BIP 329 labels (JSON lines). |
| `plan` | `{exit: 0, text}`: the plan `bmk plan` writes (`migration-plan/1`); or `{exit, stderr}` when it refuses. |
| `prev_txs`, `signer` | The full previous transactions (hex) and the signer `bmk psbt` writes for. |
| `psbts` | Per transaction, the PSBT `bmk psbt` writes (base64) and its QR parts when the signer reads them (`ur` or `bbqr`). |
| `answers` | Per transaction, the signers' answers (base64 PSBTs), one per cosigner. |
| `finalized` | Per transaction, `{exit: 0, txid, hex, stderr}` from `bmk finalize`, or `{exit, stderr}` when it refuses. |
| `after` | The facts after the migration (exact bytes), the report scanned from them, the confirmations asked, and the exit and messages of `bmk after`. |

Exit codes are the `bmk` command's: 0 done, 3 an input refused, 4 the facts refused, 7 a check before or
after the broadcast failed. Messages never name a path (`<dir>` stands for the case's directory).

## The cases

| Case | Class | What it shows |
| --- | --- | --- |
| `wpkh-at-rest` | PASSING | The outputs whose key is published move in one transaction to the destination's first fresh index; the others stay; the check after six confirmations holds. |
| `wpkh-at-rest-jade` | NEUTRAL | The same for Jade: same plan, PSBT and transaction; only the QR parts change (UR `crypto-psbt`). |
| `wpkh-include-small` | INVERSE | With `--include-small`, the 800-sat output moves too. |
| `wpkh-per-cluster` | INVERSE | Two BIP 329 clusters on two scripts move in two transactions that do not link them (Coldcard Q, BBQr). |
| `mixed-script-types` | PASSING | P2PKH, P2SH-P2WPKH and P2TR outputs move together; ECDSA and BIP 340 key-path signatures. The plan fixes no txid before signing (a legacy input's scriptSig holds its signature). |
| `multisig-2-of-3` | PASSING | A 2-of-3 P2WSH whose script is revealed; two cosigners answer separately and the kit assembles their signatures. |
| `partial-history` | BREAKING | Facts with a partial history: no destination can be proven fresh, no plan. |
| `fee-over-cap` | BREAKING | A fee cap below the fee: no plan. |
| `destination-key-published` | BREAKING | The key of the first fresh destination index is published: the plan refuses it. |
| `answer-wrong-key` | BREAKING | An answer signed by another key: nothing finalized. |
| `answer-other-transaction` | BREAKING | An answer that signs another transaction: refused. |
| `deposit-after-migration` | BREAKING | A deposit on a migrated script after the migration: the check after fails and names it. |
| `after-too-few-confirmations` | INVERSE | One confirmation more asked than the chain shows: the check after fails. |

## Keys and signatures

Test keys only: BIP 32 master keys of 32 times one byte (the `keys` member lists the byte, the `tprv`
and the `tpub`), network test. Never send coins to them. The facts are synthetic (each funding
transaction spends a made-up output), not chain data.

The answers are signed the way Bitcoin Core signs: ECDSA by RFC 6979 with a low R (the same counter
grinding), Schnorr by BIP 340 without auxiliary randomness. So a signer that follows RFC 6979 makes
the same ECDSA signatures.

## How they are checked

* **Replay** (`cargo test -p bmk-cli --test migration_vectors`): every case's inputs and answers go
  through `bmk scan`, `plan`, `psbt`, `finalize` and `after`, and every output must be the file's, byte
  for byte; the file must also be what the kit computes from the seeds. A changed signature or fact
  is caught.
* **The reference implementation of BIP 362** (`bench/differential/diff.py ... migration`, in the
  CI's `vectors` step): every report of the file, before and after the migration, gets the level the
  reference gives under the same facts.
* **Bitcoin Core 32.1** (`regtest/vectors-core.sh`, in the regtest bench): it finalizes every
  accepted answer itself (`combinepsbt`, `finalizepsbt`, which runs its script interpreter) and gets
  the kit's transaction byte for byte, and gets no plan transaction from the answers the kit refuses;
  as a software signer (wallets holding the test keys, `walletprocesspsbt`) its ECDSA signatures are
  the file's, and its answers pass `bmk finalize`.

Not covered here: hardware signers (lot M2f), and a real chain (the regtest bench plays the
migration on Bitcoin Core).

## Regenerating

After a change of the kit's outputs, `BMK_WRITE_VECTORS=1 cargo test -p bmk-cli --test migration_vectors`
writes the file again; the diff shows what changed, and the independent checks above must pass again.
