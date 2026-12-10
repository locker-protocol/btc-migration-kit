# POC-K3: the custodian mode, on POC-K2's path

Prototype, not part of the kit's workspace. It uses `bmk-inputs` (to read the policy's destination
descriptors, private keys refused) and `bmk-scan` (its canonical JSON) by path. It builds the kit's
`bmk`, POC-K1's `k1` and POC-K2's `k2` from their own sources (`--locked`) and calls them as they
are. It changes no crate of the kit and no file of an earlier POC. On a regtest node of its own it
puts a custodian's controls on the migration path of POC-K2 (scan, plan, PSBT, signature,
finalisation, broadcast, check after):

1. **Policy file** (TOML, `policy.toml`): network; cap per batch; fee cap and fee rate cap;
   allowed hours in UTC (`"Mon-Fri 08:00-18:00"`, several windows, none across midnight); allowed
   destination descriptors (P2TR and bare scripts refused, as they are exposed on receipt); the
   approvers (a name and a BIP 340 public key each); a base quorum raised by amount thresholds;
   the log's public key. Unknown fields are refused. Its SHA-256 is written into every log entry,
   and a data directory pins the copy it was opened with.
2. **Batches.** A batch is one POC-K2 plan (`k2-plan/0`, one transaction). `addbatch` reads the
   plan again (its digest, recomputed with the kit's canonical JSON; its unsigned transaction
   against its inputs, outputs and fee) and evaluates the policy: network, cap per batch, fee cap,
   fee rate cap, and each output derived from an allowed descriptor at its index. A batch over
   the cap is refused, and the refusal is logged.
3. **Approvals.** An approver signs (BIP 340) a statement that names the network, the policy's
   SHA-256, the log instance (hash of its first entry, which carries a random nonce), the batch,
   the plan's digest and txid, what it spends, every payment and the fee. `k3` rebuilds the
   statement from its own copy of the plan; it refuses a key the policy does not list, a
   signature that does not verify, a statement of another plan, batch, policy or data directory,
   and a second approval by the same approver. Every refusal is logged.
4. **Two gates on POC-K2's path.** Before the PSBT: the quorum the amount requires, the batch
   approved, the allowed hours (system clock), and the policy again. Before the broadcast: the
   finalised transaction's txid is the approved plan's (the txid covers every input, output,
   version and lock time), every input carries a witness, `k2 finalize`'s report passed, plus the
   rules of the first gate. Records in between: `psbt_created` (the PSBT's unsigned transaction is
   the plan's), `broadcast` (the approved txid), `confirmed`, `after_checked` (`k2 after` passed).
5. **Audit log** (`audit.log`): JSON lines in canonical form, append only. Each entry holds `seq`,
   `time`, `prev` (the previous entry's hash), `policy`, `via` (`api` or `cli`), `event`, `data`,
   then `hash` (SHA-256 of the canonical entry) and `sig` (BIP 340 by the log key, a test key
   here). The log is the only state: every call verifies the whole log and replays the batches
   from it; a log that does not verify stops every write. `log-verify` reports an edit, a removed,
   inserted, moved or forged entry, an added member or a changed byte at its `seq`. Entries cut
   off the end leave a shorter log that verifies: an export carries the signed head, and
   `log-verify --head EXPORT` finds the cut. Whoever holds the log key can rewrite everything:
   tamper-evident, not tamper-proof.
6. **Local API.** JSON-RPC 2.0 over HTTP/1.1 on 127.0.0.1 only, on a port the system picks free
   (written to `api.json`). A cookie as in Bitcoin Core: a random token in `api.cookie` (mode
   0600), sent as `Authorization: Bearer`; the Host header must be `127.0.0.1:PORT` or
   `localhost:PORT` (a DNS name rebound to 127.0.0.1 is refused); no CORS header; read-only unless
   started with `--writes`; one request at a time; `stop` ends it.
7. **The same on the command line.** Each API method is a `k3` command: the command line reads the
   files, builds the params an API client sends, and calls the same function. The smoke test
   compares the answers byte for byte (after `jq -S`).
8. **Export of the progress** (`exportprogress`): JSON (`k3-progress/0`, with its own digest) and
   CSV, one row per batch (state, txid, amounts, quorum, approvers, PSBT hash, confirmation height,
   value exposed at rest before and after), each bound to the log's signed head.

## Replay

```
K3_DATA=/some/work/dir [K3_KEEP_NODE=1] sh pocs/poc-k3/smoke.sh
```

Needs cargo, Docker (image `bitcoin/bitcoin:32.1`, already used by POC-K1), jq, curl and python3
(standard library only). It builds `k3`, `k3-approver`, `bmk`, `k1` and `k2` into
`pocs/poc-k3/target`, starts `poc-k3-bitcoind`, plays the path with a new run name, ends with
`POC-K3 smoke: PASS`, and removes the node, pass or fail (`K3_KEEP_NODE=1` keeps it). About 40
seconds once built; first build 29 s (`k3`), 33 s (`bmk`), 8 s (`k1`), 13 s (`k2`).

What the smoke test does, in order: two wallets of POC-K2's scenario (A: 0.95 BTC to migrate; B:
one more bitcoin on its P2TR script, 1.95 BTC) scanned and planned; test keys, policy (cap 1.5
BTC; quorum 1, 2 above 0.5 BTC, 3 above 1 BTC; hours from an hour ago to two hours ahead), data
directory, API; batch A added (quorum 2), batch B refused over the cap by the API and by the
command line; the plan listed by both; the PSBT gate refused without approvals; one approval by
the API, five refused, the second by the command line; PSBT gate; `k2 psbt`; Bitcoin Core signs;
`k2 finalize`; a transaction with another lock time refused at the broadcast gate, the finalised
one allowed; broadcast, mined, confirmed; scan after and `k2 after`; JSON and CSV exports by
both; no cookie (HTTP 401) and another Host (HTTP 403) refused; `verifylog` by both against the
export; the log altered seven ways; a data directory with an edited log refuses a write; a second
data directory whose window opens three hours ahead refuses the PSBT gate by the real clock, and
`policy-eval --at` gives the same rule.

## Commands

```
k3 init --data DIR --policy FILE --log-key-file FILE
k3 serve --data DIR [--port N] [--writes]
k3 getinfo|listplan|addbatch|approve|gate|record|exportprogress|verifylog --data DIR ...   (the API's methods)
k3 log-verify --log FILE --policy FILE [--head EXPORT.json]
k3 policy-eval --policy FILE --plan FILE [--stage add|psbt|broadcast] [--at YYYY-MM-DDTHH:MM:SSZ]
k3 tamper-log --in FILE --out FILE --what edit|edit-rehash|delete|swap|truncate|extra-member|forge-append --seq N --forger-key-file FILE
k3-approver keygen --run NAME --out-dir DIR --names NAME,NAME,...
k3-approver sign --key-file FILE --policy FILE --log-id HASH --plan FILE --batch N --out FILE
```

Exit codes of `k3`: 0 done; 1 error; 2 usage; 3 refused (policy, approval, gate, record); 4 the
log does not verify. JSON-RPC error codes: 10 refused (`data.reasons` or `data.reason`, and the
`log_seq` of the refusal), 11 the log does not verify, 12 the API is read-only, -32600, -32601,
-32602, -32700 as in JSON-RPC.

| Method | Params | Writes |
| --- | --- | --- |
| `getinfo` | none | no |
| `listplan` | `batch` (optional) | no |
| `addbatch` | `plan` (the `k2-plan/0` document) | yes |
| `approve` | `approval` (`k3-approval/0`) | yes |
| `gate` | `batch`, `stage` (`psbt` or `broadcast`), for `broadcast` `tx_hex` and `finalize_report` | yes |
| `record` | `batch`, `event` (`psbt_created` with `psbt_hex`; `broadcast` with `txid`; `confirmed` with `txid`, `height`, `block_hash`, `confirmations`; `after_checked` with `after`) | yes |
| `exportprogress` | `format` (`json` or `csv`) | no |
| `verifylog` | `head` (an export, optional) | no |
| `stop` | none (API only) | no |

## Containers

`poc-k3-bitcoind` (`bitcoin/bitcoin:32.1`, `-regtest -rest=1 -txindex=1`, RPC and REST on
127.0.0.1 at a port Docker picks free, cookie in the volume `poc-k3-cookie`), started by
`containers.sh up` and removed by `containers.sh down` at the end of every smoke run. No later POC
needs it. POC-K1's node is not used.

## Last runs (2026-12-09)

* Three full passes, each on a fresh node, removed after (40 and 41 seconds for the last two,
  builds included as no-ops). Ports picked free: the node 32768, 32769, 32770; the API 65191,
  55536, 60948. The figures below are the second pass's; the third gave the same log.
* Plan A: 3 inputs, 0.95 BTC, 1 output kept, fee 534 sats; plan B: 4 inputs, 1.95 BTC, fee 650
  sats. Batch 1 (A) quorum 2; batches 2 and 3 (B, by the API then the command line) refused:
  `cap per batch: 195000000 sats to move, cap 150000000 sats`, quorum 3 recorded.
* Log of the second pass, 19 entries: `log_opened`, `batch_added`, `batch_refused` twice,
  `gate_refused` (psbt, 0 of 2 approvals), `approval_recorded` (treasury-1, via api), five
  `approval_refused` (same approver again, signature, outsider, plan B's statement, another data
  directory's log), `approval_recorded` (treasury-2, via cli), `gate_passed` (psbt),
  `psbt_created` (1,380 bytes), `gate_refused` (broadcast, lock time changed), `gate_passed`
  (broadcast), `broadcast`, `confirmed` (height 109), `after_checked`.
* `k2 after`: 11 checks, 0.95 BTC moved for 534 sats; value exposed at rest 95,000,000 sats before,
  0 after (CSV columns).
* Log alterations: edit at seq 1 (hash mismatch), edit and rehash at seq 5 (signature invalid),
  delete and swap at seq 4 (expected seq 4, found 5), added member at seq 2, forged entry appended
  at seq 19 (signature invalid); cut by 2 entries: 17 entries verify alone, the export's head
  (seq 18) is missing.

## Facts checked

* `k3` recomputes the digest of POC-K2's plans with the kit's `canonical_json` and finds the digest
  `k2` wrote (serde_json without `preserve_order` sorts keys the same way): both plans of each run
  were accepted.
* Bitcoin Core 32.1 on regtest with a Docker-picked host port serves `k1 full` and `k2 psbt`
  unchanged (`K2_CORE_CONTAINER` points POC-K2's `node.py` at this node).
* `toml` resolves to 1.2.3 (spec 1.1.0) with `std`, `parse` and `serde` only; `secp256k1` 0.29.100
  signs BIP 340 with `sign_schnorr_no_aux_rand` without its `rand` features.
* curl 8.7.1 reads the header from a file (`-H @auth.hdr`), so the token never appears in a
  command line.

## What breaks or is missing

* The log key is a file on disk that the server and the command line read; whoever holds it can
  rewrite the whole log. No checkpoint signed by an approver, no external anchoring, no rotation.
* The policy cannot change: a data directory pins the policy it was opened with, and the log
  refuses another. The policy itself is not signed by the approvers (study, E1).
* `confirmed` is what the operator reports (height, block hash, confirmations): `k3` does not read
  the node. The broadcast gate trusts `k2 finalize`'s report for the signatures' validity; `k3`
  checks only the txid and that each input carries a witness.
* Approvals do not expire, cannot be withdrawn, and carry no comment. Nothing separates the
  operator who adds a batch from an approver (the API cookie is the operator).
* One request at a time; a stale `lock` file after a crash blocks writes for 10 seconds, then
  fails with its path; no JSON-RPC batch requests; no published schema; no Unix socket.
* The allowed hours use the system clock; a clock that steps back is clamped in the log, not
  reported.
* No graphical interface (M4d); no per-day or per-period cap; no destination change rule beyond
  the descriptor list.

## What the lots need

* **M4a** (policy and engine): signed policy versions, a `policy_changed` entry approved under the
  previous policy; caps per day and per period; approval expiry and withdrawal; separation of
  operator and approvers; approvals from the approvers' own devices (BIP 322 or a hardware
  signer's message signing) instead of raw BIP 340 test keys.
* **M4b** (log): the log key in a signer process or an HSM, checkpoints co-signed by an approver,
  optional anchoring (declared, as OpenTimestamps goes through third-party servers), key
  rotation as a logged event, the head published outside the machine at each export.
* **M4c** (API): the schema published, a Unix socket, concurrent clients, `k3` reading the node
  itself for `confirmed` and running the finaliser in process instead of trusting its report.
* **M4e** (exports): per-period reports, the exposure before and after from the kit's report
  directly, the export digest signed.

## Files

`Cargo.toml` (own workspace, own `Cargo.lock`), `smoke.sh`, `containers.sh`, `README.md`,
`scenario/policy.py` (writes the run's policy), `src/`: `lib.rs`, `main.rs` (`k3`), `custody.rs`
(the methods, the state replayed from the log), `log.rs` (entries, verification, head check,
tamper helper), `policy.rs`, `approval.rs`, `plan.rs` (POC-K2's plan read again), `server.rs` (the
API), `timefmt.rs`, `util.rs`, `bin/k3-approver.rs`.
