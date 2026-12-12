# Custodian mode

For a custodian, the migration of [MIGRATING.md](MIGRATING.md) runs under a written policy, with the
approval of named people, and leaves an audit log and exports for reporting. The commands are `bmk`
(with `--policy`), `bmk-custody` and, for software that drives them, the local API ([API.md](API.md)).

## 1. Approvers and their keys

Each approver holds a secret key of 32 bytes, in a file only its owner can read (`chmod 600`; any
other mode is refused). It signs approvals and log checkpoints, and moves no coin: it is never a
wallet key. Make one with any tool that writes 32 random bytes as 64 hex characters, then give its
public key to whoever writes the policy:

```
bmk-custody pubkey --secret-key-file approver.key
```

## 2. The policy

A JSON file (`custody-policy/1`); every member is required and no other is read:

```
{
  "format": "custody-policy/1",
  "network": "bitcoin",
  "limits": {
    "max_sats_per_tx": 500000000,
    "max_sats_per_batch": 2000000000,
    "max_feerate_sat_vb": 150,
    "max_fee_sats_per_tx": 200000,
    "windows_utc": ["Mon-Fri 08:00-18:00"]
  },
  "destinations": { "allowed_descriptors": ["wsh(sortedmulti(2,[a1b2c3d4/48h/0h/0h/2h]xpub.../0/*,...))"] },
  "approvals": {
    "policy_quorum": 2,
    "plan_quorum": 2,
    "approvers": [
      { "name": "Treasury", "key": "<64 hex>" },
      { "name": "Risk", "key": "<64 hex>" },
      { "name": "Operations", "key": "<64 hex>" }
    ]
  }
}
```

`windows_utc` lists when a plan may run, in UTC, the start included and the end excluded; an empty
list means at any time. A destination is compared as the descriptor library writes it back, so two
spellings of one descriptor match.

The policy counts once `policy_quorum` of its approvers have signed it:

```
bmk-custody approve --policy policy.json --secret-key-file approver.key --approvals approvals.jsonl
```

A policy names its own approvers, so their signatures prove only that they agreed to it: the set of
approvers, or the policy's SHA-256, must be known by other means. The log records the digest of the
policy in force at each entry, and shows every change.

## 3. A plan under the policy

Make the plan as in [MIGRATING.md](MIGRATING.md), then have `plan_quorum` approvers sign it:

```
bmk-custody approve --plan plan.json --secret-key-file approver.key --approvals approvals.jsonl
bmk-custody check --policy policy.json --approvals approvals.jsonl --plan plan.json --log audit.log
```

`check` prints every check of the policy and both quorums. Then the gate: with `--policy`,
`bmk psbt` writes no PSBT and `bmk finalize` no transaction unless the plan holds to every limit at
the time of the run and both quorums are met; each check, refusals included, is appended to the log.

```
bmk psbt --plan plan.json --prev-txs prev.txt --signer coldcard-q --out-dir psbt/ \
  --policy policy.json --approvals approvals.jsonl --log audit.log
bmk finalize --plan plan.json --psbt psbt/tx-0.psbt --answer signed.psbt --out tx.hex \
  --policy policy.json --approvals approvals.jsonl --log audit.log
```

The hours are those of the machine's clock: whoever sets the clock sets the hours.

## 4. The audit log

Each line carries the SHA-256 of the line before it and the policy's digest. An approver's checkpoint
vouches for everything before it; `log-verify` redoes the chain and names the first line that breaks
it:

```
bmk-custody log-checkpoint --log audit.log --policy policy.json --secret-key-file approver.key
bmk-custody log-verify --log audit.log --policy policy.json
```

Alteration is detectable, not impossible: whoever holds the file can rewrite it whole from some line
on. Checkpoints by other approvers, and the head published somewhere else (`log-verify` prints it),
are what show such a rewrite.

## 5. Exports for reporting

Once the batch is confirmed and the wallet scanned again:

```
bmk-custody export --plan plan.json --before report.json --after report-after.json \
  --policy policy.json --log audit.log --out-json export.json --out-csv export.csv
```

The JSON (`custody-export/1`) holds each output moved (its level before, its destination, where it
arrived and with how many confirmations) and each output kept with its reason, the totals per level
before and after, the check after the migration, the digests of the policy, the plan and the
reports, the head of the log, which must verify, and its own digest. The CSV has one row per output,
with the plan's digest and the log's head on every row. The export is appended to the log.

## 6. Driving it from software

`bmk-api` serves the same functions on this machine (JSON-RPC, a cookie file as with Bitcoin Core):
see [API.md](API.md). Started with `--log`, it appends the custodian's events to that log; without
it, it writes nothing.

## 7. The window

The same steps in a desktop window, for a custodian who would rather not type them
([desktop/README.md](../desktop/README.md) says how to build and run it):

1. **Policy**: the policy file and the approvals; its limits, hours, destinations and approvers,
   and who signed it.
2. **Plan**: a plan opened, or made from a report and its facts; held to the policy at once, every
   check and both quorums shown, and logged.
3. **Signers**: the PSBTs for the signer chosen, as a file or as a QR code whose parts turn.
4. **Finalize**: the signers' answers (one per cosigner), verified against the plan; the
   transaction to test and broadcast on your own node.
5. **After**: the check once the transactions confirm.
6. **Export**: the batch for reporting, JSON and CSV.
7. **Audit log**: the chain verified, its head, its checkpoints and every entry.

Each step is a call of the local API, made in the window's own process; the window first asks for
the audit log, an existing one or a new one, and appends every event to it, refusals included. It
holds no key: approvals are still signed with `bmk-custody approve` and checkpoints with
`bmk-custody log-checkpoint`, transactions on the signers. It connects nowhere.
