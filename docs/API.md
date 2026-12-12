# The local API

`bmk-api` serves the kit's functions to software on the same machine: JSON-RPC 2.0 over HTTP/1.1,
with the parameters by name. The methods are the command line's, on the texts it would read from its
files, through the same code: the same inputs give the same bytes. The machine-readable description
is [schema/bmk-api-1.json](../schema/bmk-api-1.json) (OpenRPC); this page follows it.

## Starting the server

```
bmk-api --listen 127.0.0.1:8339 --cookie-file ~/.bmk/api.cookie
bmk-api --socket ~/.bmk/api.sock --cookie-file ~/.bmk/api.cookie --log audit.log
```

* `--listen` takes a loopback address only (`127.0.0.1` or `::1`; port 0 picks a free one);
  `--socket` a Unix socket, made readable by its owner only. The address bound is printed as
  `listening on <address>`.
* `--cookie-file`: at each start the server writes `__cookie__:<64 hex>` (32 random bytes) there,
  readable by its owner only. A client sends it with HTTP basic authentication, as for Bitcoin Core:
  `Authorization: Basic base64(__cookie__:<hex>)`. Where `/dev/urandom` is missing, the file must
  exist and hold `user:secret`.
* `--log`: the custodian's audit log. Without it the server writes nothing; with it, it appends the
  custodian's events (checks, refusals included, PSBTs written, transactions finalized, exports) to
  that file and to no other.

One request per connection, `POST /`, headers of 16 KiB and bodies of 300 MiB at most. The server
connects nowhere and runs no program.

```
curl -s --user "$(cat ~/.bmk/api.cookie)" -H 'Content-Type: application/json' \
  --data '{"jsonrpc":"2.0","id":1,"method":"getinfo"}' http://127.0.0.1:8339/
```

## Errors

A refusal of the kit has the code `-32000` minus the exit code `bmk` would give, and its message:

| Code | Meaning |
| --- | --- |
| -32002 | usage error |
| -32003 | an input refused |
| -32004 | the facts refused, or of another network |
| -32005 | the audit log could not be read or written: the call returns nothing |
| -32007 | a check before or after the broadcast failed, or the custodian's policy refused the plan |
| -32700, -32600, -32601, -32602 | not JSON, not a JSON-RPC 2.0 request, no such method, a parameter missing, unknown or of another type |

## Methods

### `getinfo`

The kit's name, version, the BIP 362 and BIP 360 versions it implements, its methods, and whether this server appends to an audit log.

No parameter.

Result: an object.

### `scan`

bmk scan: the report of the outputs of descriptors, extended public keys or address lists under BIP 362, from a facts document.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `network` | yes | text | bitcoin, testnet, testnet4, signet or regtest. |
| `descriptors` | no | list of texts |  |
| `descriptor_files` | no | list of texts | Texts of descriptor files. |
| `xpubs` | no | list of texts |  |
| `address_lists` | no | list of texts | Texts of address lists. |
| `gap_limit` | no | integer | Default 20. |
| `disclosed_xpubs` | no | list of texts |  |
| `signed_messages` | no | list of texts | Armored BIP 137 messages. |
| `facts` | yes | text | The facts file's exact text (chain-facts/1); the report records its SHA-256. |

Result: an object with `report`.

### `plan`

bmk plan: the migration plan from a report and the facts it was computed from.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `network` | yes | text |  |
| `report` | yes | text | The report's text. |
| `facts` | yes | text | The facts' text; a complete history. |
| `descriptors` | yes | list of texts | The wallet's public descriptors. |
| `destination` | yes | text | A ranged hash-committed descriptor the same scan derived. |
| `fee_rate` | yes | integer | sat/vB. |
| `max_fee` | yes | integer | sats per transaction. |
| `per_cluster` | no | true or false |  |
| `include_small` | no | true or false |  |
| `labels` | no | text | A BIP 329 labels file's text. |

Result: an object with `plan`, `digest`, `transactions`, `moving`, `kept`, `warnings`.

### `psbt`

bmk psbt: the PSBT of each transaction of a plan for a signer, with its QR parts.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `prev_txs` | no | text | The previous transactions, one hex transaction per line. |
| `signer` | yes | text | coldcard-q, coldcard-mk4, keystone-3-pro, passport, jade, seedsigner, krux, sparrow or bitcoin-core. |
| `policy` | no | text | A custodian's policy (custody-policy/1), its file's exact text: the call returns nothing unless the plan holds to it and both quorums are met. |
| `approvals` | no | text | The approvals file's text (lines of bmk-custody approve); required with policy. |

Result: an object with `signer`, `psbts`.

### `finalize`

bmk finalize: the signers' answers verified and the finalized transaction held to the plan.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `transaction` | no | integer | Default 0. |
| `psbt` | yes | text | The PSBT bmk psbt wrote for it, base64. |
| `answers` | yes | list of texts | The signers' answers: base64, hex, or UR or BBQr parts one per line. |
| `policy` | no | text | A custodian's policy (custody-policy/1), its file's exact text: the call returns nothing unless the plan holds to it and both quorums are met. |
| `approvals` | no | text | The approvals file's text (lines of bmk-custody approve); required with policy. |

Result: an object with `txid`, `hex`, `checks`, `signatures`, `ignored`.

### `after`

bmk after: the check after the migration, from the reports before and after it.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `before` | yes | text |  |
| `after` | yes | text |  |
| `min_confirmations` | no | integer | Default 6. |

Result: an object with `ok`, `checks`, `levels`, `deposits_on_migrated_scripts`.

### `custody_policy`

A custodian's policy read and checked: its digest, network, limits, hours, allowed destinations and approvers, and whether the approvals given meet its own quorum.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `policy` | yes | text | The policy file's exact text. |
| `approvals` | no | text | The approvals file's text. |

Result: an object with `digest`, `network`, `limits`, `allowed_destinations`, `approvers`, `policy_quorum`, `plan_quorum_needed`.

### `custody_check`

bmk-custody check: a plan held to a custodian's policy with the approvals given; logged when the server keeps a log.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `policy` | yes | text |  |
| `approvals` | yes | text |  |
| `plan` | yes | text |  |
| `at` | no | integer | A Unix time; default now. |

Result: an object with `ok`, `plan_digest`, `policy_digest`, `checks`, `policy_quorum`, `plan_quorum`.

### `log_verify`

bmk-custody log-verify, on the server's audit log.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `policy` | yes | text | The policy whose approvers may sign checkpoints. |

Result: an object with `ok`, `entries`, `events`, `head`, `checkpoints`, `policies`, `problems`.

### `custody_export`

bmk-custody export: one batch for reporting, as JSON (custody-export/1) and CSV, tied to the head of the server's audit log, which must verify; the export is logged.

| Parameter | Required | Type | |
| --- | --- | --- | --- |
| `plan` | yes | text |  |
| `before` | yes | text | The report the plan was made from. |
| `after` | no | text | The report after the migration. |
| `min_confirmations` | no | integer | Default 6. |
| `policy` | yes | text | The policy whose approvers sign the log's checkpoints. |

Result: an object with `json`, `csv`, `digest`.
