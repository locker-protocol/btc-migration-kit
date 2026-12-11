#!/bin/sh
# POC-K3 smoke test: the custodian mode on POC-K2's path, on regtest, end to end.
#
#   K3_DATA=/some/work/dir [K3_KEEP_NODE=1] sh pocs/poc-k3/smoke.sh
#
# 1. Builds k3 and k3-approver; builds the kit's bmk, POC-K1's k1 and POC-K2's k2 from their own
#    unchanged sources (--locked); all into pocs/poc-k3/target.
# 2. Starts this POC's own regtest node (containers.sh: poc-k3-bitcoind, a free port on 127.0.0.1).
# 3. Two wallets of POC-K2's scenario (k2-testkeys, POC-K2's node.py): A as it is (0.95 BTC to
#    migrate), B with one more bitcoin on its P2TR script (1.95 BTC). Each is scanned (k1 full, bmk
#    scan) and planned (k2 plan): one plan, one transaction, one batch each.
# 4. Test keys (three approvers, an outsider, the log), the policy (cap 1.5 BTC per batch; quorum 1,
#    2 above 0.5 BTC, 3 above 1 BTC; hours around now; both wallets' destinations), the data
#    directory (k3 init) and the local API (k3 serve --writes, a free port on 127.0.0.1).
# 5. Through the API (curl) and the command line: batch A added; batch B refused over the cap, by
#    both; the plan listed by both, identical; the gate before the PSBT refused without approvals;
#    approvals: one through the API, five refused (the same approver again, a bad signature, an
#    outsider, another plan's statement, a statement signed for another data directory under the
#    same policy), the second through the command line; the gate before
#    the PSBT; k2 psbt (recorded); Core signs; k2 finalize; a changed transaction refused at the gate
#    before the broadcast, the finalised one allowed; broadcast, mined, confirmed; scan after and
#    k2 after (recorded); the progress exported by both, JSON and CSV, identical.
# 6. The API refuses a request without the cookie, and one naming another Host; verifylog through
#    the API against the export's head; stop.
# 7. The audit log verified; then edited, edited and rehashed, an entry deleted, two swapped, a
#    member added, a forged entry appended: each found at its seq. Cut short, it verifies alone and
#    fails against the export's head. A data directory with an edited log refuses every write.
# 8. Allowed hours: a second data directory whose policy window opens in three hours refuses the
#    PSBT gate by the real clock; policy-eval gives the same rule for a time three hours ahead.
# The node is removed at the end, pass or fail (K3_KEEP_NODE=1 keeps it).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/../.." && pwd)
DATA=${K3_DATA:?set K3_DATA to a work directory}
T=$HERE/target
K3=$T/release/k3
APPROVER=$T/release/k3-approver
K2=$T/release/k2
K2KEYS=$T/release/k2-testkeys
BMK=$T/release/bmk
K1=$T/release/k1
NODE="python3 -I $KIT/pocs/poc-k2/scenario/node.py"
CORE=poc-k3-bitcoind
CLI="docker exec $CORE bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie"
SERVER_PID=

fail() { echo "POC-K3 smoke: FAIL: $*" >&2; exit 1; }
idle() { :; }
step() { echo "== $*"; }
# Every check that passed is printed with its class (PASSING, BREAKING, NEUTRAL, INVERSE, DERIVED); a
# failed one stops the run (later steps need it).
classes=""
ok() { echo "   ok: $*"; classes="$classes ${1%%:*}"; }
cleanup() {
    if [ -n "$SERVER_PID" ]; then kill "$SERVER_PID" 2>/dev/null || true; fi
    if [ -z "${K3_KEEP_NODE:-}" ]; then sh "$HERE/containers.sh" down || true; fi
    if [ "${TRAVAIL_LOURD_OWNED:-}" = 1 ]; then heavy_unlock; fi
}
# The command's exit code, without stopping the script: `rc CMD...` sets RC.
rc() { set +e; "$@"; RC=$?; set -e; }
for tool in cargo docker jq python3 curl cmp; do command -v "$tool" >/dev/null || fail "$tool is needed"; done
# One heavy job at a time on this machine: the shared lock. Its EXIT trap is replaced below by
# cleanup(), which releases it too.
[ "${TRAVAIL_LOURD_HELD:-}" = 1 ] || TRAVAIL_LOURD_OWNED=1
. "$HERE/../lib/travail-lourd.sh"
heavy_lock "POC-K3 smoke (regtest, poc-k3-*)"

step "build: k3, k3-approver; the kit's bmk, POC-K1's k1 and POC-K2's k2 from their sources (--locked), into $T"
idle
cargo build --release -j 4 --manifest-path "$HERE/Cargo.toml"
idle
cargo build --release --locked -j 4 --manifest-path "$KIT/Cargo.toml" -p bmk-cli --target-dir "$T"
idle
cargo build --release --locked -j 4 --manifest-path "$KIT/pocs/poc-k1/Cargo.toml" --target-dir "$T"
idle
cargo build --release --locked -j 4 --manifest-path "$KIT/pocs/poc-k2/Cargo.toml" --target-dir "$T"

step "node: this POC's own, $CORE"
trap cleanup EXIT
sh "$HERE/containers.sh" up
REST=$(sh "$HERE/containers.sh" url)
export K2_CORE_CONTAINER=$CORE
RUN=$(date +%Y%m%d%H%M%S)
OUT=$DATA/run-$RUN
INDEX=$DATA/index-$(docker inspect -f '{{.Id}}' "$CORE" | cut -c1-12)
mkdir -p "$OUT"
cd "$OUT"
echo "   REST $REST, run $RUN, work dir $OUT"

step "1. two wallets of POC-K2's scenario, funded; B gets one more bitcoin on its P2TR script"
for W in a b; do
    mkdir -p "$OUT/$W"
    "$K2KEYS" --run "k3$W-$RUN" --out-dir "$OUT/$W"
    (cd "$OUT/$W" && $NODE fund --keys-secret keys-secret.json --watch watch-descriptors.json --out "$OUT/$W")
done
TRB=$(jq -r '[.descriptors[] | select((.desc | startswith("tr(")) and (.internal | not)) | .desc][0]' b/watch-descriptors.json)
ADDRB=$($CLI deriveaddresses "$TRB" '[0,0]' | jq -r '.[0]')
$CLI -rpcwallet=k2-miner sendtoaddress "$ADDRB" 1 >/dev/null
$NODE mine --n 1 >/dev/null

step "2. scan (k1 full, bmk scan) and plan (k2 plan) for each wallet"
for W in a b; do
    cd "$OUT/$W"
    "$K1" full --rest "$REST" --index-dir "$INDEX" --descriptor-file watch-descriptors.json --out facts.json 2>k1.log
    "$BMK" scan --network regtest --facts facts.json --descriptor-file watch-descriptors.json --out report.json \
        2>scan.log || fail "bmk scan refused the facts of $W"
    jq -r '[.descriptors[] | select((.desc | startswith("wpkh(")) and (.internal | not)) | .desc][0]' \
        watch-descriptors.json >dest-descriptor.txt
    "$K2" plan --report report.json --facts facts.json --descriptor-file watch-descriptors.json \
        --dest-descriptor "$(cat dest-descriptor.txt)" --feerate 2 --max-fee 20000 --out plan.json 2>plan.log
    tail -1 plan.log
done
cd "$OUT"
[ "$(jq '[.inputs[].value_sats] | add' a/plan.json)" = 95000000 ] || fail "plan A should move 0.95 BTC"
[ "$(jq '[.inputs[].value_sats] | add' b/plan.json)" = 195000000 ] || fail "plan B should move 1.95 BTC"
ok "PASSING: plan A moves 0.95 BTC in $(jq '.inputs | length' a/plan.json) inputs; plan B moves 1.95 BTC"

step "3. test keys, policy, data directory, local API"
"$APPROVER" keygen --run "$RUN" --out-dir keys --names treasury-1,treasury-2,risk-1,outsider,log
python3 -I "$HERE/scenario/policy.py" --keys keys/keys-public.json --dest "$(cat a/dest-descriptor.txt)" \
    --dest "$(cat b/dest-descriptor.txt)" --hours open --out policy.toml
"$K3" init --data custody --policy policy.toml --log-key-file keys/log.secret.json
"$K3" serve --data custody --writes 2>serve.log &
SERVER_PID=$!
i=0
until [ -f custody/api.json ]; do
    i=$((i + 1))
    [ "$i" -lt 100 ] || fail "the API did not start"
    sleep 0.1
done
URL=$(jq -r .url custody/api.json)
PORT=$(jq -r .port custody/api.json)
umask 077
printf 'Authorization: Bearer %s\n' "$(cat custody/api.cookie)" >auth.hdr
umask 022
echo "   API $URL (cookie custody/api.cookie, mode $(stat -f %Lp custody/api.cookie))"

# rpc METHOD PARAMS_TEXT OUT, and rpcf METHOD KEY FILE OUT (params {KEY: the file's JSON, bytes kept}).
post() { curl -sS --max-time 30 -H @auth.hdr -H 'Content-Type: application/json' --data-binary @req.json "$URL" >"$1"; }
rpc() {
    printf '{"jsonrpc":"2.0","id":"%s","method":"%s","params":%s}' "$1" "$1" "$2" >req.json
    post "$3"
}
rpcf() {
    { printf '{"jsonrpc":"2.0","id":"%s","method":"%s","params":{"%s":' "$1" "$1" "$2"; cat "$3"; printf '}}'; } >req.json
    post "$4"
}

rpc getinfo '{}' api-getinfo.json
jq -e '.result.log.ok and .result.writes and .result.network == "regtest"' api-getinfo.json >/dev/null || fail "getinfo"
LOGID=$(jq -r .result.log.log_id api-getinfo.json)
ok "PASSING: getinfo: policy $(jq -r .result.policy.sha256 api-getinfo.json | cut -c1-16)..., log $(echo "$LOGID" | cut -c1-16)... of $(jq .result.log.entries api-getinfo.json) entry"

step "4. batches: A added; B refused over the cap by the API, then by the command line"
rpcf addbatch plan a/plan.json api-add-a.json
jq -e '.result.batch == 1 and .result.state == "pending_approval" and .result.quorum == 2' api-add-a.json >/dev/null ||
    fail "batch A was not added with a quorum of 2: $(cat api-add-a.json)"
ok "PASSING: API addbatch A: batch 1, pending, quorum 2 (0.95 BTC is above the 0.5 BTC threshold)"
rpcf addbatch plan b/plan.json api-add-b.json
jq -e '.error.code == 10 and .error.data.batch == 2 and (.error.data.reasons | length) == 1
       and (.error.data.reasons[0] | startswith("cap per batch: 195000000 sats to move, cap 150000000 sats"))' \
    api-add-b.json >/dev/null || fail "batch B was not refused for the cap alone: $(cat api-add-b.json)"
ok "BREAKING: API addbatch B: $(jq -r .error.message api-add-b.json)"
rc "$K3" addbatch --data custody --plan b/plan.json >cli-add-b.json 2>cli-add-b.log
[ "$RC" = 3 ] || fail "the command line did not refuse batch B (exit $RC)"
[ "$(jq -c .error.data.reasons api-add-b.json)" = "$(jq -c .error.data.reasons cli-add-b.json)" ] ||
    fail "the API and the command line refused B for different reasons"
ok "INVERSE: CLI addbatch B: refused (exit 3), batch $(jq .error.data.batch cli-add-b.json), the same reason"

step "5. the plan listed by the API and by the command line"
rpc listplan '{}' api-listplan.json
"$K3" listplan --data custody >cli-listplan.json
jq -S .result api-listplan.json >x1.json
jq -S . cli-listplan.json >x2.json
cmp -s x1.json x2.json || fail "listplan differs between the API and the command line"
jq -e '.result.batches | length == 3 and .[0].state == "pending_approval" and (.[0].plan.inputs | length) == 3
       and (.[0].plan.kept | length) == 1 and .[1].state == "refused" and .[2].state == "refused"' \
    api-listplan.json >/dev/null || fail "listplan content"
ok "INVERSE: listplan: 3 batches (1 pending: 3 inputs, 1 output kept; 2 and 3 refused), identical by API and CLI"

step "6. approvals"
rc "$K3" gate --data custody --batch 1 --stage psbt >cli-gate-early.json 2>cli-gate-early.log
[ "$RC" = 3 ] && jq -e '.error.data.reasons | any(startswith("approvals: 0 of 2"))' cli-gate-early.json >/dev/null ||
    fail "the PSBT gate passed without approvals"
ok "BREAKING: gate psbt before approvals: refused (approvals 0 of 2)"
"$APPROVER" sign --key-file keys/treasury-1.secret.json --policy policy.toml --log-id "$LOGID" --plan a/plan.json --batch 1 \
    --out approval-t1.json 2>approval-t1.log
rpcf approve approval approval-t1.json api-approve-t1.json
jq -e '.result.approvals == 1 and .result.quorum == 2 and .result.state == "pending_approval"' api-approve-t1.json \
    >/dev/null || fail "first approval: $(cat api-approve-t1.json)"
ok "PASSING: API approve treasury-1: 1 of 2"
rpcf approve approval approval-t1.json api-approve-t1-again.json
jq -e '.error.code == 10 and (.error.data.reason | test("treasury-1 has approved this batch already"))' \
    api-approve-t1-again.json >/dev/null || fail "a second approval by the same approver was not refused"
ok "BREAKING: API approve treasury-1 again: $(jq -r .error.message api-approve-t1-again.json)"
"$APPROVER" sign --key-file keys/risk-1.secret.json --policy policy.toml --log-id "$LOGID" --plan a/plan.json --batch 1 \
    --out approval-r1.json 2>/dev/null
jq '.signature |= (.[0:10] + (if .[10:11] == "0" then "1" else "0" end) + .[11:])' approval-r1.json >approval-r1-bad.json
rpcf approve approval approval-r1-bad.json api-approve-badsig.json
jq -e '.error.code == 10 and (.error.data.reason | test("signature does not verify"))' api-approve-badsig.json \
    >/dev/null || fail "a broken signature was not refused"
ok "BREAKING: API approve risk-1 with one signature nibble changed: $(jq -r .error.message api-approve-badsig.json)"
"$APPROVER" sign --key-file keys/outsider.secret.json --policy policy.toml --log-id "$LOGID" --plan a/plan.json --batch 1 \
    --out approval-outsider.json 2>/dev/null
rpcf approve approval approval-outsider.json api-approve-outsider.json
jq -e '.error.code == 10 and (.error.data.reason | test("not an approver of the policy"))' api-approve-outsider.json \
    >/dev/null || fail "an outsider's approval was not refused"
ok "BREAKING: API approve outsider: $(jq -r .error.message api-approve-outsider.json)"
"$APPROVER" sign --key-file keys/risk-1.secret.json --policy policy.toml --log-id "$LOGID" --plan b/plan.json --batch 1 \
    --out approval-wrong.json 2>/dev/null
rpcf approve approval approval-wrong.json api-approve-wrong.json
jq -e '.error.code == 10 and (.error.data.reason | test("not this batch"))' api-approve-wrong.json >/dev/null ||
    fail "a statement of another plan was not refused"
ok "BREAKING: API approve risk-1 over plan B's statement for batch 1: $(jq -r .error.message api-approve-wrong.json)"
"$K3" init --data custody-other --policy policy.toml --log-key-file keys/log.secret.json 2>/dev/null
OTHER=$("$K3" getinfo --data custody-other | jq -r .log.log_id)
"$APPROVER" sign --key-file keys/risk-1.secret.json --policy policy.toml --log-id "$OTHER" --plan a/plan.json \
    --batch 1 --out approval-other-log.json 2>/dev/null
rpcf approve approval approval-other-log.json api-approve-other-log.json
jq -e '.error.code == 10 and (.error.data.reason | test("not this batch"))' api-approve-other-log.json >/dev/null ||
    fail "an approval signed for another data directory was not refused"
ok "BREAKING: API approve risk-1, signed for another data directory under the same policy: refused"
"$APPROVER" sign --key-file keys/treasury-2.secret.json --policy policy.toml --log-id "$LOGID" --plan a/plan.json --batch 1 \
    --out approval-t2.json 2>approval-t2.log
"$K3" approve --data custody --approval approval-t2.json >cli-approve-t2.json
jq -e '.approvals == 2 and .state == "approved"' cli-approve-t2.json >/dev/null || fail "second approval"
ok "NEUTRAL: the five refused approvals counted for nothing: CLI approve treasury-2 brings 1 of 2 to 2 of 2, batch 1 approved"

step "7. gate before the PSBT, PSBT (k2 psbt), Core signs, k2 finalize"
rpc gate '{"batch":1,"stage":"psbt"}' api-gate-psbt.json
jq -e '.result.allowed and .result.state == "psbt_allowed"' api-gate-psbt.json >/dev/null ||
    fail "gate psbt: $(cat api-gate-psbt.json)"
ok "PASSING: API gate psbt: allowed"
"$K2" psbt --plan a/plan.json --rest "$REST" --out unsigned.psbt 2>psbt.log
"$K3" record --data custody --batch 1 --event psbt_created --psbt unsigned.psbt >cli-record-psbt.json
ok "PASSING: CLI record psbt_created ($(wc -c <unsigned.psbt | tr -d ' ') bytes, unsigned transaction = the plan's)"
(cd a && $NODE core-sign --keys-secret keys-secret.json --psbt ../unsigned.psbt --out ../core-signed.psbt)
"$K2" finalize --plan a/plan.json --unsigned unsigned.psbt --signed core-signed.psbt --out-tx final.hex \
    --out-report finalize.json 2>finalize.log
tail -1 finalize.log

step "8. gate before the broadcast: a changed transaction refused, the finalised one allowed"
python3 -I -c '
import sys
h = open("final.hex").read().strip()
if h[-8:] != "00000000":
    sys.exit("lock time is not 0")
open("changed.hex", "w").write(h[:-8] + "01000000")
'
rc "$K3" gate --data custody --batch 1 --stage broadcast --tx changed.hex --finalize-report finalize.json \
    >cli-gate-changed.json 2>cli-gate-changed.log
[ "$RC" = 3 ] && jq -e '.error.data.reasons | any(test("approved plan"))' cli-gate-changed.json >/dev/null ||
    fail "a transaction with another lock time passed the gate"
ok "BREAKING: CLI gate broadcast, lock time changed: refused ($(jq -r '.error.data.reasons[0]' cli-gate-changed.json))"
{
    printf '{"jsonrpc":"2.0","id":"gate","method":"gate","params":{"batch":1,"stage":"broadcast","tx_hex":"%s","finalize_report":' \
        "$(cat final.hex)"
    cat finalize.json
    printf '}}'
} >req.json
post api-gate-broadcast.json
jq -e '.result.allowed and .result.state == "broadcast_allowed"' api-gate-broadcast.json >/dev/null ||
    fail "gate broadcast: $(cat api-gate-broadcast.json)"
ok "PASSING: API gate broadcast: allowed"

step "9. broadcast, mined, confirmed, checked after"
TXID=$($NODE send --tx final.hex)
[ "$TXID" = "$(jq -r .txid a/plan.json)" ] || fail "the node returned another txid"
rpc record "{\"batch\":1,\"event\":\"broadcast\",\"txid\":\"$TXID\"}" api-record-broadcast.json
jq -e '.result.recorded' api-record-broadcast.json >/dev/null || fail "record broadcast"
$NODE mine --n 1 >/dev/null
BH=$($CLI getrawtransaction "$TXID" 1 | jq -r .blockhash)
HEIGHT=$($CLI getblockheader "$BH" | jq -r .height)
CONF=$($NODE confirmations --txid "$TXID")
"$K3" record --data custody --batch 1 --event confirmed --txid "$TXID" --height "$HEIGHT" --block-hash "$BH" \
    --confirmations "$CONF" >cli-record-confirmed.json
ok "PASSING: broadcast $TXID (API record), confirmed at height $HEIGHT (CLI record)"
(cd a && "$K1" full --rest "$REST" --index-dir "$INDEX" --descriptor-file watch-descriptors.json \
    --out facts-after.json 2>k1-after.log &&
    "$BMK" scan --network regtest --facts facts-after.json --descriptor-file watch-descriptors.json \
        --out report-after.json 2>scan-after.log) || fail "scan after"
"$K2" after --plan a/plan.json --before a/report.json --after a/report-after.json --txid "$TXID" --out after.json \
    2>after.log
{
    printf '{"jsonrpc":"2.0","id":"record","method":"record","params":{"batch":1,"event":"after_checked","after":'
    cat after.json
    printf '}}'
} >req.json
post api-record-after.json
jq -e '.result.recorded' api-record-after.json >/dev/null || fail "record after_checked: $(cat api-record-after.json)"
ok "PASSING: k2 after: $(tail -1 after.log | sed 's/^k2 after: //'); recorded (API)"

step "10. progress exported by the API and by the command line"
rpc exportprogress '{"format":"json"}' api-export.json
jq .result api-export.json >export-api.json
"$K3" exportprogress --data custody --format json --out export-cli.json
jq -S . export-api.json >x1.json
jq -S . export-cli.json >x2.json
cmp -s x1.json x2.json || fail "the JSON exports differ"
rpc exportprogress '{"format":"csv"}' api-export-csv.json
jq -j .result.content api-export-csv.json >export-api.csv
"$K3" exportprogress --data custody --format csv --out export-cli.csv
cmp -s export-api.csv export-cli.csv || fail "the CSV exports differ"
jq -e '.batches[0].state == "verified" and .totals.refused == 2 and .totals.sats_moved_and_verified == 95000000
       and (.batches[0].approvals | map(.via)) == ["api", "cli"]' export-cli.json >/dev/null || fail "export content"
ok "DERIVED: JSON and CSV identical by API and CLI; batch 1 verified, 2 refused; head seq $(jq .log_head.seq export-cli.json)"
sed 's/^/   | /' export-cli.csv

step "11. the API refuses a request without the cookie, and another Host; verifylog against the export"
code=$(curl -s -o /dev/null -w '%{http_code}' --data-binary '{"jsonrpc":"2.0","id":1,"method":"getinfo"}' "$URL")
[ "$code" = 401 ] || fail "a request without the cookie got HTTP $code"
code=$(curl -s -o /dev/null -w '%{http_code}' -H @auth.hdr -H "Host: rebound.example:$PORT" \
    --data-binary '{"jsonrpc":"2.0","id":1,"method":"getinfo"}' "$URL")
[ "$code" = 403 ] || fail "a request naming another Host got HTTP $code"
ok "BREAKING: no cookie: HTTP 401; Host rebound.example: HTTP 403"
rpcf verifylog head export-api.json api-verifylog.json
jq -e '.result.ok and .result.export_head.ok' api-verifylog.json >/dev/null || fail "verifylog: $(cat api-verifylog.json)"
ok "DERIVED: API verifylog: $(jq .result.entries api-verifylog.json) entries, the export's head found"
rpc stop '{}' api-stop.json
wait "$SERVER_PID" || true
SERVER_PID=

step "12. the audit log: verified, then altered six ways"
"$K3" log-verify --log custody/audit.log --policy policy.toml --head export-cli.json >log-verify.json
"$K3" verifylog --data custody --head export-cli.json >cli-verifylog.json
jq -S . cli-verifylog.json >x1.json
jq -S .result api-verifylog.json >x2.json
cmp -s x1.json x2.json || fail "verifylog differs between the API and the command line"
ok "INVERSE: verifylog by the command line: the API's answer"
N=$(wc -l <custody/audit.log | tr -d ' ')
seq_of() { echo $(($(grep -n "\"event\":\"$1\"" custody/audit.log | head -1 | cut -d: -f1) - 1)); }
SEQ_ADD=$(seq_of batch_added)
SEQ_APPROVAL=$(seq_of approval_recorded)
altered() { # altered WHAT SEQ EXPECTED_SEQ TEXT
    "$K3" tamper-log --in custody/audit.log --out "log-$1.jsonl" --what "$1" --seq "$2" \
        --forger-key-file keys/outsider.secret.json
    rc "$K3" log-verify --log "log-$1.jsonl" --policy policy.toml >/dev/null 2>"log-$1.err"
    [ "$RC" = 4 ] || fail "log $1: not detected"
    grep -q "FAILED at seq $3: $4" "log-$1.err" || fail "log $1: $(cat "log-$1.err")"
    ok "BREAKING: $1: $(sed 's/^k3 log-verify: //' "log-$1.err")"
}
altered edit "$SEQ_ADD" "$SEQ_ADD" "the entry's hash does not match its content"
altered edit-rehash "$SEQ_APPROVAL" "$SEQ_APPROVAL" "signature invalid"
altered delete 4 4 "expected seq 4, found 5"
altered swap 4 4 "expected seq 4, found 5"
altered extra-member 2 2 "unexpected or missing members"
altered forge-append 0 "$N" "signature invalid"
"$K3" tamper-log --in custody/audit.log --out log-cut.jsonl --what truncate --seq $((N - 2)) \
    --forger-key-file keys/outsider.secret.json
"$K3" log-verify --log log-cut.jsonl --policy policy.toml >/dev/null 2>log-cut.err || fail "the cut log should verify alone"
rc "$K3" log-verify --log log-cut.jsonl --policy policy.toml --head export-cli.json >/dev/null 2>log-cut-head.err
[ "$RC" = 4 ] && grep -q "entries cut off" log-cut-head.err || fail "the cut log was not found against the export"
ok "DERIVED: cut by 2 entries: verifies alone ($(sed 's/^k3 log-verify: //' log-cut.err)); against the export: $(sed 's/^k3 log-verify: //' log-cut-head.err)"
rm -rf custody-edited
cp -R custody custody-edited
cp log-edit.jsonl custody-edited/audit.log
rc "$K3" approve --data custody-edited --approval approval-r1.json >edited-write.json 2>edited-write.err
[ "$RC" = 4 ] && grep -q "does not verify" edited-write.err || fail "a data directory with an edited log accepted a write"
"$K3" getinfo --data custody-edited | jq -e '.log.ok == false' >/dev/null || fail "getinfo of the edited log"
ok "BREAKING: a data directory with an edited log: write refused (exit 4), getinfo says log ok false"

step "13. allowed hours"
python3 -I "$HERE/scenario/policy.py" --keys keys/keys-public.json --dest "$(cat a/dest-descriptor.txt)" \
    --hours closed --out policy-closed.toml
"$K3" init --data custody-closed --policy policy-closed.toml --log-key-file keys/log.secret.json
"$K3" addbatch --data custody-closed --plan a/plan.json >closed-add.json
CLOSED=$("$K3" getinfo --data custody-closed | jq -r .log.log_id)
for who in treasury-1 risk-1; do
    "$APPROVER" sign --key-file "keys/$who.secret.json" --policy policy-closed.toml --log-id "$CLOSED" --plan a/plan.json --batch 1 \
        --out "closed-$who.json" 2>/dev/null
    "$K3" approve --data custody-closed --approval "closed-$who.json" >/dev/null
done
rc "$K3" gate --data custody-closed --batch 1 --stage psbt >closed-gate.json 2>closed-gate.err
[ "$RC" = 3 ] && jq -e '(.error.data.reasons | length) == 1 and (.error.data.reasons[0] | startswith("allowed hours"))' \
    closed-gate.json >/dev/null || fail "the gate passed outside the allowed hours"
ok "BREAKING: window three hours ahead, real clock: $(jq -r '.error.data.reasons[0]' closed-gate.json)"
AT=$(python3 -I -c 'import datetime as d; print((d.datetime.now(d.timezone.utc) + d.timedelta(hours=3)).strftime("%Y-%m-%dT%H:%M:%SZ"))')
"$K3" policy-eval --policy policy.toml --plan a/plan.json >eval-now.json 2>/dev/null || fail "policy-eval now"
rc "$K3" policy-eval --policy policy.toml --plan a/plan.json --at "$AT" >eval-later.json 2>/dev/null
[ "$RC" = 3 ] && jq -e '[.rules[] | select(.ok | not) | .rule] == ["allowed hours"]' eval-later.json >/dev/null ||
    fail "policy-eval three hours ahead"
ok "INVERSE: policy-eval of the run's policy: allowed now, refused at $AT (allowed hours)"

step "the audit log of the run"
jq -r '"   \(.seq) \(.time) \(.via) \(.event)" + (if .data.batch then " batch \(.data.batch)" else "" end)
       + (if .data.stage then " \(.data.stage)" else "" end) + (if .data.reason then ": \(.data.reason)" else "" end)' \
    custody/audit.log
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) fail "class $c has no case" ;;
    esac
done
echo "POC-K3 smoke: PASS ($OUT): batch 1 verified (txid $TXID), batches 2 and 3 refused over the cap; $N log entries"
