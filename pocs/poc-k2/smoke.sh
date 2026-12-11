#!/bin/sh
# POC-K2 smoke test: a migration signed offline, on regtest, end to end.
#
#   K2_DATA=/some/work/dir [K2_EXTERNAL_SIGNER="sh /path/to/signer.sh"] [K2_OWN_NODE=1] sh pocs/poc-k2/smoke.sh
#
# The regtest node is POC-K1's (poc-k1-bitcoind) when it runs, else this POC's own (containers.sh,
# poc-k2-bitcoind); K2_OWN_NODE=1 forces the latter.
#
# 1. Test keys for a new run; a wallet with exposed outputs funded on the regtest node of POC-K1
#    (or on this POC's own node, started when that one is not running).
# 2. Scan before: chain facts from POC-K1's full mode (local index over REST, history complete),
#    classified by the kit's own bmk, built from the kit's sources and unchanged.
# 3. Plan (exposed outputs first, fresh P2WPKH destinations), unsigned PSBT v0, animated UR QR:
#    text parts and PNG frames, the frames read back by a QR reader, decoded with two frames lost.
# 4. Signed by Bitcoin Core's wallet (walletprocesspsbt) and, when K2_EXTERNAL_SIGNER is set, by
#    that signer too, whose answer comes back as UR frames. Each answer is finalised by k2, which
#    keeps only signatures it verified, and checked against the plan; both pass testmempoolaccept.
#    Tampered answers are refused.
# 5. Probes: small PSBTs showing what the external signer accepts and refuses; the default PSBT
#    of Bitcoin Core 32 (version 2), which k2 refuses too; one hostile UR frame refused by the bound.
# 6. The external signer's transaction (or Core's) is broadcast and mined; scan after; k2 after
#    checks that the funds arrived, the old outputs are gone and the totals per level moved.
#
# K2_EXTERNAL_SIGNER is a command called as
#   $K2_EXTERNAL_SIGNER sign  KEYS_SECRET REQUEST_PARTS RESPONSE_PARTS REPORT
#   $K2_EXTERNAL_SIGNER probe KEYS_SECRET PROBES_DIR REPORT
# where the parts files hold one UR part per line (crypto-psbt), and probe exits 0 only when every
# probe behaved as the signer's own rules say.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/../.." && pwd)
DATA=${K2_DATA:?set K2_DATA to a work directory}
T=$HERE/target
K2=$T/release/k2
BMK=$T/kit/release/bmk
K1=$T/k1/release/k1
NODE="python3 -I $HERE/scenario/node.py"

fail() { echo "POC-K2 smoke: FAIL: $*" >&2; exit 1; }
# Every check that passed is printed with its class (PASSING, BREAKING, NEUTRAL, INVERSE, DERIVED); a
# failed one stops the run (later steps need it).
classes=""
pass() { echo "PASS $1"; classes="$classes ${1%%:*}"; }
idle() { :; }
step() { echo "== $*"; }
for tool in cargo docker jq python3 cmp; do command -v "$tool" >/dev/null || fail "$tool is needed"; done
# One heavy job at a time on this machine: the shared lock, released on exit even on failure.
# A caller that already holds it exports TRAVAIL_LOURD_HELD=1.
. "$HERE/../lib/travail-lourd.sh"
heavy_lock "POC-K2 smoke (regtest)"

step "build: k2, the kit's bmk, POC-K1's k1 (into $T, --locked for the last two)"
idle
cargo build --release -j 4 --manifest-path "$HERE/Cargo.toml"
idle
cargo build --release --locked -j 4 --manifest-path "$KIT/Cargo.toml" -p bmk-cli --target-dir "$T/kit"
idle
cargo build --release --locked -j 4 --manifest-path "$KIT/pocs/poc-k1/Cargo.toml" --target-dir "$T/k1"

if [ -z "${K2_OWN_NODE:-}" ] && [ "$(docker inspect -f '{{.State.Running}}' poc-k1-bitcoind 2>/dev/null)" = "true" ]; then
    K2_CORE_CONTAINER=poc-k1-bitcoind
    REST=http://127.0.0.1:${K1_RPC_PORT:-47443}
else
    sh "$HERE/containers.sh" up
    K2_CORE_CONTAINER=poc-k2-bitcoind
    REST=http://127.0.0.1:${K2_RPC_PORT:-47543}
fi
export K2_CORE_CONTAINER
step "node: $K2_CORE_CONTAINER, REST $REST"

RUN=$(date +%Y%m%d%H%M%S)
OUT=$DATA/run-$RUN
INDEX=$DATA/index-$K2_CORE_CONTAINER
mkdir -p "$OUT"
cd "$OUT"

step "1. test keys and the funded scenario (run $RUN)"
"$K2-testkeys" --run "$RUN" --out-dir "$OUT"
$NODE fund --keys-secret keys-secret.json --watch watch-descriptors.json --out "$OUT"

step "2. scan before"
idle
"$K1" full --rest "$REST" --index-dir "$INDEX" --descriptor-file watch-descriptors.json --out facts-before.json 2>k1-before.log
tail -1 k1-before.log
"$BMK" scan --network regtest --facts facts-before.json --descriptor-file watch-descriptors.json --out report-before.json \
    2>scan-before.log || fail "bmk scan refused the facts"
python3 -I -c '
import json, sys
s = json.load(open("scenario.json")); r = json.load(open("report-before.json"))
got = {o["outpoint"]: o["level"] for o in r["outputs"]}
bad = [o["label"] for o in s["outputs"] if got.get(o["outpoint"]) != o["expected"]]
if bad or len(got) != len(s["outputs"]):
    sys.exit("levels not as expected: %s" % bad)
print("levels as expected for the %d outputs of the scenario" % len(got))
' || fail "scan before"
pass "PASSING: scan before: every output of the scenario at its expected level"

step "3. plan, PSBT v0, animated UR QR"
DEST=$(jq -r '[.descriptors[] | select((.desc | startswith("wpkh(")) and (.internal | not)) | .desc][0]' watch-descriptors.json)
TRDEST=$(jq -r '[.descriptors[] | select((.desc | startswith("tr(")) and (.internal | not)) | .desc][0]' watch-descriptors.json)
if "$K2" plan --report report-before.json --facts facts-before.json --descriptor-file watch-descriptors.json \
    --dest-descriptor "$TRDEST" --out plan-tr.json 2>plan-tr.log; then
    fail "a P2TR destination was accepted"
fi
grep -q "P2TR and other types are refused" plan-tr.log || fail "the P2TR destination was refused for another reason"
pass "BREAKING: plan: a P2TR destination is refused, by name"
"$K2" plan --report report-before.json --facts facts-before.json --descriptor-file watch-descriptors.json \
    --dest-descriptor "$DEST" --feerate 2 --max-fee 20000 --out plan.json
PLAN_TXID=$(jq -r .txid plan.json)
[ "$(jq '.inputs | length' plan.json)" = 3 ] && [ "$(jq '.kept | length' plan.json)" = 1 ] || fail "the plan should move 3 outputs and keep 1"
pass "PASSING: plan: the 3 exposed outputs move, the fourth is kept"
"$K2" psbt --plan plan.json --rest "$REST" --out unsigned.psbt
[ "$("$K2" psbt-version --psbt unsigned.psbt)" = 0 ] || fail "the PSBT is not version 0"
pass "DERIVED: the unsigned PSBT is version 0"
"$K2" ur-encode --psbt unsigned.psbt --out-parts request-parts.txt --frames-dir request-frames --extra 24
"$K2" ur-scan --frames-dir request-frames --out request-scanned.txt
tr 'a-z' 'A-Z' <request-parts.txt | cmp -s - request-scanned.txt || fail "the QR frames do not read back as the parts"
pass "PASSING: the request's QR frames read back by a QR reader as its UR parts"
"$K2" ur-decode --parts request-scanned.txt --drop 1,3 --out request-decoded.psbt
cmp -s unsigned.psbt request-decoded.psbt || fail "the PSBT decoded from the frames differs"
pass "BREAKING: two frames lost, the fountain decoder still rebuilds the PSBT byte for byte"

step "4a. software signer: Bitcoin Core's wallet"
$NODE core-sign --keys-secret keys-secret.json --psbt request-decoded.psbt --out core-signed.psbt
"$K2" finalize --plan plan.json --unsigned unsigned.psbt --signed core-signed.psbt --out-tx final-core.hex \
    --out-report check-core.json
$NODE accept --tx final-core.hex >accept-core.json
pass "PASSING: Bitcoin Core's signature, finalised from checked signatures only, passes testmempoolaccept"
# The other direction: the signed answer as UR frames back to the kit, one frame lost.
"$K2" ur-encode --psbt core-signed.psbt --out-parts core-answer-parts.txt --frames-dir core-answer-frames --extra 8
"$K2" ur-scan --frames-dir core-answer-frames --out core-answer-scanned.txt
"$K2" ur-decode --parts core-answer-scanned.txt --drop 2 --out core-answer-decoded.psbt
cmp -s core-signed.psbt core-answer-decoded.psbt || fail "the signed answer does not come back through the frames"
pass "INVERSE: the signed answer goes back as UR frames and decodes to the same bytes, one frame lost"
BROADCAST=final-core.hex
SIGNED=core-signed.psbt
if [ -n "${K2_EXTERNAL_SIGNER:-}" ]; then
    step "4b. external signer, over UR QR both ways"
    idle
    $K2_EXTERNAL_SIGNER sign "$OUT/keys-secret.json" "$OUT/request-scanned.txt" "$OUT/response-parts.txt" \
        "$OUT/external-sign.json" || fail "the external signer did not sign"
    "$K2" ur-frames --parts response-parts.txt --frames-dir response-frames
    "$K2" ur-scan --frames-dir response-frames --out response-scanned.txt
    cmp -s response-parts.txt response-scanned.txt || fail "the answer's frames do not read back as its parts"
    "$K2" ur-decode --parts response-scanned.txt --drop 2 --out external-signed.psbt
    "$K2" finalize --plan plan.json --unsigned unsigned.psbt --signed external-signed.psbt \
        --out-tx final-external.hex --out-report check-external.json
    $NODE accept --tx final-external.hex >accept-external.json
    pass "PASSING: the external signer's answer, over UR both ways, finalised and accepted by the node"
    BROADCAST=final-external.hex
    SIGNED=external-signed.psbt
fi
for f in check-core.json check-external.json; do
    [ -f "$f" ] || continue
    [ "$(jq -r .txid "$f")" = "$PLAN_TXID" ] || fail "$f: another txid than the plan's"
    pass "DERIVED: $f: the finalised transaction has the plan's txid"
done
if [ -z "${K2_EXTERNAL_SIGNER:-}" ]; then
    echo "NOTE no K2_EXTERNAL_SIGNER: only Bitcoin Core signed in this run; no second signer is proven"
fi

step "4c. tampered answers are refused"
"$K2" tamper --psbt "$SIGNED" --out tampered-output.psbt --what output
if "$K2" finalize --plan plan.json --unsigned unsigned.psbt --signed tampered-output.psbt --out-tx x.hex \
    --out-report check-tampered-output.json 2>tampered-output.log; then fail "a changed output was accepted"; fi
grep -q "the signer returned another transaction" tampered-output.log || fail "changed output: wrong refusal"
pass "BREAKING: an answer with a changed output is refused"
"$K2" tamper --psbt "$SIGNED" --out tampered-sig.psbt --what tap-sig
if "$K2" finalize --plan plan.json --unsigned unsigned.psbt --signed tampered-sig.psbt --out-tx x.hex \
    --out-report check-tampered-sig.json 2>tampered-sig.log; then fail "a broken signature was accepted"; fi
grep -q "Schnorr signature valid for the plan's sighash" tampered-sig.log || fail "broken signature: wrong refusal"
pass "BREAKING: an answer with a broken Schnorr signature is refused"
[ ! -f x.hex ] || fail "a refused transaction was written"
pass "NEUTRAL: the two refusals wrote no transaction"

step "5. probes (before the broadcast: the v2 PSBT reads the plan's unspent outputs)"
"$K2" probes --keys keys-public.json --out-dir probes
$NODE core-v2 --plan plan.json --out probes/p16-core-default-v2.psbt
[ "$("$K2" psbt-version --psbt probes/p16-core-default-v2.psbt)" = 2 ] || fail "Core's default PSBT is not version 2"
pass "DERIVED: Bitcoin Core 32's default PSBT is version 2"
"$K2" ur-encode --psbt probes/p16-core-default-v2.psbt --out-parts v2-parts.txt 2>/dev/null
if "$K2" ur-decode --parts v2-parts.txt --out v2.psbt 2>v2.log; then fail "k2 read a PSBT v2"; fi
grep -q "PSBT version 2" v2.log || fail "the v2 PSBT was refused for another reason"
pass "BREAKING: k2 refuses a PSBT version 2, by name"
"$K2" ur-bound-probe --count 4000000000 --bounded-only 2>bound.log
grep -q "more than the 10000 accepted" bound.log || fail "the hostile frame was not refused by the bound"
pass "BREAKING: one hostile UR frame announcing 4 000 000 000 fragments is refused by the bound"
if [ -n "${K2_EXTERNAL_SIGNER:-}" ]; then
    idle
    $K2_EXTERNAL_SIGNER probe "$OUT/keys-secret.json" "$OUT/probes" "$OUT/external-probes.json" ||
        fail "the external signer's probes did not behave as its rules say"
    pass "DERIVED: the external signer's probes behave as its own rules say"
fi

step "6. broadcast $BROADCAST, mine, scan after"
TXID=$($NODE send --tx "$BROADCAST")
[ "$TXID" = "$PLAN_TXID" ] || fail "the node returned another txid"
pass "DERIVED: the node returns the plan's txid"
$NODE mine --n 1 >/dev/null
[ "$($NODE confirmations --txid "$TXID")" -ge 1 ] || fail "not confirmed"
pass "PASSING: the migration is confirmed"
"$K1" full --rest "$REST" --index-dir "$INDEX" --descriptor-file watch-descriptors.json --out facts-after.json 2>k1-after.log
"$BMK" scan --network regtest --facts facts-after.json --descriptor-file watch-descriptors.json --out report-after.json \
    2>scan-after.log || fail "bmk scan refused the facts after"
"$K2" after --plan plan.json --before report-before.json --after report-after.json --txid "$TXID" --out after.json

pass "PASSING: after: the funds arrived, the old outputs are gone, the totals per level moved"
grep -q '"a kept output did not move and kept its level"' after.json || fail "after: no check of the kept output"
jq -e '[.checks[] | select(.check == "a kept output did not move and kept its level")] | length > 0 and all(.ok)' after.json >/dev/null ||
    fail "after: the kept output moved"
pass "NEUTRAL: after: the kept output did not move and kept its level"
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) fail "class $c has no case" ;;
    esac
done
if [ "$K2_CORE_CONTAINER" = poc-k2-bitcoind ] && [ "${K2_KEEP:-0}" != 1 ]; then
    docker stop poc-k2-bitcoind >/dev/null
fi
echo "POC-K2 smoke: PASS ($OUT); txid $TXID, broadcast $BROADCAST"
