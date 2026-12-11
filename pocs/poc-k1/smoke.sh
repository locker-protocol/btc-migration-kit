#!/bin/sh
# POC-K1 smoke test: the exposure scan with a node, on regtest, end to end.
#
#   K1_DATA=/some/work/dir sh pocs/poc-k1/smoke.sh
#
# Builds the POC and the kit's own bmk, starts (or reuses) the two containers, plays the eight
# scenarios on a fresh set of wallets, writes chain facts from the local index (full mode) and
# from electrs (light mode, with and without neighbour scripts), scans them with the kit's bmk
# unchanged, and checks every output's level. Every check is named by its class (PASSING, BREAKING,
# NEUTRAL, INVERSE, DERIVED). The containers are stopped at the end (docker stop; K1_KEEP=1 keeps them).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/../.." && pwd)
DATA=${K1_DATA:?set K1_DATA to a work directory}
REST=http://127.0.0.1:${K1_RPC_PORT:-47443}
ELECTRUM=127.0.0.1:${K1_ELECTRUM_PORT:-47401}
K1=$HERE/target/release/k1
BMK=$HERE/target/kit/release/bmk

fail() { echo "POC-K1 smoke: FAIL: $*" >&2; exit 1; }
fails=0
classes=""
check() { # check <CLASS: label> <command...>: the command must succeed
    label=$1
    shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; fails=$((fails + 1)); fi
    classes="$classes ${label%%:*}"
}
for tool in cargo docker jq python3; do command -v "$tool" >/dev/null || fail "$tool is needed"; done
# One heavy job at a time on this machine: the shared lock, released on exit even on failure.
# A caller that already holds it exports TRAVAIL_LOURD_HELD=1.
. "$HERE/../lib/travail-lourd.sh"
heavy_lock "POC-K1 smoke (regtest, poc-k1-*)"

cargo build --release -j 4 --manifest-path "$HERE/Cargo.toml"
cargo build --release --locked -j 4 --manifest-path "$KIT/Cargo.toml" -p bmk-cli --target-dir "$HERE/target/kit"
sh "$HERE/containers.sh" up

RUN=$(date +%Y%m%d%H%M%S)
OUT=$DATA/run-$RUN
mkdir -p "$OUT"
DESC=$OUT/custody-descriptors.json
K1_RUN=$RUN python3 -I "$HERE/scenarios/build.py" build --out "$OUT"
STALE=$(jq -r .stale_block "$OUT/state.json")
SPEND=$(jq -r .reorged_spend "$OUT/state.json")
S8=$(jq -r '.[] | select(.scenario == 8) | .script_pubkey' "$OUT/expected.json")

scan() {
    "$BMK" scan --network regtest --facts "$OUT/facts-$1.json" --descriptor-file "$DESC" \
        --out "$OUT/report-$1.json" 2>"$OUT/scan-$1.log" || fail "bmk scan refused the $1 facts"
}

# Before the reorganisation the spend of scenario 8 is confirmed at the tip: both modes see it.
"$K1" full --rest "$REST" --index-dir "$DATA/index" --descriptor-file "$DESC" \
    --out "$OUT/facts-before-full.json" 2>"$OUT/full-before.log"
"$K1" light --electrum "$ELECTRUM" --wait-tip "$STALE" --descriptor-file "$DESC" \
    --out "$OUT/facts-before-light.json" 2>"$OUT/light-before.log"
scan before-full
scan before-light
for m in before-full before-light; do
    check "INVERSE: $m: before the reorganisation the output of scenario 8 is spent, so not reported" \
        jq -e --arg s "$S8" '[.outputs[] | select(.script_pubkey == $s)] | length == 0' "$OUT/report-$m.json"
done
check "INVERSE: before-full: scenario 8's spend is counted while its block is in the best chain" \
    jq -e --arg s "$S8" '[.scripts[] | select(.script_pubkey == $s and .spend_count == 1)] | length == 1' \
    "$OUT/facts-before-full.json"
check "INVERSE: before-light: scenario 8's spend is in the history while its block is in the best chain" \
    jq -e --arg t "$SPEND" '[.transactions[].txid] | index($t) != null' "$OUT/facts-before-light.json"

python3 -I "$HERE/scenarios/build.py" reorg --out "$OUT"
TIP=$(jq -r .tip "$OUT/state.json")
PENDING=$(jq -r .mempool_spend "$OUT/state.json")

"$K1" full --rest "$REST" --index-dir "$DATA/index" --descriptor-file "$DESC" \
    --out "$OUT/facts-full.json" 2>"$OUT/full.log"
check "DERIVED: the local index reports the stale block it dropped" grep -q "dropped height .* block $STALE" "$OUT/full.log"
"$K1" light --electrum "$ELECTRUM" --wait-tip "$TIP" --descriptor-file "$DESC" \
    --out "$OUT/facts-light.json" 2>"$OUT/light.log"
"$K1" light --no-neighbours --electrum "$ELECTRUM" --wait-tip "$TIP" --descriptor-file "$DESC" \
    --out "$OUT/facts-light-bare.json" 2>"$OUT/light-bare.log"
for m in full light light-bare; do
    scan "$m"
    check "BREAKING: $m: neither the reorganised spend nor the unconfirmed one is in the facts" \
        jq -e --arg t "$SPEND" --arg u "$PENDING" '[.transactions[].txid] | (index($t) == null and index($u) == null)' \
        "$OUT/facts-$m.json"
done
check "NEUTRAL: light: the unconfirmed spend was seen and ignored, it changes no fact" \
    jq -e '.source | test("[1-9][0-9]* unconfirmed history entries ignored")' "$OUT/facts-light.json"

cat "$OUT/full-before.log" "$OUT/full.log" "$OUT/light.log" "$OUT/light-bare.log"
if python3 -I "$HERE/scenarios/check.py" "$OUT" > "$OUT/check.log"; then :; else fails=$((fails + 1)); fi
cat "$OUT/check.log"
classes="$classes $(sed -nE 's/^(PASS|FAIL) ([A-Z]+):.*/\2/p' "$OUT/check.log" | tr '\n' ' ')"
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) echo "FAIL class $c has no case"; fails=$((fails + 1)) ;;
    esac
done
if [ "${K1_KEEP:-0}" != 1 ]; then
    docker stop poc-k1-electrs poc-k1-bitcoind >/dev/null
fi
if [ "$fails" -ne 0 ]; then
    echo "POC-K1 smoke: $fails check(s) failed ($OUT)"
    exit 1
fi
echo "POC-K1 smoke: PASS ($OUT)"
