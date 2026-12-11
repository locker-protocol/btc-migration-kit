#!/bin/sh
# POC-K0 smoke test: the scan without a node, end to end, on signet.
#
#   K0_DATA=/some/dir sh pocs/poc-k0/smoke.sh
#
# 1. Light mode: the kit's scan fed by two public Esplora servers (they see every
#    address of the list; the report says so).
# 2. Filter mode: a block range read once and checked against its hashes, a
#    compact filter built from it, the same addresses checked locally; a hit is
#    confirmed by reading the one block the filter points to.
# 3. Size and false positive rate of the filter, and the mainnet estimate.
#
# Asks public signet servers about public signet addresses only. Needs cargo and jq.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
# One heavy job at a time on this machine: the shared lock, released on exit even on failure.
# A caller that already holds it exports TRAVAIL_LOURD_HELD=1.
. "$HERE/../lib/travail-lourd.sh"
heavy_lock "POC-K0 smoke (signet)"
DATA=${K0_DATA:-${TMPDIR:-/tmp}/bmk-poc-k0}
mkdir -p "$DATA"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$DATA/target}"
# IPv4 only unless told otherwise (K0_IP=any): where IPv6 routes nowhere, every new
# connection would first wait for the connect timeout.
export K0_IP="${K0_IP:-v4}"
cargo build --release -j 4 --manifest-path "$HERE/Cargo.toml"
K0="$CARGO_TARGET_DIR/release/k0"

M=https://mempool.space/signet/api
B=https://blockstream.info/signet/api
FROM=333800
TO=334299
ADDR="$HERE/addresses-signet.txt"
FILTER="$DATA/signet-$FROM-$TO.bmkxf"

"$K0" light-scan --network signet --addresses "$ADDR" --esplora "$M" --esplora "$B" \
    --facts-out "$DATA/light-facts.json" --crosscheck-out "$DATA/light-crosscheck.json" \
    --out "$DATA/light-report.json"
"$K0" blocks --esplora "$M" --esplora "$B" --from "$FROM" --to "$TO" --cache "$DATA/cache-signet"
"$K0" build-filter --network signet --cache "$DATA/cache-signet" --from "$FROM" --to "$TO" \
    --out "$FILTER" --stats "$DATA/filter-stats.json"
# The same range built a second time: the filter must be the same bytes (a publisher's filter can
# then be rebuilt and compared by anyone holding the same blocks).
"$K0" build-filter --network signet --cache "$DATA/cache-signet" --from "$FROM" --to "$TO" \
    --out "$FILTER.again" --stats "$DATA/filter-stats-again.json"
# Two hostile filter files: a header whose cell width cannot be read, and a truncated file.
python3 -I -c 'import sys; b = bytearray(open(sys.argv[1], "rb").read()); i = 9 + b[8]; b[i] = 200; open(sys.argv[2], "wb").write(b)' \
    "$FILTER" "$DATA/hostile-width.bmkxf"
head -c 1000 "$FILTER" > "$DATA/hostile-truncated.bmkxf"
set +e
"$K0" check --filter "$DATA/hostile-width.bmkxf" --addresses "$ADDR" --esplora "$M" --out "$DATA/hostile-width.json" \
    > "$DATA/hostile-width.log" 2>&1
HOSTILE_WIDTH=$?
"$K0" check --filter "$DATA/hostile-truncated.bmkxf" --addresses "$ADDR" --esplora "$M" --out "$DATA/hostile-truncated.json" \
    > "$DATA/hostile-truncated.log" 2>&1
HOSTILE_TRUNCATED=$?
set -e
"$K0" check --filter "$FILTER" --addresses "$ADDR" --esplora "$M" --out "$DATA/filter-check.json"
"$K0" bench --entries 1000000 --queries 10000000 --filter "$FILTER" --stats "$DATA/filter-stats.json" \
    --out "$DATA/bench.json"

fails=0
classes=""
check() { # check <CLASS: label> <file> <jq expression>
    if jq -e "$3" "$2" >/dev/null; then echo "PASS $1"; else echo "FAIL $1"; fails=$((fails + 1)); fi
    classes="$classes ${1%%:*}"
}
check_cmd() { # check_cmd <CLASS: label> <command...>: passes when the command succeeds
    label=$1
    shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; fails=$((fails + 1)); fi
    classes="$classes ${label%%:*}"
}
addr() { # the address of the list line tagged with a kind
    grep -E "# $1( |$)" "$ADDR" | awk '{print $1}'
}
SPENT=$(addr spent-p2wpkh)
NEVER=$(addr never-spent-p2wpkh)
TAPROOT=$(addr taproot)
DERIVED=$(addr derived-only)

R="$DATA/light-report.json"
X="$DATA/light-crosscheck.json"
F="$DATA/filter-check.json"
check "DERIVED: light: the report names the server that answered and the one that cross-checked" "$R" \
    '.facts.source | test("Answered by https://mempool.space/signet/api") and test("cross-checked with https://blockstream.info/signet/api")'
check "PASSING: light: the report warns that the remote servers saw every address" "$R" \
    '.warnings | any(test("^remote servers: mempool.space and blockstream.info each received the [0-9]+ addresses"))'
check "BREAKING: light: history is partial, so no output is EXPOSED_ON_SPEND" "$R" \
    '.facts.history == "partial" and ([.outputs[] | select(.level == "EXPOSED_ON_SPEND")] | length == 0)'
check "NEUTRAL: light: the server asked changes nothing, the two servers agree on every address" "$X" '.addresses_where_all_servers_agree == .addresses'
check "PASSING: light: P2TR outputs are EXPOSED_AT_REST (structural)" "$R" \
    '[.outputs[] | select(.script_type == "p2tr")] | length > 0 and all(.level == "EXPOSED_AT_REST")'
check "PASSING: light: an address spent from is EXPOSED_AT_REST by its spend count" "$R" \
    "[.outputs[] | select(.address == \"$SPENT\")] | length > 0 and all(.level == \"EXPOSED_AT_REST\" and any(.evidence[]; .rule == \"own_spend_count\"))"
check "BREAKING: light: a never-spent P2WPKH address is UNDETERMINED (BIP 362, partial history)" "$R" \
    "[.outputs[] | select(.address == \"$NEVER\")] | length > 0 and all(.level == \"UNDETERMINED\")"
check "NEUTRAL: filter: no request carried an address or a commitment" "$F" \
    '.privacy.addresses_sent == 0 and .privacy.requests_carrying_an_address_or_commitment == 0 and (.privacy.paths_asked | all(test("^/block/[0-9a-f]{64}/raw$")))'
check "PASSING: filter: the spent address is found, and the hit confirmed in the block read" "$F" \
    "[.addresses[] | select(.address == \"$SPENT\")][0] | .level == \"EXPOSED_AT_REST\" and any(.filter_lookups[]; .confirmation == \"confirmed in the block read\")"
check "BREAKING: filter: the never-spent address is absent from the filter and stays UNDETERMINED" "$F" \
    "[.addresses[] | select(.address == \"$NEVER\")][0] | .level == \"UNDETERMINED\" and all(.filter_lookups[]; .filter == \"absent\" or (.confirmation | test(\"false positive\")))"
check "INVERSE: filter: the taproot address is EXPOSED_AT_REST with no lookup (structural, not from the filter)" "$F" \
    "[.addresses[] | select(.address == \"$TAPROOT\")][0] | .level == \"EXPOSED_AT_REST\" and (.filter_lookups | length == 0)"
# The decisive case: never skipped. A list without its derived-only line fails here.
check_cmd "PASSING: the address list holds the derived-only case" test -n "$DERIVED"
check "PASSING: filter: a key published by another script is found locally; the light mode cannot see it" "$F" \
    "[.addresses[] | select(.address == \"$DERIVED\")][0] | .level == \"EXPOSED_AT_REST\" and any(.evidence[]; .rule == \"derived\")"
check "INVERSE: light: the same address is UNDETERMINED from the address-indexed servers" "$R" \
    "[.outputs[] | select(.address == \"$DERIVED\")] | length > 0 and all(.level == \"UNDETERMINED\")"
check "DERIVED: bench: no member is ever missed, and the false positive rate is near 2^-fp_bits" "$DATA/bench.json" \
    '.synthetic | all(.members_missed_or_wrong_value == 0 and .false_positive_rate < 1.5 * .expected_rate and .false_positive_rate > 0.5 * .expected_rate)'
check "DERIVED: bench: the chain filter's false positive rate is near 2^-fp_bits" "$DATA/bench.json" \
    '.chain_filter.false_positive_rate < 1.5 * pow(2; -.chain_filter.fp_bits)'
check_cmd "DERIVED: the filter built twice from the same blocks is the same bytes" cmp "$FILTER" "$FILTER.again"
check_cmd "BREAKING: a filter whose header names an unreadable cell width is refused, not a crash" \
    sh -c "[ $HOSTILE_WIDTH -eq 1 ] && grep -q 'filter file: ' '$DATA/hostile-width.log' && ! grep -q panicked '$DATA/hostile-width.log'"
check_cmd "BREAKING: a truncated filter file is refused" \
    sh -c "[ $HOSTILE_TRUNCATED -eq 1 ] && grep -q 'filter file: truncated' '$DATA/hostile-truncated.log'"
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) echo "FAIL class $c has no case"; fails=$((fails + 1)) ;;
    esac
done

echo "outputs in $DATA"
if [ "$fails" -ne 0 ]; then
    echo "smoke: $fails check(s) failed"
    exit 1
fi
echo "smoke: all checks passed"
