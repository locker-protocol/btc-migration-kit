#!/bin/sh
# The kit's index tables against those of btc-exposure-index's scanner, on one regtest chain.
#
# A Bitcoin Core 32.1 container of its own (kit-tables-diff-bitcoind, -blocksxor=0, REST on
# 127.0.0.1 only) plays the kit's scenarios (scenarios/build.py), syncs the kit's index, has the
# block of scenario 8 reorganised away, and mines 101 more blocks. At height H = tip - 100 (the
# reference exports a chain list only 100 blocks deep), the kit writes its tables with
# `bmk-facts index-tables`, and the reference scanner exports its best-chain list over RPC and
# scans copies of the node's block files whose regtest record magic is rewritten to mainnet's, as
# its own tests/old-vs-new/regtest.sh does. The three tables are compared record by record.
#
# The compact filter is checked on the same chain: built at H with `bmk-facts filter-build`, it
# joins facts read from the node's UTXO set (`bmk-facts utxos`: no history), each hit confirmed by
# the block the filter names, read over REST (`bmk-facts filter`); `bmk scan` then classifies both
# sets of facts. The same filter, split into a base and an update and listed in a manifest signed
# with a throwaway key, must give the same facts. The container, its volume and the copied cookie are removed at the end
# (KIT_KEEP=1 keeps the container).
#
#   KIT_DIFF_DATA=/some/work/dir BTC_INDEXER=/path/to/btc-indexer sh regtest/tables-diff.sh
#
# Expects target/release/bmk-facts (cargo build --release --workspace) and the reference scanner
# built with `cargo build --release --locked` in btc-exposure-index/btc-indexer.
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/.." && pwd)
DATA=${KIT_DIFF_DATA:?set KIT_DIFF_DATA to a work directory}
INDEXER=${BTC_INDEXER:?set BTC_INDEXER to the reference scanner, btc-indexer}
FACTS=${BMK_FACTS_BIN:-$KIT/target/release/bmk-facts}
BMK=${BMK_BIN:-$KIT/target/release/bmk}
PORT=${KIT_DIFF_PORT:-47653}
CORE_IMAGE=bitcoin/bitcoin:32.1
CORE=kit-tables-diff-bitcoind
VOL=kit-tables-diff-cookie
fail() { echo "tables-diff: FAIL: $*" >&2; exit 1; }
for tool in docker python3; do command -v "$tool" >/dev/null || fail "$tool is needed"; done
[ -x "$FACTS" ] && [ -x "$BMK" ] || fail "build the workspace first (cargo build --release --workspace)"
[ -x "$INDEXER" ] || fail "BTC_INDEXER is not an executable"
if docker ps -a --format '{{.Names}}' | grep -qx "$CORE"; then
    fail "a container named $CORE already exists; remove it first (docker rm -f $CORE)"
fi

RUN=$(date +%Y%m%d%H%M%S)
OUT=$DATA/run-$RUN
mkdir -p "$OUT"
COOKIE=$OUT/rpc-cookie
cleanup() {
    rm -f "$COOKIE"
    if [ "${KIT_KEEP:-0}" != 1 ]; then
        docker rm -f "$CORE" >/dev/null 2>&1 || true
        docker volume rm "$VOL" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

cli() { docker exec "$CORE" bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie "$@"; }

docker volume create "$VOL" >/dev/null
docker run --rm -v "$VOL:/cookie" --entrypoint sh "$CORE_IMAGE" -c 'chown bitcoin:bitcoin /cookie && chmod 755 /cookie'
docker run -d --name "$CORE" -p "127.0.0.1:$PORT:18443" -v "$VOL:/cookie" "$CORE_IMAGE" \
    -regtest -server=1 -rest=1 -txindex=1 -blocksxor=0 \
    -rpcbind=0.0.0.0 -rpcallowip=0.0.0.0/0 \
    -rpccookiefile=/cookie/.cookie -rpccookieperms=all \
    -fallbackfee=0.0002 -acceptnonstdtxn=1 -persistmempool=0 >/dev/null
i=0
until cli getblockcount >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -lt 120 ] || fail "bitcoind did not answer"
    sleep 1
done

export KIT_CORE_CONTAINER="$CORE"
KIT_RUN=$RUN python3 -I "$HERE/scenarios/build.py" build --out "$OUT" >"$OUT/build.log" 2>&1 ||
    fail "scenario build: $(tail -1 "$OUT/build.log")"
REST=http://127.0.0.1:$PORT
"$FACTS" index-sync --rest "$REST" --index-dir "$OUT/index" 2>"$OUT/sync-before.log" ||
    fail "index-sync before the reorganisation: $(tail -1 "$OUT/sync-before.log")"
"$FACTS" index-tables --index-dir "$OUT/index" --network regtest --out "$OUT/kit-before" 2>"$OUT/tables-before.log" ||
    fail "index-tables before the reorganisation: $(tail -1 "$OUT/tables-before.log")"
python3 -I "$HERE/scenarios/build.py" reorg --out "$OUT" >"$OUT/reorg.log" 2>&1 || fail "reorg: $(tail -1 "$OUT/reorg.log")"
cli generatetodescriptor 101 "raw(51)" >/dev/null
TIP=$(cli getblockcount)
H=$((TIP - 100))
"$FACTS" index-sync --rest "$REST" --index-dir "$OUT/index" 2>"$OUT/sync.log" ||
    fail "index-sync: $(tail -1 "$OUT/sync.log")"
for n in 1 2; do
    "$FACTS" index-tables --index-dir "$OUT/index" --network regtest --height "$H" --out "$OUT/kit-$n" \
        2>"$OUT/tables-$n.log" || fail "index-tables: $(tail -1 "$OUT/tables-$n.log")"
done

docker cp "$CORE:/cookie/.cookie" "$COOKIE" >/dev/null
chmod 600 "$COOKIE"
"$INDEXER" --export-chain-list "$REST/" "$COOKIE" "$H" "$OUT/chain-list.txt" >"$OUT/export.log" 2>&1 ||
    fail "the reference's chain export: $(tail -1 "$OUT/export.log")"

DESC=$OUT/custody-descriptors.json
"$FACTS" filter-build --index-dir "$OUT/index" --network regtest --height "$H" --out "$OUT/filter.bmkbf" \
    2>"$OUT/filter-build.log" || fail "filter-build: $(tail -1 "$OUT/filter-build.log")"
"$FACTS" utxos --rpc "$REST" --rpc-cookie "$COOKIE" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-utxos.json" 2>"$OUT/utxos.log" || fail "utxos: $(tail -1 "$OUT/utxos.log")"
"$FACTS" filter --filter "$OUT/filter.bmkbf" --facts "$OUT/facts-utxos.json" --need >"$OUT/need.txt" \
    2>"$OUT/need.log" || fail "filter --need: $(tail -1 "$OUT/need.log")"
"$FACTS" filter --filter "$OUT/filter.bmkbf" --facts "$OUT/facts-utxos.json" --rest "$REST" \
    --out "$OUT/facts-filter.json" 2>"$OUT/filter.log" || fail "filter: $(tail -1 "$OUT/filter.log")"
for m in utxos filter; do
    "$BMK" scan --network regtest --facts "$OUT/facts-$m.json" --descriptor-file "$DESC" \
        --out "$OUT/report-$m.json" 2>"$OUT/scan-$m.log" || fail "bmk scan refused the $m facts"
done
# The same filter as a base and an update, listed in a manifest signed with a throwaway key.
SPLIT=$((H - 15))
PUB=$OUT/published
mkdir -p "$PUB"
"$FACTS" filter-build --index-dir "$OUT/index" --network regtest --height "$((SPLIT - 1))" --out "$PUB/base.bmkbf" \
    2>"$OUT/base.log" || fail "filter-build of the base: $(tail -1 "$OUT/base.log")"
"$FACTS" filter-build --index-dir "$OUT/index" --network regtest --from "$SPLIT" --height "$H" \
    --out "$PUB/update.bmkbf" 2>"$OUT/update.log" || fail "filter-build of the update: $(tail -1 "$OUT/update.log")"
KEY=$OUT/publisher-key.hex
(umask 077 && python3 -I -c 'import os; print(os.urandom(32).hex())' >"$KEY")
"$FACTS" filter-manifest --dir "$PUB" --file base.bmkbf --file update.bmkbf --secret-key-file "$KEY" \
    2>"$OUT/manifest.log" || fail "filter-manifest: $(tail -1 "$OUT/manifest.log")"
rm -f "$KEY"
PUBLISHER=$(sed -n 's/.* signed by \([0-9a-f]\{64\}\),.*/\1/p' "$OUT/manifest.log")
[ -n "$PUBLISHER" ] || fail "the manifest log names no publisher key"
"$FACTS" filter --manifest "$PUB/manifest.json" --publisher-key "$PUBLISHER" --facts "$OUT/facts-utxos.json" \
    --rest "$REST" --out "$OUT/facts-manifest.json" 2>"$OUT/filter-manifest.log" ||
    fail "filter --manifest: $(tail -1 "$OUT/filter-manifest.log")"
rm -f "$COOKIE"
cli stop >/dev/null
docker wait "$CORE" >/dev/null
docker cp "$CORE:/home/bitcoin/.bitcoin/regtest/blocks" "$OUT/node-blocks" >/dev/null

python3 -I "$HERE/tables-diff.py" magic "$OUT/node-blocks" "$OUT/scan-blocks"
"$INDEXER" --scan-blocks "$OUT/scan-blocks" "$OUT/reference" "$OUT/chain-list.txt" >"$OUT/scan.log" 2>&1 ||
    fail "the reference's scan: $(tail -1 "$OUT/scan.log")"

python3 -I "$HERE/tables-diff.py" compare --run "$OUT" --height "$H"
