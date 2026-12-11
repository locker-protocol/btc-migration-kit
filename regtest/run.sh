#!/bin/sh
# The kit's regtest scenarios (study, section 3.7): Bitcoin Core 32.1 and electrs 0.12.0 in the
# containers kit-regtest-bitcoind and kit-regtest-electrs (127.0.0.1 only), the nine scenarios played
# on new wallets, facts written by bmk-facts in its three node modes (full: a local index over Core's
# REST interface; light: electrs, with and without neighbour scripts; utxo-set: scantxoutset over
# RPC), every output's level checked by bmk scan and by the reference implementation. A
# reorganisation and an unconfirmed spend are played. The containers are stopped at the end
# (KIT_KEEP=1 keeps them).
#
#   KIT_REGTEST_DATA=/some/work/dir sh regtest/run.sh
#
# Expects target/release/bmk and target/release/bmk-facts (cargo build --release --workspace).
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/.." && pwd)
DATA=${KIT_REGTEST_DATA:?set KIT_REGTEST_DATA to a work directory}
REST=http://127.0.0.1:${KIT_RPC_PORT:-47643}
ELECTRUM=127.0.0.1:${KIT_ELECTRUM_PORT:-47601}
BMK=${BMK_BIN:-$KIT/target/release/bmk}
FACTS=${BMK_FACTS_BIN:-$KIT/target/release/bmk-facts}
fails=0
classes=""
fail() { echo "regtest: FAIL: $*" >&2; exit 1; }
check() { # check <CLASS: label> <command...>
    label=$1
    shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; fails=$((fails + 1)); fi
    classes="$classes ${label%%:*}"
}
for tool in docker jq python3; do command -v "$tool" >/dev/null || fail "$tool is needed"; done
[ -x "$BMK" ] && [ -x "$FACTS" ] || fail "build the workspace first (cargo build --release --workspace)"
sh "$HERE/containers.sh" up
trap 'rm -f "${OUT:-/nonexistent}/rpc-cookie"; [ "${KIT_KEEP:-0}" = 1 ] || docker stop kit-regtest-electrs kit-regtest-bitcoind >/dev/null 2>&1 || true' EXIT

RUN=$(date +%Y%m%d%H%M%S)
OUT=$DATA/run-$RUN
mkdir -p "$OUT"
DESC=$OUT/custody-descriptors.json
KIT_RUN=$RUN python3 -I "$HERE/scenarios/build.py" build --out "$OUT"
STALE=$(jq -r .stale_block "$OUT/state.json")
SPEND=$(jq -r .reorged_spend "$OUT/state.json")
S8=$(jq -r '.[] | select(.scenario == 8) | .script_pubkey' "$OUT/expected.json")

scan() {
    "$BMK" scan --network regtest --facts "$OUT/facts-$1.json" --descriptor-file "$DESC" \
        --out "$OUT/report-$1.json" 2>"$OUT/scan-$1.log" || fail "bmk scan refused the $1 facts"
}

"$FACTS" full --rest "$REST" --index-dir "$DATA/index" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-before-full.json" 2>"$OUT/full-before.log" || fail "bmk-facts full: $(tail -1 "$OUT/full-before.log")"
"$FACTS" light --electrum "$ELECTRUM" --network regtest --wait-tip "$STALE" --descriptor-file "$DESC" \
    --out "$OUT/facts-before-light.json" 2>"$OUT/light-before.log" || fail "bmk-facts light: $(tail -1 "$OUT/light-before.log")"
scan before-full
scan before-light
for m in before-full before-light; do
    check "INVERSE: $m: before the reorganisation the output of scenario 8 is spent, so not reported" \
        jq -e --arg s "$S8" '[.outputs[] | select(.script_pubkey == $s)] | length == 0' "$OUT/report-$m.json"
done
check "INVERSE: before-full: scenario 8's spend is counted while its block is in the best chain" \
    jq -e --arg s "$S8" '[.scripts[] | select(.script_pubkey == $s and .spend_count == 1)] | length == 1' "$OUT/facts-before-full.json"
check "DERIVED: light: every listed transaction was checked by a Merkle proof against its block header" \
    jq -e '.provenance.merkle_proofs_checked == (.transactions | length) and .provenance.merkle_proofs_checked > 0' "$OUT/facts-before-light.json"
check "NEUTRAL: full: the node was asked about no script (whole blocks only)" \
    jq -e '.provenance.scripts_asked == 0 and .provenance.mode == "full"' "$OUT/facts-before-full.json"

python3 -I "$HERE/scenarios/build.py" reorg --out "$OUT"
TIP=$(jq -r .tip "$OUT/state.json")
PENDING=$(jq -r .mempool_spend "$OUT/state.json")
"$FACTS" full --rest "$REST" --index-dir "$DATA/index" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-full.json" 2>"$OUT/full.log" || fail "bmk-facts full after the reorganisation"
check "DERIVED: the local index reports the stale block it dropped" grep -q "dropped height .* block $STALE" "$OUT/full.log"
"$FACTS" light --electrum "$ELECTRUM" --network regtest --wait-tip "$TIP" --descriptor-file "$DESC" \
    --out "$OUT/facts-light.json" 2>"$OUT/light.log" || fail "bmk-facts light after the reorganisation"
"$FACTS" light --no-neighbours --electrum "$ELECTRUM" --network regtest --wait-tip "$TIP" --descriptor-file "$DESC" \
    --out "$OUT/facts-light-bare.json" 2>"$OUT/light-bare.log" || fail "bmk-facts light --no-neighbours"
for m in full light light-bare; do
    scan "$m"
    check "BREAKING: $m: neither the reorganised spend nor the unconfirmed one is in the facts" \
        jq -e --arg t "$SPEND" --arg u "$PENDING" '[.transactions[].txid] | (index($t) == null and index($u) == null)' "$OUT/facts-$m.json"
done
check "NEUTRAL: light: the unconfirmed spend was seen and ignored, it changes no fact" \
    jq -e '.provenance.unconfirmed_ignored > 0' "$OUT/facts-light.json"
# M1b: the UTXO set (scantxoutset over RPC, same port as REST). The regtest node's cookie is copied
# out for this run only (mode 600) and removed at the end.
( umask 077 && docker exec kit-regtest-bitcoind cat /cookie/.cookie > "$OUT/rpc-cookie" ) || fail "cannot read the regtest cookie"
"$FACTS" utxos --rpc "$REST" --rpc-cookie "$OUT/rpc-cookie" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-utxos.json" 2>"$OUT/utxos.log" || fail "bmk-facts utxos: $(tail -1 "$OUT/utxos.log")"
scan utxos
check "PASSING: utxo-set: the facts are at the node's tip, read by scantxoutset (mode utxo-set, no script history)" \
    jq -e --arg t "$TIP" '.tip.hash == $t and .provenance.mode == "utxo-set" and .history == "partial" and (.utxos | length) > 0' "$OUT/facts-utxos.json"
check "DERIVED: utxo-set: the unspent outputs of the node's UTXO set are those the full index computed from the blocks" \
    sh -c "[ \"\$(jq -c '[.utxos[] | [.outpoint, .script_pubkey, .value_sats, .height]] | sort' '$OUT/facts-utxos.json')\" = \"\$(jq -c '[.utxos[] | [.outpoint, .script_pubkey, .value_sats, .height]] | sort' '$OUT/facts-full.json')\" ]"
check "INVERSE: utxo-set: without history no output is EXPOSED_ON_SPEND, which the full mode gives" \
    sh -c "jq -e '[.outputs[] | select(.level == \"EXPOSED_ON_SPEND\")] | length == 0' '$OUT/report-utxos.json' && jq -e '[.outputs[] | select(.level == \"EXPOSED_ON_SPEND\")] | length > 0' '$OUT/report-full.json'"
check "NEUTRAL: utxo-set: every output it finds exposed at rest is exposed at rest in the full mode too" \
    sh -c "jq -r '.outputs[] | select(.level == \"EXPOSED_AT_REST\") | .outpoint' '$OUT/report-utxos.json' | sort > '$OUT/rest-utxos.txt' && jq -r '.outputs[] | select(.level == \"EXPOSED_AT_REST\") | .outpoint' '$OUT/report-full.json' | sort > '$OUT/rest-full.txt' && [ -s '$OUT/rest-utxos.txt' ] && [ -z \"\$(comm -23 '$OUT/rest-utxos.txt' '$OUT/rest-full.txt')\" ]"
printf '__cookie__:deadbeefcafe5ec2e7\n' > "$OUT/bad-cookie"
check "BREAKING: utxo-set: a wrong cookie is refused, and the error does not show it" \
    sh -c "! '$FACTS' utxos --rpc '$REST' --rpc-cookie '$OUT/bad-cookie' --network regtest --descriptor-file '$DESC' --out '$OUT/z.json' 2>'$OUT/utxos-bad.log' && grep -q 'refused the cookie' '$OUT/utxos-bad.log' && ! grep -q deadbeef '$OUT/utxos-bad.log' && [ ! -e '$OUT/z.json' ]"
check "BREAKING: utxo-set: a node of another network is refused" \
    sh -c "! '$FACTS' utxos --rpc '$REST' --rpc-cookie '$OUT/rpc-cookie' --network signet --descriptor-file '$DESC' --out '$OUT/w.json' 2>'$OUT/utxos-net.log' && grep -q 'not the network asked' '$OUT/utxos-net.log'"
rm -f "$OUT/rpc-cookie"

check "BREAKING: a server on another machine is refused without --allow-remote" \
    sh -c "! '$FACTS' light --electrum 192.0.2.1:50001 --network regtest --descriptor-file '$DESC' --out '$OUT/x.json' 2>'$OUT/remote.log' && grep -q 'not on this machine' '$OUT/remote.log'"
check "BREAKING: an Electrum server of another network is refused (genesis block)" \
    sh -c "! '$FACTS' light --electrum '$ELECTRUM' --network signet --descriptor-file '$DESC' --out '$OUT/y.json' 2>'$OUT/net.log'"

# Scenario 9 (M1c): the declared disclosures, on the full facts.
XPUB=$(jq -r .disclosed_xpub "$OUT/declarations.json")
SIGNED=$(jq -r .signed_address "$OUT/declarations.json")
"$BMK" scan --network regtest --facts "$OUT/facts-full.json" --descriptor-file "$DESC" --disclosed-xpub "$XPUB" \
    --signed-message "$OUT/signed-message.txt" --out "$OUT/report-full-declared.json" 2>"$OUT/scan-declared.log" ||
    fail "bmk scan refused the declarations: $(tail -1 "$OUT/scan-declared.log")"
check "PASSING: scenario 9: the output of the address that signed the published message is marked (signed_message)" \
    jq -e --arg a "$SIGNED" '[.outputs[] | select(.address == $a) | .attributes[] | select(.kind == "out_of_band_disclosure" and .via == "signed_message")] | length > 0' "$OUT/report-full-declared.json"
check "PASSING: scenario 9: the outputs derived from the declared account key are marked (extended_public_key)" \
    jq -e '[.outputs[] | .attributes[] | select(.kind == "out_of_band_disclosure" and .via == "extended_public_key")] | length > 0' "$OUT/report-full-declared.json"
check "NEUTRAL: scenario 9: the declarations change no level and no output" \
    sh -c "[ \"\$(jq -c '[.outputs[] | [.outpoint, .level]]' '$OUT/report-full.json')\" = \"\$(jq -c '[.outputs[] | [.outpoint, .level]]' '$OUT/report-full-declared.json')\" ]"

# M1c: the PDF of a report, twice the same bytes; the differential bench against the reference.
"$BMK" report-pdf --report "$OUT/report-full.json" --out "$OUT/report-full.pdf" 2>/dev/null || fail "report-pdf"
"$BMK" report-pdf --report "$OUT/report-full.json" --out "$OUT/report-full-again.pdf" 2>/dev/null || fail "report-pdf again"
check "DERIVED: the PDF of the full report is the same bytes twice" cmp -s "$OUT/report-full.pdf" "$OUT/report-full-again.pdf"
check "PASSING: the PDF of the full report is a PDF that names its digest" \
    sh -c "head -c 8 '$OUT/report-full.pdf' | grep -q '%PDF-1.4' && grep -q \"\$(jq -r .digest '$OUT/report-full.json')\" '$OUT/report-full.pdf'"
REF=${KIT_REFERENCE_DIR:-}
check "DERIVED: differential bench: the reference implementation gives every output of the four reports the kit's level" \
    sh -c "[ -n '$REF' ] && python3 -I '$KIT/bench/differential/diff.py' --reference '$REF' facts \
        '$OUT/facts-full.json' '$OUT/report-full.json' '$OUT/facts-light.json' '$OUT/report-light.json' \
        '$OUT/facts-light-bare.json' '$OUT/report-light-bare.json' '$OUT/facts-utxos.json' '$OUT/report-utxos.json' \
        > '$OUT/diff.log' 2>&1"
[ -n "$REF" ] || echo "regtest: KIT_REFERENCE_DIR is not set: the differential bench fails, it is never skipped"
cat "$OUT/diff.log" 2>/dev/null | tail -3

if python3 -I "$HERE/scenarios/check.py" "$OUT" > "$OUT/check.log"; then :; else fails=$((fails + 1)); fi
cat "$OUT/check.log"
classes="$classes $(sed -nE 's/^(PASS|FAIL) ([A-Z]+):.*/\2/p' "$OUT/check.log" | tr '\n' ' ')"
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) echo "FAIL class $c has no case"; fails=$((fails + 1)) ;;
    esac
done
if [ "$fails" -ne 0 ]; then
    echo "regtest: $fails check(s) failed ($OUT)"
    exit 1
fi
echo "regtest: PASS ($OUT)"
