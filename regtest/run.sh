#!/bin/sh
# The kit's regtest scenarios (study, section 3.7): Bitcoin Core 32.1, electrs 0.12.0 and the
# Esplora flavour of electrs (mempool's, v3.3.0) in the containers kit-regtest-bitcoind,
# kit-regtest-electrs and kit-regtest-esplora (127.0.0.1 only), the nine scenarios played on new
# wallets, facts written by bmk-facts in its three node modes (full: a local index over Core's REST
# interface; light: electrs, Esplora and a watch-only wallet of the node rescanned from a
# birthday, each with and without neighbour scripts; utxo-set: scantxoutset over RPC), every
# output's level checked by bmk scan and by the reference implementation. A reorganisation and an
# unconfirmed spend are played. The end-to-end migration vectors (vectors/migration/) are checked
# against Bitcoin Core's finalizer and signer (vectors-core.sh). The containers are stopped at the
# end (KIT_KEEP=1 keeps them).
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
ESPLORA=http://127.0.0.1:${KIT_ESPLORA_PORT:-47630}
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
for tool in docker jq python3 curl; do command -v "$tool" >/dev/null || fail "$tool is needed"; done
[ -x "$BMK" ] && [ -x "$FACTS" ] || fail "build the workspace first (cargo build --release --workspace)"
sh "$HERE/containers.sh" up
trap 'rm -f "${OUT:-/nonexistent}/rpc-cookie"; [ "${KIT_KEEP:-0}" = 1 ] || docker stop kit-regtest-esplora kit-regtest-electrs kit-regtest-bitcoind >/dev/null 2>&1 || true' EXIT

RUN=$(date +%Y%m%d%H%M%S)
OUT=$DATA/run-$RUN
mkdir -p "$OUT"
DESC=$OUT/custody-descriptors.json
KIT_RUN=$RUN python3 -I "$HERE/scenarios/build.py" build --out "$OUT"
STALE=$(jq -r .stale_block "$OUT/state.json")
SPEND=$(jq -r .reorged_spend "$OUT/state.json")
S8=$(jq -r '.[] | select(.scenario == 8) | .script_pubkey' "$OUT/expected.json")

# Waits until Esplora's tip is the block $1 (it indexes after the node).
wait_esplora() {
    i=0
    until [ "$(curl -s --max-time 5 "$ESPLORA/blocks/tip/hash")" = "$1" ]; do
        i=$((i + 1))
        [ "$i" -lt 180 ] || fail "Esplora did not reach block $1"
        sleep 1
    done
}
# The light facts and the Esplora facts list the same unspent outputs and the same transactions.
# Parentheses: in jq, | binds looser than the comma.
LISTED='[([.utxos[] | [.outpoint, .script_pubkey, .value_sats, .height]] | sort),
         ([.transactions[] | [.txid, .height, .hex, .prevout_scripts]] | sort)]'
same_facts() {
    a=$(jq -c "$LISTED" "$OUT/facts-$1.json") || return 1
    b=$(jq -c "$LISTED" "$OUT/facts-$2.json") || return 1
    [ -n "$a" ] && [ "$a" = "$b" ]
}

scan() {
    "$BMK" scan --network regtest --facts "$OUT/facts-$1.json" --descriptor-file "$DESC" \
        --out "$OUT/report-$1.json" 2>"$OUT/scan-$1.log" || fail "bmk scan refused the $1 facts"
}

"$FACTS" full --rest "$REST" --index-dir "$DATA/index" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-before-full.json" 2>"$OUT/full-before.log" || fail "bmk-facts full: $(tail -1 "$OUT/full-before.log")"
"$FACTS" light --electrum "$ELECTRUM" --network regtest --wait-tip "$STALE" --descriptor-file "$DESC" \
    --out "$OUT/facts-before-light.json" 2>"$OUT/light-before.log" || fail "bmk-facts light: $(tail -1 "$OUT/light-before.log")"
wait_esplora "$STALE"
"$FACTS" esplora --esplora "$ESPLORA" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-before-esplora.json" 2>"$OUT/esplora-before.log" || fail "bmk-facts esplora: $(tail -1 "$OUT/esplora-before.log")"
scan before-full
scan before-light
scan before-esplora
check "DERIVED: esplora: before the reorganisation, the same unspent outputs and transactions as electrs" \
    same_facts before-light before-esplora
for m in before-full before-light before-esplora; do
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
wait_esplora "$TIP"
"$FACTS" esplora --esplora "$ESPLORA" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-esplora.json" 2>"$OUT/esplora.log" || fail "bmk-facts esplora after the reorganisation"
"$FACTS" esplora --no-neighbours --esplora "$ESPLORA" --network regtest --descriptor-file "$DESC" \
    --out "$OUT/facts-esplora-bare.json" 2>"$OUT/esplora-bare.log" || fail "bmk-facts esplora --no-neighbours"
echo "regtest: the Esplora server was restarted $(docker inspect -f '{{.RestartCount}}' kit-regtest-esplora) time(s) after a failure of its own"
for m in full light light-bare esplora esplora-bare; do
    scan "$m"
    check "BREAKING: $m: neither the reorganised spend nor the unconfirmed one is in the facts" \
        jq -e --arg t "$SPEND" --arg u "$PENDING" '[.transactions[].txid] | (index($t) == null and index($u) == null)' "$OUT/facts-$m.json"
done
check "NEUTRAL: light: the unconfirmed spend was seen and ignored, it changes no fact" \
    jq -e '.provenance.unconfirmed_ignored > 0' "$OUT/facts-light.json"
check "PASSING: esplora: the facts are at the node's tip, light mode from Esplora, every listed transaction checked by a Merkle proof" \
    jq -e --arg t "$TIP" '.tip.hash == $t and .provenance.mode == "light" and .provenance.server_kind == "esplora" and .history == "partial"
        and .provenance.merkle_proofs_checked == (.transactions | length) and .provenance.merkle_proofs_checked > 0' "$OUT/facts-esplora.json"
check "DERIVED: esplora: with neighbour scripts, the same facts as electrs" same_facts light esplora
check "DERIVED: esplora: without neighbour scripts, the same facts as electrs" same_facts light-bare esplora-bare
check "DERIVED: esplora: the scan gives every output the level and the evidence it gives from electrs' facts" \
    sh -c "[ \"\$(jq -c '[.outputs[] | [.outpoint, .level, [.evidence[].rule]]] | sort' '$OUT/report-light.json')\" = \"\$(jq -c '[.outputs[] | [.outpoint, .level, [.evidence[].rule]]] | sort' '$OUT/report-esplora.json')\" ]"
check "NEUTRAL: esplora: a history longer than a page (three transactions here) is read to its end" \
    python3 -I -c "
import hashlib, json, sys, urllib.request
facts = json.load(open('$OUT/facts-esplora.json'))
full = 0
for s in {u['script_pubkey'] for u in facts['utxos']}:
    sh = hashlib.sha256(bytes.fromhex(s)).hexdigest()  # Esplora's script hash: natural order
    page = json.load(urllib.request.urlopen('$ESPLORA/scripthash/' + sh + '/txs/chain', timeout=10))
    full += len(page) == 3
sys.exit(0 if full > 0 else 1)"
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
# M2h: a watch-only wallet of the node, rescanned from a birthday. A wallet of this run's own name,
# so that the first reading imports every script and the second one none.
WALLET=bmk-run-$RUN
"$FACTS" wallet --rpc "$REST" --rpc-cookie "$OUT/rpc-cookie" --network regtest --descriptor-file "$DESC" \
    --birthday genesis --wallet "$WALLET" --out "$OUT/facts-wallet.json" 2>"$OUT/wallet.log" ||
    fail "bmk-facts wallet: $(tail -1 "$OUT/wallet.log")"
"$FACTS" wallet --rpc "$REST" --rpc-cookie "$OUT/rpc-cookie" --network regtest --descriptor-file "$DESC" \
    --birthday genesis --wallet "$WALLET" --out "$OUT/facts-wallet-again.json" 2>"$OUT/wallet-again.log" ||
    fail "bmk-facts wallet, second reading: $(tail -1 "$OUT/wallet-again.log")"
"$FACTS" wallet --no-neighbours --rpc "$REST" --rpc-cookie "$OUT/rpc-cookie" --network regtest --descriptor-file "$DESC" \
    --birthday genesis --wallet "$WALLET-bare" --out "$OUT/facts-wallet-bare.json" 2>"$OUT/wallet-bare.log" ||
    fail "bmk-facts wallet --no-neighbours: $(tail -1 "$OUT/wallet-bare.log")"
scan wallet
scan wallet-bare
check "PASSING: wallet: the facts are at the node's tip, light mode from its watch-only wallet, every listed transaction checked by the node's Merkle proof" \
    jq -e --arg t "$TIP" '.tip.hash == $t and .provenance.mode == "light" and .provenance.server_kind == "bitcoin-core-wallet" and .history == "partial"
        and .provenance.merkle_proofs_checked == (.transactions | length) and .provenance.merkle_proofs_checked > 0' "$OUT/facts-wallet.json"
check "DERIVED: wallet: with neighbour scripts, the same facts as electrs" same_facts light wallet
check "DERIVED: wallet: without neighbour scripts, the same facts as electrs" same_facts light-bare wallet-bare
check "DERIVED: wallet: the scan gives every output the level and the evidence it gives from electrs' facts" \
    sh -c "[ \"\$(jq -c '[.outputs[] | [.outpoint, .level, [.evidence[].rule]]] | sort' '$OUT/report-light.json')\" = \"\$(jq -c '[.outputs[] | [.outpoint, .level, [.evidence[].rule]]] | sort' '$OUT/report-wallet.json')\" ]"
check "NEUTRAL: wallet: a second reading imports nothing, rescans nothing and gives the same facts" \
    sh -c "grep -q '(0 imported now, 0 rescan(s))' '$OUT/wallet-again.log' && [ \"\$(jq -c '[.utxos, .transactions]' '$OUT/facts-wallet.json')\" = \"\$(jq -c '[.utxos, .transactions]' '$OUT/facts-wallet-again.json')\" ]"
# Every block of a regtest chain is within Bitcoin Core's two-hour window of now, so no birthday can
# leave one out here; a birthday after the tip, which Bitcoin Core would not apply, is refused.
LATER=$(python3 -I -c "import datetime; print((datetime.datetime.now(datetime.timezone.utc).date() + datetime.timedelta(days=2)).isoformat())")
check "BREAKING: wallet: a birthday after the node's tip is refused, nothing written, no wallet created" \
    sh -c "! '$FACTS' wallet --rpc '$REST' --rpc-cookie '$OUT/rpc-cookie' --network regtest --descriptor-file '$DESC' --birthday '$LATER' --wallet '$WALLET-late' --out '$OUT/l.json' 2>'$OUT/wallet-late.log' && grep -q 'after the node' '$OUT/wallet-late.log' && [ ! -e '$OUT/l.json' ] && ! docker exec kit-regtest-bitcoind ls /home/bitcoin/.bitcoin/regtest/wallets/'$WALLET-late' >/dev/null 2>&1"
check "BREAKING: wallet: neither the reorganised spend nor the unconfirmed one is in the facts" \
    jq -e --arg t "$SPEND" --arg u "$PENDING" '[.transactions[].txid] | (index($t) == null and index($u) == null)' "$OUT/facts-wallet.json"
docker exec kit-regtest-bitcoind bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie -named createwallet \
    wallet_name="bmk-keys-$RUN" load_on_startup=false >/dev/null || fail "cannot create a wallet with keys"
check "BREAKING: wallet: a wallet that holds private keys is refused, nothing written" \
    sh -c "! '$FACTS' wallet --rpc '$REST' --rpc-cookie '$OUT/rpc-cookie' --network regtest --descriptor-file '$DESC' --birthday genesis --wallet 'bmk-keys-$RUN' --out '$OUT/k.json' 2>'$OUT/wallet-keys.log' && grep -q 'holds private keys' '$OUT/wallet-keys.log' && [ ! -e '$OUT/k.json' ]"
docker exec kit-regtest-bitcoind bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie unloadwallet "bmk-keys-$RUN" >/dev/null 2>&1 || true
check "BREAKING: wallet: a node of another network is refused" \
    sh -c "! '$FACTS' wallet --rpc '$REST' --rpc-cookie '$OUT/rpc-cookie' --network signet --descriptor-file '$DESC' --birthday genesis --out '$OUT/u.json' 2>'$OUT/wallet-net.log' && grep -q 'not the network asked' '$OUT/wallet-net.log'"
rm -f "$OUT/rpc-cookie"

check "BREAKING: a server on another machine is refused without --allow-remote" \
    sh -c "! '$FACTS' light --electrum 192.0.2.1:50001 --network regtest --descriptor-file '$DESC' --out '$OUT/x.json' 2>'$OUT/remote.log' && grep -q 'not on this machine' '$OUT/remote.log'"
check "BREAKING: an Electrum server of another network is refused (genesis block)" \
    sh -c "! '$FACTS' light --electrum '$ELECTRUM' --network signet --descriptor-file '$DESC' --out '$OUT/y.json' 2>'$OUT/net.log'"
check "BREAKING: an Esplora server of another network is refused (genesis block), nothing written" \
    sh -c "! '$FACTS' esplora --esplora '$ESPLORA' --network signet --descriptor-file '$DESC' --out '$OUT/v.json' 2>'$OUT/esplora-net.log' && grep -q 'chain is not signet' '$OUT/esplora-net.log' && [ ! -e '$OUT/v.json' ]"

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
check "DERIVED: differential bench: the reference implementation gives every output of the eight reports the kit's level" \
    sh -c "[ -n '$REF' ] && python3 -I '$KIT/bench/differential/diff.py' --reference '$REF' facts \
        '$OUT/facts-full.json' '$OUT/report-full.json' '$OUT/facts-light.json' '$OUT/report-light.json' \
        '$OUT/facts-light-bare.json' '$OUT/report-light-bare.json' '$OUT/facts-utxos.json' '$OUT/report-utxos.json' \
        '$OUT/facts-esplora.json' '$OUT/report-esplora.json' '$OUT/facts-esplora-bare.json' '$OUT/report-esplora-bare.json' \
        '$OUT/facts-wallet.json' '$OUT/report-wallet.json' '$OUT/facts-wallet-bare.json' '$OUT/report-wallet-bare.json' \
        > '$OUT/diff.log' 2>&1"
[ -n "$REF" ] || echo "regtest: KIT_REFERENCE_DIR is not set: the differential bench fails, it is never skipped"
cat "$OUT/diff.log" 2>/dev/null | tail -3

# M2g: the migration vectors against Bitcoin Core (its finalizer and its signer).
if KIT_RUN=$RUN BMK_BIN="$BMK" bash "$HERE/vectors-core.sh" "$OUT" > "$OUT/vectors-core.log" 2>&1; then :; else fails=$((fails + 1)); fi
cat "$OUT/vectors-core.log"
classes="$classes $(sed -nE 's/^(PASS|FAIL) ([A-Z]+):.*/\2/p' "$OUT/vectors-core.log" | tr '\n' ' ')"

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
