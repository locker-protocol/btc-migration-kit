#!/usr/bin/env bash
# The migration vectors (vectors/migration/, lot M2g) against Bitcoin Core, in the regtest bench's
# node container: no chain state is needed, only Bitcoin Core's own PSBT code.
#
#   bash regtest/vectors-core.sh OUT_DIR
#
# * Bitcoin Core finalizes every answer of the vectors itself (combinepsbt, then finalizepsbt, which
#   runs the script interpreter on each input) and must get the transaction the kit finalized, byte
#   for byte; for the answers the kit refuses, it must not get the plan's transaction either.
# * Bitcoin Core signs the vectors' PSBTs as a software signer (the side of lot M2f that needs no
#   device): wallets holding the test keys of the vectors (tprv descriptors), walletprocesspsbt. Its
#   ECDSA signatures must be the vectors' (both sign by RFC 6979 with a low R), and its answers must
#   pass `bmk finalize` to the plan's transaction.
#
# Prints one PASS or FAIL line per check, named by its class; exits 1 on any failure. Written for
# the bash 3.2 that macOS ships.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
KIT=$(cd "$HERE/.." && pwd)
OUT=${1:?give the output directory of the bench}
VECTORS=$KIT/vectors/migration/migration-vectors-1.json
BMK=${BMK_BIN:-$KIT/target/release/bmk}
RUN=${KIT_RUN:-$(date +%Y%m%d%H%M%S)}
D=$OUT/vectors-core
mkdir -p "$D"
cli() { docker exec kit-regtest-bitcoind bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie "$@"; }
fails=0
check() { # check "<CLASS: label>" <command...>
    local label=$1
    shift
    if "$@" >/dev/null 2>&1; then echo "PASS $label"; else echo "FAIL $label"; fails=$((fails + 1)); fi
}
case_ids() { jq -r '.cases[].id' "$VECTORS"; }
jqc() { jq -r --arg id "$1" ".cases[] | select(.id == \$id) | $2" "$VECTORS"; }

# 1. Bitcoin Core finalizes the answers itself.
core_finalized() { # core_finalized <id> <tx>: the hex Bitcoin Core finalizes from the answers, or nothing
    local id=$1 n=$2 combined
    combined=$(jq -c --arg id "$id" --argjson n "$n" '.cases[] | select(.id == $id) | .answers[$n]' "$VECTORS")
    if [ "$(jq 'length' <<<"$combined")" -gt 1 ]; then
        combined=$(cli combinepsbt "$combined") || return 1
    else
        combined=$(jq -r '.[0]' <<<"$combined")
    fi
    cli finalizepsbt "$combined" true | jq -r 'select(.complete == true) | .hex // empty'
}
agree=0
refused_ok=0
for id in $(case_ids); do
    count=$(jqc "$id" '(.answers // []) | length')
    for ((n = 0; n < count; n++)); do
        kit_exit=$(jqc "$id" ".finalized[$n].exit")
        core=$(core_finalized "$id" "$n" || true)
        if [ "$kit_exit" = 0 ]; then
            if [ -n "$core" ] && [ "$core" = "$(jqc "$id" ".finalized[$n].hex")" ]; then
                agree=$((agree + 1))
            else
                echo "  $id tx $n: Bitcoin Core finalized ${core:-nothing}, not the kit's transaction"
                agree=-1000
            fi
        else
            planned=$(jq -r --arg id "$id" --argjson n "$n" '.cases[] | select(.id == $id) | .plan.text | fromjson | .transactions[$n].unsigned_tx' "$VECTORS")
            if [ -z "$core" ]; then
                refused_ok=$((refused_ok + 1))
            else
                # Bitcoin Core may finalize another transaction validly signed: it must not be the plan's.
                bare=$(cli decoderawtransaction "$core" | jq -r '.txid')
                plan_txid=$(cli decoderawtransaction "$planned" | jq -r '.txid')
                if [ "$bare" != "$plan_txid" ]; then refused_ok=$((refused_ok + 1)); else agree=-1000; fi
            fi
        fi
    done
done
accepted=$(jq '[.cases[].finalized // [] | .[] | select(.exit == 0)] | length' "$VECTORS")
refused=$(jq '[.cases[].finalized // [] | .[] | select(.exit != 0)] | length' "$VECTORS")
echo "  Bitcoin Core finalized $agree of $accepted accepted answer(s) as the kit did; $refused_ok of $refused refused answer(s) gave it no plan transaction"
check "DERIVED: Bitcoin Core finalizes every accepted answer of the vectors itself, to the kit's transaction byte for byte" \
    test "$agree" -eq "$accepted" -a "$accepted" -gt 0
check "BREAKING: the answers the kit refuses do not give Bitcoin Core the plan's transaction either" \
    test "$refused_ok" -eq "$refused" -a "$refused" -gt 0

# 2. Bitcoin Core as a software signer.
tprv() { jq -r --argjson s "$1" '.keys[] | select(.seed_byte == $s) | .tprv' "$VECTORS"; }
tpub() { jq -r --argjson s "$1" '.keys[] | select(.seed_byte == $s) | .tpub' "$VECTORS"; }
signer_wallet() { # signer_wallet <name> <private descriptor>...
    local name=$1
    shift
    cli -named createwallet wallet_name="$name" blank=true load_on_startup=false >/dev/null || return 1
    local requests="[]" d
    for d in "$@"; do
        local full
        full="$d#$(cli getdescriptorinfo "$d" | jq -r .checksum)"
        requests=$(jq -c --arg d "$full" '. + [{desc: $d, timestamp: "now", range: [0, 20], active: false}]' <<<"$requests")
    done
    cli -rpcwallet="$name" importdescriptors "$requests" | jq -e 'all(.success)' >/dev/null
}
W=bmk-vsign-$RUN
signer_wallet "$W-1" "wpkh($(tprv 1)/0/*)" || echo "  cannot create the signer wallet of seed 1"
signer_wallet "$W-345" "pkh($(tprv 3)/0/*)" "sh(wpkh($(tprv 4)/0/*))" "tr($(tprv 5)/0/*)" || echo "  cannot create the signer wallet of seeds 3, 4 and 5"
signer_wallet "$W-6" "wsh(sortedmulti(2,$(tprv 6)/0/*,$(tpub 7)/0/*,$(tpub 8)/0/*))" || echo "  cannot create the cosigner wallet of seed 6"
signer_wallet "$W-8" "wsh(sortedmulti(2,$(tpub 6)/0/*,$(tpub 7)/0/*,$(tprv 8)/0/*))" || echo "  cannot create the cosigner wallet of seed 8"

core_sign() { # core_sign <wallet> <psbt base64>: the signed PSBT
    cli -rpcwallet="$1" walletprocesspsbt "$2" true "DEFAULT" true false | jq -r '.psbt'
}
ecdsa_sigs() { cli decodepsbt "$1" | jq -c '[.inputs[] | (.partial_signatures // {})]'; }
same_sigs=0
through_kit=0
signed_case() { # signed_case <id> <wallet>...: Bitcoin Core's answers for tx 0 of the case
    local id=$1 psbt answers=()
    shift
    psbt=$(jqc "$id" '.psbts[0].base64')
    local w
    for w in "$@"; do answers+=("$(core_sign "$w" "$psbt")"); done
    printf '%s\n' "${answers[@]}"
}
for spec in "wpkh-at-rest:$W-1" "mixed-script-types:$W-345" "multisig-2-of-3:$W-6,$W-8"; do
    id=${spec%%:*}
    IFS=, read -r -a wallets <<<"${spec#*:}"
    # macOS ships bash 3.2: no mapfile.
    answers=()
    while IFS= read -r line; do [ -n "$line" ] && answers+=("$line"); done < <(signed_case "$id" "${wallets[@]}")
    if [ "${#answers[@]}" -eq 0 ]; then
        echo "  $id: Bitcoin Core gave no answer"
        continue
    fi
    # ECDSA signatures: the vectors' answers, merged, against Bitcoin Core's, merged.
    theirs=$(jq -c --arg id "$id" '.cases[] | select(.id == $id) | .answers[0]' "$VECTORS")
    if [ "$(jq length <<<"$theirs")" -gt 1 ]; then theirs=$(cli combinepsbt "$theirs"); else theirs=$(jq -r '.[0]' <<<"$theirs"); fi
    if [ "${#answers[@]}" -gt 1 ]; then ours=$(cli combinepsbt "$(printf '%s\n' "${answers[@]}" | jq -R . | jq -sc .)"); else ours=${answers[0]}; fi
    if [ "$(ecdsa_sigs "$ours")" = "$(ecdsa_sigs "$theirs")" ]; then
        same_sigs=$((same_sigs + 1))
    else
        echo "  $id: Bitcoin Core's ECDSA signatures differ from the vectors'"
    fi
    # Bitcoin Core's answers through the kit.
    cd_dir=$D/$id
    mkdir -p "$cd_dir"
    jqc "$id" '.plan.text' >"$cd_dir/plan.json"
    jqc "$id" '.psbts[0].base64' >"$cd_dir/tx-0.psbt.txt"
    args=(finalize --plan "$cd_dir/plan.json" --psbt "$cd_dir/tx-0.psbt.txt" --out "$cd_dir/tx.hex")
    for ((k = 0; k < ${#answers[@]}; k++)); do
        echo "${answers[$k]}" >"$cd_dir/core-answer-$k.txt"
        args+=(--answer "$cd_dir/core-answer-$k.txt")
    done
    if "$BMK" "${args[@]}" 2>"$cd_dir/finalize.log"; then
        got=$(cli decoderawtransaction "$(tr -d '\n' <"$cd_dir/tx.hex")" | jq -r '.txid')
        want=$(jqc "$id" '.finalized[0].txid')
        if [ "$got" = "$want" ]; then through_kit=$((through_kit + 1)); else echo "  $id: txid $got, the vector's $want"; fi
    else
        echo "  $id: bmk finalize refused Bitcoin Core's answer: $(tail -1 "$cd_dir/finalize.log")"
    fi
done
for w in "$W-1" "$W-345" "$W-6" "$W-8"; do cli unloadwallet "$w" >/dev/null 2>&1 || true; done
echo "  Bitcoin Core's ECDSA signatures equal the vectors' in $same_sigs case(s) of 3; its answers pass bmk finalize in $through_kit of 3"
check "PASSING: Bitcoin Core 32.1 as a signer: its answers pass bmk finalize, to the vectors' transaction (P2WPKH, P2PKH, P2SH-P2WPKH, P2TR, 2-of-3 P2WSH)" \
    test "$through_kit" -eq 3
check "NEUTRAL: Bitcoin Core and the vectors' signer make the same ECDSA signatures (RFC 6979 with a low R)" \
    test "$same_sigs" -eq 3
[ "$fails" -eq 0 ]
