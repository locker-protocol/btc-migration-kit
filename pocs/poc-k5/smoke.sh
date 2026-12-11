#!/bin/sh
# POC-K5 smoke test: one path, end to end.
#
#   K5_WORK=/some/work/dir sh pocs/poc-k5/smoke.sh
#
# Needs: cargo, Docker, jq, and the node image built once by
#   K5_WORK=... sh pocs/poc-k5/node.sh fetch && K5_WORK=... sh pocs/poc-k5/node.sh build
#
# 1. checks the P2MR construction (and the spends) of this POC against the three
#    BIP 360 vector files of bitcoin/bips;
# 2. starts a fresh regtest node of the P2MR branch, compares tree 1 and the one-leaf
#    tree 0 with the node's own `createp2mraddress`, and checks that it refuses no leaf;
# 3. creates the P2MR outputs in a transaction signed here, mines it;
# 4. spends a tree 1 output through leaf B (depth 2) with a Schnorr signature: three
#    bad witnesses are refused by the mempool and in a block, the node's own signer
#    gives the same transaction byte for byte, the good one is mined;
# 5. spends the depth-zero output of tree 0: with no signature, refused by the
#    mempool and in a block (BIP 360 0.13.0: a depth-zero leaf runs its script);
#    signed, the node's own signer gives the same transaction and it is mined; then
#    a tree 3 output through a leaf of the form the BIP 360 PQC vectors use
#    (`<32 bytes> OP_SUCCESS127`), unsigned: the mempool refuses it by policy, a
#    block takes it;
# 6. replays the chain through the kit (bmk-core): the leaf revealed in step 4 makes
#    the reused tree 1 output EXPOSED_AT_REST, tree 2 stays EXPOSED_ON_SPEND.
#
# The node container is removed at the end (K5_KEEP=1 keeps it).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
: "${K5_WORK:?set K5_WORK to the folder used by node.sh fetch and build}"
VEC="$K5_WORK/src-bips/bip-0360/ref-impl/common/tests/data"
OUT="$K5_WORK/run-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$OUT"
K5="$HERE/target/release/k5"

cli() { sh "$HERE/node.sh" cli "$@"; }
# Every check that passed is printed with its class (PASSING, BREAKING, NEUTRAL, INVERSE, DERIVED); a
# failed one stops the run.
classes=""
ok() { echo "ok   $*"; classes="$classes ${1%%:*}"; }
fail() {
    echo "FAIL $*" >&2
    exit 1
}
# Runs an RPC that must fail, and checks that its error names $1.
expect_rpc_error() {
    want=$1
    shift
    if got=$(cli "$@" 2>&1); then fail "the node accepted: $*"; fi
    printf '%s\n' "$got" | grep -qF "$want" || fail "error without \"$want\": $got"
    printf '%s\n' "$got" | sed 's/^error message://' | grep -v '^error code:' | tr '\n' ' ' | cut -c1-150
}

echo "== build (k5, cargo -j 4)"
# One heavy job at a time on this machine: the shared lock, released on exit even on failure.
[ "${TRAVAIL_LOURD_HELD:-}" = 1 ] || K5_LOCK_OWNED=1
. "$HERE/../lib/travail-lourd.sh"
heavy_lock "POC-K5 smoke (P2MR regtest, poc-k5-node)"
# The node goes away on any exit, pass or fail (K5_KEEP=1 keeps it), and the lock is released.
trap '[ "${K5_KEEP:-0}" = 1 ] || sh "$HERE/node.sh" down >/dev/null 2>&1 || true; [ "${K5_LOCK_OWNED:-}" != 1 ] || heavy_unlock' EXIT
cargo build --quiet --release --locked -j 4 --manifest-path "$HERE/Cargo.toml"

echo "== 1. BIP 360 vectors ($VEC)"
"$K5" vectors "$VEC" | tee "$OUT/vectors.txt" || fail "vectors"
ok "DERIVED: the P2MR construction and spends match the three BIP 360 vector files"

echo "== 2. fresh regtest node"
docker image inspect poc-k5-node:31bea03 >/dev/null 2>&1 || fail "no image: run node.sh fetch and node.sh build"
sh "$HERE/node.sh" down
sh "$HERE/node.sh" up
ok "PASSING: node $(cli getnetworkinfo | jq -r .subversion), image $(docker image inspect -f '{{.Id}}' poc-k5-node:31bea03 | cut -c1-19)"
"$K5" describe > "$OUT/trees.json"
MINER=$(jq -r .miner_address "$OUT/trees.json")
jq -e '.tree0_refused_for_receiving != null' "$OUT/trees.json" >/dev/null || fail "a one-leaf tree was not refused for receiving"
ok "BREAKING: this POC still refuses a one-leaf tree for receiving: $(jq -r .tree0_refused_for_receiving "$OUT/trees.json")"
cli createp2mraddress "$(jq -c .createp2mraddress_leaves "$OUT/trees.json")" > "$OUT/node-tree.json"
"$K5" compare-node-tree "$OUT/node-tree.json" > "$OUT/compare-node-tree.txt" || fail "the node and k5 build tree 1 differently"
sed 's/^/     node and k5: /' "$OUT/compare-node-tree.txt"
ok "DERIVED: the node's createp2mraddress and k5 give the same address, root and control blocks"
cli createp2mraddress "$(jq -c .createp2mraddress_tree0 "$OUT/trees.json")" > "$OUT/node-tree0.json"
[ "$(jq -r .address "$OUT/node-tree0.json")" = "$(jq -r .tree0.address "$OUT/trees.json")" ] ||
    fail "tree 0: the node gives $(jq -r .address "$OUT/node-tree0.json"), k5 $(jq -r .tree0.address "$OUT/trees.json")"
ok "DERIVED: the one-leaf tree 0 has the same address from the node and from k5: $(jq -r .tree0.address "$OUT/trees.json")"
ok "BREAKING: the node refuses a tree with no leaf: $(expect_rpc_error 'at least one leaf' createp2mraddress '[]')"

echo "== 3. create the P2MR outputs"
cli generatetoaddress 101 "$MINER" >/dev/null
CB_TXID=$(cli getblock "$(cli getblockhash 1)" 1 | jq -r '.tx[0]')
CB_SATS=$(cli gettxout "$CB_TXID" 0 | jq '.value * 100000000 | round')
"$K5" fund "$CB_TXID:0" "$CB_SATS" > "$OUT/fund.json"
FUND_HEX=$(jq -r .hex "$OUT/fund.json")
FUND_TXID=$(jq -r .txid "$OUT/fund.json")
cli testmempoolaccept "[\"$FUND_HEX\"]" | jq -e '.[0].allowed' >/dev/null || fail "funding refused"
cli sendrawtransaction "$FUND_HEX" >/dev/null
cli generatetoaddress 1 "$MINER" >/dev/null
for v in 0 1 2 3 4; do
    cli gettxout "$FUND_TXID" "$v" > "$OUT/fund-out-$v.json"
    jq -e '.confirmations == 1 and .scriptPubKey.type == "witness_v2_p2mr"' "$OUT/fund-out-$v.json" >/dev/null ||
        fail "output $v is not a confirmed P2MR output"
done
T1=$(jq -r .tree1.address "$OUT/trees.json")
[ "$(jq -r .scriptPubKey.address "$OUT/fund-out-0.json")" = "$T1" ] || fail "output 0 address"
[ "$(jq -r .scriptPubKey.address "$OUT/fund-out-1.json")" = "$T1" ] || fail "output 1 address"
ok "PASSING: funding $FUND_TXID confirmed: 5 outputs of type witness_v2_p2mr, tree 1 at $T1 (twice)"

echo "== 4. spend tree 1 through leaf B (depth 2, Schnorr)"
for case in "wrong-key|Signature|Invalid Schnorr signature" \
    "control-byte|ControlByte|P2MR control byte low bit must be set" \
    "bad-path|ProgramMismatch|Witness program hash mismatch"; do
    variant=${case%%|*}
    rest=${case#*|}
    class=${rest%%|*}
    reason=${rest#*|}
    "$K5" spend "$FUND_TXID:0" 100000000 "$variant" > "$OUT/spend-$variant.json"
    jq -r .verifier "$OUT/spend-$variant.json" | grep -q "Invalid($class)" || fail "$variant: k5 verifier"
    hex=$(jq -r .hex "$OUT/spend-$variant.json")
    cli testmempoolaccept "[\"$hex\"]" > "$OUT/mempool-$variant.json"
    jq -e --arg r "$reason" '.[0].allowed == false and (.[0]["reject-reason"] | contains($r))' \
        "$OUT/mempool-$variant.json" >/dev/null || fail "$variant: mempool $(cat "$OUT/mempool-$variant.json")"
    block=$(expect_rpc_error "block-script-verify-flag-failed ($reason)" generateblock "$MINER" "[\"$hex\"]")
    ok "BREAKING: $variant: k5 says Invalid($class); mempool: $(jq -r '.[0]["reject-reason"]' "$OUT/mempool-$variant.json"); block: $block"
done
[ -n "$(cli gettxout "$FUND_TXID" 0)" ] || fail "a refused witness spent output 0"
ok "NEUTRAL: the three refused witnesses changed nothing: output 0 is still unspent"
"$K5" spend "$FUND_TXID:0" 100000000 good > "$OUT/spend-good.json"
"$K5" spend "$FUND_TXID:0" 100000000 unsigned > "$OUT/spend-unsigned.json"
jq -r .verifier "$OUT/spend-good.json" | grep -q '^Valid(' || fail "good: k5 verifier"
GOOD_HEX=$(jq -r .hex "$OUT/spend-good.json")
GOOD_TXID=$(jq -r .txid "$OUT/spend-good.json")
PREVOUTS=$(jq -c '[{scriptPubKey: .prevout.scriptPubKey, amount: (.prevout.amount_sats / 100000000)}]' "$OUT/spend-good.json")
NODE_HEX=$(cli signp2mrspend "$(jq -r .unsigned_hex "$OUT/spend-unsigned.json")" 0 "$PREVOUTS" \
    "$(jq -r .leaf_script "$OUT/spend-good.json")" "$(jq -r .control_block "$OUT/spend-good.json")" \
    "$(jq -r .test_key_hex "$OUT/spend-good.json")" | jq -r .hex)
[ "$NODE_HEX" = "$GOOD_HEX" ] || fail "the node's signp2mrspend gives another transaction"
ok "DERIVED: the node's signp2mrspend gives the same signed transaction, byte for byte"
cli testmempoolaccept "[\"$GOOD_HEX\"]" > "$OUT/mempool-good.json"
jq -e '.[0].allowed' "$OUT/mempool-good.json" >/dev/null || fail "good: $(cat "$OUT/mempool-good.json")"
cli sendrawtransaction "$GOOD_HEX" >/dev/null
cli generatetoaddress 1 "$MINER" >/dev/null
[ -z "$(cli gettxout "$FUND_TXID" 0)" ] || fail "output 0 still unspent"
cli getrawtransaction "$GOOD_TXID" 2 > "$OUT/spend-good-confirmed.json"
jq -e '.confirmations == 1' "$OUT/spend-good-confirmed.json" >/dev/null || fail "spend not confirmed"
ok "PASSING: spend $GOOD_TXID mined: witness $(jq -r '.vin[0].txinwitness | map(length / 2 | tostring) | join("+")' "$OUT/spend-good-confirmed.json") bytes, vsize $(jq .vsize "$OUT/spend-good-confirmed.json")"

echo "== 5. the depth-zero output, then the placeholder leaf of the PQC vectors"
STACK_REASON="Operation not valid with the current stack size"
"$K5" spend-depth-zero "$FUND_TXID:2" 10000000 unsigned > "$OUT/spend-depth-zero-unsigned.json"
jq -r .verifier "$OUT/spend-depth-zero-unsigned.json" | grep -q 'Invalid(MissingSignature)' || fail "depth zero unsigned: k5 verifier"
D0U_HEX=$(jq -r .hex "$OUT/spend-depth-zero-unsigned.json")
cli testmempoolaccept "[\"$D0U_HEX\"]" > "$OUT/mempool-depth-zero-unsigned.json"
jq -e --arg r "$STACK_REASON" '.[0].allowed == false and (.[0]["reject-reason"] | contains($r))' \
    "$OUT/mempool-depth-zero-unsigned.json" >/dev/null || fail "depth zero unsigned: mempool $(cat "$OUT/mempool-depth-zero-unsigned.json")"
block=$(expect_rpc_error "block-script-verify-flag-failed ($STACK_REASON)" generateblock "$MINER" "[\"$D0U_HEX\"]")
[ -n "$(cli gettxout "$FUND_TXID" 2)" ] || fail "the unsigned witness spent output 2"
ok "BREAKING: depth-zero output with witness [script, c1] and no signature: k5 says Invalid(MissingSignature); mempool: $(jq -r '.[0]["reject-reason"]' "$OUT/mempool-depth-zero-unsigned.json"); block: $block"
"$K5" spend-depth-zero "$FUND_TXID:2" 10000000 signed > "$OUT/spend-depth-zero-signed.json"
jq -r .verifier "$OUT/spend-depth-zero-signed.json" | grep -q '^Valid(' || fail "depth zero signed: k5 verifier"
D0_HEX=$(jq -r .hex "$OUT/spend-depth-zero-signed.json")
D0_PREVOUTS=$(jq -c '[{scriptPubKey: .prevout.scriptPubKey, amount: (.prevout.amount_sats / 100000000)}]' "$OUT/spend-depth-zero-signed.json")
D0_NODE_HEX=$(cli signp2mrspend "$(jq -r .unsigned_hex "$OUT/spend-depth-zero-signed.json")" 0 "$D0_PREVOUTS" \
    "$(jq -r .leaf_script "$OUT/spend-depth-zero-signed.json")" "$(jq -r .control_block "$OUT/spend-depth-zero-signed.json")" \
    "$(jq -r .test_key_hex "$OUT/spend-depth-zero-signed.json")" | jq -r .hex)
[ "$D0_NODE_HEX" = "$D0_HEX" ] || fail "depth zero: the node's signp2mrspend gives another transaction"
cli testmempoolaccept "[\"$D0_HEX\"]" | jq -e '.[0].allowed' >/dev/null || fail "depth zero signed refused"
cli sendrawtransaction "$D0_HEX" >/dev/null
cli generatetoaddress 1 "$MINER" >/dev/null
[ -z "$(cli gettxout "$FUND_TXID" 2)" ] || fail "output 2 still unspent"
ok "INVERSE: the same depth-zero output with its signature: the node's signp2mrspend gives the same transaction, byte for byte, and it is mined"
"$K5" spend-placeholder "$FUND_TXID:4" 30000000 > "$OUT/spend-placeholder.json"
jq -r .verifier "$OUT/spend-placeholder.json" | grep -q '^Valid("OP_SUCCESSx' || fail "placeholder: k5 verifier"
PH_HEX=$(jq -r .hex "$OUT/spend-placeholder.json")
cli testmempoolaccept "[\"$PH_HEX\"]" > "$OUT/mempool-placeholder.json"
jq -e '.[0].allowed == false and (.[0]["reject-reason"] | contains("OP_SUCCESSx reserved for soft-fork upgrades"))' \
    "$OUT/mempool-placeholder.json" >/dev/null || fail "placeholder: mempool $(cat "$OUT/mempool-placeholder.json")"
cli generateblock "$MINER" "[\"$PH_HEX\"]" >/dev/null || fail "placeholder: the block was refused"
[ -z "$(cli gettxout "$FUND_TXID" 4)" ] || fail "output 4 still unspent"
ok "BREAKING: trap proven: placeholder leaf (32 bytes then OP_SUCCESS127), no signature: mempool says $(jq -r '.[0]["reject-reason"]' "$OUT/mempool-placeholder.json"); a block takes it"

echo "== 6. the kit replays the chain"
docker exec poc-k5-node sh -c 'n=$(bitcoin-cli -regtest getblockcount); h=0
    while [ "$h" -le "$n" ]; do bitcoin-cli -regtest getblock "$(bitcoin-cli -regtest getblockhash "$h")" 0; h=$((h + 1)); done' \
    > "$OUT/blocks.hex"
"$K5" inspect "$OUT/blocks.hex" > "$OUT/inspect.json"
jq -e --arg o "$FUND_TXID:1" '.p2mr_unspent[] | select(.outpoint == $o) | .level == "EXPOSED_AT_REST" and (.evidence | contains("RevealedLeafPath"))' \
    "$OUT/inspect.json" >/dev/null || fail "reused tree 1 output: $(jq -c .p2mr_unspent "$OUT/inspect.json")"
jq -e --arg o "$FUND_TXID:3" '.p2mr_unspent[] | select(.outpoint == $o) | .level == "EXPOSED_ON_SPEND"' \
    "$OUT/inspect.json" >/dev/null || fail "tree 2 output"
jq -e '(.p2mr_unspent | length) == 2 and (.revealed_leaves | length) == 3 and all(.revealed_leaves[]; .root_from_leaf == .spent_program)' \
    "$OUT/inspect.json" >/dev/null || fail "replay"
ok "PASSING: the kit classes the reused tree 1 output EXPOSED_AT_REST (revealed leaf and path)"
ok "INVERSE: the tree 2 output, whose leaves were never revealed, stays EXPOSED_ON_SPEND"
ok "DERIVED: $(jq -r '.tip as $t | "tip \($t), unspent P2MR outputs: " + ([.p2mr_unspent[] | "output \(.outpoint | split(":") | .[1]) \(.level)"] | join(", "))' "$OUT/inspect.json"); $(jq -r '[.revealed_leaves[] | "leaf at depth \(.depth) gives the root"] | join("; ")' "$OUT/inspect.json")"

if [ "${K5_KEEP:-0}" != 1 ]; then sh "$HERE/node.sh" down; fi
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) fail "class $c has no case" ;;
    esac
done
echo "PASS: every step of POC-K5 (files in $OUT)"
