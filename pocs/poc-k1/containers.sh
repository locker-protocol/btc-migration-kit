#!/bin/sh
# POC-K1: the two regtest containers (Bitcoin Core 32.1 and electrs 0.12.0).
#
#   sh containers.sh up      start them if absent (never touches another container)
#   sh containers.sh status  show them
#   sh containers.sh down    remove them, their network and the cookie volume
#
# Host ports, bound to 127.0.0.1 only: K1_RPC_PORT (RPC and REST, default 47443)
# and K1_ELECTRUM_PORT (Electrum protocol, default 47401). The RPC cookie stays
# in the poc-k1-cookie volume: the host never reads it; bitcoin-cli runs inside
# the container, and REST needs no credentials.
set -eu

CORE_IMAGE=bitcoin/bitcoin:32.1
ELECTRS_IMAGE=getumbrel/electrs:v0.12.0
NET=poc-k1-net
VOL=poc-k1-cookie
CORE=poc-k1-bitcoind
ELECTRS=poc-k1-electrs
RPC_PORT=${K1_RPC_PORT:-47443}
ELECTRUM_PORT=${K1_ELECTRUM_PORT:-47401}

exists() { docker ps -a --format '{{.Names}}' | grep -qx "$1"; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }

up() {
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
    if ! docker volume inspect "$VOL" >/dev/null 2>&1; then
        docker volume create "$VOL" >/dev/null
        # bitcoind (uid 101) writes the cookie there; electrs (uid 1000) reads it.
        docker run --rm --name poc-k1-init -v "$VOL:/cookie" --entrypoint sh "$CORE_IMAGE" \
            -c 'chown bitcoin:bitcoin /cookie && chmod 755 /cookie'
    fi
    if ! exists "$CORE"; then
        docker run -d --name "$CORE" --network "$NET" \
            -p "127.0.0.1:$RPC_PORT:18443" \
            -v "$VOL:/cookie" \
            "$CORE_IMAGE" \
            -regtest -server=1 -rest=1 -txindex=1 \
            -rpcbind=0.0.0.0 -rpcallowip=0.0.0.0/0 \
            -rpccookiefile=/cookie/.cookie -rpccookieperms=all \
            -fallbackfee=0.0002 -acceptnonstdtxn=1 -persistmempool=0 -printtoconsole=1 >/dev/null
    elif ! running "$CORE"; then
        docker start "$CORE" >/dev/null
    fi
    i=0
    until docker exec "$CORE" bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie getblockcount >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || { echo "bitcoind did not answer" >&2; exit 1; }
        sleep 1
    done
    if ! exists "$ELECTRS"; then
        docker run -d --name "$ELECTRS" --network "$NET" \
            -p "127.0.0.1:$ELECTRUM_PORT:60401" \
            -v "$VOL:/cookie:ro" \
            "$ELECTRS_IMAGE" \
            --network regtest --daemon-rpc-addr "$CORE:18443" --cookie-file /cookie/.cookie \
            --electrum-rpc-addr 0.0.0.0:60401 --db-dir /data/db \
            --skip-block-download-wait --wait-duration-secs 1 --log-filters INFO >/dev/null
    elif ! running "$ELECTRS"; then
        docker start "$ELECTRS" >/dev/null
    fi
    status
}

status() {
    docker ps -a --filter "name=^poc-k1-" --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
}

down() {
    # -v: the image's anonymous data volume (the regtest chain and wallets) goes with it.
    for c in "$ELECTRS" "$CORE"; do
        if exists "$c"; then docker rm -f -v "$c" >/dev/null; fi
    done
    docker volume rm "$VOL" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}

case "${1:-}" in
    up) up ;;
    status) status ;;
    down) down ;;
    *) echo "usage: sh containers.sh up|status|down" >&2; exit 2 ;;
esac
