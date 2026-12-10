#!/bin/sh
# POC-K2: its own regtest node, used only when POC-K1's node (poc-k1-bitcoind) is not running.
#
#   sh containers.sh up      start it if absent (never touches another container)
#   sh containers.sh status  show it
#   sh containers.sh down    remove it, its network and its cookie volume
#
# Host port, bound to 127.0.0.1 only: K2_RPC_PORT (RPC and REST, default 47543). The RPC cookie
# stays in the poc-k2-cookie volume: bitcoin-cli runs inside the container, REST needs none.
set -eu

CORE_IMAGE=bitcoin/bitcoin:32.1
NET=poc-k2-net
VOL=poc-k2-cookie
CORE=poc-k2-bitcoind
RPC_PORT=${K2_RPC_PORT:-47543}

exists() { docker ps -a --format '{{.Names}}' | grep -qx "$1"; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }

up() {
    docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
    if ! docker volume inspect "$VOL" >/dev/null 2>&1; then
        docker volume create "$VOL" >/dev/null
        docker run --rm --name poc-k2-init -v "$VOL:/cookie" --entrypoint sh "$CORE_IMAGE" \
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
            -fallbackfee=0.0002 -persistmempool=0 -printtoconsole=1 >/dev/null
    elif ! running "$CORE"; then
        docker start "$CORE" >/dev/null
    fi
    i=0
    until docker exec "$CORE" bitcoin-cli -regtest -rpccookiefile=/cookie/.cookie getblockcount >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || { echo "bitcoind did not answer" >&2; exit 1; }
        sleep 1
    done
    status
}

status() {
    docker ps -a --filter "name=^poc-k2-" --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
}

down() {
    if exists "$CORE"; then docker rm -f -v "$CORE" >/dev/null; fi
    docker volume rm "$VOL" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
}

case "${1:-}" in
    up) up ;;
    status) status ;;
    down) down ;;
    *) echo "usage: sh containers.sh up|status|down" >&2; exit 2 ;;
esac
