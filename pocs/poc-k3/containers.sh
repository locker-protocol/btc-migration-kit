#!/bin/sh
# POC-K3: its own regtest node. It never touches another container.
#
#   sh containers.sh up      start it if absent (Docker picks a free host port on 127.0.0.1)
#   sh containers.sh url     print its REST URL, http://127.0.0.1:PORT
#   sh containers.sh status  show it
#   sh containers.sh down    remove it and its cookie volume
#
# Bitcoin Core 32.1, -regtest -rest=1 -txindex=1 (what POC-K2's k2 psbt and POC-K1's k1 full
# read). The RPC cookie stays in the volume poc-k3-cookie: bitcoin-cli runs inside the
# container, REST needs none.
set -eu

CORE_IMAGE=bitcoin/bitcoin:32.1
VOL=poc-k3-cookie
CORE=poc-k3-bitcoind

exists() { docker ps -a --format '{{.Names}}' | grep -qx "$1"; }
running() { [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]; }

up() {
    if ! docker volume inspect "$VOL" >/dev/null 2>&1; then
        docker volume create "$VOL" >/dev/null
        docker run --rm --name poc-k3-init -v "$VOL:/cookie" --entrypoint sh "$CORE_IMAGE" \
            -c 'chown bitcoin:bitcoin /cookie && chmod 755 /cookie'
    fi
    if ! exists "$CORE"; then
        docker run -d --name "$CORE" \
            -p "127.0.0.1::18443" \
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

url() {
    echo "http://$(docker port "$CORE" 18443/tcp | grep '^127\.0\.0\.1:' | head -1)"
}

status() {
    docker ps -a --filter "name=^poc-k3-" --format '{{.Names}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
}

down() {
    if exists "$CORE"; then docker rm -f -v "$CORE" >/dev/null; fi
    docker volume rm "$VOL" >/dev/null 2>&1 || true
}

case "${1:-}" in
    up) up ;;
    url) url ;;
    status) status ;;
    down) down ;;
    *) echo "usage: sh containers.sh up|url|status|down" >&2; exit 2 ;;
esac
