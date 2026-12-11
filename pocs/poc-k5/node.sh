#!/bin/sh
# POC-K5: a regtest node that validates BIP 360 (P2MR).
#
#   sh node.sh fetch    clone the P2MR branch of Bitcoin Core and the BIP 360 folder of
#                       bitcoin/bips, both at pinned commits, into $K5_WORK
#   sh node.sh pr N     the BIP 360 vector files of bitcoin/bips pull request N (its
#                       current head) into $K5_WORK/vectors-prN, for `k5 vectors`
#   sh node.sh build    build bitcoind, bitcoin-cli and test_bitcoin in a container
#                       (poc-k5-build, volume poc-k5-build), run the branch's P2MR unit
#                       tests against the BIP 360 vector files of bitcoin/bips, keep
#                       bitcoind and bitcoin-cli in the image poc-k5-node:31bea03, then
#                       remove the build container and its volume
#   sh node.sh up       start the regtest node (container poc-k5-node, no published port)
#   sh node.sh cli ...  bitcoin-cli -regtest inside the container
#   sh node.sh status   show the POC's containers, volume and image
#   sh node.sh down     remove the node container (the image stays)
#   sh node.sh clean    remove the node container, the build leftovers and the image
#
# The cloned sources are untrusted: nothing from them runs on the host. They are copied
# into the build container, compiled and tested there. The node is reached only through
# `docker exec`: no port is published, the RPC cookie never leaves the container.
set -eu

BITCOIN_REPO=https://github.com/jeanpablojp/bitcoin.git
BITCOIN_BRANCH=p2mr-regtest
BITCOIN_COMMIT=31bea03dbcc22ae56936fa4bd76de64649036e58
BIPS_REPO=https://github.com/bitcoin/bips.git
BIPS_COMMIT=c1adae92e056679a24d0849d46a9909e5f3cbf93

BASE_IMAGE=${K5_BASE_IMAGE:-debian:bookworm-slim}
IMAGE=poc-k5-node:31bea03
NODE=poc-k5-node
BUILDER=poc-k5-build
BUILD_VOL=poc-k5-build
JOBS=${K5_JOBS:-4}

HERE=$(cd "$(dirname "$0")" && pwd)

work() {
    if [ -z "${K5_WORK:-}" ]; then
        echo "set K5_WORK to a work folder (sources and logs go there)" >&2
        exit 2
    fi
    mkdir -p "$K5_WORK"
    printf '%s\n' "$K5_WORK"
}

exists() { docker ps -a --format '{{.Names}}' | grep -qx "$1"; }

# A local tag may hold another architecture's image (seen here: debian:trixie-slim was
# amd64 on an arm64 host, so the build ran under emulation). Refuse that rather than build
# slowly, and never re-pull a shared tag.
check_arch() {
    want=$(docker info -f '{{.Architecture}}')
    case "$want" in aarch64) want=arm64 ;; x86_64) want=amd64 ;; esac
    if docker image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
        have=$(docker image inspect -f '{{.Architecture}}' "$BASE_IMAGE")
        if [ "$have" != "$want" ]; then
            echo "$BASE_IMAGE is $have here, the Docker host is $want: set K5_BASE_IMAGE" >&2
            exit 2
        fi
    fi
}

fetch() {
    w=$(work)
    src="$w/src-bitcoin-p2mr"
    if [ ! -d "$src/.git" ]; then
        git clone --quiet --depth 15 --single-branch --branch "$BITCOIN_BRANCH" "$BITCOIN_REPO" "$src"
    fi
    if [ "$(git -C "$src" rev-parse HEAD)" != "$BITCOIN_COMMIT" ]; then
        # The branch moved: fetch the pinned commit itself.
        git -C "$src" fetch --quiet --depth 1 origin "$BITCOIN_COMMIT"
        git -C "$src" checkout --quiet --detach "$BITCOIN_COMMIT"
    fi
    bips="$w/src-bips"
    if [ ! -d "$bips/.git" ]; then
        git clone --quiet --filter=blob:none --no-checkout "$BIPS_REPO" "$bips"
        git -C "$bips" sparse-checkout set --no-cone '/bip-0360*' '/bip-0360/**'
    fi
    git -C "$bips" checkout --quiet --detach "$BIPS_COMMIT"
    echo "bitcoin $(git -C "$src" rev-parse HEAD) ($BITCOIN_BRANCH)"
    echo "bips    $(git -C "$bips" rev-parse HEAD)"
}

pr() {
    w=$(work)
    n=$1
    git -C "$w/src-bips" fetch --quiet --filter=blob:none origin "refs/pull/$n/head:refs/remotes/pr/$n"
    mkdir -p "$w/vectors-pr$n"
    for f in p2mr_construction.json p2mr_pqc_construction.json p2mr_spending.json; do
        git -C "$w/src-bips" show "pr/$n:bip-0360/ref-impl/common/tests/data/$f" > "$w/vectors-pr$n/$f"
    done
    echo "pull request $n at $(git -C "$w/src-bips" rev-parse --short "pr/$n"): $w/vectors-pr$n"
}

build() {
    w=$(work)
    src="$w/src-bitcoin-p2mr"
    vec="$w/src-bips/bip-0360/ref-impl/common/tests/data"
    [ -d "$src/src" ] && [ -d "$vec" ] || { echo "run: sh node.sh fetch" >&2; exit 2; }
    [ "$(git -C "$src" rev-parse HEAD)" = "$BITCOIN_COMMIT" ] || { echo "source is not at $BITCOIN_COMMIT" >&2; exit 2; }
    logs="$w/logs"
    mkdir -p "$logs" "$w/bin"

    check_arch
    exists "$BUILDER" || docker run -d --name "$BUILDER" -v "$BUILD_VOL:/work" "$BASE_IMAGE" sleep infinity >/dev/null
    docker exec "$BUILDER" sh -c 'export DEBIAN_FRONTEND=noninteractive;
        apt-get update -qq && apt-get install -y -qq --no-install-recommends \
            build-essential cmake pkgconf python3 libboost-dev >/dev/null' > "$logs/apt.log" 2>&1
    docker exec "$BUILDER" sh -c 'rm -rf /work/src && mkdir -p /work/src'
    # Sources without .git, then the BIP 360 vector files of bitcoin/bips in place of the
    # branch's copies (the branch pins an older bips commit; see README).
    COPYFILE_DISABLE=1 tar --no-xattrs -C "$src" --exclude=.git -cf - . |
        docker exec -i "$BUILDER" tar -C /work/src -xf -
    for f in p2mr_construction.json p2mr_pqc_construction.json p2mr_spending.json; do
        docker cp "$vec/$f" "$BUILDER:/work/src/src/test/data/$f" >/dev/null
    done

    docker exec "$BUILDER" cmake -S /work/src -B /work/build \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_GUI=OFF -DENABLE_WALLET=OFF -DENABLE_IPC=OFF \
        -DWITH_ZMQ=OFF -DENABLE_EXTERNAL_SIGNER=OFF -DBUILD_TX=OFF -DBUILD_UTIL=OFF \
        -DBUILD_BITCOIN_BIN=OFF -DBUILD_BENCH=OFF -DBUILD_FUZZ_BINARY=OFF -DWITH_CCACHE=OFF \
        -DINSTALL_MAN=OFF -DBUILD_TESTS=ON > "$logs/cmake.log" 2>&1
    start=$(date +%s)
    docker exec "$BUILDER" cmake --build /work/build -j "$JOBS" \
        --target bitcoind bitcoin-cli test_bitcoin > "$logs/build.log" 2>&1
    echo "build: $(( $(date +%s) - start )) s, -j $JOBS" | tee "$logs/build-time.txt"

    # The branch's own P2MR unit tests, run against the bips vector files copied above.
    docker exec "$BUILDER" /work/build/bin/test_bitcoin --run_test=p2mr_vector_tests \
        --log_level=test_suite > "$logs/test-p2mr_vector_tests.log" 2>&1
    docker exec "$BUILDER" /work/build/bin/test_bitcoin --run_test=script_tests/script_p2mr \
        --log_level=test_suite > "$logs/test-script_p2mr.log" 2>&1
    tail -n 2 "$logs/test-p2mr_vector_tests.log" "$logs/test-script_p2mr.log"

    for b in bitcoind bitcoin-cli; do
        docker cp "$BUILDER:/work/build/bin/$b" "$w/bin/$b" >/dev/null
    done
    docker build -q --build-arg "BASE_IMAGE=$BASE_IMAGE" -t "$IMAGE" -f "$HERE/node/Dockerfile" "$w/bin" >/dev/null
    docker rm -f "$BUILDER" >/dev/null
    docker volume rm "$BUILD_VOL" >/dev/null
    docker image inspect -f '{{.Id}} {{.Size}}' "$IMAGE"
}

up() {
    if ! exists "$NODE"; then
        docker run -d --name "$NODE" "$IMAGE" -regtest -server=1 -txindex=1 \
            -persistmempool=0 -printtoconsole=1 >/dev/null
    elif [ "$(docker inspect -f '{{.State.Running}}' "$NODE")" != "true" ]; then
        docker start "$NODE" >/dev/null
    fi
    i=0
    until docker exec "$NODE" bitcoin-cli -regtest getblockcount >/dev/null 2>&1; do
        i=$((i + 1))
        [ "$i" -lt 60 ] || { echo "bitcoind did not answer" >&2; exit 1; }
        sleep 1
    done
}

cli() { docker exec -i "$NODE" bitcoin-cli -regtest "$@"; }

status() {
    docker ps -a --filter "name=^poc-k5-" --format '{{.Names}}\t{{.Image}}\t{{.Status}}'
    docker volume ls -q --filter "name=^$BUILD_VOL\$"
    docker image ls --format '{{.Repository}}:{{.Tag}}\t{{.Size}}' | grep '^poc-k5-node:' || true
}

down() {
    if exists "$NODE"; then docker rm -f -v "$NODE" >/dev/null; fi
}

clean() {
    down
    if exists "$BUILDER"; then docker rm -f "$BUILDER" >/dev/null; fi
    docker volume rm "$BUILD_VOL" >/dev/null 2>&1 || true
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case "$cmd" in
    fetch) fetch ;;
    pr) pr "${1:?pull request number}" ;;
    build) build ;;
    up) up ;;
    cli) cli "$@" ;;
    status) status ;;
    down) down ;;
    clean) clean ;;
    *) echo "usage: sh node.sh fetch|pr N|build|up|cli ...|status|down|clean" >&2; exit 2 ;;
esac
