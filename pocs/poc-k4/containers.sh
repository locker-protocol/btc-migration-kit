#!/bin/sh
# POC-K4 images and containers. Touches nothing that is not named poc-k4-*, except the pinned
# Rust image, which `purge` removes only when asked.
#
#   containers.sh pull             pulls the pinned builder image (by digest)
#   containers.sh minisign-image   builds poc-k4-minisign:0: the pinned image plus Alpine's minisign
#                                  package (network, once), to verify with the C implementation
#   containers.sh down             removes any poc-k4-* container left (every run uses --rm)
#   containers.sh purge            down, then removes poc-k4-minisign:0 and the pinned image
set -eu

IMAGE=rust:1.92.0-alpine3.23@sha256:f6c22e0a256c05d44fca23bf530120b5d4a6249a393734884281ca80782329bc
MINISIGN_IMAGE=poc-k4-minisign:0

case ${1:-} in
    pull)
        docker image inspect "$IMAGE" > /dev/null 2>&1 || docker pull --platform linux/arm64 "$IMAGE"
        ;;
    minisign-image)
        if ! docker image inspect "$MINISIGN_IMAGE" > /dev/null 2>&1; then
            printf 'FROM %s\nRUN apk add --no-cache minisign\n' "$IMAGE" | docker build -q -t "$MINISIGN_IMAGE" -
        fi
        docker run --rm --name poc-k4-minisign-version --network none "$MINISIGN_IMAGE" \
            sh -c 'apk info -v 2>/dev/null | grep "^minisign-"'
        ;;
    down)
        for c in $(docker ps -a --format '{{.Names}}' | grep '^poc-k4-' || true); do
            docker rm -f "$c" > /dev/null && echo "removed container $c"
        done
        ;;
    purge)
        sh "$0" down
        docker image rm "$MINISIGN_IMAGE" 2> /dev/null || true
        docker image rm "$IMAGE" 2> /dev/null || true
        ;;
    *)
        echo "usage: containers.sh pull|minisign-image|down|purge" >&2
        exit 2
        ;;
esac
