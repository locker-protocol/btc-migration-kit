#!/bin/sh
# POC-K4: runs inside a container of the pinned builder image, network off (see release.sh).
#
#   sh /in/build.sh INNER_DIR TOP EPOCH TOOLCHAIN RUSTC_COMMIT
#
# Extracts /in/src.tar.gz under INNER_DIR, builds bmk for aarch64-unknown-linux-musl (the image's
# host: Alpine, musl, statically linked) in a clean environment with every builder path
# remapped, and copies bmk and buildinfo.txt to /out.
set -eu
inner=$1 top=$2 epoch=$3 toolchain=$4 commit=$5

mkdir -p "$inner/src" "$inner/home" "$inner/cargo-home" "$inner/tmp"
tar -xzf /in/src.tar.gz -C "$inner/src"
src=$inner/src/$top

rc=$(rustup which --toolchain "$toolchain" rustc)
tcbin=$(dirname "$rc")
"$tcbin/rustc" -vV | grep -qx "commit-hash: $commit" || { echo "toolchain is not rustc commit $commit" >&2; exit 1; }

flags="--remap-path-prefix=$src=/build/$top --remap-path-prefix=$inner/cargo-home=/build/cargo-home"
cd "$src"
env -i HOME="$inner/home" PATH="$tcbin:/usr/bin:/bin:/usr/sbin:/sbin" \
    CARGO_HOME="$inner/cargo-home" TMPDIR="$inner/tmp" RUSTC="$tcbin/rustc" \
    SOURCE_DATE_EPOCH="$epoch" TZ=UTC LC_ALL=C LANG=C CARGO_INCREMENTAL=0 \
    RUSTFLAGS="$flags" CFLAGS="-ffile-prefix-map=$src=/build/$top" \
    "$tcbin/cargo" build --release --locked --offline -j 4 -p bmk-cli --bin bmk

cp target/release/bmk /out/bmk
{
    echo "mode: release"
    echo "target: $("$tcbin/rustc" -vV | sed -n 's/^host: //p')"
    "$tcbin/rustc" -vV
    "$tcbin/cargo" -V
    echo "alpine: $(cat /etc/alpine-release)"
    echo "packages: $(apk info -v 2>/dev/null | grep -E '^(musl|musl-dev|gcc|binutils)-[0-9]' | tr '\n' ' ')"
    echo "build dir: $inner"
    echo "rustflags: $flags"
} > /out/buildinfo.txt
