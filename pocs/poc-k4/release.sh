#!/bin/sh
# POC-K4 release recipe for the kit's command line, bmk. Prototype: see README.md.
#
#   release.sh bundle OUT_DIR
#   release.sh build-macos BUNDLE WORK_DIR [plain]
#   release.sh build-linux BUNDLE WORK_DIR INNER_DIR
#   release.sh sums DIST_DIR
#
# bundle: writes OUT_DIR/btc-migration-kit-<version>-src.tar.gz, the release's source: the kit's
#   files that git would take (tracked, or untracked and not ignored; pocs/ left out), the
#   dependencies vendored by the pinned cargo (cargo vendor --locked, offline, from the local
#   registry cache), .cargo/config.toml (vendored sources, offline) and rust-toolchain.toml.
#   Packed by bundle.py: the same tree always gives the same bytes.
# build-macos: extracts BUNDLE under WORK_DIR and builds bmk for aarch64-apple-darwin with the
#   pinned toolchain, in a clean environment: env -i; HOME, CARGO_HOME and TMPDIR new under
#   WORK_DIR; PATH = the toolchain, then /usr/bin:/bin:/usr/sbin:/sbin; the SDK, the deployment
#   target, the linker and the C compiler checked against their pins; every path of the builder
#   remapped (--remap-path-prefix for Rust, -ffile-prefix-map for C); --locked --offline.
#   "plain" builds the same bundle the way a developer would: the caller's environment and
#   cargo, no remapping, no pin checked. Writes WORK_DIR/out/bmk, buildinfo.txt and build.log.
# build-linux: the same inside a new container of the pinned image (rust:1.92.0-alpine3.23,
#   by digest), network off, under INNER_DIR in the container: aarch64-unknown-linux-musl,
#   statically linked.
# sums: writes DIST_DIR/SHA256SUMS for every file of DIST_DIR but the sums and signatures.
#
# Environment: K4_SOURCE_DATE_EPOCH (default 1796688000, 2026-12-08T00:00:00Z: the kit has no
# commit yet; a real release takes its tag's commit time), K4_SDK and K4_SDK_VERSION (macOS SDK
# path and its pinned version), K4_KEEP_TREES=1 keeps the build trees.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
KIT=$(cd "$HERE/../.." && pwd -P)

TOOLCHAIN=1.92.0
RUSTC_COMMIT=ded5c06cf21d2b93bffd5d884aa6e96934ee4234
IMAGE=rust:1.92.0-alpine3.23@sha256:f6c22e0a256c05d44fca23bf530120b5d4a6249a393734884281ca80782329bc
EPOCH=${K4_SOURCE_DATE_EPOCH:-1796688000}
DEPLOYMENT_TARGET=11.0
SDK_VERSION_PIN=${K4_SDK_VERSION:-26.0}
LD_PIN='@(#)PROGRAM:ld PROJECT:ld-1221.4'
CLANG_PIN='Apple clang version 17.0.0 (clang-1700.3.19.1)'

VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$KIT/Cargo.toml" | head -n 1)
[ -n "$VERSION" ] || { echo "release.sh: no version in $KIT/Cargo.toml" >&2; exit 1; }
TOP=btc-migration-kit-$VERSION
REMAP_TO=/build/$TOP

die() { echo "release.sh: $*" >&2; exit 1; }
sha256() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
abs_file() { [ -f "$1" ] || die "no file $1"; echo "$(cd "$(dirname "$1")" && pwd -P)/$(basename "$1")"; }

new_work() {
    mkdir -p "$1"
    w=$(cd "$1" && pwd -P)
    [ ! -e "$w/out" ] || die "$w/out exists: give a new work folder"
    mkdir -p "$w/out"
    echo "$w"
}

toolchain_bin() {
    rc=$(rustup which --toolchain "$TOOLCHAIN" rustc 2>/dev/null) ||
        die "toolchain $TOOLCHAIN missing (rustup toolchain install $TOOLCHAIN --profile minimal)"
    b=$(dirname "$rc")
    "$b/rustc" -vV | grep -qx "commit-hash: $RUSTC_COMMIT" || die "toolchain $TOOLCHAIN is not rustc commit $RUSTC_COMMIT"
    echo "$b"
}

# cargo reads .cargo/config.toml in every parent of the folder it runs in: refuse a build folder
# under one, as it could change the build.
no_parent_cargo_config() {
    d=$1
    while :; do
        for c in "$d/.cargo/config.toml" "$d/.cargo/config"; do
            [ ! -e "$c" ] || die "$c would be read by cargo: build elsewhere"
        done
        [ "$d" != / ] || break
        d=$(dirname "$d")
    done
}

cmd_bundle() {
    out=$1
    mkdir -p "$out"
    out=$(cd "$out" && pwd -P)
    tc=$(toolchain_bin)
    w=$out/.stage
    rm -rf "$w"
    mkdir -p "$w/tree"
    git -C "$KIT" ls-files -z --cached --others --exclude-standard -- . ':(exclude)pocs' > "$w/files"
    python3 -I "$HERE/bundle.py" stage "$KIT" "$w/files" "$w/tree"
    for f in rust-toolchain.toml rust-toolchain .cargo vendor; do
        [ ! -e "$w/tree/$f" ] || die "the kit already has $f: the recipe must be revised"
    done
    printf '[toolchain]\nchannel = "%s"\nprofile = "minimal"\n' "$TOOLCHAIN" > "$w/tree/rust-toolchain.toml"
    # The only step that reads the registry: the local cache, offline, checked against Cargo.lock.
    "$tc/cargo" vendor --manifest-path "$w/tree/Cargo.toml" --locked --offline --versioned-dirs \
        "$w/tree/vendor" > "$w/vendor.log" 2>&1 || { cat "$w/vendor.log" >&2; die "cargo vendor failed"; }
    mkdir -p "$w/tree/.cargo"
    cat > "$w/tree/.cargo/config.toml" <<'EOF'
# Written by the release recipe: build from the vendored sources, never from the network.
[source.crates-io]
replace-with = "vendored-sources"

[source.vendored-sources]
directory = "vendor"

[net]
offline = true
EOF
    python3 -I "$HERE/bundle.py" pack "$w/tree" "$TOP" "$EPOCH" "$out/$TOP-src.tar.gz"
    rm -rf "$w"
    echo "bundle $out/$TOP-src.tar.gz sha256 $(sha256 "$out/$TOP-src.tar.gz")"
}

macos_buildinfo() {
    bin=$1 mode=$2 bundle=$3 tcbin=$4 sdk=$5 flags=$6
    # release: the clean environment's tools; plain: the caller's.
    if [ "$mode" = release ]; then tooldir=/usr/bin; else tooldir=$(dirname "$(command -v cc)"); fi
    {
        echo "mode: $mode"
        echo "target: aarch64-apple-darwin"
        echo "bundle sha256: $(sha256 "$bundle")"
        "$tcbin/rustc" -vV
        "$tcbin/cargo" -V
        echo "sdk: $sdk ($(plutil -extract Version raw -o - "$sdk/SDKSettings.plist"))"
        echo "ld: $tooldir/ld: $("$tooldir/ld" -v 2>&1 | head -n 1)"
        echo "cc: $tooldir/cc: $("$tooldir/cc" --version | head -n 1)"
        echo "clt: $(pkgutil --pkg-info=com.apple.pkg.CLTools_Executables 2>/dev/null | sed -n 's/^version: //p')"
        echo "macOS: $(sw_vers -productVersion) $(uname -m)"
        echo "rustflags: $flags"
        echo "build version: $(otool -l "$bin" | awk '/LC_BUILD_VERSION/{f=1} f&&/minos|sdk/{printf "%s %s ", $1, $2} f&&/ntools/{f=0}')"
        echo "code signature: $(codesign -dv "$bin" 2>&1 | grep -E '^(Identifier|CDHash|Signature)=' | tr '\n' ' ')"
        echo "bmk sha256: $(sha256 "$bin")"
    } > "$(dirname "$bin")/buildinfo.txt"
}

cmd_build_macos() {
    bundle=$(abs_file "$1")
    mode=${3:-release}
    case $mode in plain | release) ;; *) die "unknown mode $mode" ;; esac
    if [ "$mode" = release ]; then
        # The pins first: a build that cannot reproduce is refused before anything is written.
        tcbin=$(toolchain_bin)
        sdk=${K4_SDK:-$(xcrun --sdk macosx --show-sdk-path)}
        sdk=$(cd "$sdk" && pwd -P)
        v=$(plutil -extract Version raw -o - "$sdk/SDKSettings.plist")
        [ "$v" = "$SDK_VERSION_PIN" ] || die "SDK $sdk is version $v, the recipe pins $SDK_VERSION_PIN"
        # The tools the clean environment runs (PATH = toolchain, then /usr/bin).
        [ "$(/usr/bin/ld -v 2>&1 | head -n 1)" = "$LD_PIN" ] || die "/usr/bin/ld is not the pinned linker ($LD_PIN)"
        [ "$(/usr/bin/cc --version | head -n 1)" = "$CLANG_PIN" ] || die "/usr/bin/cc is not the pinned compiler ($CLANG_PIN)"
    fi
    work=$(new_work "$2")
    no_parent_cargo_config "$work"
    mkdir -p "$work/src"
    tar -xzf "$bundle" -C "$work/src"
    src=$work/src/$TOP
    if [ "$mode" = plain ]; then
        # As a developer would: the caller's environment; rustup reads the bundle's rust-toolchain.toml.
        tcbin=$(dirname "$(cd "$src" && rustup which rustc)")
        (cd "$src" && cargo build --release --locked --offline -j 4 -p bmk-cli --bin bmk) > "$work/out/build.log" 2>&1 ||
            { tail -n 30 "$work/out/build.log" >&2; die "plain build failed"; }
        cp "$src/target/release/bmk" "$work/out/bmk"
        macos_buildinfo "$work/out/bmk" plain "$bundle" "$tcbin" "$(cd "$(xcrun --sdk macosx --show-sdk-path)" && pwd -P)" "${RUSTFLAGS:-}"
    else
        mkdir -p "$work/home" "$work/cargo-home" "$work/tmp"
        flags="--remap-path-prefix=$src=$REMAP_TO --remap-path-prefix=$work/cargo-home=/build/cargo-home"
        (cd "$src" && env -i HOME="$work/home" PATH="$tcbin:/usr/bin:/bin:/usr/sbin:/sbin" \
            CARGO_HOME="$work/cargo-home" TMPDIR="$work/tmp" RUSTC="$tcbin/rustc" \
            SOURCE_DATE_EPOCH="$EPOCH" TZ=UTC LC_ALL=C LANG=C ZERO_AR_DATE=1 CARGO_INCREMENTAL=0 \
            MACOSX_DEPLOYMENT_TARGET="$DEPLOYMENT_TARGET" SDKROOT="$sdk" \
            RUSTFLAGS="$flags" CFLAGS="-ffile-prefix-map=$src=$REMAP_TO" \
            "$tcbin/cargo" build --release --locked --offline -j 4 -p bmk-cli --bin bmk) > "$work/out/build.log" 2>&1 ||
            { tail -n 30 "$work/out/build.log" >&2; die "release build failed"; }
        cp "$src/target/release/bmk" "$work/out/bmk"
        macos_buildinfo "$work/out/bmk" release "$bundle" "$tcbin" "$sdk" "$flags"
    fi
    [ -n "${K4_KEEP_TREES:-}" ] || rm -rf "$work/src" "$work/home" "$work/cargo-home" "$work/tmp"
    echo "macOS $mode build in $work: bmk sha256 $(sha256 "$work/out/bmk")"
}

cmd_build_linux() {
    bundle=$(abs_file "$1")
    work=$(new_work "$2")
    inner=$3
    case $inner in /?*) ;; *) die "INNER_DIR must be an absolute path in the container" ;; esac
    docker image inspect "$IMAGE" > /dev/null 2>&1 || die "pinned image missing: docker pull $IMAGE"
    name=poc-k4-build-$(basename "$work")
    docker run --rm --name "$name" --network none --cpus 4 \
        -v "$bundle:/in/src.tar.gz:ro" -v "$HERE/linux/build.sh:/in/build.sh:ro" -v "$work/out:/out" \
        "$IMAGE" sh /in/build.sh "$inner" "$TOP" "$EPOCH" "$TOOLCHAIN" "$RUSTC_COMMIT" \
        > "$work/out/build.log" 2>&1 || { tail -n 30 "$work/out/build.log" >&2; die "Linux build failed"; }
    {
        echo "bundle sha256: $(sha256 "$bundle")"
        echo "image: $IMAGE"
        echo "bmk sha256: $(sha256 "$work/out/bmk")"
    } >> "$work/out/buildinfo.txt"
    echo "Linux build in $name:$inner: bmk sha256 $(sha256 "$work/out/bmk")"
}

cmd_sums() {
    dist=$(cd "$1" && pwd -P)
    (
        cd "$dist"
        for f in $(ls | LC_ALL=C sort); do
            case $f in SHA256SUMS* | *.minisig) continue ;; esac
            [ -f "$f" ] && shasum -a 256 "$f"
        done
    ) > "$dist/SHA256SUMS.tmp"
    mv "$dist/SHA256SUMS.tmp" "$dist/SHA256SUMS"
    echo "sums: $(wc -l < "$dist/SHA256SUMS" | tr -d ' ') files in $dist/SHA256SUMS"
}

[ $# -ge 1 ] || die "usage: release.sh bundle|build-macos|build-linux|sums ..."
cmd=$1
shift
case $cmd in
    bundle) [ $# -eq 1 ] || die "usage: release.sh bundle OUT_DIR"; cmd_bundle "$1" ;;
    build-macos) [ $# -ge 2 ] || die "usage: release.sh build-macos BUNDLE WORK_DIR [plain]"; cmd_build_macos "$@" ;;
    build-linux) [ $# -eq 3 ] || die "usage: release.sh build-linux BUNDLE WORK_DIR INNER_DIR"; cmd_build_linux "$@" ;;
    sums) [ $# -eq 1 ] || die "usage: release.sh sums DIST_DIR"; cmd_sums "$1" ;;
    *) die "unknown command $cmd" ;;
esac
