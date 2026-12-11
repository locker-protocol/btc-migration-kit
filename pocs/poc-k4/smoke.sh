#!/bin/sh
# POC-K4 smoke test: a reproducible and signed release of the kit's command line, end to end.
#
#   K4_DATA=/some/work/dir sh pocs/poc-k4/smoke.sh
#
# 1. Builds k4-sign (pocs/poc-k4/target); checks the pinned builder image; builds
#    poc-k4-minisign:0 once (Alpine's minisign package: network, once).
# 2. Source bundle, made twice: the same bytes. A naive tar of the same tree, before and after
#    its file times change: two hashes; bundle.py repacks it to the bundle's hash both times.
# 3. macOS, aarch64-apple-darwin, the bundle built five times, one at a time:
#    plain-a, plain-b: as a developer would, in two folders: they differ, and each binary holds
#      the absolute path of its own folder;
#    release-a, release-b: the recipe in two other folders (other CARGO_HOME, HOME, TMPDIR):
#      the same bytes, and no path of the builder in the binary;
#    release-c: the recipe from a third folder under a hostile caller environment: the same bytes;
#    sdk-15: the other installed SDK (15.5, against the pinned 26.0) is refused; with the pin
#      overridden, the build differs (SDK and libSystem versions in the load commands).
# 4. Linux, aarch64-unknown-linux-musl: two builds in new containers of the pinned image, network
#    off, under /a and /zz/other/place: the same bytes, statically linked, no builder path.
# 5. Release: dist/ holds both binaries and the bundle; SHA256SUMS; two test keys sign it; each
#    signature is verified by k4-sign (minisign and minisign-verify) and by the C minisign in a
#    container, network off; 2 valid signatures of 2 required. Refused: an altered SHA256SUMS
#    (k4-sign and the C minisign), a signature checked against the other key (both), a binary
#    altered by one byte (shasum -c). shasum (macOS) and sha256sum (Debian) accept the sums.
# 6. Both binaries run the embedded BIP 362 vectors and scan the bundle's example wallet; the
#    reports are identical. The Linux binary runs in a Debian (glibc) container: static.
# Ends with "POC-K4 smoke: PASS". Every container is started with --rm; the build trees are
# deleted after each build (K4_KEEP_TREES=1 keeps them).
set -eu

HERE=$(cd "$(dirname "$0")" && pwd -P)
KIT=$(cd "$HERE/../.." && pwd -P)
DATA=${K4_DATA:?set K4_DATA to a work directory}
mkdir -p "$DATA"
DATA=$(cd "$DATA" && pwd -P)
RUN=$DATA/run-$(date -u +%Y%m%dT%H%M%SZ)
mkdir "$RUN"
REL="sh $HERE/release.sh"
K4=$HERE/target/release/k4-sign
MINISIGN_IMAGE=poc-k4-minisign:0
VERSION=$(sed -n 's/^version = "\(.*\)"$/\1/p' "$KIT/Cargo.toml" | head -n 1)
TOP=btc-migration-kit-$VERSION
MAC_BIN=bmk-$VERSION-aarch64-apple-darwin
LINUX_BIN=bmk-$VERSION-aarch64-unknown-linux-musl
SDK_OTHER=/Library/Developer/CommandLineTools/SDKs/MacOSX15.5.sdk

fail() { echo "POC-K4 smoke: FAIL: $*" >&2; exit 1; }
step() { echo "== $*"; }
# Every check that passed is printed with its class (PASSING, BREAKING, NEUTRAL, INVERSE, DERIVED); a
# failed one stops the run.
classes=""
ok() { echo "   ok: $*"; classes="$classes ${1%%:*}"; }
sha() { shasum -a 256 "$1" | cut -d ' ' -f 1; }
idle() { :; }
same() { cmp -s "$1" "$2"; }
leaks() { strings -a "$1" | grep -cE "$2" || true; }
# One heavy job at a time on this machine: the shared lock, released by the EXIT trap below.
[ "${TRAVAIL_LOURD_HELD:-}" = 1 ] || K4_LOCK_OWNED=1
. "$HERE/../lib/travail-lourd.sh"
heavy_lock "POC-K4 smoke (reproducible builds)"
trap 'sh "$HERE/containers.sh" down > /dev/null 2>&1 || true; [ "${K4_LOCK_OWNED:-}" != 1 ] || heavy_unlock' EXIT

step "work folder $RUN"

step "1. tools"
idle
(cd "$HERE" && cargo build --release --locked -j 4 -q) || fail "k4-sign does not build"
ok "PASSING: k4-sign built"
sh "$HERE/containers.sh" pull > /dev/null || fail "the pinned image cannot be pulled"
ok "PASSING: pinned builder image present"
v=$(sh "$HERE/containers.sh" minisign-image) || fail "no minisign image"
ok "PASSING: C minisign in $MINISIGN_IMAGE: $v"

step "2. source bundle"
idle
$REL bundle "$RUN/bundle-1" > "$RUN/bundle-1.log" 2>&1 || { cat "$RUN/bundle-1.log"; fail "bundle"; }
$REL bundle "$RUN/bundle-2" > "$RUN/bundle-2.log" 2>&1 || { cat "$RUN/bundle-2.log"; fail "bundle"; }
B=$RUN/bundle-1/$TOP-src.tar.gz
same "$B" "$RUN/bundle-2/$TOP-src.tar.gz" || fail "the bundle is not deterministic"
ok "DERIVED: made twice, same bytes: $(sha "$B")"
T=$RUN/tarcheck
mkdir -p "$T/x"
tar -xzf "$B" -C "$T/x"
tar -czf "$T/naive-1.tgz" -C "$T/x" "$TOP"
python3 -I "$HERE/bundle.py" pack "$T/x/$TOP" "$TOP" 1796688000 "$T/repack-1.tar.gz" > /dev/null
find "$T/x" -exec touch -t 202612090930 {} +
tar -czf "$T/naive-2.tgz" -C "$T/x" "$TOP"
python3 -I "$HERE/bundle.py" pack "$T/x/$TOP" "$TOP" 1796688000 "$T/repack-2.tar.gz" > /dev/null
! same "$T/naive-1.tgz" "$T/naive-2.tgz" || fail "expected the naive tars to differ"
ok "INVERSE: naive tar of the same tree before and after its times change: $(sha "$T/naive-1.tgz" | cut -c 1-16) and $(sha "$T/naive-2.tgz" | cut -c 1-16)"
same "$B" "$T/repack-1.tar.gz" && same "$B" "$T/repack-2.tar.gz" || fail "repacking the extracted bundle changed its bytes"
ok "NEUTRAL: the extracted bundle repacks to the bundle's bytes, before and after the time change"
rm -rf "$T/x"

step "3. macOS builds"
idle
$REL build-macos "$B" "$RUN/mac/plain-a" plain
idle
$REL build-macos "$B" "$RUN/mac/other/deeper/plain-b" plain
PA=$RUN/mac/plain-a/out/bmk
PB=$RUN/mac/other/deeper/plain-b/out/bmk
! same "$PA" "$PB" || fail "expected the plain builds to differ"
na=$(leaks "$PA" "$RUN/mac/plain-a/src")
nb=$(leaks "$PB" "$RUN/mac/other/deeper/plain-b/src")
[ "$na" -gt 0 ] && [ "$nb" -gt 0 ] || fail "expected the plain builds to hold their folder's path"
ok "INVERSE: plain builds differ ($(cmp -l "$PA" "$PB" | wc -l | tr -d ' ') bytes); each holds its folder's path ($na and $nb times)"
idle
$REL build-macos "$B" "$RUN/mac/release-a"
idle
$REL build-macos "$B" "$RUN/mac/zz-second/release-b"
RA=$RUN/mac/release-a/out/bmk
same "$RA" "$RUN/mac/zz-second/release-b/out/bmk" || fail "the release builds differ"
n=$(leaks "$RA" "$DATA|/Users/|/private/|/var/folders")
[ "$n" -eq 0 ] || fail "the release binary holds $n paths of the builder"
ok "DERIVED: release builds from two folders: same bytes $(sha "$RA"); no path of the builder"
idle
env MACOSX_DEPLOYMENT_TARGET=14.0 RUSTFLAGS='-C target-cpu=native' CARGO_PROFILE_RELEASE_OPT_LEVEL=1 \
    CFLAGS=-O0 RUSTC_WRAPPER=/usr/bin/false CARGO_TARGET_DIR=/nonexistent TZ=Asia/Tokyo LC_ALL=fr_FR.UTF-8 \
    $REL build-macos "$B" "$RUN/mac/third/release-c"
same "$RA" "$RUN/mac/third/release-c/out/bmk" || fail "the caller's environment changed the release build"
ok "NEUTRAL: release build under a hostile caller environment: same bytes"
if K4_SDK=$SDK_OTHER $REL build-macos "$B" "$RUN/mac/sdk-refused" > "$RUN/sdk-refused.log" 2>&1; then
    fail "an unpinned SDK was accepted"
fi
grep -q "the recipe pins 26.0" "$RUN/sdk-refused.log" || fail "unexpected refusal: $(cat "$RUN/sdk-refused.log")"
[ ! -e "$RUN/mac/sdk-refused" ] || fail "the refused build wrote its folder"
ok "BREAKING: SDK 15.5 refused by the pin, nothing written"
idle
K4_SDK=$SDK_OTHER K4_SDK_VERSION=15.5 $REL build-macos "$B" "$RUN/mac/sdk-15"
S15=$RUN/mac/sdk-15/out/bmk
! same "$RA" "$S15" || fail "expected the SDK to change the binary"
otool -l "$S15" | grep -q 'sdk 15.5' && otool -l "$RA" | grep -q 'sdk 26.0' || fail "SDK versions not where expected"
ok "DERIVED: with the pin overridden, SDK 15.5 changes $(cmp -l "$RA" "$S15" | wc -l | tr -d ' ') bytes (SDK $(otool -l "$S15" | sed -n 's/^ *sdk //p') against 26.0, libSystem $(otool -L "$S15" | sed -n 's/.*libSystem.*current version \([0-9.]*\).*/\1/p') against $(otool -L "$RA" | sed -n 's/.*libSystem.*current version \([0-9.]*\).*/\1/p'))"

step "4. Linux builds (containers of the pinned image, network off)"
idle
$REL build-linux "$B" "$RUN/linux/linux-a" /a
idle
$REL build-linux "$B" "$RUN/linux/linux-b" /zz/other/place
LA=$RUN/linux/linux-a/out/bmk
same "$LA" "$RUN/linux/linux-b/out/bmk" || fail "the Linux builds differ"
file "$LA" | grep -q 'statically linked' || fail "the Linux binary is not static: $(file "$LA")"
n=$(leaks "$LA" "/a/src|/a/cargo|/zz/other|/root/")
[ "$n" -eq 0 ] || fail "the Linux binary holds $n paths of the builder"
ok "DERIVED: Linux builds under /a and /zz/other/place: same bytes $(sha "$LA"); static; no path of the builder"

step "5. release: sums and signatures"
D=$RUN/dist
K=$RUN/keys
mkdir -p "$D"
cp "$RA" "$D/$MAC_BIN"
cp "$LA" "$D/$LINUX_BIN"
cp "$B" "$D/"
$REL sums "$D" > /dev/null
[ "$(wc -l < "$D/SHA256SUMS" | tr -d ' ')" -eq 3 ] || fail "SHA256SUMS should list 3 files"
"$K4" keygen --dir "$K" --name maintainer-a > /dev/null
"$K4" keygen --dir "$K" --name maintainer-b > /dev/null
TC="bmk $VERSION SHA256SUMS, source $(sha "$B" | cut -c 1-16), rustc 1.92.0 ded5c06cf, POC-K4 test key"
for m in a b; do
    "$K4" sign --key "$K/maintainer-$m.key" --file "$D/SHA256SUMS" --out "$D/SHA256SUMS.maintainer-$m.minisig" \
        --trusted-comment "$TC" > /dev/null
done
cminisign() { # PUB FILE SIG: the C minisign in a container, network off
    docker run --rm --name poc-k4-minisign-verify --network none -v "$1:/k/key.pub:ro" -v "$2:/k/file:ro" \
        -v "$3:/k/file.minisig:ro" "$MINISIGN_IMAGE" minisign -V -p /k/key.pub -m /k/file -x /k/file.minisig
}
valid=0
for m in a b; do
    "$K4" verify --pub "$K/maintainer-$m.pub" --file "$D/SHA256SUMS" --sig "$D/SHA256SUMS.maintainer-$m.minisig" \
        --comment "$TC" > "$RUN/verify-$m.log" 2>&1 || { cat "$RUN/verify-$m.log"; fail "k4-sign refused maintainer-$m"; }
    cminisign "$K/maintainer-$m.pub" "$D/SHA256SUMS" "$D/SHA256SUMS.maintainer-$m.minisig" > "$RUN/cminisign-$m.log" 2>&1 ||
        { cat "$RUN/cminisign-$m.log"; fail "the C minisign refused maintainer-$m"; }
    grep -qF "Trusted comment: $TC" "$RUN/cminisign-$m.log" || fail "the C minisign read another trusted comment"
    valid=$((valid + 1))
done
[ "$valid" -eq 2 ] || fail "2 valid signatures of 2 required"
ok "PASSING: SHA256SUMS signed by maintainer-a and maintainer-b: 2 of 2 valid for minisign, minisign-verify and the C minisign"
python3 -I -c 'import sys; b = bytearray(open(sys.argv[1], "rb").read()); b[0] = ord("0") if b[0] != ord("0") else ord("1"); open(sys.argv[2], "wb").write(b)' \
    "$D/SHA256SUMS" "$RUN/SHA256SUMS.altered"
if "$K4" verify --pub "$K/maintainer-a.pub" --file "$RUN/SHA256SUMS.altered" --sig "$D/SHA256SUMS.maintainer-a.minisig" > /dev/null 2>&1; then
    fail "k4-sign accepted an altered SHA256SUMS"
fi
if cminisign "$K/maintainer-a.pub" "$RUN/SHA256SUMS.altered" "$D/SHA256SUMS.maintainer-a.minisig" > /dev/null 2>&1; then
    fail "the C minisign accepted an altered SHA256SUMS"
fi
ok "BREAKING: an altered SHA256SUMS is refused by k4-sign and by the C minisign"
if "$K4" verify --pub "$K/maintainer-b.pub" --file "$D/SHA256SUMS" --sig "$D/SHA256SUMS.maintainer-a.minisig" > /dev/null 2>&1; then
    fail "k4-sign accepted a signature under the other key"
fi
if cminisign "$K/maintainer-b.pub" "$D/SHA256SUMS" "$D/SHA256SUMS.maintainer-a.minisig" > /dev/null 2>&1; then
    fail "the C minisign accepted a signature under the other key"
fi
ok "BREAKING: a signature checked against the other key is refused by both"
(cd "$D" && shasum -a 256 -c SHA256SUMS > /dev/null) || fail "shasum -c refused the release"
docker run --rm --name poc-k4-sha256sum --network none -v "$D:/dist:ro" -w /dist debian:bookworm-slim \
    sha256sum -c SHA256SUMS > /dev/null || fail "sha256sum (Debian) refused the release"
mkdir -p "$RUN/altered"
cp "$D/SHA256SUMS" "$D/$TOP-src.tar.gz" "$D/$LINUX_BIN" "$RUN/altered/"
python3 -I -c 'import sys; p = sys.argv[1]; b = bytearray(open(p, "rb").read()); b[-1] ^= 1; open(p, "wb").write(b)' \
    "$RUN/altered/$LINUX_BIN"
cp "$D/$MAC_BIN" "$RUN/altered/"
if (cd "$RUN/altered" && shasum -a 256 -c SHA256SUMS > /dev/null 2>&1); then fail "shasum accepted an altered binary"; fi
ok "BREAKING: the sums pass shasum (macOS) and sha256sum (Debian); a binary altered by one byte fails"

step "6. the binaries agree"
F=$RUN/func
mkdir -p "$F/k" "$F/o"
tar -xzf "$B" -C "$F" "$TOP/examples"
mv "$F/$TOP/examples" "$F/k/examples"
(cd "$F/k" && "$D/$MAC_BIN" vectors > "$F/o/vectors-mac.txt" 2>&1) || fail "macOS: bmk vectors failed"
(cd "$F/k" && "$D/$MAC_BIN" scan --network regtest --facts examples/regtest-facts.json \
    --addresses examples/regtest-addresses.txt --out "$F/o/report-mac.json" 2> /dev/null) || fail "macOS: bmk scan failed"
docker run --rm --name poc-k4-run-linux --network none -v "$D:/dist:ro" -v "$F/k:/k:ro" -v "$F/o:/o" -w /k \
    debian:bookworm-slim sh -c "/dist/$LINUX_BIN vectors > /o/vectors-linux.txt 2>&1 &&
        /dist/$LINUX_BIN scan --network regtest --facts examples/regtest-facts.json \
        --addresses examples/regtest-addresses.txt --out /o/report-linux.json 2> /dev/null" || fail "Linux: bmk failed"
same "$F/o/vectors-mac.txt" "$F/o/vectors-linux.txt" || fail "the vector runs differ"
same "$F/o/report-mac.json" "$F/o/report-linux.json" || fail "the reports differ"
ok "DERIVED: vectors: $(tail -n 1 "$F/o/vectors-mac.txt" | cut -c 1-80)..."
ok "DERIVED: scan reports identical on macOS and in Debian (static binary), digest $(jq -r .digest "$F/o/report-mac.json")"

{
    echo "POC-K4 run $RUN"
    echo "bundle             $(sha "$B")  $TOP-src.tar.gz"
    echo "macOS release      $(sha "$RA")  $MAC_BIN"
    echo "Linux release      $(sha "$LA")  $LINUX_BIN"
    echo "macOS plain-a      $(sha "$PA")"
    echo "macOS plain-b      $(sha "$PB")"
    echo "macOS SDK 15.5     $(sha "$S15")"
    echo "report digest      $(jq -r .digest "$F/o/report-mac.json")"
    echo "trusted comment    $TC"
} > "$RUN/summary.txt"
cat "$RUN/summary.txt"
for c in PASSING BREAKING NEUTRAL INVERSE DERIVED; do
    case " $classes " in
    *" $c "*) ;;
    *) fail "class $c has no case" ;;
    esac
done
echo "POC-K4 smoke: PASS"
