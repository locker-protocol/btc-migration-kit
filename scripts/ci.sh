#!/usr/bin/env bash
# The kit's continuous integration: one script, run by .github/workflows/ci.yml job by job and by a
# person on their own machine, so that a pass on either means the same thing.
#
#   scripts/ci.sh                 every step, in order, then a summary (exit 1 if any failed)
#   scripts/ci.sh STEP [STEP...]  only those steps
#   scripts/ci.sh --list          the steps, one per line, nothing run
#
# Steps:
#   build    cargo build of the workspace, release profile, Cargo.lock as it is (--locked)
#   test     the workspace's tests, release profile (the embedded BIP 362 and reference vectors among them)
#   clippy   cargo clippy, every target, warnings refused
#   fmt      cargo fmt --check
#   deny     cargo-deny: licences, sources, banned crates, advisories (deny.toml); CARGO_DENY names
#            the binary if it is not cargo-deny on the PATH
#   vectors  bmk vectors (the BIP 362 text vectors and the 145 reference vectors), then the
#            differential bench against the reference implementation of BIP 362, read from the
#            checkout KIT_REFERENCE_DIR names (github.com/duncan0k/pubkey-exposure-classification),
#            on its vectors and on every report of the migration vectors (vectors/migration/);
#            without it the step fails: a bench not run is not a bench passed
#   wasm     the WebAssembly module (crates/bmk-wasm): rebuilt from a copy of the sources and
#            compared byte for byte with wasm/pkg/manifest.json, then its tests
#            (wasm/build.mjs --check, wasm/module.test.mjs); needs the tools wasm/build.mjs pins
#            (WASM_PACK_CACHE and LLVM_BIN name where they are)
#   web      the address-check page (web/): built twice and compared byte for byte, then its tests
#            (web/build.mjs --check, web/page.test.mjs) against the module of wasm/pkg/
#   desktop  the custodian's window (desktop/, lot M4d): its page and development server against the
#            kit's bmk-api (desktop/dev/window.test.mjs), then its native side, a Cargo workspace of
#            its own, on Tauri's mock runtime (desktop/src-tauri, cargo test --locked); on Linux it
#            needs the WebKitGTK and GTK development packages
#   repo     the repository itself: its documents' links, no product name of its authors, no em dash
#            or emoji, the workflow running exactly these steps (scripts/repo-checks.mjs and its tests),
#            and docs/API.md's methods as the schema gives them (scripts/api-doc.py --check)
set -u -o pipefail

cd "$(dirname "$0")/.."

STEPS=(build test clippy fmt deny vectors wasm web desktop repo)

step_build() { cargo build --locked --release --workspace; }
step_test() { cargo test --locked --release --workspace --no-fail-fast; }
step_clippy() { cargo clippy --locked --workspace --all-targets -- -D warnings; }
step_fmt() { cargo fmt --all --check; }
step_deny() { "${CARGO_DENY:-cargo-deny}" check; }
step_vectors() {
    cargo run --locked --release --quiet --package bmk-cli --bin bmk -- vectors || return 1
    if [ -z "${KIT_REFERENCE_DIR:-}" ]; then
        echo "vectors: KIT_REFERENCE_DIR is not set: the differential bench needs a checkout of the reference implementation" >&2
        return 1
    fi
    PYTHONDONTWRITEBYTECODE=1 python3 -I bench/differential/diff.py --reference "$KIT_REFERENCE_DIR" vectors || return 1
    PYTHONDONTWRITEBYTECODE=1 python3 -I bench/differential/diff.py --reference "$KIT_REFERENCE_DIR" migration \
        vectors/migration/migration-vectors-1.json
}
step_wasm() { node wasm/build.mjs --check && node --test wasm/module.test.mjs; }
step_web() { node web/build.mjs --check && node --test web/page.test.mjs; }
step_desktop() {
    cargo build --locked --package bmk-api --package bmk-custody || return 1
    node --test desktop/dev/window.test.mjs || return 1
    (cd desktop/src-tauri && cargo fmt --check && cargo clippy --locked --all-targets -- -D warnings && cargo test --locked)
}
step_repo() { node scripts/repo-checks.mjs && node --test scripts/repo-checks.test.mjs && python3 -I scripts/api-doc.py --check; }

if [ "${1:-}" = "--list" ]; then
    printf '%s\n' "${STEPS[@]}"
    exit 0
fi

asked=("$@")
[ ${#asked[@]} -eq 0 ] && asked=("${STEPS[@]}")
for s in "${asked[@]}"; do
    case " ${STEPS[*]} " in
        *" $s "*) ;;
        *) echo "ci: no step \"$s\" (steps: ${STEPS[*]})" >&2; exit 2 ;;
    esac
done

failed=()
for s in "${asked[@]}"; do
    echo "== ci: $s"
    if "step_$s"; then
        echo "== ci: $s passed"
    else
        echo "== ci: $s FAILED"
        failed+=("$s")
    fi
done

if [ ${#failed[@]} -eq 0 ]; then
    echo "== ci: ${#asked[@]} of ${#asked[@]} steps passed (${asked[*]})"
    exit 0
fi
echo "== ci: ${#failed[@]} of ${#asked[@]} steps failed: ${failed[*]}"
exit 1
