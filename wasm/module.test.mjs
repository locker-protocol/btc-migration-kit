// The kit's WebAssembly module as built in wasm/pkg/ by wasm/build.mjs (lot L1d1), held to the kit's
// command line and to the build's own rules. Run after `node wasm/build.mjs`:
//
//   node --test wasm/module.test.mjs
//
//   PASSING  the module's report on the packaged regtest example is the report `bmk scan` writes for
//            the same two files, byte for byte;
//   BREAKING  the module refuses a secret by name without repeating it; the build's leak finder names a
//            path of this machine planted in an artifact, and its comparison names an artifact changed;
//            a clang other than the pinned release is refused by name before anything is built, a
//            manifest made with other tools is named tool by tool, and wasm/fetch-llvm.sh refuses an
//            archive whose SHA-256 is not the release's and unpacks nothing;
//   NEUTRAL   the same inputs give the same bytes; pkg/ holds exactly the artifacts its manifest hashes;
//   INVERSE  each address classified alone through the module gets the level the scan gives it; the
//            pinned clang's version line passes the same preflight that refuses another;
//   DERIVED   no artifact names a path of this machine, and the manifest records the pinned tools, the
//            clang of wasm/fetch-llvm.sh's release among them.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ARTIFACTS, KIT_DIR, LLVM, MANIFEST, PKG_DIR, STEM, compare, findLeaks, machinePaths, preflight, toolsDiffer } from './build.mjs';

const FACTS = join(KIT_DIR, 'examples', 'regtest-facts.json');
const ADDRESSES = join(KIT_DIR, 'examples', 'regtest-addresses.txt');
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

const glue = await import(join(PKG_DIR, `${STEM}.js`));
glue.initSync({ module: readFileSync(join(PKG_DIR, `${STEM}_bg.wasm`)) });

/** The kit's command line, built once by cargo (debug is enough: the report does not depend on the profile). */
function bmk() {
    const built = spawnSync('cargo', ['build', '-q', '--locked', '-p', 'bmk-cli'], { cwd: KIT_DIR, encoding: 'utf8' });
    assert.equal(built.status, 0, built.stderr);
    return join(KIT_DIR, 'target', 'debug', 'bmk');
}

/** A folder holding a `clang` that prints `line` as its version and offers the WebAssembly target. */
function fakeClang(line) {
    const dir = mkdtempSync(join(tmpdir(), 'bmk-fake-clang-'));
    writeFileSync(join(dir, 'clang'), `#!/bin/sh\ncase "$1" in --version) echo '${line}';; --print-targets) echo '    wasm32 - WebAssembly 32-bit';; esac\n`);
    chmodSync(join(dir, 'clang'), 0o755);
    return dir;
}
const clangRefusals = (dir) => (preflight(dir).refusals ?? []).filter((r) => r.includes('clang'));

const refusal = (f) => {
    try {
        f();
        return null;
    } catch (e) {
        return e;
    }
};

test('PASSING: the module reports the regtest example exactly as `bmk scan` does', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bmk-wasm-test-'));
    try {
        const out = join(dir, 'report.json');
        const cli = spawnSync(bmk(), ['scan', '--network', 'regtest', '--facts', FACTS, '--addresses', ADDRESSES, '--out', out], { encoding: 'utf8' });
        assert.equal(cli.status, 0, cli.stderr);
        const ours = glue.scan_address_list(readFileSync(FACTS, 'utf8'), readFileSync(ADDRESSES, 'utf8'), 'regtest');
        assert.equal(sha256(Buffer.from(ours, 'utf8')), sha256(readFileSync(out)));
        assert.equal(JSON.parse(ours).outputs.length, 6);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
});

test('BREAKING: a secret is refused by name, a planted path is found, a changed artifact is named, another clang and a wrong LLVM archive are refused', () => {
    const wif = 'cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA';
    const e = refusal(() => glue.scan_address_list(readFileSync(FACTS, 'utf8'), `${wif}\n`, 'regtest'));
    assert.ok(e instanceof Error && e.message.startsWith('input refused:'), String(e));
    assert.ok(!e.message.includes(wif));
    const dir = mkdtempSync(join(tmpdir(), 'bmk-wasm-leak-'));
    try {
        for (const file of ARTIFACTS) cpSync(join(PKG_DIR, file), join(dir, file));
        writeFileSync(join(dir, `${STEM}.js`), `${readFileSync(join(dir, `${STEM}.js`), 'utf8')}\n// ${KIT_DIR}/crates\n`);
        assert.deepEqual(findLeaks(dir, [KIT_DIR]), [{ file: `${STEM}.js`, needle: KIT_DIR }]);
    } finally {
        rmSync(dir, { recursive: true, force: true });
    }
    const reference = JSON.parse(readFileSync(MANIFEST, 'utf8'));
    const changed = structuredClone(reference);
    changed.artifacts[0].sha256 = '0'.repeat(64);
    assert.deepEqual(compare(reference, changed), [reference.artifacts[0].file]);
    // Another clang (the one Homebrew gave the CI): refused by name, the pinned line and the one found.
    const brew = fakeClang('Homebrew clang version 23.1.7');
    try {
        const [r, ...rest] = clangRefusals(brew);
        assert.deepEqual(rest, []);
        assert.ok(r.includes(LLVM.clangLine) && r.includes('Homebrew clang version 23.1.7') && r.includes('wasm/fetch-llvm.sh'), r);
    } finally {
        rmSync(brew, { recursive: true, force: true });
    }
    const otherTools = toolsDiffer({ tools: { ...reference.tools, clang: 'Homebrew clang version 23.1.7' } }, reference.tools);
    assert.deepEqual(otherTools, [`clang (the manifest: Homebrew clang version 23.1.7; here: ${reference.tools.clang})`]);
    // An archive that is not the release: refused by its hash, nothing unpacked.
    const dest = mkdtempSync(join(tmpdir(), 'bmk-llvm-'));
    try {
        writeFileSync(join(dest, `${LLVM.archive}.tar.xz`), 'not the release');
        const fetched = spawnSync('bash', [join(KIT_DIR, 'wasm', 'fetch-llvm.sh'), dest], { encoding: 'utf8' });
        assert.equal(fetched.status, 1, fetched.stderr);
        assert.match(fetched.stderr, new RegExp(`refused: .* has SHA-256 ${sha256(Buffer.from('not the release'))}, LLVM ${LLVM.release.replace(/\./g, '\\.')} has ${LLVM.sha256}; nothing unpacked`));
        assert.equal(existsSync(join(dest, LLVM.archive)), false);
    } finally {
        rmSync(dest, { recursive: true, force: true });
    }
});

test('NEUTRAL: the same inputs give the same bytes; pkg/ holds what its manifest hashes', () => {
    const a = glue.scan_address_list(readFileSync(FACTS, 'utf8'), readFileSync(ADDRESSES, 'utf8'), 'regtest');
    const b = glue.scan_address_list(readFileSync(FACTS, 'utf8'), readFileSync(ADDRESSES, 'utf8'), 'regtest');
    assert.equal(a, b);
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8'));
    assert.deepEqual(manifest.artifacts.map((x) => x.file), [...ARTIFACTS]);
    for (const x of manifest.artifacts) {
        const bytes = readFileSync(join(PKG_DIR, x.file));
        assert.equal(bytes.length, x.bytes, x.file);
        assert.equal(sha256(bytes), x.sha256, x.file);
    }
    assert.deepEqual(compare(manifest, manifest), []);
});

test('INVERSE: each address classified alone gets the level the scan gives it; the pinned clang passes the preflight', () => {
    const facts = readFileSync(FACTS, 'utf8');
    const report = JSON.parse(glue.scan_address_list(facts, readFileSync(ADDRESSES, 'utf8'), 'regtest'));
    const entries = JSON.parse(glue.parse_addresses(readFileSync(ADDRESSES, 'utf8'), 'regtest'));
    assert.equal(entries.length, 6);
    for (const entry of entries) {
        const alone = JSON.parse(glue.classify_address(facts, entry.address, 'regtest'));
        const scanned = report.outputs.find((o) => o.address === entry.address);
        assert.equal(alone.level, scanned.level, entry.address);
    }
    const pinned = fakeClang(LLVM.clangLine);
    try {
        assert.deepEqual(clangRefusals(pinned), []);
    } finally {
        rmSync(pinned, { recursive: true, force: true });
    }
    assert.deepEqual(toolsDiffer({ tools: { a: '1', b: '2' } }, { b: '2', a: '1' }), []);
});

test('DERIVED: no artifact names a path of this machine; the manifest records the pinned tools, fetch-llvm.sh\'s clang among them', () => {
    const leaks = findLeaks(PKG_DIR, machinePaths(KIT_DIR, join(KIT_DIR, 'target', 'wasm-build')));
    assert.deepEqual(leaks, []);
    for (const file of ARTIFACTS) assert.ok(!readFileSync(join(PKG_DIR, file)).toString('latin1').includes('/Users/'), file);
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8'));
    assert.equal(manifest.tools.rustc, 'rustc 1.92.0 (ded5c06cf 2025-12-08)');
    assert.equal(manifest.tools.wasmBindgen, 'wasm-bindgen 0.2.130');
    assert.ok(manifest.tools.wasmOpt.startsWith('wasm-opt version 117'));
    assert.equal(manifest.tools.clang, LLVM.clangLine);
    const fetchScript = readFileSync(join(KIT_DIR, 'wasm', 'fetch-llvm.sh'), 'utf8');
    assert.match(fetchScript, new RegExp(`^VERSION=${LLVM.release.replace(/\./g, '\\.')}$`, 'm'));
    assert.match(fetchScript, new RegExp(`^SHA256=${LLVM.sha256}$`, 'm'));
    assert.equal(`LLVM-${LLVM.release}-macOS-ARM64`, LLVM.archive);
    assert.equal(manifest.cargo_lock_sha256, sha256(readFileSync(join(KIT_DIR, 'Cargo.lock'))));
    assert.ok(existsSync(join(PKG_DIR, `${STEM}.d.ts`)));
    assert.equal(JSON.parse(glue.kit_info()).small_tables, true);
});
