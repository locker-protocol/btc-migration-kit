// The kit's WebAssembly module as built in wasm/pkg/ by wasm/build.mjs (lot L1d1), held to the kit's
// command line and to the build's own rules. Run after `node wasm/build.mjs`:
//
//   node --test wasm/module.test.mjs
//
//   PASSANT  the module's report on the packaged regtest example is the report `bmk scan` writes for
//            the same two files, byte for byte;
//   CASSANT  the module refuses a secret by name without repeating it; the build's leak finder names a
//            path of this machine planted in an artifact, and its comparison names an artifact changed;
//   NEUTRE   the same inputs give the same bytes; pkg/ holds exactly the artifacts its manifest hashes;
//   INVERSE  each address classified alone through the module gets the level the scan gives it;
//   DÉRIVÉ   no artifact names a path of this machine, and the manifest records the pinned tools.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, cpSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { ARTIFACTS, KIT_DIR, MANIFEST, PKG_DIR, STEM, compare, findLeaks, machinePaths } from './build.mjs';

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

const refusal = (f) => {
    try {
        f();
        return null;
    } catch (e) {
        return e;
    }
};

test('PASSANT: the module reports the regtest example exactly as `bmk scan` does', () => {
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

test('CASSANT: a secret is refused by name, a planted path is found, a changed artifact is named', () => {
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
});

test('NEUTRE: the same inputs give the same bytes; pkg/ holds what its manifest hashes', () => {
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

test('INVERSE: each address classified alone gets the level the scan gives it', () => {
    const facts = readFileSync(FACTS, 'utf8');
    const report = JSON.parse(glue.scan_address_list(facts, readFileSync(ADDRESSES, 'utf8'), 'regtest'));
    const entries = JSON.parse(glue.parse_addresses(readFileSync(ADDRESSES, 'utf8'), 'regtest'));
    assert.equal(entries.length, 6);
    for (const entry of entries) {
        const alone = JSON.parse(glue.classify_address(facts, entry.address, 'regtest'));
        const scanned = report.outputs.find((o) => o.address === entry.address);
        assert.equal(alone.level, scanned.level, entry.address);
    }
});

test('DÉRIVÉ: no artifact names a path of this machine; the manifest records the pinned tools', () => {
    const leaks = findLeaks(PKG_DIR, machinePaths(KIT_DIR, join(KIT_DIR, 'target', 'wasm-build')));
    assert.deepEqual(leaks, []);
    for (const file of ARTIFACTS) assert.ok(!readFileSync(join(PKG_DIR, file)).toString('latin1').includes('/Users/'), file);
    const manifest = JSON.parse(readFileSync(MANIFEST, 'utf8'));
    assert.equal(manifest.tools.rustc, 'rustc 1.92.0 (ded5c06cf 2025-12-08)');
    assert.equal(manifest.tools.wasmBindgen, 'wasm-bindgen 0.2.130');
    assert.ok(manifest.tools.wasmOpt.startsWith('wasm-opt version 117'));
    assert.equal(manifest.cargo_lock_sha256, sha256(readFileSync(join(KIT_DIR, 'Cargo.lock'))));
    assert.ok(existsSync(join(PKG_DIR, `${STEM}.d.ts`)));
    assert.equal(JSON.parse(glue.kit_info()).small_tables, true);
});
