#!/usr/bin/env node
// The kit's WebAssembly module (lot L1d1, from POC-R3): crates/bmk-wasm, the classification core
// (bmk-core, bmk-inputs, bmk-scan) for a browser page, built the way qr-extensions/wasm/build.mjs
// builds the Monero and Zcash modules: pinned tools checked first, the module built, pkg/ and its
// manifest of hashes written, and `--check`, which rebuilds from scratch in a temporary folder and
// compares byte for byte.
//
//   node wasm/build.mjs           build into wasm/pkg/ and write wasm/pkg/manifest.json
//   node wasm/build.mjs --check   rebuild from a copy of the sources elsewhere, compare with the manifest
//
// Pinned: rustc 1.92.0 with the wasm32-unknown-unknown target; the wasm-bindgen CLI 0.2.130 and
// wasm-opt version 117 from wasm-pack's cache (the crate pins wasm-bindgen =0.2.130: the crate and
// the CLI must agree); for libsecp256k1's C code, the clang of the official LLVM 23.1.2 release for
// macOS on Apple silicon, fetched and checked by wasm/fetch-llvm.sh (Apple's clang has no WebAssembly
// target; clang writes its own version line into the module's producers section, and Homebrew's moves
// with every upgrade: the CI's was 23.1.7 while this machine's was 23.1.2, and the rebuild differed);
// Cargo.lock with --locked. libsecp256k1 is built with its small tables (the
// crate's `small-tables` feature). Every source root, the registry and the C compiler's paths are
// remapped, and a module that still names a path of this machine is refused, never written.
//
// The crate is a member of the kit's workspace: POC-R3 measured that a path dependency outside the
// workspace changes the code from one folder to another (cargo hashes it by its absolute path).

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
export const KIT_DIR = resolve(HERE, '..');
export const PKG_DIR = join(HERE, 'pkg');
export const MANIFEST = join(PKG_DIR, 'manifest.json');
export const MANIFEST_SCHEMA = 1;
export const CRATE = 'bmk-wasm';
export const STEM = 'bmk_wasm';
/** What pkg/ holds: the module after wasm-opt, its glue, the glue's declarations. */
export const ARTIFACTS = Object.freeze([`${STEM}_bg.wasm`, `${STEM}.js`, `${STEM}.d.ts`]);
const RUSTC = { release: '1.92.0', line: 'rustc 1.92.0 (ded5c06cf 2025-12-08)' };
const WASM_BINDGEN_VERSION = '0.2.130';
const WASM_OPT_VERSION = 'wasm-opt version 117';
const WASM_PACK_CACHE = process.env.WASM_PACK_CACHE ?? join(homedir(), 'Library', 'Caches', '.wasm-pack');
/** The C compiler: the official LLVM release, by its archive's hash (wasm/fetch-llvm.sh) and by clang's version line. */
export const LLVM = Object.freeze({
    release: '23.1.2',
    archive: 'LLVM-23.1.2-macOS-ARM64',
    sha256: 'd7c26fc6177e42842e2d1ffaad31aec057c56a924392b1a23d830abe2c5d53b1',
    clangLine: 'clang version 23.1.2 (https://github.com/llvm/llvm-project 85ac560262434c9ccfc0c183ec22d4138ed647fb)',
});
const LLVM_BIN = process.env.LLVM_BIN ?? join(homedir(), 'Library', 'Caches', 'bmk-llvm', LLVM.archive, 'bin');
/** What a copy of the sources needs to build the crate (the rest of the repository is not read). */
const SOURCES = ['Cargo.toml', 'Cargo.lock', 'rustfmt.toml', 'crates', 'vectors', 'examples'];

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const run = (command, args, options = {}) => spawnSync(command, args, { encoding: 'utf8', maxBuffer: 1 << 26, ...options });
const firstLine = (text) => String(text ?? '').trim().split('\n')[0];

/** The tools, each checked against its pin; refuses by name (exit 1) before anything is built. */
export function preflight(llvmBin = LLVM_BIN) {
    const refusals = [];
    // The active toolchain must be exactly 1.92.0 (rustup's stable here): the target is installed on it.
    const rustc = run('rustc', ['--version']);
    if (rustc.status !== 0 || rustc.stdout.trim() !== RUSTC.line) refusals.push(`rustc ${RUSTC.release} (${RUSTC.line}) is needed, found: ${firstLine(rustc.stdout || rustc.stderr)}`);
    const targets = run('rustup', ['target', 'list', '--installed']);
    if (targets.status !== 0 || !targets.stdout.split('\n').includes('wasm32-unknown-unknown')) refusals.push('the wasm32-unknown-unknown target of rustc 1.92.0 is not installed (rustup target add wasm32-unknown-unknown)');
    const bindgen = join(WASM_PACK_CACHE, `wasm-bindgen-cargo-install-${WASM_BINDGEN_VERSION}`, 'wasm-bindgen');
    const bindgenVersion = existsSync(bindgen) ? run(bindgen, ['--version']).stdout.trim() : '';
    if (bindgenVersion !== `wasm-bindgen ${WASM_BINDGEN_VERSION}`) refusals.push(`the wasm-bindgen CLI ${WASM_BINDGEN_VERSION} is not in wasm-pack's cache (${bindgen})`);
    const optDirs = existsSync(WASM_PACK_CACHE) ? readdirSync(WASM_PACK_CACHE).filter((d) => d.startsWith('wasm-opt-')) : [];
    const wasmOpt = optDirs.map((d) => join(WASM_PACK_CACHE, d, 'bin', 'wasm-opt')).find((p) => existsSync(p) && run(p, ['--version']).stdout.startsWith(WASM_OPT_VERSION));
    if (!wasmOpt) refusals.push(`${WASM_OPT_VERSION} is not in wasm-pack's cache (${WASM_PACK_CACHE})`);
    const clang = join(llvmBin, 'clang');
    const clangLine = existsSync(clang) ? firstLine(run(clang, ['--version']).stdout) : '';
    if (!clangLine || !run(clang, ['--print-targets']).stdout.includes('wasm32')) refusals.push(`the clang of LLVM ${LLVM.release} with the WebAssembly target is needed (${clang}): wasm/fetch-llvm.sh fetches it`);
    else if (clangLine !== LLVM.clangLine) refusals.push(`the clang of the official LLVM ${LLVM.release} release is needed (${LLVM.clangLine}), found: ${clangLine} (${clang}): wasm/fetch-llvm.sh fetches it`);
    if (refusals.length > 0) return { refusals };
    return { refusals, tools: { rustc: RUSTC.line, wasmBindgen: bindgenVersion, wasmOpt: firstLine(run(wasmOpt, ['--version']).stdout), clang: clangLine }, bindgen, wasmOpt, clang };
}

/** The registry's source folder (crates.io), remapped in every build. */
function registryDir() {
    const root = join(process.env.CARGO_HOME ?? join(homedir(), '.cargo'), 'registry', 'src');
    return existsSync(root) ? readdirSync(root).filter((d) => d.startsWith('index.crates.io-')).map((d) => join(root, d)) : [];
}

/** The paths of this machine that no artifact may name. */
export function machinePaths(sourceRoot, targetDir) {
    const paths = [sourceRoot, targetDir, homedir(), ...registryDir(), tmpdir()];
    const real = paths.map((p) => { try { return realpathSync(p); } catch { return p; } });
    return [...new Set([...paths, ...real].filter((p) => p && p.length > 4))];
}

/** Each needle found in the artifacts of `outDir`: `{ file, needle }`. */
export function findLeaks(outDir, needles, artifacts = ARTIFACTS) {
    const leaks = [];
    for (const file of artifacts) {
        const text = readFileSync(join(outDir, file)).toString('latin1');
        for (const needle of needles) if (text.includes(needle)) leaks.push({ file, needle });
    }
    return leaks;
}

/** Builds the module from the sources at `sourceRoot` into `outDir`; returns the leaks found (empty: none). */
export function buildModule(tools, sourceRoot, outDir, targetDir) {
    const registries = registryDir();
    // rustc applies the LAST of several matching prefixes: the home folder first (a fallback), then the
    // registry, the sources and the target folder, so that the sources map to /kit wherever they are.
    const remaps = [
        `--remap-path-prefix=${homedir()}=/home`,
        ...registries.map((r) => `--remap-path-prefix=${r}=/registry`),
        `--remap-path-prefix=${sourceRoot}=/kit`,
        `--remap-path-prefix=${targetDir}=/target`,
    ];
    const env = {
        ...process.env,
        RUSTFLAGS: remaps.join(' '),
        CFLAGS_wasm32_unknown_unknown: [...registries.map((r) => `-ffile-prefix-map=${r}=/registry`), `-ffile-prefix-map=${sourceRoot}=/kit`].join(' '),
        CC_wasm32_unknown_unknown: tools.clang,
        AR_wasm32_unknown_unknown: join(dirname(tools.clang), 'llvm-ar'),
    };
    const cargo = run('cargo', [
        'build', '--locked', '-p', CRATE, '--features', 'small-tables', '--profile', 'wasm-release',
        '--target', 'wasm32-unknown-unknown', '--target-dir', targetDir,
    ], { cwd: sourceRoot, env, stdio: ['ignore', 'pipe', 'pipe'] });
    if (cargo.status !== 0) throw new Error(`cargo build failed:\n${cargo.stderr.split('\n').slice(-20).join('\n')}`);
    const raw = join(targetDir, 'wasm32-unknown-unknown', 'wasm-release', `${STEM}.wasm`);
    const stage = join(targetDir, 'bindgen');
    rmSync(stage, { recursive: true, force: true });
    mkdirSync(stage, { recursive: true });
    const bindgen = run(tools.bindgen, ['--target', 'web', '--out-dir', stage, raw]);
    if (bindgen.status !== 0) throw new Error(`wasm-bindgen failed: ${firstLine(bindgen.stderr)}`);
    mkdirSync(outDir, { recursive: true });
    const opt = run(tools.wasmOpt, [
        '-Oz', '--enable-bulk-memory', '--enable-nontrapping-float-to-int', '--enable-sign-ext', '--enable-mutable-globals',
        '-o', join(outDir, `${STEM}_bg.wasm`), join(stage, `${STEM}_bg.wasm`),
    ]);
    if (opt.status !== 0) throw new Error(`wasm-opt failed: ${firstLine(opt.stderr)}`);
    cpSync(join(stage, `${STEM}.js`), join(outDir, `${STEM}.js`));
    cpSync(join(stage, `${STEM}.d.ts`), join(outDir, `${STEM}.d.ts`));
    return findLeaks(outDir, machinePaths(sourceRoot, targetDir));
}

/** The manifest of a built pkg/: schema, tools, Cargo.lock's hash, and each artifact's size and SHA-256. */
export function manifestFor(outDir, tools, lockBytes) {
    return {
        schema: MANIFEST_SCHEMA,
        crate: CRATE,
        features: ['small-tables'],
        profile: 'wasm-release',
        tools: tools.tools,
        cargo_lock_sha256: sha256(lockBytes),
        artifacts: ARTIFACTS.map((file) => {
            const bytes = readFileSync(join(outDir, file));
            return { file, bytes: bytes.length, sha256: sha256(bytes) };
        }),
    };
}

/** The tools a manifest records that differ from the ones found here, each named with both values (empty: the same tools). */
export function toolsDiffer(reference, tools) {
    return Object.keys({ ...reference.tools, ...tools })
        .filter((name) => reference.tools?.[name] !== tools[name])
        .map((name) => `${name} (the manifest: ${reference.tools?.[name] ?? 'none'}; here: ${tools[name] ?? 'none'})`);
}

/** The artifacts that differ between two manifests (empty: the same module). */
export function compare(reference, fresh) {
    const byFile = new Map(reference.artifacts.map((a) => [a.file, a]));
    const diffs = [];
    for (const a of fresh.artifacts) {
        const r = byFile.get(a.file);
        if (!r || r.sha256 !== a.sha256 || r.bytes !== a.bytes) diffs.push(a.file);
    }
    if (reference.cargo_lock_sha256 !== fresh.cargo_lock_sha256) diffs.push('Cargo.lock');
    return diffs;
}

/** A copy of the sources the crate builds from, in a new temporary folder. */
function copySources() {
    const root = realpathSync(mkdtempSync(join(tmpdir(), 'bmk-wasm-check-')));
    const kit = join(root, 'kit');
    mkdirSync(kit);
    for (const entry of SOURCES) {
        if (existsSync(join(KIT_DIR, entry))) cpSync(join(KIT_DIR, entry), join(kit, entry), { recursive: true, filter: (p) => !/[/\\]target([/\\]|$)/.test(p) });
    }
    return { root, kit };
}

function main(argv) {
    const check = argv.includes('--check');
    const tools = preflight();
    if (tools.refusals.length > 0) {
        for (const r of tools.refusals) console.error(`refused: ${r}`);
        return 1;
    }
    if (!check) {
        const targetDir = join(KIT_DIR, 'target', 'wasm-build');
        const stage = realpathSync(mkdtempSync(join(tmpdir(), 'bmk-wasm-pkg-')));
        try {
            const leaks = buildModule(tools, KIT_DIR, stage, targetDir);
            if (leaks.length > 0) {
                for (const l of leaks) console.error(`refused: ${l.file} names a path of this machine (${l.needle})`);
                return 1;
            }
            rmSync(PKG_DIR, { recursive: true, force: true });
            mkdirSync(PKG_DIR, { recursive: true });
            for (const file of ARTIFACTS) cpSync(join(stage, file), join(PKG_DIR, file));
            const manifest = manifestFor(PKG_DIR, tools, readFileSync(join(KIT_DIR, 'Cargo.lock')));
            writeFileSync(MANIFEST, `${JSON.stringify(manifest, null, 2)}\n`);
            for (const a of manifest.artifacts) console.log(`  ${a.file.padEnd(18)} ${String(a.bytes).padStart(9)} bytes  ${a.sha256}`);
            console.log('No path of this machine in the module, its glue or its declarations.');
            return 0;
        } finally {
            rmSync(stage, { recursive: true, force: true });
        }
    }
    if (!existsSync(MANIFEST)) {
        console.error('refused: no wasm/pkg/manifest.json to compare with: run node wasm/build.mjs first');
        return 1;
    }
    const reference = JSON.parse(readFileSync(MANIFEST, 'utf8'));
    // Other tools give other bytes: say which tool, before an hour of building ends in "differs".
    const otherTools = toolsDiffer(reference, tools.tools);
    if (otherTools.length > 0) {
        for (const t of otherTools) console.error(`refused: wasm/pkg was built with other tools: ${t}`);
        return 1;
    }
    const { root, kit } = copySources();
    try {
        const out = join(root, 'pkg');
        const leaks = buildModule(tools, kit, out, join(root, 'target'));
        if (leaks.length > 0) {
            for (const l of leaks) console.error(`refused: ${l.file} names a path of this machine (${l.needle})`);
            return 1;
        }
        const fresh = manifestFor(out, tools, readFileSync(join(kit, 'Cargo.lock')));
        const diffs = compare(reference, fresh);
        console.log(`Rebuilt from a copy of the sources in ${kit}, compared with wasm/pkg/manifest.json`);
        for (const a of fresh.artifacts) console.log(`  ${diffs.includes(a.file) ? 'DIFFERS' : 'same   '}  ${a.file.padEnd(18)} ${String(a.bytes).padStart(9)} bytes  ${a.sha256}`);
        if (diffs.length > 0) {
            console.error(`refused: the rebuild differs (${diffs.join(', ')})`);
            return 1;
        }
        console.log('Reproduced: every artifact matches the manifest byte for byte.');
        return 0;
    } finally {
        rmSync(root, { recursive: true, force: true });
    }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) process.exit(main(process.argv.slice(2)));
