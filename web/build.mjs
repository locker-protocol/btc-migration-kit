// Builds the address-check page (lot W1) into web/dist/: the page's files and the kit's WebAssembly
// module from wasm/pkg/ (built and checked by wasm/build.mjs), with a Content-Security-Policy that
// opens the page's own files and the servers of web/model.js only, and a manifest of every file's
// SHA-256. The same sources give the same bytes.
//
//   node web/build.mjs          writes web/dist/
//   node web/build.mjs --check  builds twice in temporary folders and compares, byte for byte

import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { serverOrigins } from './model.js';

export const WEB_DIR = dirname(fileURLToPath(import.meta.url));
export const KIT_DIR = join(WEB_DIR, '..');
export const PAGE_FILES = ['index.html', 'style.css', 'app.js', 'model.js', 'esplora-facts.js'];
export const MODULE_FILES = ['bmk_wasm.js', 'bmk_wasm_bg.wasm'];
const CSP_PLACEHOLDER = '<!-- CSP: written by web/build.mjs -->';

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** The page's Content-Security-Policy. */
export function csp() {
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    `connect-src 'self' ${serverOrigins().join(' ')}`,
    "img-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
}

/** Builds the page into `out` (created, must not exist) and returns its manifest. */
export function build(out) {
  mkdirSync(join(out, 'pkg'), { recursive: true });
  const files = [];
  for (const name of PAGE_FILES) {
    let bytes = readFileSync(join(WEB_DIR, name));
    if (name === 'index.html') {
      const text = bytes.toString('utf8');
      if (!text.includes(CSP_PLACEHOLDER)) throw new Error('index.html: the CSP placeholder is missing');
      bytes = Buffer.from(text.replace(CSP_PLACEHOLDER, `<meta http-equiv="Content-Security-Policy" content="${csp()}">`));
    }
    writeFileSync(join(out, name), bytes);
    files.push({ path: name, bytes: bytes.length, sha256: sha256(bytes) });
  }
  const moduleManifest = JSON.parse(readFileSync(join(KIT_DIR, 'wasm', 'pkg', 'manifest.json'), 'utf8'));
  for (const name of MODULE_FILES) {
    const bytes = readFileSync(join(KIT_DIR, 'wasm', 'pkg', name));
    const listed = moduleManifest.artifacts.find((a) => a.file === name);
    if (!listed || listed.sha256 !== sha256(bytes)) {
      throw new Error(`wasm/pkg/${name} is not the artifact its manifest hashes: run node wasm/build.mjs`);
    }
    cpSync(join(KIT_DIR, 'wasm', 'pkg', name), join(out, 'pkg', name));
    files.push({ path: `pkg/${name}`, bytes: bytes.length, sha256: sha256(bytes) });
  }
  const manifest = { schema: 1, page: 'btc-migration-kit address check', csp: csp(), files };
  writeFileSync(join(out, 'manifest.json'), `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

/** Every file under `dir`, relative path to bytes. */
export function tree(dir, base = dir, acc = new Map()) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) tree(p, base, acc);
    else acc.set(p.slice(base.length + 1), readFileSync(p));
  }
  return acc;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--check')) {
    const a = join(mkdtempSync(join(tmpdir(), 'bmk-web-')), 'dist');
    const b = join(mkdtempSync(join(tmpdir(), 'bmk-web-')), 'dist');
    build(a);
    build(b);
    const [ta, tb] = [tree(a), tree(b)];
    const differ = [...new Set([...ta.keys(), ...tb.keys()])].filter((k) => !ta.get(k)?.equals(tb.get(k) ?? Buffer.alloc(0)));
    rmSync(dirname(a), { recursive: true, force: true });
    rmSync(dirname(b), { recursive: true, force: true });
    if (differ.length) {
      console.error(`web: two builds differ in ${differ.join(', ')}`);
      process.exit(1);
    }
    console.log(`web: two builds are identical (${ta.size} files)`);
  } else {
    const out = join(WEB_DIR, 'dist');
    rmSync(out, { recursive: true, force: true });
    const m = build(out);
    console.log(`web: ${m.files.length} files in web/dist`);
  }
}
