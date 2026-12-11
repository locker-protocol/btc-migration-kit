// Builds the address-check site (lot W1) into web/dist/: one static page per language, rendered
// from web/template.html and web/i18n/<lang>.json (English at the root, the others under /<lang>/),
// each with its canonical address, the alternates of all sixteen, its structured data and the texts
// its script needs; the stylesheet, the scripts, the logo, the fonts and the kit's WebAssembly module
// from wasm/pkg/ (checked against its manifest); a sitemap with every alternate, robots.txt, and a
// manifest of every file's SHA-256. The Content-Security-Policy of every page opens its own files and
// the servers of web/model.js only. The same sources give the same bytes.
//
//   node web/build.mjs          writes web/dist/
//   node web/build.mjs --check  builds twice in temporary folders and compares, byte for byte

import { createHash } from 'node:crypto';
import { cpSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { iconSvg } from './icons.js';
import { LANGUAGES, RTL, load } from './i18n/check.mjs';
import { SERVERS, serverOrigins } from './model.js';

export const WEB_DIR = dirname(fileURLToPath(import.meta.url));
export const KIT_DIR = join(WEB_DIR, '..');
/** Where the site is served. Canonical addresses, alternates and the sitemap name it. */
export const SITE = 'https://btcmigrationkit.com';
/** The public repository: the page links to it from its corner ribbon and its footer. */
export const REPO = 'https://github.com/btcmigrationkit/btc-migration-kit';
/** The page's own files; og.png is the picture a shared link shows, touch-icon.png the mark a phone
 * puts on its home screen (both drawn by web/og.mjs). */
export const ASSETS = ['style.css', 'app.js', 'model.js', 'esplora-facts.js', 'icons.js', 'logo.svg', 'og.png', 'touch-icon.png', 'LICENSE-Lucide.txt'];
export const FONTS = ['inter-latin.woff2', 'inter-latin-ext.woff2', 'LICENSE-Inter.txt'];
export const MODULE_FILES = ['bmk_wasm.js', 'bmk_wasm_bg.wasm'];
const OG_LOCALE = {
  en: 'en_US', fr: 'fr_FR', es: 'es_ES', pt: 'pt_BR', de: 'de_DE', it: 'it_IT', ru: 'ru_RU', tr: 'tr_TR',
  id: 'id_ID', vi: 'vi_VN', ja: 'ja_JP', ko: 'ko_KR', zh: 'zh_CN', ar: 'ar_AR', he: 'he_IL', hi: 'hi_IN',
};

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const escapeHtml = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
/** JSON to write inside a <script> element: no "</" can close it. */
const scriptJson = (v) => JSON.stringify(v).replace(/</g, '\\u003c');

/** The page's Content-Security-Policy. */
export function csp() {
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self'",
    "font-src 'self'",
    "img-src 'self'",
    `connect-src 'self' ${serverOrigins().join(' ')}`,
    "base-uri 'none'",
    "form-action 'none'",
  ].join('; ');
}

/** The path of a language's page under the site's root: '' for English, '<lang>/' for the others. */
export const pathOf = (lang) => (lang === 'en' ? '' : `${lang}/`);
export const urlOf = (lang) => `${SITE}/${pathOf(lang)}`;

function lookup(dict, key) {
  const v = key.split('.').reduce((o, k) => (o == null ? undefined : o[k]), dict);
  if (typeof v !== 'string') throw new Error(`no text ${key}`);
  return v;
}

/** The version of BIP 362 the module follows, as the module itself says. */
const glue = await import(join(KIT_DIR, 'wasm', 'pkg', 'bmk_wasm.js'));
glue.initSync({ module: readFileSync(join(KIT_DIR, 'wasm', 'pkg', 'bmk_wasm_bg.wasm')) });
function bip362Version() {
  return JSON.parse(glue.kit_info()).bip362;
}

function jsonLd(lang, dict) {
  const faq = [1, 2, 3, 4, 5, 6, 7].map((i) => ({
    '@type': 'Question',
    name: lookup(dict, `faq.q${i}`),
    acceptedAnswer: { '@type': 'Answer', text: lookup(dict, `faq.a${i}`) },
  }));
  return [
    {
      '@context': 'https://schema.org',
      '@type': 'WebApplication',
      name: 'BTC Migration Kit',
      url: urlOf(lang),
      description: lookup(dict, 'meta.description'),
      inLanguage: lang,
      applicationCategory: 'UtilitiesApplication',
      operatingSystem: 'Any',
      browserRequirements: 'JavaScript, WebAssembly',
      isAccessibleForFree: true,
      offers: { '@type': 'Offer', price: '0', priceCurrency: 'USD' },
    },
    { '@context': 'https://schema.org', '@type': 'FAQPage', inLanguage: lang, mainEntity: faq },
  ];
}

/** One language's page. */
export function renderPage(lang, template, wasmSha256, bip362) {
  const dict = load(lang);
  const root = lang === 'en' ? '' : '../';
  const alternates = [
    ...LANGUAGES.map((l) => `<link rel="alternate" hreflang="${l}" href="${urlOf(l)}">`),
    `<link rel="alternate" hreflang="x-default" href="${urlOf('en')}">`,
  ].join('\n');
  const menu = LANGUAGES.map((l) => {
    const current = l === lang ? ' aria-current="page"' : '';
    return `<li><a href="${root}${pathOf(l)}" hreflang="${l}" lang="${l}"${current}>${escapeHtml(load(l).lang_name)}</a></li>`;
  }).join('');
  const pageData = {
    lang,
    wizard: dict.wizard,
    levels: dict.levels,
    dyn: dict.dyn,
    servers: SERVERS,
    wasm_sha256: wasmSha256,
  };
  const values = {
    lang,
    lang_code: lang.toUpperCase(),
    dir: RTL.has(lang) ? 'rtl' : 'ltr',
    csp: csp(),
    canonical: urlOf(lang),
    site: SITE,
    repo: REPO,
    root,
    home: './',
    alternates,
    langs_menu: menu,
    og_locale: OG_LOCALE[lang],
    og_alternates: LANGUAGES.filter((l) => l !== lang).map((l) => `<meta property="og:locale:alternate" content="${OG_LOCALE[l]}">`).join('\n'),
    jsonld: scriptJson(jsonLd(lang, dict)),
    page_data: scriptJson(pageData),
    bip362,
  };
  const out = template.replace(/\{\{(t|icon):([^}]+)\}\}|\{\{([a-z_0-9]+)\}\}/g, (_, kind, arg, name) => {
    if (kind === 't') return escapeHtml(lookup(dict, arg));
    if (kind === 'icon') {
      const [icon, size] = arg.split(':');
      return iconSvg(icon, Number(size));
    }
    if (!(name in values)) throw new Error(`template: no value ${name}`);
    return values[name];
  });
  if (/\{\{/.test(out)) throw new Error(`${lang}: a placeholder is left`);
  return out;
}

function sitemap() {
  const alternates = LANGUAGES.map((l) => `    <xhtml:link rel="alternate" hreflang="${l}" href="${urlOf(l)}"/>`).join('\n');
  const urls = LANGUAGES.map(
    (l) => `  <url>\n    <loc>${urlOf(l)}</loc>\n${alternates}\n    <xhtml:link rel="alternate" hreflang="x-default" href="${urlOf('en')}"/>\n  </url>`,
  ).join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:xhtml="http://www.w3.org/1999/xhtml">\n${urls}\n</urlset>\n`;
}

/** Builds the site into `out` (created) and returns its manifest. */
export function build(out) {
  mkdirSync(join(out, 'pkg'), { recursive: true });
  mkdirSync(join(out, 'fonts'), { recursive: true });
  const moduleManifest = JSON.parse(readFileSync(join(KIT_DIR, 'wasm', 'pkg', 'manifest.json'), 'utf8'));
  for (const name of MODULE_FILES) {
    const bytes = readFileSync(join(KIT_DIR, 'wasm', 'pkg', name));
    const listed = moduleManifest.artifacts.find((a) => a.file === name);
    if (!listed || listed.sha256 !== sha256(bytes)) {
      throw new Error(`wasm/pkg/${name} is not the artifact its manifest hashes: run node wasm/build.mjs`);
    }
    cpSync(join(KIT_DIR, 'wasm', 'pkg', name), join(out, 'pkg', name));
  }
  const wasmSha256 = sha256(readFileSync(join(out, 'pkg', 'bmk_wasm_bg.wasm')));
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const bip362 = bip362Version();
  for (const lang of LANGUAGES) {
    const dir = join(out, pathOf(lang));
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, 'index.html'), renderPage(lang, template, wasmSha256, bip362));
  }
  for (const name of ASSETS) cpSync(join(WEB_DIR, name), join(out, name));
  for (const name of FONTS) cpSync(join(WEB_DIR, 'fonts', name), join(out, 'fonts', name));
  writeFileSync(join(out, 'sitemap.xml'), sitemap());
  writeFileSync(join(out, 'robots.txt'), `User-agent: *\nAllow: /\nSitemap: ${SITE}/sitemap.xml\n`);
  const files = [...tree(out)].sort(([a], [b]) => (a < b ? -1 : 1)).map(([path, bytes]) => ({ path, bytes: bytes.length, sha256: sha256(bytes) }));
  const manifest = { schema: 1, site: SITE, csp: csp(), files };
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
