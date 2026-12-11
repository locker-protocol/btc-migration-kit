// The address-check site (lot W1), held to the kit's module, to its sixteen languages and to its own
// rules. Run after `node wasm/build.mjs`:
//
//   node --test web/page.test.mjs
//
//   PASSANT  offline, a Taproot key is visible and a hash needs the chain; facts read from a (fake)
//            Esplora are accepted by the module, and an address whose key another checked address's
//            spend published comes out visible; every language's page is built, in its language, with
//            its address, its alternates and its structured data;
//   CASSANT  a server that fails, answers too much, answers another shape or whose tip moves gives no
//            facts; a private key is refused unrepeated; a template asking for a text no language has,
//            and a language missing a text, are refused;
//   NEUTRE   two builds are identical; every page carries the same CSP, which opens the listed servers
//            only; the offline rows are computed without any fetch;
//   INVERSE  the same hash says "check on the chain" offline and "not known" after a reading that shows
//            nothing; plurals follow each language's rules; right to left for Arabic and Hebrew only;
//            every page links to the fifteen others and marks itself;
//   DÉRIVÉ   the sitemap names every page with every alternate; no page loads anything from another
//            origin; no file says a name or a word the kit keeps out; every language passes its check.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { KIT_DIR, SITE, WEB_DIR, build, csp, pathOf, renderPage, tree, urlOf } from './build.mjs';
import { LUCIDE } from './icons.js';
import { FactsUnreadable, esploraFacts } from './esplora-facts.js';
import { LANGUAGES, RTL, check, load, single } from './i18n/check.mjs';
import { chainRows, counts, emptyFacts, groupOf, offlineRows, plural, serverOrigins, typeOf } from './model.js';
import { NAMES, TYPOGRAPHY } from '../scripts/repo-checks.mjs';

const PKG = join(KIT_DIR, 'wasm', 'pkg');
const glue = await import(join(PKG, 'bmk_wasm.js'));
glue.initSync({ module: readFileSync(join(PKG, 'bmk_wasm_bg.wasm')) });
const { classify_address, parse_addresses, scan_address_list } = glue;

const EXAMPLE = JSON.parse(readFileSync(join(KIT_DIR, 'examples', 'regtest-facts.json'), 'utf8'));
const SPEND = EXAMPLE.transactions[0]; // spends the P2PKH of key hash 751e..., publishing the key
const P2PKH = 'mrCDrCybB6J1vRfbwM5hemdJz73FwDBC8r'; // that P2PKH, on regtest
const P2WPKH = 'bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080'; // the P2WPKH of the same key hash
const P2TR = 'bcrt1pjvtc2mkj9vmfneuj7w9dsqle70a040ms5tyfswhhz4vjyskznj5q9yg9s8';
const TIP = { height: 300, hash: '00'.repeat(31) + '2c' };
const BASE = 'https://esplora.test/api';

/** A fake Esplora: the P2PKH was spent once (by SPEND), the P2WPKH never used. */
function world(overrides = {}) {
  const spk = SPEND.prevout_scripts[0];
  const routes = {
    'blocks/tip/hash': TIP.hash,
    [`block/${TIP.hash}`]: JSON.stringify({ height: TIP.height }),
    [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, spent_txo_count: 1 } }),
    [`address/${P2PKH}/utxo`]: '[]',
    [`address/${P2PKH}/txs/chain`]: JSON.stringify([
      { txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: spk } }] },
    ]),
    [`tx/${SPEND.txid}/hex`]: SPEND.hex,
    [`address/${P2WPKH}`]: JSON.stringify({ chain_stats: { tx_count: 0, spent_txo_count: 0 } }),
    [`address/${P2WPKH}/utxo`]: '[]',
    ...overrides,
  };
  const asked = [];
  const fetchFn = async (url) => {
    asked.push(url);
    const body = routes[url.slice(BASE.length + 1)];
    const value = typeof body === 'function' ? body() : body;
    if (value === undefined) return { ok: false, status: 404, text: async () => '' };
    if (value instanceof Error) throw value;
    return { ok: true, status: 200, text: async () => value };
  };
  return { fetchFn, asked };
}

const itemsOf = (list) => JSON.parse(parse_addresses(list.join('\n'), 'regtest')).map((e) => ({ address: e.address, type: typeOf(e.script_pubkey) }));
const read = (fetchFn, entries) => esploraFacts({ fetchFn, base: BASE, network: 'regtest', entries, readAt: '2026-12-11T00:00:00Z' });

let SITE_DIR;
let FILES;
test.before(() => {
  SITE_DIR = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  build(SITE_DIR);
  FILES = tree(SITE_DIR);
});
test.after(() => rmSync(join(SITE_DIR, '..'), { recursive: true, force: true }));
const page = (lang) => FILES.get(join(pathOf(lang), 'index.html')).toString('utf8');
const pageData = (lang) => JSON.parse(page(lang).match(/<script type="application\/json" id="page-data">(.*?)<\/script>/s)[1]);
const escaped = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

test('PASSANT: the offline and server checks classify as the kit does, and every language has its page', async () => {
  const facts = emptyFacts('regtest');
  const offline = offlineRows(itemsOf([P2TR, P2WPKH]), (a) => classify_address(facts, a, 'regtest'));
  assert.deepEqual(offline.map((r) => [r.type, r.level, r.group]), [
    ['type_p2tr', 'EXPOSED_AT_REST', 'visible'],
    ['type_p2wpkh', 'UNDETERMINED', 'chain'],
  ]);

  const items = itemsOf([P2PKH, P2WPKH]);
  const read1 = await read(world().fetchFn, JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest')));
  assert.equal(read1.history, 'partial');
  const json = JSON.stringify(read1);
  const report = JSON.parse(scan_address_list(json, `${P2PKH}\n${P2WPKH}`, 'regtest'));
  const rows = chainRows(items, (a) => classify_address(json, a, 'regtest'), report);
  assert.deepEqual(rows.map((r) => r.group), ['visible', 'visible']);
  assert.deepEqual(counts(rows), { visible: 2, chain: 0, unknown: 0, spend: 0 });

  for (const lang of LANGUAGES) {
    const html = page(lang);
    const dict = load(lang);
    assert.ok(html.startsWith(`<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`), lang);
    assert.ok(html.includes(`<link rel="canonical" href="${urlOf(lang)}">`), lang);
    assert.equal([...html.matchAll(/<link rel="alternate" hreflang=/g)].length, LANGUAGES.length + 1, lang);
    const ld = JSON.parse(html.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
    assert.equal(ld[1].mainEntity.length, 6, lang);
    assert.equal(ld[0].inLanguage, lang);
    assert.equal(pageData(lang).lang, lang);
    assert.ok(!/\{\{/.test(html), lang);
    assert.ok(html.includes(`<title>${escaped(dict.meta.title)}</title>`), `${lang}: its own title`);
    assert.ok(html.includes(escaped(dict.hero.title_1)), `${lang}: its own heading`);
  }
});

test('CASSANT: failing servers give no facts, a key is refused unrepeated, a missing text is refused', async () => {
  const entries = JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest'));
  let calls = 0;
  const cases = [
    [{ 'blocks/tip/hash': new Error('down') }, 'no answer'],
    [{ [`address/${P2PKH}`]: undefined }, 'HTTP 404'],
    [{ [`address/${P2PKH}`]: 'x'.repeat(2 * 1024 * 1024 + 1) }, 'too long'],
    [{ [`address/${P2PKH}/utxo`]: JSON.stringify([{ txid: 'nope', vout: 0, value: 1, status: { confirmed: true, block_height: 1 } }]) }, 'another shape'],
    [{ [`tx/${SPEND.txid}/hex`]: 'zz' }, 'not hex'],
    [{ 'blocks/tip/hash': () => (calls++ === 0 ? TIP.hash : 'ff'.repeat(32)) }, 'moved'],
  ];
  for (const [over, says] of cases) {
    calls = 0;
    await assert.rejects(read(world(over).fetchFn, entries), (e) => e instanceof FactsUnreadable && e.message.includes(says), says);
  }
  const wif = 'cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN87JcbXMTcA';
  assert.throws(() => parse_addresses(wif, 'regtest'), (e) => !String(e.message ?? e).includes(wif));
  assert.throws(() => renderPage('en', '<p>{{t:hero.nope}}</p>', '00', '0.8.1'), /no text hero.nope/);
  assert.throws(() => renderPage('en', '<p>{{nope}}</p>', '00', '0.8.1'), /no value nope/);
});

test('NEUTRE: two builds are identical, one CSP everywhere, the offline rows fetch nothing', () => {
  const again = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  build(again);
  const second = tree(again);
  assert.deepEqual([...FILES.keys()].sort(), [...second.keys()].sort());
  for (const [k, v] of FILES) assert.ok(v.equals(second.get(k)), k);
  rmSync(join(again, '..'), { recursive: true, force: true });
  for (const lang of LANGUAGES) assert.ok(page(lang).includes(`content="${csp()}"`), lang);
  assert.ok(csp().includes(`connect-src 'self' https://blockstream.info https://mempool.space;`));
  assert.deepEqual(serverOrigins(), ['https://blockstream.info', 'https://mempool.space']);
  const facts = emptyFacts('regtest');
  assert.equal(offlineRows(itemsOf([P2WPKH]), (x) => classify_address(facts, x, 'regtest')).length, 1);
});

test('INVERSE: offline and server words differ only where the chain decides; plurals, direction and links per language', async () => {
  const entries = JSON.parse(parse_addresses(P2WPKH, 'regtest'));
  const { fetchFn, asked } = world();
  const facts = JSON.stringify(await read(fetchFn, entries));
  assert.ok(asked.every((u) => !u.includes(P2PKH)), 'only the address checked is asked about');
  const report = JSON.parse(scan_address_list(facts, P2WPKH, 'regtest'));
  const [row] = chainRows(itemsOf([P2WPKH]), (a) => classify_address(facts, a, 'regtest'), report);
  assert.deepEqual([row.level, row.group, row.outputs], ['UNDETERMINED', 'unknown', 0]);
  assert.equal(groupOf('UNDETERMINED', true), 'chain');
  for (const level of ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND']) assert.equal(groupOf(level, true), groupOf(level, false));

  const en = load('en').dyn;
  assert.equal(plural(en, 'en', 'addresses', 1), '1 address');
  assert.equal(plural(en, 'en', 'addresses', 3), '3 addresses');
  const ar = load('ar').dyn;
  assert.deepEqual([1, 2, 3, 11].map((n) => plural(ar, 'ar', 'addresses', n)), ['عنوان واحد', 'عنوانان', '3 عناوين', '11 عنوانًا']);
  for (const lang of LANGUAGES) {
    const dyn = load(lang).dyn;
    // Each count shows its number, unless its form names that number alone and writes it as a word.
    const rules = new Intl.PluralRules(lang);
    for (const n of [0, 1, 2, 3, 5, 11, 21, 100]) {
      const text = plural(dyn, lang, 'addresses', n);
      assert.ok(text.includes(String(n)) || (single(lang, rules.select(n)) && text.length > 0), `${lang} ${n}`);
    }
    const html = page(lang);
    assert.equal(html.includes('dir="rtl"'), RTL.has(lang), lang);
    for (const other of LANGUAGES) assert.ok(html.includes(`hreflang="${other}" lang="${other}"`), `${lang} links ${other}`);
    assert.ok(html.includes(`lang="${lang}" aria-current="page"`), `${lang} marks itself`);
  }
});

test('DÉRIVÉ: the sitemap, the resources, the names and words, and the sixteen languages', () => {
  const sitemap = FILES.get('sitemap.xml').toString('utf8');
  assert.equal([...sitemap.matchAll(/<loc>/g)].length, LANGUAGES.length);
  assert.equal([...sitemap.matchAll(/<xhtml:link /g)].length, LANGUAGES.length * (LANGUAGES.length + 1));
  assert.ok(FILES.get('robots.txt').toString('utf8').includes(`Sitemap: ${SITE}/sitemap.xml`));
  for (const lang of LANGUAGES) {
    // What a page loads (scripts, styles, images, fonts) comes from the site itself, and is there.
    for (const m of page(lang).matchAll(/<(?:script|img|link)[^>]*?(?:src|href)="([^"]+)"[^>]*>/g)) {
      if (/rel="(canonical|alternate)"/.test(m[0])) continue;
      assert.ok(!/^[a-z]+:\/\//i.test(m[1]), `${lang} loads ${m[1]}`);
      assert.ok(FILES.has(posix.join(pathOf(lang), m[1])), `${lang} loads ${m[1]}, which the site does not hold`);
    }
    // The picture of a shared link is the site's own, at the size the page declares; a shared link
    // names the fifteen other languages.
    assert.ok(page(lang).includes(`<meta property="og:image" content="${SITE}/og.png">`), lang);
    assert.equal([...page(lang).matchAll(/<meta property="og:locale:alternate" content="[a-z]{2}_[A-Z]{2}">/g)].length, LANGUAGES.length - 1, lang);
  }
  const size = (png) => [png.subarray(1, 4).toString('latin1'), png.readUInt32BE(16), png.readUInt32BE(20)];
  assert.deepEqual(size(FILES.get('og.png')), ['PNG', 1200, 630]);
  assert.deepEqual(size(FILES.get('touch-icon.png')), ['PNG', 180, 180]);
  for (const [name, bytes] of FILES) {
    if (!/\.(html|js|css|xml|txt|json|svg)$/.test(name) || name.startsWith('pkg/') || name.includes('LICENSE')) continue;
    const text = bytes.toString('utf8');
    assert.ok(!NAMES.test(text), `${name} names a product of the kit's authors`);
    assert.ok(!TYPOGRAPHY.test(text), `${name} holds an em dash or an emoji`);
  }
  // The page holds the icons it shows, and only those.
  const template = readFileSync(join(WEB_DIR, 'template.html'), 'utf8');
  const scripts = ['app.js', 'model.js'].map((f) => readFileSync(join(WEB_DIR, f), 'utf8')).join('\n');
  const named = [...template.matchAll(/\{\{icon:([a-z0-9-]+):/g), ...scripts.matchAll(/icon\('([a-z0-9-]+)'/g)].map((m) => m[1]);
  for (const name of named) assert.ok(name in LUCIDE, `the page shows ${name}, which icons.js does not hold`);
  for (const name of Object.keys(LUCIDE)) assert.ok(named.includes(name) || scripts.includes(`'${name}'`), `icons.js holds ${name}, which no page shows`);
  for (const lang of LANGUAGES) assert.deepEqual(check(lang), [], lang);
});
