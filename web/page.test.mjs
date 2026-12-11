// The address-check site (lot W1), held to the kit's module, to its sixteen languages and to its own
// rules. Run after `node wasm/build.mjs`:
//
//   node --test web/page.test.mjs
//
//   PASSING  offline, a Taproot key is visible and a hash needs the chain; facts read from a (fake)
//            Esplora are accepted by the module, and an address whose key another checked address's
//            spend published comes out visible; every language's page is built, in its language, with
//            its address, its alternates and its structured data;
//   BREAKING  a server that fails, answers too much, answers another shape or whose tip moves gives no
//            facts; a private key is refused unrepeated; a template asking for a text no language has,
//            and a language missing a text, are refused;
//   NEUTRAL   two builds are identical; every page carries the same CSP, which opens the listed servers
//            only; the offline rows are computed without any fetch;
//   INVERSE  the same hash says "check on the chain" offline and "not known" after a reading that shows
//            nothing; plurals follow each language's rules; right to left for Arabic and Hebrew only;
//            every page links to the fifteen others and marks itself;
//   DERIVED   the sitemap names every page with every alternate; no page loads anything from another
//            origin; no file says a name or a word the kit keeps out; every language passes its check.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, posix } from 'node:path';
import { KIT_DIR, REPO, SITE, WEB_DIR, build, csp, pathOf, renderPage, tree, urlOf } from './build.mjs';
import { LUCIDE } from './icons.js';
import { FactsUnreadable, esploraFacts } from './esplora-facts.js';
import { CANDIDATES, EXCLUDED, ORIGIN, asBrowser, judge } from './servers.mjs';
import { LANGUAGES, RTL, check, load, single } from './i18n/check.mjs';
import { SERVERS, chainRows, counts, emptyFacts, groupOf, offlineRows, plural, serverOrigins, typeOf } from './model.js';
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
    [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, funded_txo_count: 1, spent_txo_count: 1 } }),
    [`address/${P2PKH}/utxo`]: '[]',
    [`address/${P2PKH}/txs/chain`]: JSON.stringify([
      { txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: spk } }] },
    ]),
    [`tx/${SPEND.txid}/hex`]: SPEND.hex,
    [`address/${P2WPKH}`]: JSON.stringify({ chain_stats: { tx_count: 0, funded_txo_count: 0, spent_txo_count: 0 } }),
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
    if (typeof value === 'object') return { ok: false, status: value.status, text: async () => 'Too many unspent outputs' };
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

test('PASSING: the offline and server checks classify as the kit does, and every language has its page', async () => {
  const facts = emptyFacts('regtest');
  const offline = offlineRows(itemsOf([P2TR, P2WPKH]), (a) => classify_address(facts, a, 'regtest'));
  assert.deepEqual(offline.map((r) => [r.type, r.level, r.group]), [
    ['type_p2tr', 'EXPOSED_AT_REST', 'visible'],
    ['type_p2wpkh', 'UNDETERMINED', 'chain'],
  ]);

  const items = itemsOf([P2PKH, P2WPKH]);
  const told = [];
  const read1 = await esploraFacts({ fetchFn: world().fetchFn, base: BASE, network: 'regtest', entries: JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest')), onAddress: (i, n) => told.push(`${i}/${n}`) });
  assert.deepEqual(told, ['1/2', '2/2']);
  assert.equal(read1.history, 'partial');
  const json = JSON.stringify(read1);
  const report = JSON.parse(scan_address_list(json, `${P2PKH}\n${P2WPKH}`, 'regtest'));
  const rows = chainRows(items, (a) => classify_address(json, a, 'regtest'), report, [], null, new Map([[P2PKH, 2], [P2WPKH, 0]]));
  assert.deepEqual(rows.map((r) => r.group), ['visible', 'visible']);
  assert.deepEqual(rows.map((r) => r.used), [true, false]);
  assert.deepEqual(counts(rows), { visible: 2, chain: 0, unknown: 0, spend: 0 });

  for (const lang of LANGUAGES) {
    const html = page(lang);
    const dict = load(lang);
    assert.ok(html.startsWith(`<!doctype html>\n<html lang="${lang}" dir="${RTL.has(lang) ? 'rtl' : 'ltr'}">`), lang);
    assert.ok(html.includes(`<link rel="canonical" href="${urlOf(lang)}">`), lang);
    assert.equal([...html.matchAll(/<link rel="alternate" hreflang=/g)].length, LANGUAGES.length + 1, lang);
    const ld = JSON.parse(html.match(/<script type="application\/ld\+json">(.*?)<\/script>/s)[1]);
    assert.equal(ld[1].mainEntity.length, 7, lang);
    assert.equal(ld[0].inLanguage, lang);
    assert.equal(pageData(lang).lang, lang);
    assert.ok(!/\{\{/.test(html), lang);
    assert.ok(html.includes(`<title>${escaped(dict.meta.title)}</title>`), `${lang}: its own title`);
    assert.ok(html.includes(escaped(dict.hero.title_1)), `${lang}: its own heading`);
    // The migration itself, in its own words: a new SegWit address, never a Taproot one.
    assert.ok(html.includes('id="move"') && html.includes(escaped(dict.move.s1_text)) && dict.move.s1_text.includes('bc1q') && dict.move.s1_text.includes('bc1p'), `${lang}: the migration section`);
  }
});

test('PASSING: every page links to the public repository from a corner ribbon and from its footer, named in its own language', () => {
  assert.equal(REPO, 'https://github.com/btcmigrationkit/btc-migration-kit');
  assert.ok(LUCIDE.github, 'the GitHub mark is drawn by the page, from no CDN');
  for (const lang of LANGUAGES) {
    const html = page(lang);
    const label = load(lang).header.github;
    assert.ok(label && label.includes('GitHub'), `${lang}: the label names GitHub`);
    assert.ok(html.includes(`<a class="gh-ribbon" href="${REPO}" aria-label="${escaped(label)}">`), `${lang}: the ribbon`);
    assert.ok(html.includes(`<a class="foot-repo" href="${REPO}">`) && html.includes(`${escaped(label)}</a>`), `${lang}: the footer link`);
    // NEUTRAL: the links only lead there; the page loads nothing from GitHub.
    assert.ok(!/(src|href)="https:\/\/[^"]*github[^"]*\.(js|css|png|svg|woff2?)"/.test(html), `${lang}: nothing loaded from GitHub`);
  }
});

test('BREAKING: failing servers give no facts, a key is refused unrepeated, a missing text is refused', async () => {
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

test('BREAKING: an address the server does not give is left out and shown from the address alone; without that consent, with every address failing, or the tip or a transaction failing, nothing is concluded', async () => {
  const entries = JSON.parse(parse_addresses(`${P2PKH}\n${P2WPKH}`, 'regtest'));
  const refusing = world({ [`address/${P2PKH}/utxo`]: { status: 400 } });
  const refused = [];
  const facts = await esploraFacts({ fetchFn: refusing.fetchFn, base: BASE, network: 'regtest', entries, readAt: '2026-12-11T00:00:00Z', refused });
  assert.deepEqual(refused, [P2PKH]);
  // Nothing of the refused address joins the facts: neither its counts nor the spend its history would have named.
  assert.deepEqual(facts.scripts.map((x) => x.script_pubkey), [entries[1].script_pubkey]);
  assert.deepEqual([facts.utxos.length, facts.transactions.length], [0, 0]);
  assert.ok(!refusing.asked.some((u) => u.includes(SPEND.txid)));
  assert.match(facts.source, /gave nothing for 1 address\(es\), which these facts leave out/);
  const json = JSON.stringify(facts);
  const report = JSON.parse(scan_address_list(json, P2WPKH, 'regtest'));
  const rows = chainRows(itemsOf([P2PKH, P2WPKH]), (a) => classify_address(json, a, 'regtest'), report, refused, (a) => classify_address(emptyFacts('regtest'), a, 'regtest'));
  assert.deepEqual(rows.map((r) => [r.group, r.refused === true, r.outputs]), [['chain', true, null], ['unknown', false, 0]]);
  // An address's own request failing in any way leaves it out too: a browser sees a refusal sent
  // without the CORS header as no answer at all. So do statistics that do not add up (servers that
  // count transactions but no outputs would make every spend count 0).
  for (const over of [
    { [`address/${P2PKH}/utxo`]: new Error('no CORS header') },
    { [`address/${P2PKH}`]: { status: 429 } },
    { [`address/${P2PKH}`]: { status: 503 } },
    { [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, funded_txo_count: 0, spent_txo_count: 0 } }) },
    { [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, funded_txo_count: 1, spent_txo_count: 2 } }) },
  ]) {
    const out = [];
    const f = await esploraFacts({ fetchFn: world(over).fetchFn, base: BASE, network: 'regtest', entries, refused: out });
    assert.deepEqual([out, f.scripts.length], [[P2PKH], 1], JSON.stringify(over).slice(0, 80));
  }
  // The same refusal fails the reading when the caller did not ask to leave addresses out; every
  // address failing, the tip refused, or a transaction unreadable fails it in any case.
  await assert.rejects(read(refusing.fetchFn, entries), (e) => e instanceof FactsUnreadable && e.message.includes('HTTP 400'));
  for (const [over, says] of [
    [{ [`address/${P2PKH}`]: { status: 400 }, [`address/${P2WPKH}`]: { status: 400 } }, 'no address could be read'],
    [{ 'blocks/tip/hash': { status: 400 } }, 'HTTP 400'],
    [{ [`tx/${SPEND.txid}/hex`]: { status: 404 } }, 'HTTP 404'],
  ]) {
    await assert.rejects(esploraFacts({ fetchFn: world(over).fetchFn, base: BASE, network: 'regtest', entries, refused: [] }), (e) => e instanceof FactsUnreadable && e.message.includes(says), says);
  }
  // A mempool instance on an Electrum backend has no txs/chain route: the history comes from txs.
  const page = [{ txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: SPEND.prevout_scripts[0] } }] }];
  const electrum = world({ [`address/${P2PKH}/txs/chain`]: undefined, [`address/${P2PKH}/txs`]: JSON.stringify(page) });
  const viaTxs = await esploraFacts({ fetchFn: electrum.fetchFn, base: BASE, network: 'regtest', entries, refused: [] });
  assert.deepEqual(viaTxs.transactions.map((t) => t.txid), [SPEND.txid]);
  assert.ok(electrum.asked.some((u) => u.endsWith(`address/${P2PKH}/txs`)));
});

test('DERIVED: the servers offered are those the server check passes, and its judgement drops each fault met on 2026-12-11', async () => {
  // Every server offered was tried and none is excluded on purpose.
  for (const [network, list] of Object.entries(SERVERS)) {
    for (const s of list) assert.ok(CANDIDATES[network].includes(s.base) && !(s.base in EXCLUDED), s.base);
  }
  assert.equal(SERVERS.bitcoin[0].base, 'https://mempool.space/api');
  // As a browser: an answer without the page's CORS permission is no answer.
  const answer = (acao) => async () => ({ ok: true, status: 200, headers: new Headers(acao ? { 'access-control-allow-origin': acao } : {}), text: async () => '' });
  assert.ok(await asBrowser(answer('*'))('u'));
  assert.ok(await asBrowser(answer(ORIGIN))('u'));
  await assert.rejects(asBrowser(answer(null))('u'), TypeError);
  await assert.rejects(asBrowser(answer('https://example.org'))('u'), TypeError);
  // The judgement, on the cases the real servers showed.
  const counts = { a: [30, 15], b: [182, 91] };
  const p = (base, height, c = counts, refused = []) => ({ base, read: true, height, counts: c, refused });
  const verdicts = judge([
    p('mempool', 100), p('esplora', 100), p('mirror', 100, counts, ['genesis']),
    p('one-behind', 99),
    p('other-chain', 3_183_587, {}, ['a', 'b']),
    p('ahead-of-all', 106),
    p('counts-zero', 100, { a: [30, 0], b: [182, 0] }),
    p('refuses-a', 100, { b: [182, 91] }, ['a']),
    { base: 'no-cors', read: false, reason: 'tip: no answer' },
  ], ['genesis']);
  assert.deepEqual(verdicts.map((v) => [v.base, v.pass]), [
    ['mempool', true], ['esplora', true], ['mirror', true], ['one-behind', true],
    ['other-chain', false], ['ahead-of-all', false], ['counts-zero', false], ['refuses-a', false], ['no-cors', false],
  ]);
  assert.match(verdicts[4].reason, /most servers give 100/);
});

test('NEUTRAL: two builds are identical, one CSP everywhere, the offline rows fetch nothing', () => {
  const again = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  build(again);
  const second = tree(again);
  assert.deepEqual([...FILES.keys()].sort(), [...second.keys()].sort());
  for (const [k, v] of FILES) assert.ok(v.equals(second.get(k)), k);
  rmSync(join(again, '..'), { recursive: true, force: true });
  for (const lang of LANGUAGES) assert.ok(page(lang).includes(`content="${csp()}"`), lang);
  const origins = ['https://blockstream.info', 'https://btcscan.org', 'https://mempool.bitaroo.net', 'https://mempool.ninja', 'https://mempool.space'];
  assert.ok(csp().includes(`connect-src 'self' ${origins.join(' ')};`));
  assert.deepEqual(serverOrigins(), origins);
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

test('DERIVED: the sitemap, the resources, the names and words, and the sixteen languages', () => {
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
