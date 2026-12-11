// The address-check page (lot W1), held to the kit's module and to its own rules. Run after
// `node wasm/build.mjs`:
//
//   node --test web/page.test.mjs
//
//   PASSANT  the offline check says the key of a Taproot address is visible and that a hash-committed
//            one needs the chain; facts read from a (fake) Esplora are accepted by the module, and an
//            address whose key another checked address's spend published comes out with its key
//            visible;
//   CASSANT  a server that fails, answers too much, answers another shape or whose tip moves gives no
//            facts; a private key pasted as an address is refused without being repeated;
//   NEUTRE   two builds are identical; the offline check asks nothing; the page's CSP opens its own
//            files and the listed servers only;
//   INVERSE  the same hash-committed address says "check on the chain" offline and "not known" after a
//            partial reading that shows nothing; an address with no unspent output reports zero;
//   DÉRIVÉ   the built page names no other origin, embeds the module its manifest hashes, and says
//            none of the words the kit keeps out of its pages.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { KIT_DIR, build, csp, tree } from './build.mjs';
import { NAMES, TYPOGRAPHY } from '../scripts/repo-checks.mjs';
import { FactsUnreadable, esploraFacts } from './esplora-facts.js';
import { SERVERS, chainRows, emptyFacts, levelWords, offlineRows, serverOrigins } from './model.js';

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
  const spkOf = { [P2PKH]: SPEND.prevout_scripts[0], [P2WPKH]: '0014' + SPEND.prevout_scripts[0].slice(6, 46) };
  const routes = {
    'blocks/tip/hash': TIP.hash,
    [`block/${TIP.hash}`]: JSON.stringify({ height: TIP.height }),
    [`address/${P2PKH}`]: JSON.stringify({ chain_stats: { tx_count: 2, spent_txo_count: 1 } }),
    [`address/${P2PKH}/utxo`]: '[]',
    [`address/${P2PKH}/txs/chain`]: JSON.stringify([
      { txid: SPEND.txid, status: { confirmed: true, block_height: SPEND.height }, vin: [{ prevout: { scriptpubkey: spkOf[P2PKH] } }] },
    ]),
    [`tx/${SPEND.txid}/hex`]: SPEND.hex,
    [`address/${P2WPKH}`]: JSON.stringify({ chain_stats: { tx_count: 0, spent_txo_count: 0 } }),
    [`address/${P2WPKH}/utxo`]: '[]',
    ...overrides,
  };
  const asked = [];
  const fetchFn = async (url) => {
    asked.push(url);
    const path = url.slice(BASE.length + 1);
    const body = typeof routes[path] === 'function' ? routes[path]() : routes[path];
    if (body === undefined) return { ok: false, status: 404, text: async () => '' };
    if (body instanceof Error) throw body;
    return { ok: true, status: 200, text: async () => body };
  };
  return { fetchFn, asked };
}

const entriesOf = (list) => JSON.parse(parse_addresses(list.join('\n'), 'regtest'));
const read = (fetchFn, entries) => esploraFacts({ fetchFn, base: BASE, network: 'regtest', entries, readAt: '2026-12-11T00:00:00Z' });

test('PASSANT: offline, a Taproot key is visible and a hash needs the chain; a reading from a server finds a key another address published', async () => {
  const facts = emptyFacts('regtest');
  const rows = offlineRows(entriesOf([P2TR, P2WPKH]), (a) => classify_address(facts, a, 'regtest'));
  assert.deepEqual(rows.map((r) => [r.script_type, r.level, r.title, r.action]), [
    ['p2tr', 'EXPOSED_AT_REST', 'Key already visible', 'MIGRATE'],
    ['p2wpkh', 'UNDETERMINED', 'Check on the chain', 'READ_THE_CHAIN'],
  ]);

  const entries = entriesOf([P2PKH, P2WPKH]);
  const { fetchFn } = world();
  const read1 = await read(fetchFn, entries);
  assert.equal(read1.history, 'partial');
  assert.deepEqual(read1.transactions.map((t) => t.txid), [SPEND.txid]);
  const json = JSON.stringify(read1);
  const report = JSON.parse(scan_address_list(json, `${P2PKH}\n${P2WPKH}`, 'regtest'));
  const chain = chainRows(entries, (a) => classify_address(json, a, 'regtest'), report);
  assert.deepEqual(chain.map((r) => [r.address, r.level]), [
    [P2PKH, 'EXPOSED_AT_REST'],
    [P2WPKH, 'EXPOSED_AT_REST'],
  ]);
});

test('CASSANT: a failing, overlong, misshapen or moving server gives no facts; a private key is refused unrepeated', async () => {
  const entries = entriesOf([P2PKH, P2WPKH]);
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
});

test('NEUTRE: two builds are identical, the offline check asks nothing, the CSP opens the listed servers only', () => {
  const a = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  const b = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  build(a);
  build(b);
  const [ta, tb] = [tree(a), tree(b)];
  assert.deepEqual([...ta.keys()].sort(), [...tb.keys()].sort());
  for (const [k, v] of ta) assert.ok(v.equals(tb.get(k)), k);
  const html = ta.get('index.html').toString('utf8');
  assert.ok(html.includes(`content="${csp()}"`));
  assert.ok(csp().includes(`connect-src 'self' https://blockstream.info https://mempool.space;`));
  assert.deepEqual(serverOrigins(), ['https://blockstream.info', 'https://mempool.space']);
  rmSync(join(a, '..'), { recursive: true, force: true });
  rmSync(join(b, '..'), { recursive: true, force: true });

  // offlineRows receives no fetch at all: it can ask nothing.
  const facts = emptyFacts('regtest');
  assert.equal(offlineRows(entriesOf([P2WPKH]), (x) => classify_address(facts, x, 'regtest')).length, 1);
});

test('INVERSE: the same hash says "check on the chain" offline and "not known" after a reading that shows nothing', async () => {
  const entries = entriesOf([P2WPKH]);
  const { fetchFn, asked } = world();
  const facts = JSON.stringify(await read(fetchFn, entries));
  assert.ok(asked.every((u) => !u.includes(P2PKH)), 'only the address checked is asked about');
  const report = JSON.parse(scan_address_list(facts, P2WPKH, 'regtest'));
  const [row] = chainRows(entries, (a) => classify_address(facts, a, 'regtest'), report);
  assert.deepEqual([row.level, row.title, row.outputs, row.action], ['UNDETERMINED', 'Not known', 0, 'MIGRATE']);
  assert.equal(levelWords('UNDETERMINED', true).title, 'Check on the chain');
  for (const level of ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND', 'NOT_EXPOSED']) {
    assert.deepEqual(levelWords(level, true), levelWords(level, false), level);
  }
});

test('DÉRIVÉ: the built page names no other origin, embeds the hashed module, and keeps out the words the kit avoids', () => {
  const out = join(mkdtempSync(join(tmpdir(), 'bmk-web-test-')), 'dist');
  const manifest = build(out);
  const files = tree(out);
  const module = JSON.parse(readFileSync(join(PKG, 'manifest.json'), 'utf8'));
  const wasm = files.get(join('pkg', 'bmk_wasm_bg.wasm'));
  assert.equal(createHash('sha256').update(wasm).digest('hex'), module.artifacts.find((x) => x.file === 'bmk_wasm_bg.wasm').sha256);
  assert.equal(manifest.files.length, files.size - 1);
  const allowed = new Set(serverOrigins());
  for (const name of ['index.html', 'app.js', 'model.js', 'esplora-facts.js', 'style.css']) {
    const text = files.get(name).toString('utf8');
    for (const m of text.matchAll(/https?:\/\/[a-z0-9.-]+/gi)) assert.ok(allowed.has(m[0]), `${name} names ${m[0]}`);
    // The repository's own rules (scripts/repo-checks.mjs): no name of its authors, no em dash or
    // emoji; and the page's: no promise the kit cannot keep.
    assert.ok(!NAMES.test(text) && !TYPOGRAPHY.test(text), `${name}: a name or a character the kit keeps out`);
    for (const word of [/quantum/i, /\bsafe\b/i, /protected/i]) assert.ok(!word.test(text), `${name} says ${word}`);
  }
  assert.ok(Object.values(SERVERS).flat().every((s) => s.base.startsWith('https://')));
  rmSync(join(out, '..'), { recursive: true, force: true });
});
