// The public servers the page may ask, and the check that keeps its list true (lot W1).
//
//   node web/servers.mjs           read every candidate as the page would, from this machine, and print a table
//   node web/servers.mjs --check   the same, then exit 1 unless model.js's SERVERS is exactly the servers that pass
//
// A server passes when, asked as the page asks it from https://btcmigrationkit.com:
//   - every answer carries Access-Control-Allow-Origin for the page (a browser drops any other);
//   - esploraFacts reads the example addresses through every route the page uses (tip, block,
//     address, unspent outputs, history, transactions);
//   - its tip is within one block of the tip most servers give;
//   - it refuses no example but the genesis block's address, and gives each example it read the
//     transaction and spend counts most current servers give it.
// Candidates are the public Esplora servers found on 2026-12-11 (mempool.space instances and
// Esplora), each with its operator when known. One is kept per operator; one is left out on purpose
// (see EXCLUDED). Needs the network; not part of scripts/ci.sh. The judgement itself is tested
// offline in web/page.test.mjs.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { esploraFacts } from './esplora-facts.js';
import { SERVERS } from './model.js';

export const ORIGIN = 'https://btcmigrationkit.com';

/** Every server tried, by network. */
export const CANDIDATES = {
  bitcoin: [
    'https://mempool.space/api',
    'https://blockstream.info/api',
    'https://btcscan.org/api',
    'https://mempool.bitaroo.net/api',
    'https://mempool.bitcoin-21.org/api',
    'https://mempool.cakewallet.com/api',
    'https://mempool.emzy.de/api',
    'https://mempool.foundation.xyz/api',
    'https://mempool.guide/api',
    'https://mempool.happytavern.co/api',
    'https://mempool.ninja/api',
    'https://mempool.bullbitcoin.com/api',
    'https://mempool.nixbitcoin.org/api',
    'https://mempool.btcpay.tech/api',
    'https://mempool.melroy.org/api',
    'https://mempool.lu.ke/api',
    'https://mempool.8333.mobi/api',
    'https://blockstream.info/liquid/api',
  ],
  signet: ['https://mempool.space/signet/api', 'https://blockstream.info/signet/api'],
};

/** Servers that answer but that the page does not offer, and why. */
export const EXCLUDED = {
  'https://api.mempool.space/api': 'the same operator as mempool.space: no further choice',
  'https://mempool.bitmixlist.org/api': 'run by a directory of coin mixers: the page names no such service',
};

/** The example addresses, by network: three of the public "abandon ... about" test phrase (BIP 86, 84, 44) and one an Esplora refuses. */
export const PROBE_ADDRESSES = {
  bitcoin: [
    'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
    'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
    '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA',
    '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa',
  ],
  signet: ['tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl'],
};

/** The only example an Esplora may refuse: the genesis block's address, paid by thousands of outputs. */
export const MAY_REFUSE = { bitcoin: ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa'], signet: [] };

/** A fetch that drops an answer the browser would drop: one without the page's CORS permission. */
export function asBrowser(fetchFn, origin = ORIGIN) {
  return async (url, init = {}) => {
    const res = await fetchFn(url, { ...init, headers: { ...(init.headers ?? {}), Origin: origin } });
    const allowed = res.headers?.get?.('access-control-allow-origin');
    if (allowed !== '*' && allowed !== origin) throw new TypeError(`no CORS permission for ${origin}`);
    return res;
  };
}

/** Reads one server as the page would: the facts' tip, the counts it gives each address it read, and the addresses it refused. */
export async function probe(base, network, entries, fetchFn) {
  const refused = [];
  try {
    const facts = await esploraFacts({ fetchFn: asBrowser(fetchFn), base, network, entries, refused, readAt: '2026-12-11T00:00:00Z' });
    const counts = {};
    for (const x of facts.scripts) counts[x.script_pubkey] = [x.tx_count, x.spend_count];
    return { base, read: true, height: facts.tip.height, counts, refused };
  } catch (e) {
    return { base, read: false, reason: String(e.message ?? e) };
  }
}

const mostCommon = (values) => {
  const n = new Map();
  for (const v of values) n.set(v, (n.get(v) ?? 0) + 1);
  return [...n].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? 1 : -1))[0]?.[0];
};

/**
 * Which probes pass: read, within one block of the tip most servers give, refusing no address but
 * those in `mayRefuse`, and giving each address it read the counts most current servers give it.
 */
export function judge(probes, mayRefuse = []) {
  const read = probes.filter((p) => p.read);
  // The reference is the tip most servers give: a server of another chain is far from it either way.
  const height = Number(mostCommon(read.map((p) => String(p.height))));
  const near = (p) => Math.abs(p.height - height) <= 1;
  const current = read.filter(near);
  const common = {};
  for (const spk of new Set(current.flatMap((p) => Object.keys(p.counts)))) {
    common[spk] = mostCommon(current.filter((p) => spk in p.counts).map((p) => JSON.stringify(p.counts[spk])));
  }
  return probes.map((p) => {
    if (!p.read) return { base: p.base, pass: false, reason: p.reason };
    if (!near(p)) return { base: p.base, pass: false, reason: `tip ${p.height}, most servers give ${height}` };
    const wrongly = p.refused.filter((a) => !mayRefuse.includes(a));
    if (wrongly.length) return { base: p.base, pass: false, reason: `refused ${wrongly.join(' ')}` };
    const differs = Object.keys(p.counts).filter((spk) => JSON.stringify(p.counts[spk]) !== common[spk]);
    if (differs.length) return { base: p.base, pass: false, reason: `its counts differ from the other servers' for ${differs.length} address(es)` };
    return { base: p.base, pass: true, reason: `tip ${p.height}${p.refused.length ? `, refused ${p.refused.length} address as allowed` : ''}` };
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const glue = await import('../wasm/pkg/bmk_wasm.js');
  glue.initSync({ module: readFileSync(join(import.meta.dirname, '..', 'wasm', 'pkg', 'bmk_wasm_bg.wasm')) });
  let wrong = 0;
  for (const [network, bases] of Object.entries(CANDIDATES)) {
    const entries = JSON.parse(glue.parse_addresses(PROBE_ADDRESSES[network].join('\n'), network));
    const verdicts = judge(await Promise.all(bases.map((b) => probe(b, network, entries, fetch))), MAY_REFUSE[network]);
    for (const v of verdicts) console.log(`${v.pass ? 'PASS' : 'FAIL'} ${network.padEnd(8)} ${v.base.padEnd(42)} ${v.reason}`);
    const offered = SERVERS[network].map((s) => s.base).sort();
    const passing = verdicts.filter((v) => v.pass).map((v) => v.base).sort();
    if (JSON.stringify(offered) !== JSON.stringify(passing)) {
      wrong++;
      console.log(`servers: ${network}: the page offers ${offered.join(' ')}\n  and these pass: ${passing.join(' ')}`);
    }
  }
  if (process.argv.includes('--check') && wrong) process.exit(1);
}
