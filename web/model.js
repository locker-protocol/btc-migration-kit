// What the address-check page computes (lot W1), in plain functions the tests call under node: the
// servers it may ask, the group each level falls in, the rows of its results, and the small text
// helpers. The levels always come from the kit's module; the words come from the page's language.

/** The servers the page may ask, by network. The page's Content-Security-Policy opens these alone. */
export const SERVERS = {
  // The public Esplora servers that pass web/servers.mjs (2026-12-11): CORS for the page, every
  // route it reads, the common tip, the same counts as the others. The first is the default.
  bitcoin: [
    { name: 'mempool.space', base: 'https://mempool.space/api' },
    { name: 'blockstream.info', base: 'https://blockstream.info/api' },
    { name: 'btcscan.org', base: 'https://btcscan.org/api' },
    { name: 'mempool.bitaroo.net', base: 'https://mempool.bitaroo.net/api' },
    { name: 'mempool.ninja', base: 'https://mempool.ninja/api' },
  ],
  signet: [
    { name: 'mempool.space (signet)', base: 'https://mempool.space/signet/api' },
    { name: 'blockstream.info (signet)', base: 'https://blockstream.info/signet/api' },
  ],
};

/** The origins of SERVERS, sorted, each once: the page's `connect-src`. */
export function serverOrigins() {
  const origins = new Set();
  for (const list of Object.values(SERVERS)) for (const s of list) origins.add(new URL(s.base).origin);
  return [...origins].sort();
}

/** The groups of the results, in the order the page shows them, with their icon. */
export const GROUPS = [
  { key: 'visible', icon: 'eye' },
  { key: 'chain', icon: 'search' },
  { key: 'unknown', icon: 'circle-help' },
  { key: 'spend', icon: 'lock' },
];

/**
 * The group of a level. `offline` is set when nothing was read from the chain: a level that needs
 * the chain then says so, instead of saying that nothing was found.
 */
export function groupOf(level, offline) {
  switch (level) {
    case 'EXPOSED_AT_REST':
      return 'visible';
    case 'EXPOSED_ON_SPEND':
    case 'NOT_EXPOSED':
      return 'spend';
    default:
      return offline ? 'chain' : 'unknown';
  }
}

/** The type of an output script, as the page names it (a key of the language's `dyn`). */
export function typeOf(scriptPubkeyHex) {
  const s = scriptPubkeyHex;
  if (/^76a914[0-9a-f]{40}88ac$/.test(s)) return 'type_p2pkh';
  if (/^a914[0-9a-f]{40}87$/.test(s)) return 'type_p2sh';
  if (/^0014[0-9a-f]{40}$/.test(s)) return 'type_p2wpkh';
  if (/^0020[0-9a-f]{64}$/.test(s)) return 'type_p2wsh';
  if (/^5120[0-9a-f]{64}$/.test(s)) return 'type_p2tr';
  if (/^5220[0-9a-f]{64}$/.test(s)) return 'type_p2mr';
  return 'type_unknown';
}

/** The network an address's prefix belongs to, as the kit names it, or null. */
export function networkOf(address) {
  const a = address.trim();
  if (/^(bc1|[13])/i.test(a)) return 'bitcoin';
  if (/^(tb1|[mn2])/i.test(a)) return 'signet';
  return null;
}

/**
 * The rows of the check on this computer: each address classified by the module with facts that
 * hold nothing, so that only the address's own type speaks. `classify(address)` is the module's
 * classify_address bound to those facts and the network; it returns its JSON text.
 */
export function offlineRows(items, classify) {
  return items.map((it) => {
    const c = JSON.parse(classify(it.address));
    return { address: it.address, type: it.type, level: c.level, action: c.action, group: groupOf(c.level, true), outputs: null, value_sats: 0, evidence: null };
  });
}

/**
 * The rows of a check against facts read from a server: each address classified with those facts,
 * with the unspent outputs the kit's report lists for it, their value and the first evidence that
 * names a transaction. An address in `refused` was left out of the facts by the server: its row is
 * the offline one (`classifyAlone`, without facts), marked `refused`. `txCounts` (address to the
 * server's transaction count) sets `used`, so that a never used address can say so.
 */
export function chainRows(items, classify, report, refused = [], classifyAlone = null, txCounts = null) {
  const outputs = new Map();
  for (const o of report.outputs) {
    const list = outputs.get(o.address) ?? [];
    list.push(o);
    outputs.set(o.address, list);
  }
  return items.map((it) => {
    // An address the server refused is not in the facts: what the address alone shows, said as such.
    if (refused.includes(it.address)) return { ...offlineRows([it], classifyAlone)[0], refused: true };
    const c = JSON.parse(classify(it.address));
    const own = outputs.get(it.address) ?? [];
    const evidence = own.flatMap((o) => o.evidence).find((x) => x.txid) ?? null;
    return {
      address: it.address,
      type: it.type,
      level: c.level,
      action: c.action,
      group: groupOf(c.level, false),
      outputs: own.length,
      value_sats: own.reduce((sum, o) => sum + o.value_sats, 0),
      used: txCounts?.has(it.address) ? txCounts.get(it.address) > 0 : null,
      evidence: evidence ? { rule: evidence.rule, txid: evidence.txid, height: evidence.height } : null,
    };
  });
}

/** How many rows fall in each group. */
export function counts(rows) {
  const out = { visible: 0, chain: 0, unknown: 0, spend: 0 };
  for (const r of rows) out[r.group] += 1;
  return out;
}

/** Facts that hold nothing, at no tip: the offline check's facts. */
export function emptyFacts(network) {
  return JSON.stringify({
    format: 'chain-facts/1',
    network,
    tip: { height: 0, hash: '0'.repeat(64) },
    history: 'partial',
    bip360_active: false,
    source: 'nothing read: the address-check page without the network',
  });
}

/** A value in sats as bitcoin, with eight decimals. */
export function btc(sats) {
  const whole = Math.floor(sats / 1e8);
  const rest = String(sats % 1e8).padStart(8, '0');
  return `${whole}.${rest}`;
}

/** A text with its placeholders filled. */
export function fill(text, values) {
  return text.replace(/\{([a-z]+)\}/g, (m, k) => (k in values ? String(values[k]) : m));
}

/** The counted text `base` of `dyn` for `n`, in the plural form the language uses for it. */
export function plural(dyn, lang, base, n, values = {}) {
  const form = new Intl.PluralRules(lang).select(n);
  const text = dyn[`${base}_${form}`] ?? dyn[`${base}_other`];
  return fill(text, { n, ...values });
}

/** An address shortened for a card: its start and its end. */
export function shorten(address) {
  return address.length <= 26 ? address : `${address.slice(0, 14)}...${address.slice(-10)}`;
}
