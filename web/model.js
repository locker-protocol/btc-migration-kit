// What the address-check page shows (lot W1), in plain functions the tests call under node: the
// servers it may ask, the words for each level and action of BIP 362, and the rows of its table.
// The levels themselves always come from the kit's module; this file only says them.

/** The servers the page may ask, by network. The page's Content-Security-Policy opens these alone. */
export const SERVERS = {
  bitcoin: [
    { name: 'mempool.space', base: 'https://mempool.space/api' },
    { name: 'blockstream.info', base: 'https://blockstream.info/api' },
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

/**
 * The words for a level. `offline` is set when nothing was read from the chain: a level that needs
 * the chain then says so, instead of saying that nothing was found.
 */
export function levelWords(level, offline) {
  switch (level) {
    case 'EXPOSED_AT_REST':
      return {
        title: 'Key already visible',
        text: 'A public key this output depends on is on the chain already: in the address itself, or published by another transaction, or by a spend of the same address. Anyone can read it today.',
      };
    case 'EXPOSED_ON_SPEND':
      return {
        title: 'Visible when spent',
        text: 'No exposure was found in a complete history: the key will appear on the chain when these coins are spent.',
      };
    case 'UNDETERMINED':
      return offline
        ? {
            title: 'Check on the chain',
            text: 'This address commits to a hash of the key. Only the chain can tell whether the key was already published.',
          }
        : {
            title: 'Not known',
            text: 'What was read does not show the key. A server that sees only this address cannot rule out that the key was shown elsewhere.',
          };
    case 'NOT_EXPOSED':
      return { title: 'Not exposed', text: 'Reserved by BIP 362; no output type qualifies today.' };
    default:
      return { title: 'Unknown level', text: 'The module returned a level this page does not know.' };
  }
}

/** The words for an action key of BIP 362, Appendix A, or for the page's READ_THE_CHAIN. */
export function actionWords(action) {
  switch (action) {
    case 'MIGRATE':
      return 'Move these coins to a new address whose key has never been on the chain.';
    case 'SWEEP_WHEN_SPENDING':
      return 'When you spend from this address, spend all of it, and send the change to a new address.';
    case 'NONE':
      return 'Nothing to do.';
    case 'READ_THE_CHAIN':
      return 'Read the chain from a server (step 2) to know more.';
    default:
      return '';
  }
}

/**
 * The rows of the offline check: each address classified by the module with facts that hold
 * nothing, so that only the address's own type speaks. `classify(address)` is the module's
 * classify_address bound to those facts and the network; it returns its JSON text.
 */
export function offlineRows(entries, classify) {
  return entries.map((e) => {
    const c = JSON.parse(classify(e.address));
    // Nothing was read: where the chain decides, the page asks for the chain before any action.
    const action = c.level === 'UNDETERMINED' ? 'READ_THE_CHAIN' : c.action;
    return { address: e.address, script_type: c.script_type, level: c.level, action, outputs: null, ...levelWords(c.level, true) };
  });
}

/**
 * The rows of a check against facts read from a server: each address classified with those facts,
 * with the unspent outputs the kit's report lists for it, their value and the evidence of the first.
 */
export function chainRows(entries, classify, report) {
  const outputs = new Map();
  for (const o of report.outputs) {
    const list = outputs.get(o.address) ?? [];
    list.push(o);
    outputs.set(o.address, list);
  }
  return entries.map((e) => {
    const c = JSON.parse(classify(e.address));
    const own = outputs.get(e.address) ?? [];
    const evidence = own.flatMap((o) => o.evidence).find((x) => x.txid) ?? null;
    return {
      address: e.address,
      script_type: c.script_type,
      level: c.level,
      action: c.action,
      outputs: own.length,
      value_sats: own.reduce((sum, o) => sum + o.value_sats, 0),
      evidence: evidence ? { rule: evidence.rule, txid: evidence.txid, height: evidence.height } : null,
      ...levelWords(c.level, false),
    };
  });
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
