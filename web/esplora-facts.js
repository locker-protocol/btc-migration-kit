// The chain facts of a few addresses, read from a public Esplora server (the address-check page,
// lot W1). Port of the reader the kit's prototype page used (POC-R3) with the checks added since:
// every answer bounded, everything read at one tip, the tip read again at the end.
//
// Per address: its confirmed statistics, its confirmed unspent outputs, the raw transactions that
// fund them (at most MAX_FUNDING) and at most MAX_SPENDS confirmed spends of its script from the
// newest page of its history. History is always "partial": an address-indexed server cannot show a
// key published under another script it is not asked about (BIP 362, "Classification Under Partial
// History"), so the kit never says more than the transactions listed show.
//
// When anything cannot be read (a server down, a tip that moved, an answer of another shape), the
// reader throws FactsUnreadable and the page concludes nothing.

export const MAX_FUNDING = 8;
export const MAX_SPENDS = 2;
const MAX_JSON = 2 * 1024 * 1024;
const MAX_HEX = 4 * 1024 * 1024;
const TIMEOUT_MS = 10_000;
const TXID = /^[0-9a-f]{64}$/;
const HEX = /^[0-9a-f]*$/;

export class FactsUnreadable extends Error {
  constructor(detail) {
    super(`the server's answers could not be read: ${detail}`);
    this.name = 'FactsUnreadable';
  }
}

/**
 * The chain-facts/1 document of `entries` ({address, script_pubkey}, as the kit's parser returns
 * them) read from the Esplora at `base` (for example https://mempool.space/api), with `fetchFn`.
 * `network` is the kit's network name, written into the facts.
 */
export async function esploraFacts({ fetchFn, base, network, entries, readAt = new Date().toISOString() }) {
  const root = base.replace(/\/$/, '');
  const read = async (path, what, max) => {
    let res;
    try {
      res = await fetchFn(`${root}/${path}`, {
        redirect: 'error',
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch {
      throw new FactsUnreadable(`${what}: no answer`);
    }
    if (!res.ok) throw new FactsUnreadable(`${what}: HTTP ${res.status}`);
    const text = await res.text();
    if (text.length > max) throw new FactsUnreadable(`${what}: answer too long`);
    return text;
  };
  const json = async (path, what) => {
    let text;
    try {
      text = await read(path, what, MAX_JSON);
      return JSON.parse(text);
    } catch (e) {
      throw e instanceof FactsUnreadable ? e : new FactsUnreadable(`${what}: not JSON`);
    }
  };
  const plain = async (path, what, max) => (await read(path, what, max)).trim().toLowerCase();

  const tipHash = await plain('blocks/tip/hash', 'tip', 200);
  if (!TXID.test(tipHash)) throw new FactsUnreadable('tip: not a block hash');
  const block = await json(`block/${tipHash}`, 'tip block');
  if (!Number.isSafeInteger(block?.height) || block.height < 0) throw new FactsUnreadable('tip block: no height');
  const tip = { height: block.height, hash: tipHash };
  const confirmed = (s) => Boolean(s?.confirmed && Number.isSafeInteger(s.block_height) && s.block_height <= tip.height);

  const utxos = [];
  const scripts = [];
  const seen = new Map();
  const listed = new Set();
  for (const { address, script_pubkey: spk } of entries) {
    const a = encodeURIComponent(address);
    const info = await json(`address/${a}`, 'address');
    const txCount = info?.chain_stats?.tx_count;
    const spendCount = info?.chain_stats?.spent_txo_count;
    if (!Number.isSafeInteger(txCount) || !Number.isSafeInteger(spendCount) || txCount < 0 || spendCount < 0) {
      throw new FactsUnreadable('address: no statistics');
    }
    scripts.push({ script_pubkey: spk, tx_count: txCount, spend_count: spendCount });
    const unspent = await json(`address/${a}/utxo`, 'unspent outputs');
    if (!Array.isArray(unspent)) throw new FactsUnreadable('unspent outputs: not a list');
    for (const u of unspent.filter((x) => confirmed(x?.status)).slice(0, MAX_FUNDING)) {
      if (typeof u.txid !== 'string' || !TXID.test(u.txid) || !Number.isSafeInteger(u.vout) || !Number.isSafeInteger(u.value)) {
        throw new FactsUnreadable('unspent outputs: an entry of another shape');
      }
      utxos.push({ outpoint: `${u.txid}:${u.vout}`, script_pubkey: spk, value_sats: u.value, height: u.status.block_height });
      listed.add(u.txid);
    }
    if (txCount > 0) {
      const page = await json(`address/${a}/txs/chain`, 'history');
      if (!Array.isArray(page)) throw new FactsUnreadable('history: not a list');
      for (const t of page) if (typeof t?.txid === 'string' && TXID.test(t.txid)) seen.set(t.txid, t);
      const spends = page
        .filter((t) => confirmed(t?.status) && (t.vin ?? []).some((v) => v?.prevout?.scriptpubkey === spk))
        .sort((x, y) => x.status.block_height - y.status.block_height || (x.txid < y.txid ? -1 : 1));
      for (const t of spends.slice(0, MAX_SPENDS)) listed.add(t.txid);
    }
  }

  const transactions = [];
  for (const txid of [...listed].sort()) {
    const t = seen.get(txid) ?? (await json(`tx/${txid}`, 'transaction'));
    if (!confirmed(t?.status)) continue;
    const hex = await plain(`tx/${txid}/hex`, 'raw transaction', MAX_HEX);
    if (!HEX.test(hex) || hex.length === 0 || hex.length % 2 !== 0) throw new FactsUnreadable('raw transaction: not hex');
    transactions.push({
      txid,
      height: t.status.block_height,
      hex,
      prevout_scripts: (t.vin ?? []).map((v) => (v?.is_coinbase ? null : v?.prevout?.scriptpubkey ?? null)),
    });
  }
  // The statistics are not read at a height: a tip that moved may have counted something above the tip the facts name.
  if ((await plain('blocks/tip/hash', 'tip', 200)) !== tip.hash) throw new FactsUnreadable('tip: it moved during the reading');
  return {
    format: 'chain-facts/1',
    network,
    tip,
    history: 'partial',
    bip360_active: false,
    source:
      `Esplora ${root}, read ${readAt} by the kit's address-check page: address-indexed history, so partial. ` +
      `Unspent outputs as the server listed them; raw transactions: the funding of at most ${MAX_FUNDING} unspent outputs ` +
      `and at most ${MAX_SPENDS} spends per address from the newest page of its history.`,
    utxos,
    scripts,
    transactions,
  };
}
