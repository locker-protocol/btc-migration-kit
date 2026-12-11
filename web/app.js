// The address-check page (lot W1): the kit's module classifies, this file reads the form, asks a
// server only when the person chooses one, and fills the table. Every refusal shown is the module's
// fixed text or this file's, never a repetition of what was typed.

import init, { classify_address, kit_info, parse_addresses, scan_address_list } from './pkg/bmk_wasm.js';
import { esploraFacts, FactsUnreadable } from './esplora-facts.js';
import { SERVERS, actionWords, btc, chainRows, emptyFacts, offlineRows } from './model.js';

const $ = (id) => document.getElementById(id);
const urls = [];

function status(text, error = false) {
  $('status').textContent = text;
  $('status').classList.toggle('error', error);
}

const LABELS = ['Address', 'Type', 'Level', 'What it means', 'Unspent outputs'];

function cell(row, text, className) {
  const td = document.createElement('td');
  td.textContent = text;
  td.dataset.label = LABELS[row.children.length];
  if (className) td.className = className;
  row.appendChild(td);
  return td;
}

function show(rows) {
  const body = $('results').querySelector('tbody');
  body.replaceChildren();
  for (const r of rows) {
    const tr = document.createElement('tr');
    cell(tr, r.address, 'address');
    cell(tr, r.script_type);
    cell(tr, r.title, `level level-${r.level}`);
    const meaning = cell(tr, r.text);
    const action = actionWords(r.action);
    if (action) {
      const p = document.createElement('p');
      p.className = 'small';
      p.textContent = action;
      meaning.appendChild(p);
    }
    if (r.evidence) {
      const p = document.createElement('p');
      p.className = 'small';
      p.textContent = `Seen in transaction ${r.evidence.txid}, block ${r.evidence.height}.`;
      meaning.appendChild(p);
    }
    cell(tr, r.outputs === null ? 'not read' : `${r.outputs} (${btc(r.value_sats)} BTC)`);
    body.appendChild(tr);
  }
  $('results').hidden = rows.length === 0;
}

function offerDownloads(facts, report) {
  for (const u of urls.splice(0)) URL.revokeObjectURL(u);
  const link = (id, text) => {
    const u = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
    urls.push(u);
    $(id).href = u;
  };
  link('download-facts', facts);
  link('download-report', report);
  $('downloads').hidden = false;
}

function entries() {
  const network = $('network').value;
  return { network, list: JSON.parse(parse_addresses($('addresses').value, network)) };
}

function refusal(e) {
  return e instanceof FactsUnreadable ? e.message : String(e?.message ?? e);
}

function checkOffline() {
  $('downloads').hidden = true;
  try {
    const { network, list } = entries();
    const facts = emptyFacts(network);
    show(offlineRows(list, (a) => classify_address(facts, a, network)));
    status(`${list.length} address(es) checked on this computer; nothing was sent.`);
  } catch (e) {
    show([]);
    status(refusal(e), true);
  }
}

async function checkChain() {
  $('downloads').hidden = true;
  $('check-chain').disabled = true;
  try {
    const { network, list } = entries();
    const server = SERVERS[network].find((s) => s.base === $('server').value);
    if (!server) throw new Error('choose a server of this network');
    status(`Asking ${server.name} about ${list.length} address(es)...`);
    const facts = await esploraFacts({ fetchFn: fetch.bind(globalThis), base: server.base, network, entries: list });
    const factsJson = JSON.stringify(facts, null, 2);
    const addressList = list.map((e) => e.address).join('\n');
    const report = scan_address_list(factsJson, addressList, network);
    show(chainRows(list, (a) => classify_address(factsJson, a, network), JSON.parse(report)));
    offerDownloads(factsJson, report);
    status(`${list.length} address(es) checked with ${server.name} at block ${facts.tip.height}. The history it gives is partial.`);
  } catch (e) {
    status(refusal(e), true);
  } finally {
    $('check-chain').disabled = !$('understand').checked;
  }
}

function fillServers() {
  const select = $('server');
  select.replaceChildren();
  for (const s of SERVERS[$('network').value]) {
    const o = document.createElement('option');
    o.value = s.base;
    o.textContent = s.name;
    select.appendChild(o);
  }
}

async function main() {
  fillServers();
  $('network').addEventListener('change', fillServers);
  $('understand').addEventListener('change', () => {
    $('check-chain').disabled = !$('understand').checked;
  });
  try {
    await init({ module_or_path: new URL('./pkg/bmk_wasm_bg.wasm', import.meta.url) });
  } catch {
    status('The module could not be loaded.', true);
    return;
  }
  const info = JSON.parse(kit_info());
  $('module-info').textContent = `${info.module} ${info.module_version}, BIP 362 ${info.bip362}, BIP 360 ${info.bip360}.`;
  $('check-offline').addEventListener('click', checkOffline);
  $('check-chain').addEventListener('click', checkChain);
  status('Ready. Paste addresses, then check them on this computer.');
}

main();
