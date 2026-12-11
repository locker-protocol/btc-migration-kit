// The address-check page (lot W1): a wizard of three steps over the kit's WebAssembly module. The
// module classifies; this file keeps the list of addresses, asks a server only when the person chose
// one and ticked that it will see the addresses, and draws each step. Addresses are written into the
// page as text, never as markup; a refusal shown is the page's own sentence, never what was typed.
// The module is run only if its bytes have the SHA-256 the page was built with.

import init, { classify_address, kit_info, parse_addresses, scan_address_list } from './pkg/bmk_wasm.js';
import { esploraFacts } from './esplora-facts.js';
import { iconSvg } from './icons.js';
import { GROUPS, btc, chainRows, counts, emptyFacts, fill, networkOf, offlineRows, plural, shorten, typeOf } from './model.js';

const data = JSON.parse(document.getElementById('page-data').textContent);
const { lang, wizard: t, levels: lv, dyn: d } = data;
const EXAMPLES = [
  'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr',
  'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu',
  '1LqBGSKuX5yYUonjxT5qGfpUsXKYYWeabA',
];
const TONE = { visible: 'lv-visible', chain: 'lv-chain', unknown: 'lv-unknown', spend: 'lv-spend' };
const WORDS = {
  visible: { short: lv.visible_short, todo: lv.visible_do },
  chain: { short: lv.chain_short, todo: lv.chain_do },
  unknown: { short: lv.unknown_short, todo: lv.unknown_do },
  spend: { short: lv.spend_short, todo: lv.spend_do },
};

const state = { step: 1, items: [], refusal: null, typed: '', mode: 'offline', server: null, consent: false, busy: false, error: null, result: null, ready: false };
const urls = [];

/** An element, its attributes, and children (strings become text, never markup). */
function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    // Through the CSSOM: the page's CSP refuses style attributes.
    else if (k === 'style') Object.assign(el.style, v);
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

/** An icon (the page's own constant markup). */
function icon(name, size = 18, flip = false) {
  const holder = document.createElement('span');
  holder.innerHTML = iconSvg(name, size);
  const svg = holder.firstElementChild;
  if (flip) svg.classList.add('flip');
  return svg;
}

/** Reads one address with the kit's rules: its type and network, or why it is refused. */
function read(text) {
  if (!state.ready) return null;
  // A text of no known prefix still goes through the kit's parser, which names a private key or a
  // recovery phrase without repeating it.
  const network = networkOf(text) ?? 'bitcoin';
  try {
    const [entry] = JSON.parse(parse_addresses(text, network));
    if (!entry) return { refusal: 'not_address' };
    return { address: entry.address, type: typeOf(entry.script_pubkey), network };
  } catch (e) {
    const m = String(e?.message ?? e);
    return { refusal: /private key|recovery phrase|secret/i.test(m) ? 'secret' : 'not_address' };
  }
}

function add(lines) {
  state.refusal = null;
  for (const line of lines.split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith('#'))) {
    const r = read(line);
    if (!r) return;
    if (r.refusal) {
      state.refusal = r.refusal;
      if (r.refusal === 'secret') break;
      continue;
    }
    if (state.items.some((it) => it.address === r.address)) {
      state.refusal = 'duplicate';
      continue;
    }
    if (state.items.length && state.items[0].network !== r.network) {
      state.refusal = 'other_network';
      continue;
    }
    state.items.push(r);
  }
}

function stepsBar() {
  document.getElementById('steps-bar').dataset.at = String(state.step);
  for (const b of document.querySelectorAll('#steps-bar button')) {
    const n = Number(b.dataset.step);
    const li = b.parentElement;
    li.classList.toggle('on', state.step === n);
    li.classList.toggle('done', state.step > n);
    b.disabled = state.step <= n || state.busy;
    b.querySelector('.dot').replaceChildren(state.step > n ? icon('check', 14) : String(n));
  }
}

function refusalBox(key) {
  return h('div', { class: 'refusal', role: 'alert' }, icon('triangle-alert', 16), h('span', {}, d[key]));
}

function stepOne() {
  const input = h('input', {
    type: 'text', placeholder: t.input_placeholder, 'aria-label': t.input_label, spellcheck: 'false', autocomplete: 'off', autocapitalize: 'off',
    value: state.typed, dir: 'ltr',
  });
  const badge = h('span', { class: 'detect', hidden: true });
  const field = h('div', { class: 'field' }, icon('search', 20), input, badge);
  const addButton = h('button', { type: 'button', class: 'btn btn-primary btn-sm', disabled: !state.ready || state.typed.trim() === '' }, t.add);
  field.append(addButton);
  const detect = () => {
    const v = input.value.trim();
    state.typed = input.value;
    addButton.disabled = !state.ready || v === '';
    field.classList.remove('ok', 'ko');
    badge.hidden = true;
    const r = v && !v.includes('\n') ? read(v) : null;
    if (!r) return;
    badge.hidden = false;
    badge.className = r.refusal ? 'detect ko' : 'detect';
    badge.textContent = r.refusal ? d.not_address : d[r.type];
    field.classList.add(r.refusal ? 'ko' : 'ok');
  };
  input.addEventListener('input', detect);
  const commit = (text) => {
    add(text);
    state.typed = '';
    render();
    document.querySelector('.field input')?.focus();
  };
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && input.value.trim()) commit(input.value);
  });
  input.addEventListener('paste', (e) => {
    const text = e.clipboardData?.getData('text') ?? '';
    if (/\n/.test(text.trim())) {
      e.preventDefault();
      commit(text);
    }
  });
  addButton.addEventListener('click', () => commit(input.value));
  if (state.typed) queueMicrotask(detect);

  const body = [h('div', { class: 'e-head' }, h('h2', { id: 'wizard-title' }, t.e1_title), h('p', {}, t.e1_text)), field];
  if (state.refusal) body.push(refusalBox(state.refusal));
  if (state.items.length === 0) {
    body.push(
      h('div', { class: 'empty-list' }, icon('clipboard-paste', 22), h('p', {}, t.empty),
        h('button', { type: 'button', class: 'link', onclick: () => { add(EXAMPLES.join('\n')); render(); } }, icon('sparkles', 15), t.example)),
    );
  } else {
    body.push(
      h('div', { class: 'list-head' }, h('b', {}, plural(d, lang, 'addresses', state.items.length)),
        h('button', { type: 'button', class: 'link link-dim', onclick: () => { state.items = []; state.refusal = null; render(); } }, t.remove_all)),
      h('ul', { class: 'cards' }, state.items.map((it) =>
        h('li', { class: 'card' }, h('span', { class: 'card-ico' }, icon(it.type === 'type_p2tr' ? 'eye' : 'lock', 15)),
          h('span', { class: 'card-txt' }, h('b', {}, d[it.type]), h('span', { class: 'mono', title: it.address }, shorten(it.address))),
          h('button', { type: 'button', class: 'x', 'aria-label': t.remove, title: t.remove, onclick: () => { state.items = state.items.filter((x) => x !== it); render(); } }, icon('x', 16))))),
    );
  }
  body.push(h('div', { class: 'foot' }, h('span'),
    h('button', { type: 'button', class: 'btn btn-primary', disabled: state.items.length === 0, onclick: () => { state.step = 2; state.error = null; render(); } }, t.continue, icon('arrow-right', 17, true))));
  return body;
}

function stepTwo() {
  const network = state.items[0]?.network ?? 'bitcoin';
  const servers = data.servers[network];
  if (!servers.some((s) => s.base === state.server)) state.server = servers[0].base;
  const choice = (mode, ico, title, tag, text) =>
    h('button', { type: 'button', class: `choice${state.mode === mode ? ' on' : ''}`, role: 'radio', 'aria-checked': String(state.mode === mode),
      onclick: () => { state.mode = mode; state.error = null; render(); } },
    h('span', { class: 'choice-top' }, h('span', { class: 'choice-ico' }, icon(ico, 22)), h('span', { class: 'radio' })),
    h('b', {}, title), h('small', {}, tag), h('p', {}, text));
  const body = [
    h('div', { class: 'e-head' }, h('h2', { id: 'wizard-title' }, t.e2_title), h('p', {}, t.e2_text)),
    h('div', { class: 'choices', role: 'radiogroup' },
      choice('offline', 'monitor', t.offline_title, t.offline_tag, t.offline_text),
      choice('server', 'globe', t.server_title, t.server_tag, t.server_text)),
  ];
  if (state.mode === 'server') {
    // The servers as a row of radio pills, the consent as the page's own box: no native widget.
    const pick = (base) => { state.server = base; render(); document.querySelector(`.srv[data-base="${base}"]`)?.focus(); };
    const list = h('div', { class: 'servers', role: 'radiogroup', 'aria-labelledby': 'server-label' },
      servers.map((s) => h('button', { type: 'button', class: `srv${s.base === state.server ? ' on' : ''}`, role: 'radio', 'aria-checked': String(s.base === state.server),
        'data-base': s.base, onclick: () => pick(s.base) }, h('span', { class: 'srv-dot' }), h('span', { class: 'srv-name' }, s.name))));
    const consent = h('input', { type: 'checkbox', checked: state.consent, onchange: (e) => {
      state.consent = e.target.checked;
      render();
      document.querySelector('.consent input')?.focus();
    } });
    body.push(h('div', { class: 'server-box' },
      h('p', { class: 'server-label', id: 'server-label' }, t.server_label), list,
      h('label', { class: 'consent' }, consent, h('span', { class: 'box', 'aria-hidden': 'true' }, icon('check', 14)), h('span', {}, t.consent))));
  }
  body.push(h('p', { class: `reassure${state.mode === 'server' ? ' net' : ''}` }, icon(state.mode === 'server' ? 'globe' : 'cloud-off', 16),
    state.mode === 'server' ? t.note_server : t.note_offline));
  if (state.error) body.push(refusalBox(state.error));
  const canCheck = state.ready && !state.busy && (state.mode === 'offline' || state.consent);
  body.push(h('div', { class: 'foot' },
    h('button', { type: 'button', class: 'btn btn-ghost', disabled: state.busy, onclick: () => { state.step = 1; render(); } }, icon('arrow-left', 16, true), t.back),
    h('button', { type: 'button', class: 'btn btn-primary', disabled: !canCheck, onclick: check },
      state.busy ? [icon('loader', 17), d.reading] : [plural(d, lang, 'check', state.items.length), icon('arrow-right', 17, true)])));
  return body;
}

function download(id, name, text, label) {
  const u = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
  urls.push(u);
  return h('a', { class: 'btn btn-secondary', href: u, download: name, id }, icon('download', 16), label);
}

function stepThree() {
  const { rows, offline, server, height, facts, report } = state.result;
  const c = counts(rows);
  const summaryValues = { visible: c.visible, n: rows.length, server, height };
  const body = [
    h('div', { class: 'summary' },
      h('div', { class: 'summary-n' }, h('span', {}, String(c.visible)), h('small', {}, `/ ${rows.length}`)),
      h('div', { class: 'summary-txt' }, h('h2', { id: 'wizard-title' }, fill(offline ? d.summary_offline : d.summary_server, summaryValues)),
        h('p', {}, fill(offline ? d.summary_offline_text : d.summary_server_text, summaryValues)))),
    h('div', { class: 'bar', 'aria-hidden': 'true' }, GROUPS.filter((g) => c[g.key]).map((g) => h('span', { class: TONE[g.key], style: { flexGrow: String(c[g.key]) } }))),
    h('div', { class: 'legend' }, GROUPS.filter((g) => c[g.key]).map((g) => h('span', { class: TONE[g.key] }, h('i'), WORDS[g.key].short, ' ', h('b', {}, String(c[g.key]))))),
  ];
  for (const g of GROUPS) {
    const own = rows.filter((r) => r.group === g.key);
    if (!own.length) continue;
    body.push(h('div', { class: `group ${TONE[g.key]}` },
      h('div', { class: 'group-head' }, h('span', { class: 'badge' }, icon(g.icon, 17)),
        h('div', {}, h('h3', {}, WORDS[g.key].short, h('span', {}, String(own.length))), h('p', {}, WORDS[g.key].todo))),
      h('ul', { class: 'cards' }, own.map((r) => {
        const lines = [];
        if (r.refused) lines.push(d.refused);
        if (r.outputs !== null) lines.push(r.outputs ? plural(d, lang, 'outputs', r.outputs, { btc: btc(r.value_sats) }) : d.no_outputs);
        if (r.evidence) lines.push(fill(d.seen_in, { height: r.evidence.height }));
        const copy = h('button', { type: 'button', class: 'x', 'aria-label': t.copy, title: t.copy }, icon('copy', 15));
        copy.addEventListener('click', async () => {
          try {
            await navigator.clipboard.writeText(r.address);
            copy.replaceChildren(icon('check', 15));
            copy.title = d.copied;
          } catch {
            /* the browser refused the clipboard: nothing to do */
          }
        });
        return h('li', { class: 'card' }, h('span', { class: 'badge' }, icon(g.icon, 15)),
          h('span', { class: 'card-txt' }, h('b', {}, d[r.type]), h('span', { class: 'mono', title: r.address }, shorten(r.address)), lines.map((l) => h('small', {}, l))),
          copy);
      }))));
  }
  // Starting again is the step's main action, where Continue and Check stand in the steps before;
  // the downloads, when there are any, stand before it as secondary buttons.
  const foot = [];
  if (facts) {
    for (const u of urls.splice(0)) URL.revokeObjectURL(u);
    foot.push(h('span', { class: 'dl' }, download('download-facts', 'facts.json', facts, t.download_facts), ' ', download('download-report', 'report.json', report, t.download_report)));
  }
  foot.push(h('button', { type: 'button', class: 'btn btn-primary', id: 'restart', onclick: restart }, icon('rotate-ccw', 17), t.restart));
  body.push(h('div', { class: 'foot' }, foot));
  return body;
}

function restart() {
  Object.assign(state, { step: 1, items: [], refusal: null, typed: '', consent: false, error: null, result: null });
  render();
}

async function check() {
  const network = state.items[0].network;
  if (state.mode === 'offline') {
    const facts = emptyFacts(network);
    const rows = offlineRows(state.items, (a) => classify_address(facts, a, network));
    state.result = { rows, offline: true };
    state.step = 3;
    render();
    return;
  }
  const server = data.servers[network].find((s) => s.base === state.server);
  state.busy = true;
  state.error = null;
  render();
  try {
    const entries = JSON.parse(parse_addresses(state.items.map((it) => it.address).join('\n'), network));
    const refused = [];
    const read = await esploraFacts({ fetchFn: fetch.bind(globalThis), base: server.base, network, entries, refused });
    const facts = JSON.stringify(read, null, 2);
    const kept = entries.filter((e) => !refused.includes(e.address));
    const report = scan_address_list(facts, kept.map((e) => e.address).join('\n'), network);
    const alone = emptyFacts(network);
    const rows = chainRows(state.items, (a) => classify_address(facts, a, network), JSON.parse(report), refused, (a) => classify_address(alone, a, network));
    state.result = { rows, offline: false, server: server.name, height: read.tip.height, facts, report };
    state.step = 3;
  } catch {
    state.error = 'unreadable';
  } finally {
    state.busy = false;
    render();
  }
}

let shown = 1;
function render() {
  stepsBar();
  const body = document.getElementById('wizard-body');
  const parts = state.step === 1 ? stepOne() : state.step === 2 ? stepTwo() : stepThree();
  body.replaceChildren(...parts);
  if (state.step === shown) return;
  // A new step: bring the wizard back on screen and give its heading the focus, so a reader of
  // a long result or a keyboard user starts the step at its top.
  shown = state.step;
  const wizard = document.querySelector('.wizard');
  if (wizard.getBoundingClientRect().top < 0) wizard.scrollIntoView({ block: 'start' });
  const title = document.getElementById('wizard-title');
  title.tabIndex = -1;
  title.focus({ preventScroll: true });
}

async function start() {
  for (const b of document.querySelectorAll('#steps-bar button')) {
    b.addEventListener('click', () => {
      state.step = Number(b.dataset.step);
      render();
    });
  }
  const integrity = document.getElementById('integrity');
  render();
  try {
    const bytes = await (await fetch(new URL('./pkg/bmk_wasm_bg.wasm', import.meta.url))).arrayBuffer();
    const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
    if (digest !== data.wasm_sha256) throw new Error('digest');
    await init({ module_or_path: bytes });
    const info = JSON.parse(kit_info());
    integrity.className = 'integrity';
    integrity.dataset.state = 'ready';
    integrity.replaceChildren(icon('badge-check', 14), t.module_ready, h('span', { class: 'mono' }, `${info.module_version} · SHA-256 ${digest.slice(0, 12)}...`));
    state.ready = true;
  } catch {
    integrity.className = 'integrity ko';
    integrity.dataset.state = 'failed';
    integrity.replaceChildren(icon('triangle-alert', 14), t.module_failed);
  }
  render();
}

start();
