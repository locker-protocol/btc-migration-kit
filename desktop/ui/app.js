// The custodian's window (lot M4d): the custodian mode of the kit step by step, over the methods of
// its local API (docs/API.md). In the desktop application the calls go to the kit in the same
// process (the `rpc` command of src-tauri); in a browser, to the development server of dev/, which
// passes them to a bmk-api. The window holds no key: it reads files, shows what the kit says, and
// saves what the kit writes.

import { ICONS } from './icons.js';
import qrcode from './vendor/qrcode-generator-2.0.4.mjs';

const NS = 'http://www.w3.org/2000/svg';
const SIGNERS = [
  ['coldcard-q', 'Coldcard Q'],
  ['coldcard-mk4', 'Coldcard Mk4'],
  ['keystone-3-pro', 'Keystone 3 Pro'],
  ['passport', 'Passport'],
  ['jade', 'Jade'],
  ['seedsigner', 'SeedSigner'],
  ['krux', 'Krux'],
  ['sparrow', 'Sparrow'],
  ['bitcoin-core', 'Bitcoin Core'],
];
const STEPS = [
  ['policy', 'Policy', 'shield-check'],
  ['plan', 'Plan', 'route'],
  ['sign', 'Signers', 'qr-code'],
  ['finalize', 'Finalize', 'send-horizontal'],
  ['after', 'After', 'history'],
  ['export', 'Export', 'download'],
  ['log', 'Audit log', 'list'],
];

// ---- The state of the window -------------------------------------------------------------------

export const state = {
  step: 'policy',
  files: {}, // name -> { name, text }
  policy: null, // the custody_policy answer
  planTab: 'open',
  plan: null, // { text, value }
  check: null, // the custody_check answer
  signer: 'coldcard-q',
  psbts: null, // the psbt answer
  answers: {}, // transaction -> [{ name, text }]
  finalized: {}, // transaction -> the finalize answer
  after: null,
  exported: null,
  log: null,
  error: null,
  busy: false,
  frame: 0,
  info: null, // getinfo: writes_log says whether an audit log is open
  logPath: null,
  notice: null,
};

// ---- The kit ------------------------------------------------------------------------------------

export async function rpc(method, params = {}) {
  const tauri = globalThis.__TAURI__?.core?.invoke;
  if (tauri) return tauri('rpc', { method, params });
  const r = await fetch('/rpc', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  const v = await r.json();
  if (v.error) throw v.error;
  return v.result;
}

/** Saves what the kit wrote: through the save dialog in the desktop window, as a download in a browser. */
function saveText(name, text) {
  const tauri = globalThis.__TAURI__?.core?.invoke;
  if (tauri) {
    return run(async () => {
      const path = await tauri('save_text', { name, text });
      if (path) state.notice = `Saved to ${path}`;
    });
  }
  const url = URL.createObjectURL(new Blob([text], { type: 'application/octet-stream' }));
  const a = h('a', { href: url, download: name, hidden: true });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
  return name;
}

// ---- Drawing ------------------------------------------------------------------------------------

/** An element, its attributes and its children (text is never read as HTML). */
export function h(tag, attrs = {}, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs ?? {})) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat(Infinity)) {
    if (kid == null || kid === false) continue;
    el.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return el;
}

export function icon(name, size = 18) {
  const svg = document.createElementNS(NS, 'svg');
  for (const [k, v] of Object.entries({ width: size, height: size, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 2, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' })) svg.setAttribute(k, v);
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', ICONS[name] ?? '');
  svg.append(path);
  return svg;
}

/** `n` and its noun, singular or plural. */
export const count = (n, one, many = `${one}s`) => `${Number(n).toLocaleString('en-US')} ${Number(n) === 1 ? one : many}`;
const sats = (n) => (n == null ? '' : `${Number(n).toLocaleString('en-US')} sats`);
const short = (s, n = 10) => (s && s.length > 2 * n + 1 ? `${s.slice(0, n)}…${s.slice(-n)}` : s ?? '');

function banner(kind, title, text, ico) {
  const icons = { good: 'circle-check', bad: 'circle-alert', warn: 'triangle-alert', info: 'info' };
  return h('div', { class: `banner ${kind}`, role: kind === 'bad' ? 'alert' : 'status' }, h('span', { class: 'ico' }, icon(ico ?? icons[kind], 20)), h('div', {}, h('b', {}, title), text ? h('p', {}, text) : null));
}

function checkList(checks) {
  return h('ul', { class: 'checks' }, checks.map((c) => h('li', {}, h('span', { class: c.ok ? 'ok' : 'ko' }, icon(c.ok ? 'circle-check' : 'circle-alert', 17)), h('div', {}, h('div', {}, c.name), c.detail ? h('div', { class: 'detail' }, c.detail) : null))));
}

/** Opens a file chosen by the user and keeps its text under `key`. */
function openFile(key, accept, then) {
  const input = h('input', { type: 'file', accept, hidden: true, 'data-file': key });
  input.addEventListener('change', async () => {
    const f = input.files?.[0];
    input.remove();
    if (!f) return;
    state.files[key] = { name: f.name, text: await f.text() };
    state.error = null;
    if (then) state.justOpened = key; // read at once: a refusal is this file's
    if (then) await then();
    render();
  });
  document.body.append(input);
  input.click();
}

function fileCard(key, title, hint, accept, then) {
  const f = state.files[key];
  const bad = f && state.badFile === key;
  return h('div', { class: `card file${bad ? ' bad' : f ? ' loaded' : ''}`, 'data-card': key },
    h('span', { class: 'ico' }, icon(bad ? 'circle-alert' : f ? 'circle-check' : 'file', 20)),
    h('div', { class: 'what' }, h('b', {}, title), h('span', {}, f ? f.name : hint)),
    h('button', { class: 'btn', onclick: () => openFile(key, accept, then), 'data-open': key }, icon('folder', 16), f ? 'Change' : 'Open'));
}

// Runs a call of the kit; a refusal is shown, and the file just opened, if it caused it, marked.
async function run(fn) {
  const opened = state.justOpened;
  state.justOpened = null;
  state.busy = true;
  state.error = null;
  render();
  try {
    await fn();
    if (opened && state.badFile === opened) state.badFile = null;
  } catch (e) {
    state.error = e?.message ? e : { message: String(e) };
    if (opened) state.badFile = opened;
  }
  state.busy = false;
  render();
}

// ---- The bar and the steps ----------------------------------------------------------------------

function bar() {
  const p = state.policy;
  const policyPill = !p
    ? h('span', { class: 'pill' }, icon('shield-check', 14), 'No policy')
    : p.policy_quorum.met
      ? h('span', { class: 'pill good' }, icon('shield-check', 14), `Policy approved ${p.policy_quorum.approved_by.length} of ${p.policy_quorum.needed}`)
      : h('span', { class: 'pill bad' }, icon('shield-check', 14), `Policy approved ${p.policy_quorum.approved_by.length} of ${p.policy_quorum.needed}`);
  const logPill = state.info && !state.info.writes_log
    ? h('span', { class: 'pill bad', 'data-pill': 'no-log' }, icon('list', 14), 'No audit log')
    : state.log
    ? h('span', { class: `pill ${state.log.ok ? 'good' : 'bad'}` }, icon('list', 14), `Log ${count(state.log.entries, 'entry', 'entries')}, head ${short(state.log.head, 4)}`)
    : null;
  return h('header', { class: 'bar' },
    h('div', { class: 'brand' }, h('img', { src: 'logo.svg', alt: '' }), h('div', {}, 'BTC Migration Kit', h('small', {}, 'Custodian mode'))),
    h('div', { class: 'spacer' }),
    p ? h('span', { class: 'pill' }, icon('link', 14), p.network) : null,
    policyPill,
    logPill);
}

function done(step) {
  switch (step) {
    case 'policy': return Boolean(state.policy?.policy_quorum.met);
    case 'plan': return Boolean(state.check?.ok);
    case 'sign': return Boolean(state.psbts);
    case 'finalize': return Boolean(state.plan) && Object.keys(state.finalized).length === txCount();
    case 'after': return Boolean(state.after?.ok);
    case 'export': return Boolean(state.exported);
    case 'log': return Boolean(state.log?.ok);
    default: return false;
  }
}

function steps() {
  return h('nav', { class: 'steps', 'aria-label': 'Steps' },
    STEPS.map(([id, label, ico], i) => h('button', { class: `step${state.step === id ? ' on' : ''}${done(id) ? ' done' : ''}`, 'data-step': id, onclick: () => { state.step = id; state.error = null; render(); } },
      h('span', { class: 'n' }, done(id) ? icon('check', 13) : String(i + 1)), h('span', { class: 'label' }, label), icon(ico, 16))),
    h('div', { class: 'nav-foot' }, 'The window holds no key. Approvals are signed with bmk-custody; transactions on your signers.'));
}

function head(ico, title, lede) {
  return h('div', { class: 'page-head' }, h('span', { class: 'medal' }, icon(ico, 22)), h('div', {}, h('h1', {}, title), h('p', { class: 'lede' }, lede)));
}

/** In the desktop window, the custodian opens the audit log or starts one; a browser's server has its own. */
function chooseLog(create) {
  return run(async () => {
    const path = await globalThis.__TAURI__.core.invoke('choose_log', { create });
    if (!path) return;
    state.logPath = path;
    state.info = await rpc('getinfo');
    await refreshLog();
  });
}

function logChoice() {
  if (!globalThis.__TAURI__?.core?.invoke) return null;
  return h('div', { class: 'actions mt-0' },
    h('button', { class: 'btn', 'data-action': 'open-log', onclick: () => chooseLog(false) }, icon('folder', 16), 'Open a log'),
    h('button', { class: 'btn', 'data-action': 'new-log', onclick: () => chooseLog(true) }, icon('plus', 16), 'Start a new log'));
}

function logBanner() {
  if (!state.info || state.info.writes_log) return null;
  return h('div', {}, banner('bad', 'No audit log open', 'Every check, PSBT, transaction and export is written to the audit log: open it, or start a new one, before anything else.'), logChoice(), h('div', { class: 'mt-14' }));
}

function errorBanner() {
  if (state.notice && !state.error) {
    const n = state.notice;
    state.notice = null;
    return banner('info', n);
  }
  if (!state.error) return null;
  const code = state.error.code ? ` (${state.error.code})` : '';
  return banner('bad', `Refused${code}`, state.error.message);
}

// ---- Policy -------------------------------------------------------------------------------------

async function readPolicy() {
  if (!state.files.policy) return;
  state.policy = null;
  state.check = null;
  state.policy = await rpc('custody_policy', { policy: state.files.policy.text, approvals: state.files.approvals?.text ?? null });
  // A plan already open is held again to the policy and approvals now in force.
  if (state.plan) await checkPlan();
}

function policyPage() {
  const p = state.policy;
  const body = [
    head('shield-check', 'Policy', 'The rules every plan is held to, and the approvers who sign them.'),
    logBanner(),
    errorBanner(),
    h('div', { class: 'grid two' },
      fileCard('policy', 'Policy file', 'custody-policy/1, signed by its approvers', '.json', () => run(readPolicy)),
      fileCard('approvals', 'Approvals', 'Lines written by bmk-custody approve', '.jsonl,.txt', () => run(readPolicy))),
  ];
  if (!p) {
    body.push(h('div', { class: 'empty mt-14' }, h('div', { class: 'ico' }, icon('shield-check', 28)), 'Open the policy file to see its limits and approvers.'));
    return body;
  }
  const q = p.policy_quorum;
  body.push(h('div', { class: 'mt-14' },
    q.met
      ? banner('good', `Approved by ${q.approved_by.join(', ')}`, `${q.approved_by.length} of the ${q.needed} approvals the policy needs. Digest ${short(p.digest, 8)}.`)
      : banner('bad', `${q.approved_by.length} of the ${q.needed} approvals the policy needs`, q.approved_by.length ? `Signed by ${q.approved_by.join(', ')}. Have the others sign it with bmk-custody approve --policy.` : 'No approver has signed this policy yet: bmk-custody approve --policy.')));
  const l = p.limits;
  body.push(h('h2', {}, 'Limits'), h('div', { class: 'grid four' },
    metric('coins', 'Per transaction', sats(l.max_sats_per_tx)),
    metric('scale', 'Per batch', sats(l.max_sats_per_batch)),
    metric('receipt', 'Fee rate', `${l.max_feerate_sat_vb} sat/vB`),
    metric('receipt', 'Fee per transaction', sats(l.max_fee_sats_per_tx))));
  body.push(h('div', { class: 'grid two mt-12' },
    h('div', { class: 'card' }, h('div', { class: 'metric' }, h('div', { class: 'k' }, icon('clock', 14), 'Hours (UTC)')), h('div', { class: 'row mt-8' }, l.windows_utc.length ? l.windows_utc.map((w) => h('span', { class: 'tag' }, w)) : h('span', { class: 'muted' }, 'At any time'))),
    h('div', { class: 'card' }, h('div', { class: 'metric' }, h('div', { class: 'k' }, icon('users', 14), 'Quorums')), h('div', { class: 'mt-8' }, `${p.policy_quorum.needed} to approve the policy, ${p.plan_quorum_needed} to approve a plan`))));
  body.push(h('h2', {}, 'Approvers'), h('div', { class: 'card' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Name'), h('th', {}, 'Key (x-only)'), h('th', {}, 'Signed this policy'))),
    h('tbody', {}, p.approvers.map((a) => h('tr', {}, h('td', {}, a.name), h('td', { class: 'mono' }, short(a.key, 12)), h('td', {}, q.approved_by.includes(a.name) ? h('span', { class: 'tag good' }, 'Yes') : h('span', { class: 'tag' }, 'No'))))))));
  body.push(h('h2', {}, 'Allowed destinations'), h('div', { class: 'card' }, p.allowed_destinations.map((d) => h('div', { class: 'mono py-4' }, d))));
  return body;
}

function metric(ico, k, v, s) {
  return h('div', { class: 'card metric' }, h('div', { class: 'k' }, icon(ico, 14), k), h('div', { class: 'v' }, v), s ? h('div', { class: 's' }, s) : null);
}

// ---- Plan ---------------------------------------------------------------------------------------

function txCount() {
  return state.plan?.value?.transactions?.length ?? 0;
}

function setPlan(text) {
  state.plan = { text, value: JSON.parse(text) };
  state.made = null;
  state.check = null;
  state.psbts = null;
  state.answers = {};
  state.finalized = {};
  state.after = null;
  state.exported = null;
}

async function checkPlan() {
  if (!state.plan || !state.files.policy) return;
  state.check = await rpc('custody_check', { policy: state.files.policy.text, approvals: state.files.approvals?.text ?? '', plan: state.plan.text });
  await refreshLog();
}

function planPage() {
  const body = [head('route', 'Plan', 'What moves, in what order, to which fresh destinations, at what fee.'), errorBanner()];
  body.push(h('div', { class: 'tabs', role: 'tablist' },
    h('button', { class: state.planTab === 'open' ? 'on' : '', onclick: () => { state.planTab = 'open'; render(); }, 'data-tab': 'open' }, 'Open a plan'),
    h('button', { class: state.planTab === 'make' ? 'on' : '', onclick: () => { state.planTab = 'make'; render(); }, 'data-tab': 'make' }, 'Make a plan')));
  if (state.planTab === 'open') {
    body.push(fileCard('plan', 'Plan', 'migration-plan/1, written by bmk plan', '.json', () => run(async () => { setPlan(state.files.plan.text); await checkPlan(); })));
  } else {
    body.push(makePlanForm());
  }
  if (!state.plan) return body;
  const v = state.plan.value;
  if (state.made && state.planTab === 'make') body.push(h('div', { class: 'mt-14' }, banner('good', `Plan made: ${short(state.made, 8)}`, 'Save it and have the approvers sign it with bmk-custody approve --plan; it is held to the policy below.')));
  const moving = v.transactions.reduce((n, t) => n + t.inputs.length, 0);
  const moved = v.transactions.reduce((n, t) => n + t.inputs.reduce((m, i) => m + i.value_sats, 0), 0);
  const fees = v.transactions.reduce((n, t) => n + t.fee_sats, 0);
  body.push(h('h2', {}, 'The plan'), h('div', { class: 'grid four' },
    metric('route', 'Transactions', String(v.transactions.length)),
    metric('coins', 'Outputs moving', String(moving), sats(moved)),
    metric('lock', 'Outputs kept', String(v.kept.length)),
    metric('receipt', 'Fees', sats(fees), `at ${v.context?.fee_rate_sat_vb ?? '?'} sat/vB`)));
  for (const w of v.warnings) body.push(h('div', { class: 'mt-12' }, banner('warn', 'Clusters linked', `Transaction ${w.links_clusters.transaction} spends outputs of ${w.links_clusters.clusters.join(', ')}: run the plan with one transaction per cluster to keep them apart.`)));
  body.push(h('div', { class: 'card mt-12' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, '#'), h('th', {}, 'Txid'), h('th', { class: 'num' }, 'Inputs'), h('th', { class: 'num' }, 'Moving'), h('th', { class: 'num' }, 'Fee'), h('th', {}, 'Destination indexes'))),
    h('tbody', {}, v.transactions.map((t, n) => h('tr', {},
      h('td', {}, String(n)),
      h('td', { class: 'mono' }, t.txid ? short(t.txid, 10) : h('span', { class: 'dim' }, 'known once signed (a legacy input)')),
      h('td', { class: 'num' }, String(t.inputs.length)),
      h('td', { class: 'num' }, sats(t.inputs.reduce((m, i) => m + i.value_sats, 0))),
      h('td', { class: 'num' }, sats(t.fee_sats)),
      h('td', {}, t.outputs.map((o) => o.index).join(', '))))))));
  if (v.kept.length) {
    body.push(h('h2', {}, 'Kept'), h('div', { class: 'card' }, h('table', {}, h('tbody', {}, v.kept.map((k) => h('tr', {}, h('td', { class: 'mono' }, short(k.outpoint, 14)), h('td', {}, h('span', { class: 'tag' }, k.reason.replace(/_/g, ' ')))))))));
  }
  body.push(h('h2', {}, 'Held to the policy'));
  if (!state.files.policy) {
    body.push(banner('info', 'No policy open', 'Open the policy in step 1 to hold this plan to it.'));
  } else if (state.check) {
    const c = state.check;
    body.push(c.ok
      ? banner('good', 'The plan holds to the policy', `Approved by ${c.plan_quorum.approved_by.join(', ')}. Logged.`)
      : banner('bad', 'The plan does not hold to the policy', c.plan_quorum.met ? 'A limit is not met: see below.' : `${c.plan_quorum.approved_by.length} of the ${c.plan_quorum.needed} approvals of the plan: bmk-custody approve --plan.`));
    const quorum = (what, q) => ({ name: `${what} approved by ${q.needed} of its approvers`, ok: q.met, detail: q.approved_by.length ? `${q.approved_by.length}: ${q.approved_by.join(', ')}` : 'no approver yet' });
    body.push(h('div', { class: 'card' }, checkList([...c.checks, quorum('the policy', c.policy_quorum), quorum('the plan', c.plan_quorum)])));
  }
  body.push(h('div', { class: 'actions' },
    h('button', { class: 'btn', onclick: () => run(checkPlan), disabled: !state.files.policy, 'data-action': 'check' }, icon('refresh-cw', 16), 'Check again'),
    h('button', { class: 'btn', onclick: () => saveText('plan.json', state.plan.text), 'data-action': 'save-plan' }, icon('download', 16), 'Save the plan')));
  return body;
}

function makePlanForm() {
  const f = state.form ?? (state.form = { descriptors: '', destination: '', fee_rate: '4', max_fee: '20000', per_cluster: false, include_small: false });
  const input = (key, attrs = {}) => h('input', { type: 'text', value: f[key], oninput: (e) => { f[key] = e.target.value; }, 'data-input': key, ...attrs });
  return h('div', {},
    h('div', { class: 'grid two' },
      fileCard('report', 'Report', 'Written by bmk scan', '.json'),
      fileCard('facts', 'Facts', 'chain-facts/1, complete history', '.json')),
    h('div', { class: 'card mt-12' },
      h('label', { class: 'field' }, h('span', {}, 'Wallet descriptors, one per line'), h('textarea', { oninput: (e) => { f.descriptors = e.target.value; }, 'data-input': 'descriptors' }, f.descriptors)),
      h('label', { class: 'field mt-10' }, h('span', {}, 'Destination: a ranged hash-committed descriptor the same scan derived'), input('destination')),
      h('div', { class: 'grid two mt-10' },
        h('label', { class: 'field' }, h('span', {}, 'Fee rate (sat/vB)'), input('fee_rate', { type: 'number', min: '1' })),
        h('label', { class: 'field' }, h('span', {}, 'Most fee per transaction (sats)'), input('max_fee', { type: 'number', min: '1' }))),
      h('div', { class: 'row mt-10' },
        h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.per_cluster, onchange: (e) => { f.per_cluster = e.target.checked; } }), 'One transaction per BIP 329 cluster'),
        h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.include_small, onchange: (e) => { f.include_small = e.target.checked; } }), 'Move outputs of 1,000 sats or less too')),
      h('div', { class: 'actions' }, h('button', {
        class: 'btn primary', 'data-action': 'make-plan', disabled: !state.files.report || !state.files.facts,
        onclick: () => run(async () => {
          const r = await rpc('plan', {
            network: state.policy?.network ?? JSON.parse(state.files.facts.text).network,
            report: state.files.report.text,
            facts: state.files.facts.text,
            descriptors: f.descriptors.split('\n').map((s) => s.trim()).filter(Boolean),
            destination: f.destination.trim(),
            fee_rate: Number(f.fee_rate),
            max_fee: Number(f.max_fee),
            per_cluster: f.per_cluster,
            include_small: f.include_small,
            labels: state.files.labels?.text ?? null,
          });
          setPlan(r.plan);
          state.made = r.digest;
          await checkPlan();
        }),
      }, icon('route', 16), 'Make the plan'))));
}

// ---- Signers ------------------------------------------------------------------------------------

function gate() {
  return state.files.policy ? { policy: state.files.policy.text, approvals: state.files.approvals?.text ?? '' } : {};
}

function signPage() {
  const body = [head('qr-code', 'Signers', 'The unsigned transactions, for the signer that holds the keys.'), errorBanner()];
  if (!state.plan) return [...body, banner('info', 'No plan open', 'Open or make a plan in step 2.')];
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm' }, 'Signer'),
    h('div', { class: 'signers' }, SIGNERS.map(([id, name]) => h('button', { class: state.signer === id ? 'on' : '', 'data-signer': id, onclick: () => { state.signer = id; state.psbts = null; render(); } }, name)))));
  body.push(h('div', { class: 'mt-12' }, fileCard('prev', 'Previous transactions', 'One hex transaction per line, from your node (getrawtransaction)', '.txt,.hex')));
  body.push(h('div', { class: 'actions' }, h('button', {
    class: 'btn primary', 'data-action': 'write-psbts',
    onclick: () => run(async () => {
      state.psbts = await rpc('psbt', { plan: state.plan.text, prev_txs: state.files.prev?.text ?? null, signer: state.signer, ...gate() });
      await refreshLog();
    }),
  }, icon('qr-code', 16), 'Write the PSBTs')));
  if (!state.psbts) return body;
  state.psbts.psbts.forEach((p, n) => {
    const parts = p.qr?.parts ?? [];
    const frame = parts.length ? parts[state.frame % parts.length] : null;
    body.push(h('h2', {}, `Transaction ${n}`), h('div', { class: 'card qr' },
      frame ? h('div', { class: 'code', 'data-qr': String(n) }, qrSvg(frame)) : h('div', { class: 'empty' }, h('div', { class: 'ico' }, icon('file', 28)), 'This signer reads the file'),
      h('div', {},
        h('div', { class: 'row' }, h('span', { class: 'tag' }, count(p.inputs, 'input')), p.qr ? h('span', { class: 'tag' }, `${p.qr.kind.toUpperCase()}, ${count(parts.length, 'part')}`) : null, parts.length > 1 ? h('span', { class: 'tag', 'data-frame': String(n) }, `part ${(state.frame % parts.length) + 1} of ${parts.length}`) : null),
        h('p', { class: 'muted' }, !p.qr ? 'Save the file and carry it to the signer.' : parts.length > 1 ? 'Show the code to the signer until it has read every part, or save the file and carry it.' : 'Show the code to the signer, or save the file and carry it.'),
        h('div', { class: 'actions' },
          h('button', { class: 'btn', 'data-action': `save-psbt-${n}`, onclick: () => saveText(`tx-${n}.psbt.txt`, `${p.base64}\n`) }, icon('download', 16), 'Save the PSBT (base64)'),
          p.qr ? h('button', { class: 'btn', 'data-action': `save-qr-${n}`, onclick: () => saveText(`tx-${n}.${p.qr.kind}.txt`, `${parts.join('\n')}\n`) }, icon('download', 16), 'Save the QR parts') : null))));
  });
  return body;
}

function qrSvg(text) {
  const q = qrcode(0, 'L');
  // UR and BBQr parts are written in the QR alphanumeric set (UR in capitals): the denser mode.
  const data = text.toUpperCase().startsWith('UR:') ? text.toUpperCase() : text;
  q.addData(data, /^[0-9A-Z $%*+\-./:]*$/.test(data) ? 'Alphanumeric' : 'Byte');
  q.make();
  const n = q.getModuleCount();
  const svg = document.createElementNS(NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${n} ${n}`);
  svg.setAttribute('shape-rendering', 'crispEdges');
  let d = '';
  for (let r = 0; r < n; r += 1) for (let c = 0; c < n; c += 1) if (q.isDark(r, c)) d += `M${c} ${r}h1v1h-1z`;
  const path = document.createElementNS(NS, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#000');
  svg.append(path);
  return svg;
}

// ---- Finalize -----------------------------------------------------------------------------------

function finalizePage() {
  const body = [head('send-horizontal', 'Finalize', "The signers' answers, verified and held to the plan before anything is broadcast."), errorBanner()];
  if (!state.plan) return [...body, banner('info', 'No plan open', 'Open or make a plan in step 2.')];
  if (!state.psbts) return [...body, banner('info', 'No PSBT yet', 'Write the PSBTs in step 3: the answers are checked against them.')];
  state.plan.value.transactions.forEach((t, n) => {
    const answers = state.answers[n] ?? [];
    const done = state.finalized[n];
    body.push(h('h2', {}, `Transaction ${n}`), h('div', { class: 'card', 'data-tx': String(n) },
      answers.length ? h('ul', { class: 'checks' }, answers.map((a, i) => h('li', {}, h('span', { class: 'ok' }, icon('file', 16)), h('div', { class: 'grow' }, h('span', { class: 'dim' }, `Answer ${i}: `), a.name),
        h('button', { class: 'icon-btn', title: 'Remove this answer', 'aria-label': `Remove ${a.name}`, 'data-remove': `${n}-${i}`, onclick: () => { answers.splice(i, 1); delete state.finalized[n]; state.error = null; render(); } }, icon('x', 15))))) : h('p', { class: 'dim m-0' }, 'No answer yet: open the file, base64 or QR parts the signer gave back (one per cosigner).'),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', 'data-open': `answer-${n}`, onclick: () => openFile(`answer-${n}`, '.psbt,.txt', async () => { (state.answers[n] ??= []).push(state.files[`answer-${n}`]); }) }, icon('plus', 16), 'Add an answer'),
        h('button', {
          class: 'btn primary', disabled: !answers.length, 'data-action': `finalize-${n}`,
          onclick: () => run(async () => {
            state.finalized[n] = await rpc('finalize', { plan: state.plan.text, transaction: n, psbt: state.psbts.psbts[n].base64, answers: answers.map((a) => a.text), ...gate() });
            await refreshLog();
          }),
        }, icon('check', 16), 'Finalize')),
      done ? h('div', { class: 'mt-14' },
        banner('good', `Finalized: ${short(done.txid, 12)}`, `${count(done.checks, 'check')} held, ${count(done.signatures, 'signature')} kept.`),
        done.ignored.length ? banner('warn', 'Ignored from the answers', done.ignored.join('; ')) : null,
        h('div', { class: 'muted lead-in' }, 'On your own node, test it, then broadcast it:'),
        h('div', { class: 'cmd' }, `bitcoin-cli testmempoolaccept '["${done.hex}"]'`),
        h('div', { class: 'actions' }, h('button', { class: 'btn', 'data-action': `save-tx-${n}`, onclick: () => saveText(`tx-${n}.hex`, `${done.hex}\n`) }, icon('download', 16), 'Save the transaction'))) : null));
  });
  return body;
}

// ---- After --------------------------------------------------------------------------------------

function afterPage() {
  const body = [head('history', 'After', 'Once confirmed: the outputs arrived, the kept ones did not move, nothing paid to a migrated script.'), errorBanner()];
  if (!state.plan) return [...body, banner('info', 'No plan open', 'Open or make a plan in step 2.')];
  state.minConf ??= '6';
  body.push(h('div', { class: 'grid two' },
    fileCard('before', 'Report before', 'The report the plan was made from', '.json'),
    fileCard('afterReport', 'Report after', 'Scanned once the transactions confirmed', '.json')));
  body.push(h('div', { class: 'card mt-12' }, h('div', { class: 'row' },
    h('label', { class: 'field w-220' }, h('span', {}, 'Confirmations needed'), h('input', { type: 'number', min: '1', value: state.minConf, oninput: (e) => { state.minConf = e.target.value; } })),
    h('div', { class: 'grow' }),
    h('button', {
      class: 'btn primary', disabled: !state.files.before || !state.files.afterReport, 'data-action': 'after',
      onclick: () => run(async () => { state.after = await rpc('after', { plan: state.plan.text, before: state.files.before.text, after: state.files.afterReport.text, min_confirmations: Number(state.minConf) }); }),
    }, icon('history', 16), 'Check'))));
  if (!state.after) return body;
  const a = state.after;
  body.push(h('div', { class: 'mt-14' }, a.ok ? banner('good', 'The migration is complete', 'Every planned output arrived and is confirmed enough; nothing else moved.') : banner('bad', 'The migration is not complete', 'See the checks below.')));
  for (const d of a.deposits_on_migrated_scripts) body.push(banner('bad', 'Paid to a migrated script', `${d} was paid to an address the plan left: its key is shown, move it too.`));
  body.push(h('div', { class: 'card' }, checkList(a.checks)));
  body.push(h('h2', {}, 'By level'), h('div', { class: 'card' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Level'), h('th', { class: 'num' }, 'Before'), h('th', { class: 'num' }, 'After'))),
    h('tbody', {}, a.levels.map((l) => h('tr', {}, h('td', {}, l.level), h('td', { class: 'num' }, sats(l.before.sats), h('div', { class: 'dim small' }, count(l.before.outputs, 'output'))), h('td', { class: 'num' }, sats(l.after.sats), h('div', { class: 'dim small' }, count(l.after.outputs, 'output')))))))));
  return body;
}

// ---- Export and log -----------------------------------------------------------------------------

async function refreshLog() {
  if (!state.files.policy) return;
  try {
    state.log = await rpc('log_verify', { policy: state.files.policy.text });
  } catch {
    state.log = null;
  }
}

function exportPage() {
  const body = [head('download', 'Export', 'The batch for reporting, tied to the head of the audit log.'), errorBanner()];
  if (!state.plan || !state.files.policy) return [...body, banner('info', 'A plan and a policy are needed', 'Open the policy in step 1 and the plan in step 2.')];
  body.push(h('div', { class: 'grid two' },
    fileCard('before', 'Report before', 'The report the plan was made from', '.json'),
    fileCard('afterReport', 'Report after (optional)', 'For arrival and confirmations', '.json')));
  body.push(h('div', { class: 'actions' }, h('button', {
    class: 'btn primary', disabled: !state.files.before, 'data-action': 'export',
    onclick: () => run(async () => {
      state.exported = await rpc('custody_export', { plan: state.plan.text, before: state.files.before.text, after: state.files.afterReport?.text ?? null, policy: state.files.policy.text, min_confirmations: Number(state.minConf ?? 6) });
      await refreshLog();
    }),
  }, icon('download', 16), 'Make the export')));
  if (!state.exported) return body;
  const doc = JSON.parse(state.exported.json);
  body.push(h('div', { class: 'mt-14' }, banner('good', `Export ${short(state.exported.digest, 8)}`, `Tied to the log's head ${short(doc.log.head, 8)} (${doc.log.entries} entries). Logged.`)));
  const moved = doc.transactions.reduce((n, t) => n + t.moved.length, 0);
  body.push(h('div', { class: 'grid four' },
    metric('route', 'Transactions', String(doc.transactions.length)),
    metric('coins', 'Outputs moved', String(moved)),
    metric('lock', 'Outputs kept', String(doc.kept.length)),
    metric('history', 'After the migration', doc.after_check ? (doc.after_check.ok ? 'Complete' : 'Not complete') : 'Not checked', doc.report_after_digest ? 'report after given' : 'no report after')));
  body.push(h('div', { class: 'actions' },
    h('button', { class: 'btn', 'data-action': 'save-export-json', onclick: () => saveText('export.json', state.exported.json) }, icon('download', 16), 'Save the JSON'),
    h('button', { class: 'btn', 'data-action': 'save-export-csv', onclick: () => saveText('export.csv', state.exported.csv) }, icon('download', 16), 'Save the CSV')));
  return body;
}

// The log's events, as a person reads them: what happened, and what it bears on.
export function eventText(ev) {
  const plan = ev.plan ? `plan ${short(String(ev.plan), 6)}` : '';
  switch (ev.kind) {
    case 'plan-checked':
      return ev.ok
        ? ['plan held to the policy', 'good', [ev.step && `at ${ev.step}`, plan].filter(Boolean).join(', ')]
        : ['plan refused', 'bad', [ev.step && `at ${ev.step}`, plan, ev.failed?.length ? `failed: ${ev.failed.join('; ')}` : 'approvals missing'].filter(Boolean).join(', ')];
    case 'psbts-written':
      return ['PSBTs written', '', [plan, ev.signer, ev.transactions != null && count(ev.transactions, 'transaction')].filter(Boolean).join(', ')];
    case 'finalized':
      return ['transaction finalized', 'good', [plan, `transaction ${ev.transaction}`, ev.txid && `txid ${short(ev.txid, 8)}`].filter(Boolean).join(', ')];
    case 'exported':
      return ['batch exported', '', [plan, ev.export && `export ${short(String(ev.export), 6)}`].filter(Boolean).join(', ')];
    case 'checkpoint':
      return ['checkpoint signed', 'good', ev.key ? `key ${short(ev.key, 6)}` : ''];
    default:
      return [String(ev.kind ?? 'unknown event'), 'warn', ''];
  }
}

/** A Unix time as `2026-12-12 13:51:20`, in UTC. */
export function utc(t) {
  return Number.isFinite(t) ? new Date(t * 1000).toISOString().replace('T', ' ').slice(0, 19) : '';
}

function logPage() {
  const body = [head('list', 'Audit log', 'Every check, refusal, PSBT, transaction and export, each line chained to the one before it.'), logBanner(), errorBanner()];
  if (state.logPath && state.info?.writes_log) body.push(h('div', { class: 'card file loaded' }, h('span', { class: 'ico' }, icon('list', 20)), h('div', { class: 'what' }, h('b', {}, 'The audit log'), h('span', { 'data-log-path': '' }, state.logPath)), logChoice()));
  if (!state.files.policy) return [...body, banner('info', 'No policy open', 'The log is verified against the policy\'s approvers: open it in step 1.')];
  body.push(h('div', { class: 'actions mt-0' }, h('button', { class: 'btn', 'data-action': 'verify-log', onclick: () => run(refreshLog) }, icon('refresh-cw', 16), 'Verify the log')));
  const l = state.log;
  if (!l) return [...body, h('div', { class: 'empty mt-14' }, 'Verify the log to see its entries, its head and its checkpoints.')];
  body.push(h('div', { class: 'mt-14' }, l.ok ? banner('good', `${l.entries} entries, the chain holds`, `Head ${l.head}. Publish it elsewhere, or have an approver sign a checkpoint, to show any later rewrite.`) : banner('bad', 'The log does not hold', l.problems.join('; '))));
  body.push(h('div', { class: 'grid two' },
    h('div', { class: 'card' }, h('div', { class: 'metric' }, h('div', { class: 'k' }, icon('key-round', 14), 'Checkpoints')), l.checkpoints.length ? h('ul', { class: 'checks' }, l.checkpoints.map((c) => h('li', {}, h('span', { class: 'ok' }, icon('circle-check', 16)), h('div', {}, `Entry ${c.entry}, by ${c.approver}`)))) : h('p', { class: 'dim' }, 'None yet: bmk-custody log-checkpoint.')),
    h('div', { class: 'card' }, h('div', { class: 'metric' }, h('div', { class: 'k' }, icon('shield-check', 14), 'Policies in force')), h('ul', { class: 'checks' }, l.policies.map((p) => h('li', {}, h('div', {}, `From entry ${p.from_entry}: `, h('span', { class: 'mono' }, short(p.digest, 10)))))))));
  body.push(h('h2', {}, 'Entries'), h('div', { class: 'card' }, h('table', { 'data-entries': '' },
    h('thead', {}, h('tr', {}, h('th', { class: 'num' }, '#'), h('th', {}, 'Time (UTC)'), h('th', {}, 'Event'), h('th', {}, ''))),
    h('tbody', {}, [...l.events].reverse().map((e) => {
      const [what, tone, detail] = eventText(e.event ?? {});
      return h('tr', {}, h('td', { class: 'num' }, String(e.seq)), h('td', { class: 'mono nowrap' }, utc(e.time)), h('td', {}, h('span', { class: `tag ${tone}` }, what)), h('td', { class: 'dim' }, detail));
    })))));
  return body;
}

// ---- The window ---------------------------------------------------------------------------------

const PAGES = { policy: policyPage, plan: planPage, sign: signPage, finalize: finalizePage, after: afterPage, export: exportPage, log: logPage };

export function render() {
  const app = document.getElementById('app');
  const scroll = app.querySelector('main')?.scrollTop ?? 0;
  app.replaceChildren(bar(), steps(), h('main', {}, h('div', { class: 'page', 'data-page': state.step }, PAGES[state.step]())));
  const main = app.querySelector('main');
  if (main) main.scrollTop = scroll;
}

// An animated QR code shows its parts in turn: only the codes and their counters change, so a
// click or a selection elsewhere on the page is not lost.
export function nextFrame() {
  if (state.step !== 'sign' || !state.psbts) return;
  state.frame += 1;
  state.psbts.psbts.forEach((p, n) => {
    const parts = p.qr?.parts ?? [];
    if (parts.length < 2) return;
    const i = state.frame % parts.length;
    document.querySelector(`[data-qr="${n}"]`)?.replaceChildren(qrSvg(parts[i]));
    const tag = document.querySelector(`[data-frame="${n}"]`);
    if (tag) tag.textContent = `part ${i + 1} of ${parts.length}`;
  });
}

// In a window: drawn at once, the QR parts turned. Imported elsewhere (the tests of its helpers), nothing
// is drawn.
if (globalThis.document) {
  setInterval(nextFrame, 400);
  globalThis.kitWindow = { state, render, rpc, nextFrame };
  render();
  rpc('getinfo').then((info) => {
    state.info = info;
    render();
  }, (e) => {
    state.error = e?.message ? e : { message: String(e) };
    render();
  });
}
