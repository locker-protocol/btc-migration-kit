// The address-check site in a real browser (lot W1), on this machine only: builds web/dist, serves
// it on 127.0.0.1, opens it in a headless Chrome driven over the DevTools protocol, and checks:
//
//   PASSING  the module loads after its SHA-256 is checked; the three steps run with the example
//            addresses on this computer: the Taproot key is visible, the two others need the chain;
//            in every language the address field is on the first screen of a laptop and a phone;
//   BREAKING  a request to an origin the CSP does not list is refused by the browser;
//   NEUTRAL   the check on this computer sends no request beyond the site's own files;
//   INVERSE  a private key typed as an address is refused, and the page does not repeat it; in
//            the sixteen languages the module loads, Arabic and Hebrew run right to left;
//   DERIVED   a new step takes the focus to its heading and brings the wizard on screen; no page
//            is wider than a desktop window or a phone, in any language, with the example
//            addresses in step one; the pages write nothing to the console.
//
//   CHROME_BIN=/path/to/chrome node web/smoke.mjs
//     SMOKE_SHOTS=dir  also saves pictures: the three steps in English, then each language's first
//                      screen on a desktop and its whole page on a phone
//     SMOKE_LIVE=1     also checks, against every public server the page offers, the example addresses
//                      and the genesis block's address (which public servers refuse): a result each time
//
// Not part of scripts/ci.sh: it needs a browser. Exit 0 when every check passes.

import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';
import { REPO, build } from './build.mjs';
import { LANGUAGES, RTL } from './i18n/check.mjs';

const CHROME = process.env.CHROME_BIN;
if (!CHROME || !existsSync(CHROME)) {
  console.error('web smoke: set CHROME_BIN to a Chrome or Chromium binary');
  process.exit(2);
}
const WIF = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d';
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.json': 'application/json', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.xml': 'application/xml', '.txt': 'text/plain' };

const work = mkdtempSync(join(tmpdir(), 'bmk-web-smoke-'));
const dist = join(work, 'dist');
build(dist);
const served = [];
const server = createServer((req, res) => {
  let path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^\/+/, '');
  if (path === '' || path.endsWith('/')) path += 'index.html';
  served.push(path);
  const file = join(dist, path);
  if (!file.startsWith(dist) || !existsSync(file)) {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { 'content-type': TYPES[extname(file)] ?? 'application/octet-stream' }).end(readFileSync(file));
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const origin = `http://127.0.0.1:${server.address().port}`;

// --use-mock-keychain and --password-store=basic: a fresh profile never asks the system keychain.
const profile = join(work, 'profile');
const chrome = spawn(
  CHROME,
  ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--use-mock-keychain',
    '--password-store=basic', `--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'],
  { stdio: ['ignore', 'ignore', 'ignore'] },
);
const stopChrome = () => {
  try {
    chrome.kill('SIGKILL');
  } catch {
    /* already gone */
  }
  // Its helpers carry the profile path: only ours are matched.
  spawnSync('pkill', ['-9', '-f', profile]);
};
let port = 0;
for (const deadline = Date.now() + 60_000; !port; await new Promise((r) => setTimeout(r, 200))) {
  if (Date.now() > deadline) {
    stopChrome();
    console.error('web smoke: Chrome wrote no DevToolsActivePort in 60 s');
    process.exit(1);
  }
  const portFile = join(profile, 'DevToolsActivePort');
  if (existsSync(portFile)) port = Number(readFileSync(portFile, 'utf8').split('\n')[0]) || 0;
}
const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();
const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((r) => ws.addEventListener('open', r));
let id = 0;
const pending = new Map();
const events = [];
ws.addEventListener('message', (m) => {
  const msg = JSON.parse(m.data);
  if (msg.id && pending.has(msg.id)) {
    pending.get(msg.id)(msg);
    pending.delete(msg.id);
  } else if (msg.method) events.push(msg);
});
const send = (method, params = {}) =>
  new Promise((resolve) => {
    id += 1;
    pending.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
const evaluate = async (expression) => (await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const waitFor = async (expression, ms = 15_000) => {
  for (let t = 0; t < ms; t += 100) {
    if (await evaluate(expression)) return true;
    await sleep(100);
  }
  return false;
};

const results = [];
const check = (label, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${detail ? `: ${detail}` : ''}`);
};

await send('Network.enable');
await send('Runtime.enable');
const t = JSON.parse(readFileSync(join(dist, 'index.html'), 'utf8').match(/id="page-data">(.*?)<\/script>/s)[1]);
const shots = process.env.SMOKE_SHOTS;
const viewport = async (width) => {
  await send('Emulation.setDeviceMetricsOverride', { width, height: width < 600 ? 844 : 1000, deviceScaleFactor: 1, mobile: width < 600 });
  await sleep(250);
};
const shoot = async (name, width = 1280, full = true) => {
  if (!shots) return;
  await viewport(width);
  const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: full });
  (await import('node:fs')).writeFileSync(join(shots, `${name}.png`), Buffer.from(shot.result.data, 'base64'));
};
// Opens a page and waits for its module: true once it is loaded and checked, false if it failed.
const open = async (path) => {
  await send('Page.navigate', { url: `${origin}/${path}` });
  await waitFor(`(document.getElementById('integrity')?.dataset.state ?? 'loading') !== 'loading'`, 20_000);
  return (await evaluate(`document.getElementById('integrity').dataset.state`)) === 'ready';
};
// Fills step one with the example addresses, in the page's own language.
const example = () => evaluate(`(() => { const label = JSON.parse(document.getElementById('page-data').textContent).wizard.example;
  const el = [...document.querySelectorAll('#wizard-body button')].find((b) => b.textContent.includes(label)); if (!el) return false; el.click(); return true; })()`);
const click = (selector) => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el) return false; el.click(); return true; })()`);
const clickText = (text) => evaluate(`(() => { const el = [...document.querySelectorAll('#wizard-body button')].find((b) => b.textContent.includes(${JSON.stringify(text)})); if (!el) return false; el.click(); return true; })()`);

await open('index.html');
const integrity = await evaluate(`[document.getElementById('integrity').className, document.getElementById('integrity').textContent]`);
check(`PASSING: the module loads in ${version.Browser} after its SHA-256 is checked`, integrity[0] === 'integrity' && integrity[1].includes('SHA-256'), integrity[1]);
await shoot('en-step1');

const before = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
await clickText(t.wizard.example);
await clickText(t.wizard.continue);
await waitFor(`document.querySelector('.choices') !== null`);
await shoot('en-step2');
const focused = await evaluate(`document.activeElement?.id ?? ''`);
await evaluate(`window.scrollTo({ top: document.body.scrollHeight, behavior: 'instant' })`);
await clickText(t.dyn.check_other.replace('{n}', '3'));
await waitFor(`document.querySelector('.summary') !== null`);
const back = await waitFor(`(() => { const top = document.querySelector('.wizard').getBoundingClientRect().top; return top >= 0 && top < window.innerHeight; })()`);
check('DERIVED: a new step takes the focus to its heading and brings the wizard back on screen', focused === 'wizard-title' && back, JSON.stringify([focused, back]));
const summary = await evaluate(`[document.querySelector('.summary-txt h2').textContent, [...document.querySelectorAll('.group h3')].map((h) => h.textContent)]`);
check('PASSING: the three steps run on this computer with the example addresses', summary[0] === t.dyn.summary_offline.replace('{visible}', '1').replace('{n}', '3')
  && summary[1].join('|') === `${t.levels.visible_short}1|${t.levels.chain_short}2`, JSON.stringify(summary));
const after = events.filter((e) => e.method === 'Network.requestWillBeSent').slice(before);
check('NEUTRAL: the check on this computer sends no request', after.length === 0, after.map((e) => e.params.request.url).join(' '));
await shoot('en-step3');
await shoot('en-step3-phone', 390);
await viewport(1280);
// A key already visible: the results lead to the migration section.
await click('.group.lv-visible .how-link');
const moved = await waitFor(`(() => { const r = document.getElementById('move').getBoundingClientRect(); return r.top >= 0 && r.top < window.innerHeight / 2; })()`);
check('PASSING: from a key already visible, the results lead to how to move the coins', moved);
await evaluate(`document.querySelector('.wizard').scrollIntoView({ block: 'start', behavior: 'instant' })`);
// Addresses left to the chain: checking them on a server is the main action, the list kept, and
// starting again stays visible beside it.
const offlineFoot = await evaluate(`[document.getElementById('on-server')?.classList.contains('btn-primary') === true, document.getElementById('restart')?.classList.contains('btn-secondary') === true]`);
await click('#on-server');
const onServer = await waitFor(`document.querySelector('.choice.on')?.textContent.includes(${JSON.stringify(t.wizard.server_title)}) && document.getElementById('check-btn')?.textContent.includes(${JSON.stringify(t.dyn.check_other.replace('{n}', '3'))})`);
check('PASSING: after the offline check, the addresses left to the chain go to a server in one click, the list kept', offlineFoot.every(Boolean) && onServer, JSON.stringify([offlineFoot, onServer]));
// Step two with the server picker open fits a phone: nothing wider than the screen, nothing cut.
await viewport(390);
const fits = await evaluate(`(() => { const b = document.querySelector('.server-box'); return document.documentElement.scrollWidth <= window.innerWidth && b.scrollWidth <= b.clientWidth
  && [...document.querySelectorAll('.srv')].every((x) => x.getBoundingClientRect().right <= b.getBoundingClientRect().right + 0.5); })()`);
check('DERIVED: step two with the server picker fits a phone, nothing wider than the screen or cut', fits);
await viewport(1280);
// Without the consent, Check says what is missing and asks nothing.
const beforeConsent = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
await click('#check-btn');
const hint = await waitFor(`document.getElementById('consent-hint')?.textContent === ${JSON.stringify(t.wizard.consent_needed)} && document.activeElement?.closest('.consent') !== null`);
const askedNothing = events.filter((e) => e.method === 'Network.requestWillBeSent').length === beforeConsent;
check('BREAKING: Check without the consent names the missing box, gives it the focus and sends nothing', hint && askedNothing, JSON.stringify([hint, askedNothing]));
// Starting again brings back an empty first step.
await clickText(t.wizard.offline_title);
await clickText(t.dyn.check_other.replace('{n}', '3'));
await waitFor(`document.getElementById('restart') !== null`);
await click('#restart');
const again = await waitFor(`document.querySelector('.field') !== null && document.querySelectorAll('#wizard-body .card').length === 0 && document.activeElement?.id === 'wizard-title'`);
check('INVERSE: from the results, starting again brings back an empty first step', again);

if (process.env.SMOKE_LIVE) {
  // Every public server the page offers, from this browser (its real CORS): the three example
  // addresses, and the genesis block's address, which public servers refuse to list.
  const GENESIS = '1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa';
  const bases = t.servers.bitcoin.map((x) => x.base);
  const bad = [];
  const firstLive = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
  for (const base of bases) {
    await open('index.html');
    await example();
    await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(GENESIS)}; i.dispatchEvent(new Event('input')); return true; })()`);
    await clickText(t.wizard.add);
    await clickText(t.wizard.continue);
    await clickText(t.wizard.server_title);
    await evaluate(`(() => { document.querySelector('.srv[data-base="${base}"]').click(); document.querySelector('.consent input').click(); return true; })()`);
    if (base === bases[1]) await shoot('en-step2-server');
    await clickText(t.dyn.check_other.replace('{n}', '4'));
    await waitFor(`document.querySelector('.summary') !== null || document.querySelector('.refusal') !== null`, 60_000);
    const got = await evaluate(`[document.querySelector('.refusal')?.textContent ?? null, document.querySelectorAll('.group.lv-visible .card').length,
      [...document.querySelectorAll('.card')].find((c) => c.querySelector('.mono')?.title === ${JSON.stringify(GENESIS)})?.textContent ?? '']`);
    const taproot = await evaluate(`[...document.querySelectorAll('.card')].find((c) => c.querySelector('.mono')?.title.startsWith('bc1p'))?.textContent ?? ''`);
    if (got[0] !== null || got[1] < 3) bad.push(`${base}: ${got[0] ?? `${got[1]} visible`}`);
    else if (!taproot.includes(t.dyn.empty_visible)) bad.push(`${base}: the empty Taproot example does not say not to receive on it again`);
    else if (await evaluate(`document.querySelector('.group.lv-visible .group-head p') !== null`)) bad.push(`${base}: "move these coins" said over empty addresses`);
    else console.log(`     ${base}: 3 keys visible; genesis address ${got[2].includes(t.dyn.refused) ? 'left out by the server, shown from the address alone' : 'read'}`);
  }
  check('PASSING (live): every public server offered reads the examples in this browser, the genesis address shown from the address alone when refused', bad.length === 0, bad.join(' | '));
  const asked = events.filter((e) => e.method === 'Network.requestWillBeSent').slice(firstLive).map((e) => new URL(e.params.request.url).origin);
  const allowed = new Set([origin, ...bases.map((b) => new URL(b).origin)]);
  check('NEUTRAL (live): only the site and the servers offered were asked', asked.every((o) => allowed.has(o)), [...new Set(asked)].join(' '));
  await shoot('en-live');
}

// Console output of the pages' own work, taken before the probe below (whose refusal the browser logs).
const consoleCalls = events.filter((e) => e.method === 'Runtime.consoleAPICalled' || e.method === 'Runtime.exceptionThrown');
const refused = await evaluate(`fetch('https://example.org/').then(() => 'answered', (e) => 'refused')`);
check('BREAKING: a request to an origin the CSP does not list is refused', refused === 'refused');

await open('index.html');
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(WIF)}; i.dispatchEvent(new Event('input')); return true; })()`);
await clickText(t.wizard.add);
await sleep(200);
const text = await evaluate(`document.body.innerText`);
const refusal = await evaluate(`document.querySelector('.refusal')?.textContent ?? ''`);
const kept = await evaluate(`document.querySelector('.field input').value`);
check('INVERSE: a private key is refused, not repeated, and not kept in the field', !text.includes(WIF) && refusal === t.dyn.secret && kept === '', refusal);
// A mistyped address, then Enter: refused, and left in the field to be corrected.
const TYPO = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyX';
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ${JSON.stringify(TYPO)}; i.dispatchEvent(new Event('input')); i.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true })); return true; })()`);
await sleep(200);
const typo = await evaluate(`[document.querySelector('.field input').value, [...document.querySelectorAll('.refusal')].map((r) => r.textContent)]`);
check('BREAKING: a mistyped address is refused and stays in the field to be corrected', typo[0] === TYPO && typo[1].join('|') === t.dyn.not_address, JSON.stringify(typo));
// A list pasted with three faults says each of them, and adds the rest.
await evaluate(`(() => { const i = document.querySelector('.field input'); i.value = ''; const d = new DataTransfer();
  d.setData('text', ['bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr', 'not-an-address', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', 'tb1q6rz28mcfaxtmd6v789l9rrlrusdprr9pqcpvkl'].join('\\n'));
  i.dispatchEvent(new ClipboardEvent('paste', { clipboardData: d, bubbles: true, cancelable: true })); return true; })()`);
await sleep(200);
const pasted = await evaluate(`[document.querySelectorAll('#wizard-body .card').length, [...document.querySelectorAll('.refusal')].map((r) => r.textContent).sort()]`);
check('DERIVED: a pasted list with three faults says each of them and adds the two good addresses', pasted[0] === 2 && pasted[1].join('|') === [t.dyn.not_address, t.dyn.other_network, t.dyn.duplicate].sort().join('|'), JSON.stringify(pasted));

// Every language: its module loads, it runs in its direction, and with the example addresses in
// step one it is no wider than a desktop window or a phone.
const wide = [];
const wrongDir = [];
const low = [];
const ribbon = [];
for (const lang of LANGUAGES) {
  await viewport(1280);
  const ok = await open(lang === 'en' ? 'index.html' : `${lang}/index.html`);
  if (!ok) wrongDir.push(`${lang}: module`);
  if ((await evaluate(`document.documentElement.dir`)) !== (RTL.has(lang) ? 'rtl' : 'ltr')) wrongDir.push(lang);
  // The address field is whole on the first screen of a laptop and of a phone: no scrolling to paste.
  for (const [width, height] of [[1280, 800], [390, 844]]) {
    await send('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: width < 600 });
    await sleep(200);
    const bottom = await evaluate(`(() => { window.scrollTo(0, 0); const r = document.querySelector('.field').getBoundingClientRect(); return r.top >= 0 ? Math.ceil(r.bottom) : 1e9; })()`);
    if (bottom > height) low.push(`${lang}@${width}x${height}: field ends at ${bottom}`);
  }
  await viewport(1280);
  await example();
  await sleep(150);
  for (const width of [1280, 390]) {
    await viewport(width);
    if (!(await evaluate(`document.documentElement.scrollWidth <= window.innerWidth`))) wide.push(`${lang}@${width}`);
    // The header holds on one line: the language button is no taller than the logo's row.
    if (!(await evaluate(`document.querySelector('.langs summary').getBoundingClientRect().height <= 40`))) wide.push(`${lang}@${width}: language button`);
    // The corner ribbon covers no point of the language button, its band answers a click with the
    // repository, and it sits in the corner on the button's side (left in Arabic and Hebrew).
    const corner = await evaluate(`(() => {
      window.scrollTo(0, 0);
      const s = document.querySelector('.langs summary').getBoundingClientRect();
      const points = [[s.left + 2, s.top + 2], [s.right - 2, s.top + 2], [s.left + 2, s.bottom - 2], [s.right - 2, s.bottom - 2], [(s.left + s.right) / 2, (s.top + s.bottom) / 2]];
      const free = points.every(([x, y]) => document.querySelector('.langs').contains(document.elementFromPoint(x, y)));
      const b = document.querySelector('.gh-ribbon span').getBoundingClientRect();
      const hit = document.elementFromPoint((b.left + b.right) / 2, (b.top + b.bottom) / 2);
      const link = hit && hit.closest('.gh-ribbon');
      const left = (b.left + b.right) / 2 < window.innerWidth / 2;
      return [free, !!link && link.href === ${JSON.stringify(REPO)}, left === (document.documentElement.dir === 'rtl')];
    })()`);
    if (!corner.every(Boolean)) ribbon.push(`${lang}@${width}: ${JSON.stringify(corner)}`);
  }
  await shoot(lang, 1280, false);
  await shoot(`${lang}-phone`, 390);
}
check('INVERSE: in the sixteen languages the module loads, Arabic and Hebrew right to left, the others left to right', wrongDir.length === 0, wrongDir.join(' '));
check('DERIVED: no page is wider than a desktop window or a phone, and its header holds on one line, in any language', wide.length === 0, wide.join(' '));
check('PASSING: in every language the address field is on the first screen of a laptop (1280 by 800) and of a phone', low.length === 0, low.join(' '));
check('DERIVED: in every language, on a laptop and a phone, the GitHub ribbon covers nothing of the language button, opens the repository, and sits on the button\'s side', ribbon.length === 0, ribbon.join(' '));
const consoleAfter = events.filter((e) => e.method === 'Runtime.consoleAPICalled' || e.method === 'Runtime.exceptionThrown');
check('DERIVED: the pages write nothing to the console', consoleCalls.length === 0 && consoleAfter.length === consoleCalls.length,
  consoleAfter.map((e) => JSON.stringify(e.params).slice(0, 200)).join(' '));

ws.close();
stopChrome();
server.close();
rmSync(work, { recursive: true, force: true });
const failed = results.filter((ok) => !ok).length;
console.log(`web smoke: ${failed} failed, files served: ${[...new Set(served)].sort().join(', ')}`);
process.exit(failed ? 1 : 0);
