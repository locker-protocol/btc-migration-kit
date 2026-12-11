// The address-check page in a real browser (lot W1), on this machine only: builds web/dist, serves
// it on 127.0.0.1, opens it in a headless Chrome driven over the DevTools protocol, and checks:
//
//   PASSANT  the module loads; the offline check of a Taproot and a P2WPKH address (the test vectors
//            of BIP 86 and BIP 84) fills the table: key visible, check on the chain;
//   CASSANT  a request to an origin the CSP does not list is refused by the browser;
//   NEUTRE   the offline check sends no request beyond the page's own files;
//   INVERSE  a private key pasted as an address is refused, and the page does not repeat it;
//   DÉRIVÉ   the page writes nothing to the console.
//
//   CHROME_BIN=/path/to/chrome node web/smoke.mjs        (SMOKE_SHOT=page.png also saves a picture;
//                                                        SMOKE_LIVE=1 also reads one test-vector address
//                                                        from mempool.space)
//
// Not part of scripts/ci.sh: it needs a browser. Exit 0 when every check passes.

import { spawn, spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdtempSync, readFileSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { extname, join, normalize } from 'node:path';
import { build } from './build.mjs';

const CHROME = process.env.CHROME_BIN;
if (!CHROME || !existsSync(CHROME)) {
  console.error('web smoke: set CHROME_BIN to a Chrome or Chromium binary');
  process.exit(2);
}
const P2TR = 'bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr';
const P2WPKH = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu';
const WIF = 'KyZpNDKnfs94vbrwhJneDi77V6jF64PWPF8x5cdJb8ifgg2DUc9d';
const TYPES = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.json': 'application/json' };

const work = mkdtempSync(join(tmpdir(), 'bmk-web-smoke-'));
const dist = join(work, 'dist');
build(dist);
const served = [];
const server = createServer((req, res) => {
  const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^\/+/, '') || 'index.html';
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
await send('Page.navigate', { url: `${origin}/index.html` });
const ready = await waitFor(`document.getElementById('status')?.textContent.startsWith('Ready')`);
check(`PASSANT: the module loads in ${version.Browser}`, ready, await evaluate(`document.getElementById('status').textContent`));

const before = events.filter((e) => e.method === 'Network.requestWillBeSent').length;
await evaluate(`(() => { document.getElementById('addresses').value = ${JSON.stringify(`${P2TR}\n${P2WPKH}`)}; document.getElementById('check-offline').click(); return true; })()`);
await waitFor(`!document.getElementById('results').hidden`);
const rows = await evaluate(`[...document.querySelectorAll('#results tbody tr')].map((tr) => [...tr.children].slice(1, 3).map((td) => td.textContent))`);
check('PASSANT: the offline check fills the table', JSON.stringify(rows) === JSON.stringify([['p2tr', 'Key already visible'], ['p2wpkh', 'Check on the chain']]), JSON.stringify(rows));
const after = events.filter((e) => e.method === 'Network.requestWillBeSent').slice(before);
if (process.env.SMOKE_SHOT) {
  // A picture of the page after the offline check, at a laptop's width, for a person to look at.
  const width = Number(process.env.SMOKE_WIDTH) || 1280;
  await send('Emulation.setDeviceMetricsOverride', { width, height: 1100, deviceScaleFactor: 1, mobile: width < 600 });
  await sleep(200);
  const shot = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
  (await import('node:fs')).writeFileSync(process.env.SMOKE_SHOT, Buffer.from(shot.result.data, 'base64'));
}
check('NEUTRE: the offline check sends no request', after.length === 0, after.map((e) => e.params.request.url).join(' '));
const downloads = await evaluate(`getComputedStyle(document.getElementById('downloads')).display`);
check('NEUTRE: after the offline check there is nothing to download', downloads === 'none', downloads);

if (process.env.SMOKE_LIVE) {
  // One reading from a real server, with an address of BIP 84's test vectors: public, and no one's.
  await evaluate(`(() => { document.getElementById('addresses').value = ${JSON.stringify(P2WPKH)}; document.getElementById('understand').click(); document.getElementById('check-chain').click(); return true; })()`);
  const done = await waitFor(`/checked with|could not|not/.test(document.getElementById('status').textContent) && !document.getElementById('status').textContent.startsWith('Asking')`, 30_000);
  const live = await evaluate(`[document.getElementById('status').textContent, [...document.querySelectorAll('#results tbody tr td')].map((td) => td.textContent)]`);
  const asked = events.filter((e) => e.method === 'Network.requestWillBeSent').map((e) => new URL(e.params.request.url).origin);
  check('PASSANT (live): a reading from mempool.space fills the table', done && live[0].includes('checked with mempool.space'), JSON.stringify(live));
  check('NEUTRE (live): only the page and the chosen server were asked', asked.every((o) => o === origin || o === 'https://mempool.space'), [...new Set(asked)].join(' '));
}
// Console output of the page's own work, taken before the probe below (whose refusal the browser logs).
const consoleCalls = events.filter((e) => e.method === 'Runtime.consoleAPICalled' || e.method === 'Runtime.exceptionThrown');
const refused = await evaluate(`fetch('https://example.org/').then(() => 'answered', (e) => 'refused')`);
check('CASSANT: a request to an origin the CSP does not list is refused', refused === 'refused');

await evaluate(`(() => { document.getElementById('addresses').value = ${JSON.stringify(WIF)}; document.getElementById('check-offline').click(); return true; })()`);
await sleep(300);
const text = await evaluate(`document.body.innerText`);
const statusText = await evaluate(`document.getElementById('status').textContent`);
check('INVERSE: a private key is refused and not repeated', !text.includes(WIF) && statusText.length > 0 && (await evaluate(`document.getElementById('status').classList.contains('error')`)), statusText);

check('DÉRIVÉ: the page writes nothing to the console', consoleCalls.length === 0, consoleCalls.map((e) => e.method).join(' '));

ws.close();
stopChrome();
server.close();
rmSync(work, { recursive: true, force: true });
const failed = results.filter((ok) => !ok).length;
console.log(`web smoke: ${failed} failed, files served: ${[...new Set(served)].sort().join(', ')}`);
process.exit(failed ? 1 : 0);
