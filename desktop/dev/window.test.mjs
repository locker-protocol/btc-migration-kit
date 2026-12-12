// The custodian's window outside a browser (lot M4d), against the real bmk-api:
//
//   node --test desktop/dev/window.test.mjs      (after cargo build -p bmk-api -p bmk-custody;
//                                                 BMK_BIN_DIR names another folder of binaries)
//
//   PASSING  the development server serves the window and passes its calls to the kit: the demo's
//            policy is read, approved by two of three, and the demo's plan holds to it;
//   BREAKING  a path out of ui/, a file of a type the window has not, an encoded NUL, a POST elsewhere
//            than /rpc and a DELETE are refused; the server refuses to start without its arguments;
//   NEUTRAL   the files are served as they are on disk, under the window's own CSP; nothing serves the
//            cookie, and no answer carries it;
//   INVERSE  a call the kit refuses comes back as the API's JSON-RPC error, its code and message;
//   DERIVED   the window's helpers: counts in the singular and the plural, times in UTC, every event the
//            kit writes to the log read as a sentence; every icon the window names is drawn; no
//            style attribute in its code (its CSP allows none); its texts carry no em dash.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from 'node:fs';
import { request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { args, fileOf } from './serve.mjs';
import { writeDemo } from './demo.mjs';
import { ICONS } from '../ui/icons.js';
import { count, eventText, utc } from '../ui/app.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..', '..');
const UI = resolve(HERE, '..', 'ui');
const BIN = resolve(process.env.BMK_BIN_DIR ?? join(KIT, 'target', 'debug'));
for (const b of ['bmk-api', 'bmk-custody']) {
  if (!existsSync(join(BIN, b))) throw new Error(`${join(BIN, b)} is missing: cargo build -p bmk-api -p bmk-custody first`);
}

const work = mkdtempSync(join(tmpdir(), 'bmk-window-test-'));
const demo = writeDemo(join(BIN, 'bmk-custody'), join(work, 'demo'));
const file = (name) => readFileSync(join(demo.out, name), 'utf8');

/** Starts the development server; resolves with its origin and the process. */
function serve() {
  const child = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), '--log', join(work, 'audit.log')], { stdio: ['ignore', 'pipe', 'pipe'] });
  return new Promise((ok, ko) => {
    let out = '';
    child.on('exit', (code) => ko(new Error(`serve.mjs stopped (${code})`)));
    child.stdout.on('data', (b) => {
      out += b;
      const m = out.match(/window (http:\/\/127\.0\.0\.1:\d+)\//);
      if (m) ok({ origin: m[1], child });
    });
  });
}

/** One HTTP exchange: status, headers, body as text. */
function http(origin, method, path, body) {
  const u = new URL(origin);
  return new Promise((ok, ko) => {
    const r = request({ host: u.hostname, port: u.port, method, path, headers: body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {} }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => ok({ status: res.statusCode, headers: res.headers, body: Buffer.concat(parts).toString('utf8') }));
    });
    r.on('error', ko);
    r.end(body);
  });
}

const call = async (origin, method, params) => JSON.parse((await http(origin, 'POST', '/rpc', JSON.stringify({ jsonrpc: '2.0', id: 9, method, params }))).body);

const server = await serve();
test.after(() => {
  server.child.kill();
  rmSync(work, { recursive: true, force: true });
});

test('PASSING: the server serves the window and passes its calls to the kit: the demo policy approved, its plan held to it', async () => {
  const page = await http(server.origin, 'GET', '/');
  assert.equal(page.status, 200);
  assert.match(page.body, /<script type="module" src="app.js"><\/script>/);
  const info = await call(server.origin, 'getinfo', {});
  assert.equal(info.result.name, 'btc-migration-kit');
  assert.equal(info.result.writes_log, true);
  const p = await call(server.origin, 'custody_policy', { policy: file('policy.json'), approvals: file('approvals.jsonl') });
  assert.deepEqual(p.result.policy_quorum.approved_by, ['Treasury', 'Risk']);
  assert.equal(p.result.policy_quorum.met, true);
  assert.deepEqual(p.result.approvers.map((a) => a.name), ['Treasury', 'Risk', 'Operations']);
  const c = await call(server.origin, 'custody_check', { policy: file('policy.json'), approvals: file('approvals.jsonl'), plan: file('plan.json') });
  assert.equal(c.result.ok, true, JSON.stringify(c));
  assert.deepEqual(c.result.plan_quorum.approved_by, ['Treasury', 'Operations']);
  const log = await call(server.origin, 'log_verify', { policy: file('policy.json') });
  assert.equal(log.result.ok, true);
  assert.equal(log.result.events.at(-1).event.step, 'check');
});

test('BREAKING: a path out of ui/, an unknown type, an encoded NUL, a POST elsewhere and a DELETE are refused; arguments missing stop the server', async () => {
  for (const path of ['/../Cargo.toml', '/%2e%2e/%2e%2e/Cargo.toml', '/..%2f..%2fCargo.toml', '/fonts/../../dev/serve.mjs', '/index.html%00.js', '/%E0%A4%A', '/nothing.html']) {
    assert.equal((await http(server.origin, 'GET', path)).status, 404, path);
  }
  assert.equal(fileOf('/../../Cargo.toml'), null);
  assert.equal(fileOf('/app.json'), null, 'a type the window has not');
  assert.equal((await http(server.origin, 'POST', '/', '{}')).status, 404);
  assert.equal((await http(server.origin, 'DELETE', '/index.html')).status, 404);
  assert.throws(() => args(['--api', 'x']), /usage/);
  assert.throws(() => args(['--api', 'x', '--log', 'y', '--other', 'z']), /usage/);
  const r = spawnSync(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api')], { encoding: 'utf8' });
  assert.equal(r.status, 2);
  assert.match(r.stderr, /usage/);
});

test('NEUTRAL: the files are served as they are on disk under the window\'s CSP; nothing serves the cookie or carries it', async () => {
  const csp = readFileSync(join(UI, 'index.html'), 'utf8').match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)[1];
  for (const name of ['index.html', 'app.js', 'app.css', 'icons.js', 'logo.svg', 'vendor/qrcode-generator-2.0.4.mjs']) {
    const r = await http(server.origin, 'GET', `/${name}`);
    assert.equal(r.status, 200, name);
    assert.equal(r.body, readFileSync(join(UI, name), 'utf8'), name);
    assert.equal(r.headers['content-security-policy'], csp, name);
  }
  for (const path of ['/api.cookie', '/cookie', '/../api.cookie']) assert.equal((await http(server.origin, 'GET', path)).status, 404, path);
  const answers = [await call(server.origin, 'getinfo', {}), await call(server.origin, 'custody_policy', { policy: 'x' })];
  for (const a of answers) assert.doesNotMatch(JSON.stringify(a), /__cookie__/);
});

test('INVERSE: a call the kit refuses comes back as the API\'s error, its code and message', async () => {
  const a = await call(server.origin, 'custody_policy', { policy: file('plan.json') });
  assert.equal(a.error.code, -32003);
  assert.ok(a.error.message.length > 0);
  const b = await call(server.origin, 'no_such_method', {});
  assert.equal(b.error.code, -32601);
  const c = await call(server.origin, 'psbt', { plan: file('plan.json'), signer: 'coldcard-q', policy: file('policy.json'), approvals: file('approvals.jsonl').split('\n').slice(0, 2).join('\n') + '\n' });
  assert.equal(c.error.code, -32007, 'the plan without its approvals: nothing returned');
  assert.equal(c.result, undefined);
});

test('DERIVED: the helpers count, date and read every log event; every icon is drawn; no style attribute; no em dash', () => {
  assert.equal(count(1, 'entry', 'entries'), '1 entry');
  assert.equal(count(7, 'entry', 'entries'), '7 entries');
  assert.equal(count(2, 'input'), '2 inputs');
  assert.equal(count(1200, 'output'), '1,200 outputs');
  assert.equal(utc(0), '1970-01-01 00:00:00');
  assert.equal(utc(1797079896), '2026-12-12 12:51:36');
  // Every kind of event the kit writes (bmk, bmk-custody, the API) reads as a sentence, never as its code.
  const kinds = new Set();
  for (const dir of ['crates/bmk-custody/src', 'crates/bmk-custody/src/bin', 'crates/bmk-cli/src', 'crates/bmk-api/src', 'crates/bmk-ops/src']) {
    // approval.rs writes approvals (of a policy or a plan), not log events.
    for (const f of readdirSync(join(KIT, dir)).filter((x) => x.endsWith('.rs') && x !== 'approval.rs')) {
      for (const m of readFileSync(join(KIT, dir, f), 'utf8').matchAll(/"kind": "([a-z-]+)"/g)) kinds.add(m[1]);
    }
  }
  assert.deepEqual([...kinds].sort(), ['checkpoint', 'exported', 'finalized', 'plan-checked', 'psbts-written']);
  for (const kind of kinds) {
    const [what, tone] = eventText({ kind, ok: true });
    assert.notEqual(tone, 'warn', kind);
    assert.doesNotMatch(what, /-/, `${kind} read as a sentence`);
  }
  assert.deepEqual(eventText({ kind: 'plan-checked', ok: false, step: 'psbt', failed: [] }).slice(0, 2), ['plan refused', 'bad']);
  assert.equal(eventText({ kind: 'something-new' })[1], 'warn', 'an event the window does not know is shown as such');
  const code = readFileSync(join(UI, 'app.js'), 'utf8');
  const named = new Set();
  for (const m of code.matchAll(/(?:icon|head|metric)\('([a-z0-9-]+)'/g)) named.add(m[1]);
  for (const m of code.matchAll(/\['[a-z]+', '[^']+', '([a-z0-9-]+)'\]/g)) named.add(m[1]);
  for (const m of code.matchAll(/(?:good|bad|warn|info): '([a-z0-9-]+)'/g)) named.add(m[1]);
  assert.ok(named.size > 20, `${named.size} icons named`);
  for (const n of named) assert.ok(ICONS[n], `icon ${n} is drawn`);
  assert.doesNotMatch(code, /style:|\.style\b|setAttribute\('style'/, 'the CSP allows no style attribute');
  assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML/, 'no text is read as HTML');
  for (const f of ['app.js', 'app.css', 'index.html']) assert.doesNotMatch(readFileSync(join(UI, f), 'utf8'), new RegExp(String.fromCodePoint(0x2014)), f);
});
