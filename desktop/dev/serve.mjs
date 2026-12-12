#!/usr/bin/env node
// The custodian's window in a browser, for development and for its proofs: serves desktop/ui on a
// loopback address and passes POST /rpc to a bmk-api it starts, with its cookie and an audit log.
// The calls reach the real kit; nothing here computes an answer.
//
//   node desktop/dev/serve.mjs --api target/debug/bmk-api --log audit.log [--port 0]
//
// Prints `window http://127.0.0.1:PORT/` once both servers listen. Stops the API when stopped.

import { spawn } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const UI = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'ui');
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};
const MAX_BODY = 300 << 20;

export function args(argv) {
  const out = { port: '0' };
  for (let i = 0; i < argv.length; i += 2) {
    const k = argv[i]?.replace(/^--/, '');
    if (!['api', 'log', 'port'].includes(k) || argv[i + 1] == null) throw new Error(`usage: serve.mjs --api PATH --log PATH [--port N] (at ${argv[i]})`);
    out[k] = argv[i + 1];
  }
  if (!out.api || !out.log) throw new Error('usage: serve.mjs --api PATH --log PATH [--port N]');
  return out;
}

/** The file of ui/ a path names, or null when it names none (no way out of ui/). */
export function fileOf(urlPath) {
  let p;
  try {
    p = decodeURIComponent(urlPath.split('?')[0]);
  } catch {
    return null;
  }
  if (p.includes('\0')) return null;
  if (p === '/' || p === '') p = '/index.html';
  const full = normalize(join(UI, p));
  if (!full.startsWith(UI + sep)) return null;
  return TYPES[extname(full)] ? full : null;
}

function startApi(bin, log, dir) {
  const cookie = join(dir, 'api.cookie');
  const child = spawn(bin, ['--listen', '127.0.0.1:0', '--cookie-file', cookie, '--log', log], { stdio: ['ignore', 'pipe', 'inherit'] });
  return new Promise((ok, ko) => {
    let out = '';
    child.on('exit', (code) => ko(new Error(`bmk-api stopped (exit ${code})`)));
    child.stdout.on('data', (b) => {
      out += b;
      const m = out.match(/listening on 127\.0\.0\.1:(\d+)/);
      if (m) ok({ child, port: Number(m[1]), credential: readFileSync(cookie, 'utf8').trim() });
    });
  });
}

function forward(api, body) {
  return new Promise((ok, ko) => {
    const r = request({
      host: '127.0.0.1', port: api.port, method: 'POST', path: '/',
      headers: { 'Content-Type': 'application/json', 'Content-Length': body.length, Authorization: `Basic ${Buffer.from(api.credential).toString('base64')}` },
    }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => ok({ status: res.statusCode, body: Buffer.concat(parts) }));
    });
    r.on('error', ko);
    r.end(body);
  });
}

async function main() {
  const a = args(process.argv.slice(2));
  const dir = mkdtempSync(join(tmpdir(), 'bmk-window-'));
  const api = await startApi(resolve(a.api), resolve(a.log), dir);
  const csp = readFileSync(join(UI, 'index.html'), 'utf8').match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1] ?? "default-src 'self'";
  const server = createServer((req, res) => {
    const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
    if (req.method === 'POST' && req.url === '/rpc') {
      const parts = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_BODY) req.destroy();
        else parts.push(c);
      });
      req.on('end', async () => {
        try {
          const r = await forward(api, Buffer.concat(parts));
          res.writeHead(r.status, { ...headers, 'Content-Type': 'application/json' }).end(r.body);
        } catch (e) {
          res.writeHead(502, headers).end(String(e.message));
        }
      });
      return;
    }
    const file = req.method === 'GET' ? fileOf(req.url ?? '/') : null;
    if (!file) return void res.writeHead(404, headers).end();
    let bytes;
    try {
      bytes = readFileSync(file);
    } catch {
      return void res.writeHead(404, headers).end();
    }
    res.writeHead(200, { ...headers, 'Content-Type': TYPES[extname(file)], 'Content-Security-Policy': csp }).end(bytes);
  });
  server.listen(Number(a.port), '127.0.0.1', () => {
    console.log(`window http://127.0.0.1:${server.address().port}/`);
  });
  const stop = () => {
    api.child.kill();
    rmSync(dir, { recursive: true, force: true });
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  api.child.on('exit', () => {
    rmSync(dir, { recursive: true, force: true });
    process.exit(1);
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`error: ${e.message}`);
    process.exit(2);
  });
}
