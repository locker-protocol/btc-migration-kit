#!/usr/bin/env node
// A custodian's files for the window's proofs and screenshots, from the migration vectors
// (vectors/migration, case wpkh-at-rest, network regtest): the report, the facts, the plan, the
// previous transactions, the signer's answer, the report after; and a policy of three approvers
// whose keys are test keys (32 times 0x11, 0x22, 0x33), signed by two of them, the plan approved by
// two. Test keys only: never send coins to these descriptors.
//
//   node desktop/dev/demo.mjs --custody target/debug/bmk-custody --out DIR

import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
export const APPROVERS = [
  ['Treasury', '11'],
  ['Risk', '22'],
  ['Operations', '33'],
];

export function demoCase() {
  const v = JSON.parse(readFileSync(join(ROOT, 'vectors/migration/migration-vectors-1.json'), 'utf8'));
  const c = v.cases.find((x) => x.id === 'wpkh-at-rest');
  if (!c) throw new Error('the vectors have no case wpkh-at-rest');
  return c;
}

export function writeDemo(custody, out) {
  const c = demoCase();
  mkdirSync(out, { recursive: true });
  const put = (name, text) => writeFileSync(join(out, name), text);
  put('descriptors.txt', `${c.descriptors.join('\n')}\n`);
  put('destination.txt', `${c.destination}\n`);
  put('facts.json', c.facts);
  put('report.json', c.report);
  put('plan.json', c.plan.text);
  put('prev.txt', `${c.prev_txs.join('\n')}\n`);
  c.answers[0].forEach((a, i) => put(`answer-0-${i + 1}.psbt.txt`, `${a}\n`));
  put('facts-after.json', c.after.facts);
  put('report-after.json', c.after.report);
  const run = (...args) => execFileSync(custody, args, { encoding: 'utf8' }).trim();
  const keys = APPROVERS.map(([name, byte]) => {
    const file = join(out, `${name.toLowerCase()}.key`);
    writeFileSync(file, `${byte.repeat(32)}\n`, { mode: 0o600 });
    chmodSync(file, 0o600);
    return { name, file, key: run('pubkey', '--secret-key-file', file) };
  });
  const policy = {
    format: 'custody-policy/1',
    network: c.network,
    limits: {
      max_sats_per_tx: 1000000,
      max_sats_per_batch: 5000000,
      max_feerate_sat_vb: 50,
      max_fee_sats_per_tx: 10000,
      windows_utc: [],
    },
    destinations: { allowed_descriptors: [c.destination] },
    approvals: { policy_quorum: 2, plan_quorum: 2, approvers: keys.map(({ name, key }) => ({ name, key })) },
  };
  put('policy.json', `${JSON.stringify(policy, null, 2)}\n`);
  const approvals = join(out, 'approvals.jsonl');
  for (const k of [keys[0], keys[1]]) run('approve', '--policy', join(out, 'policy.json'), '--secret-key-file', k.file, '--approvals', approvals);
  for (const k of [keys[0], keys[2]]) run('approve', '--plan', join(out, 'plan.json'), '--secret-key-file', k.file, '--approvals', approvals);
  return { out, policy, keys: keys.map(({ name, key }) => ({ name, key })) };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const a = process.argv.slice(2);
  const get = (k) => a[a.indexOf(`--${k}`) + 1];
  if (!a.includes('--custody') || !a.includes('--out')) {
    console.error('usage: demo.mjs --custody PATH --out DIR');
    process.exit(2);
  }
  const r = writeDemo(resolve(get('custody')), resolve(get('out')));
  console.log(`demo files in ${r.out}`);
}
