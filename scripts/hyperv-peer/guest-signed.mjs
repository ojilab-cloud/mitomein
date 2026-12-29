#!/usr/bin/env node
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { parseArgs } from 'node:util';
import { fileURLToPath } from 'node:url';
import { resolve } from 'node:path';
import { verifyResponse } from './verify-trial.mjs';
export { verifyResponse } from './verify-trial.mjs';

async function main() {
  const { values } = parseArgs({ options: { fingerprint: { type: 'string' }, port: { type: 'string', default: '50098' },
    timeout: { type: 'string', default: '15' }, help: { type: 'boolean' } } });
  if (values.help) {
    console.log('Node 24: node scripts/hyperv-peer/guest-signed.mjs --fingerprint <independently received lowercase SHA-256> [--port 50098] [--timeout 15]');
    return;
  }
  if (!/^[0-9a-f]{64}$/.test(values.fingerprint ?? '')) throw new Error('--fingerprint is required before connecting');
  for (const [name, low, high] of [['port', 49152, 65535], ['timeout', 1, 120]]) {
    if (!/^\d+$/.test(values[name]) || Number(values[name]) < low || Number(values[name]) > high)
      throw new Error(`Invalid --${name}`);
  }
  const challenge = randomBytes(32).toString('hex');
  const child = spawnSync('python3', [fileURLToPath(new URL('./guest.py', import.meta.url)), '--signed-challenge', challenge,
    '--port', values.port, '--timeout', values.timeout], { encoding: 'utf8', maxBuffer: 8192, timeout: (Number(values.timeout) + 2) * 1000 });
  if (child.error || child.status !== 0) throw new Error('One-shot guest transport failed; no retry. ' + (child.error?.message ?? child.stderr));
  console.log(JSON.stringify(await verifyResponse(child.stdout, values.fingerprint, challenge)));
}

if (process.argv[1] && fileURLToPath(import.meta.url) === resolve(process.argv[1])) {
  main().catch(() => { console.error('NOT VERIFIED: trial failed; no retry.'); process.exitCode = 1; });
}
