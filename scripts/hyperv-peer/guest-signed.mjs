#!/usr/bin/env node
import { createHash, randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { parseArgs } from 'node:util';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { verifyHypervHostEvidence } from '../../apps/broker/src/domain/hyperv-host-evidence.ts';

const verified = (value) => ({ status: 'verified', value });
const bindingFor = (challenge) => ({ requestDigest: 'synthetic-request-digest', challenge,
  workload: 'synthetic-workload', presenterKeyRef: 'synthetic-presenter-key' });

function decode(value, length) {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    throw new Error('Invalid base64 response');
  const bytes = Buffer.from(value, 'base64');
  if ((length !== undefined && bytes.length !== length) || bytes.length === 0 || bytes.length > 2048)
    throw new Error('Invalid response length');
  return bytes;
}

/** Pin from an independent operator channel, never from the socket response. */
export async function verifyResponse(response, fingerprint, challenge, now = Math.floor(Date.now() / 1000)) {
  if (!/^[0-9a-f]{64}$/.test(fingerprint) || !/^[0-9a-f]{64}$/.test(challenge))
    throw new Error('Expected a lowercase SHA-256 fingerprint and a fresh challenge');
  if (typeof response !== 'string' || Buffer.byteLength(response) > 4096) throw new Error('Oversized response');
  const envelope = JSON.parse(response);
  const publicKey = decode(envelope.publicKey, 65);
  if (publicKey[0] !== 4 || createHash('sha256').update(publicKey).digest('hex') !== fingerprint)
    throw new Error('Independent public-point fingerprint does not match');
  const received = { payload: decode(envelope.payload), signature: decode(envelope.signature, 64) };
  const registered = verified({ host: 'synthetic-probe-host', publicKey });
  const binding = bindingFor(challenge);
  const result = await verifyHypervHostEvidence(received, registered, verified(binding));
  if (result.status !== 'verified') throw new Error('#130 rejected the signed observation');
  const value = result.value;
  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value.vm)
    || value.vm === '00000000-0000-0000-0000-000000000000'
    || value.runGeneration !== 'synthetic-run-generation'
    || value.validUntil !== value.observedAt + 60 || value.observedAt > now + 5 || value.validUntil <= now)
    throw new Error('Unexpected trial fields or expired observation; check both clocks');
  const changed = new Uint8Array(received.payload);
  changed[0] ^= 1;
  if ((await verifyHypervHostEvidence({ ...received, payload: changed }, registered, verified(binding))).status !== 'unavailable')
    throw new Error('#130 accepted a modified payload');
  const otherChallenge = (challenge[0] === '0' ? '1' : '0') + challenge.slice(1);
  if ((await verifyHypervHostEvidence(received, registered, verified({ ...binding, challenge: otherChallenge }))).status !== 'unavailable')
    throw new Error('#130 accepted the wrong challenge');
  return { result: 'trial-pinned-observation-verified', vm: value.vm, observedAt: value.observedAt,
    modifiedPayloadRejected: true, wrongChallengeRejected: true, syntheticIdentityAndGeneration: true,
    presenterPossessionVerified: false, productRegistration: false, tpmProvenanceVerified: false };
}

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

if (process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url) {
  main().catch((error) => { console.error(`NOT VERIFIED: ${error.message}`); process.exitCode = 1; });
}
