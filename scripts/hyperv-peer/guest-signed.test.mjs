import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, randomBytes } from 'node:crypto';
import { verifyResponse } from './guest-signed.mjs';

// Only the Linux adapter is exercised here; this is not a CNG or Hyper-V test.
async function observation() {
  const keys = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
  const publicKey = Buffer.from(await crypto.subtle.exportKey('raw', keys.publicKey));
  const challenge = randomBytes(32).toString('hex');
  const fields = ['mitomein-hyperv-host-evidence-v1', 'synthetic-probe-host', 'synthetic-request-digest', challenge,
    '12345678-1234-1234-1234-123456789abc', 'synthetic-run-generation', 'synthetic-workload', 'synthetic-presenter-key', 100, 160];
  const sign = async (values) => {
    const payload = Buffer.from(JSON.stringify(values));
    const signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, payload));
    return JSON.stringify({ publicKey: publicKey.toString('base64'), payload: payload.toString('base64'), signature: signature.toString('base64') });
  };
  return { challenge, fields, sign, fingerprint: createHash('sha256').update(publicKey).digest('hex'), response: await sign(fields) };
}

test('pinned observation passes the actual #130 and its two negative probes', async () => {
  const input = await observation();
  const result = await verifyResponse(input.response, input.fingerprint, input.challenge, 110);
  assert.equal(result.vm, input.fields[4]);
  assert.equal(result.modifiedPayloadRejected, true);
  assert.equal(result.wrongChallengeRejected, true);
  assert.equal(result.productRegistration, false);
});

test('unmatched independent pin, absent pin, wrong challenge and altered payload fail', async () => {
  const input = await observation();
  const other = await observation();
  await assert.rejects(verifyResponse(input.response, other.fingerprint, input.challenge, 110), /fingerprint does not match/);
  await assert.rejects(verifyResponse(input.response, '', input.challenge, 110), /fingerprint/);
  await assert.rejects(verifyResponse(input.response, input.fingerprint, other.challenge, 110), /#130 rejected/);
  const altered = JSON.parse(input.response);
  const bytes = Buffer.from(altered.payload, 'base64');
  bytes[10] ^= 1;
  altered.payload = bytes.toString('base64');
  await assert.rejects(verifyResponse(JSON.stringify(altered), input.fingerprint, input.challenge, 110), /#130 rejected/);
});

test('expired, future and nontrial generation observations fail even with a valid signature', async () => {
  const input = await observation();
  await assert.rejects(verifyResponse(input.response, input.fingerprint, input.challenge, 160), /expired/);
  await assert.rejects(verifyResponse(input.response, input.fingerprint, input.challenge, 94), /clocks/);
  const fields = [...input.fields];
  fields[5] = 'claimed-real-generation';
  await assert.rejects(verifyResponse(await input.sign(fields), input.fingerprint, input.challenge, 110), /trial fields/);
});
