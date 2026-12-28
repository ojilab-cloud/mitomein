import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startWorkerd } from '../apps/broker/test/support/workerd.ts';

// Real CLI -> real Broker crypto in local workerd; no VM transport or enrollment.
assert.equal(process.platform, 'linux');
const root = fileURLToPath(new URL('../', import.meta.url));
const built = spawnSync('cargo', ['build', '--locked', '--offline', '-p', 'mitomein'], { cwd: root, encoding: 'utf8' });
assert.equal(built.status, 0, built.stderr);
const binary = join(root, 'target/debug/mitomein');
// Importing the existing sender must neither run its main nor create keys/connections.
const imported = spawnSync(process.execPath, ['--input-type=module', '-e',
  "await import('./scripts/hyperv-peer/guest-signed.mjs'); await import('./scripts/hyperv-peer/guest-link-once.mjs')"],
{ cwd: root, encoding: 'utf8', timeout: 5000 });
assert.equal(imported.status, 0);
assert.equal(imported.stdout, '');
assert.equal(imported.stderr, '');
const runtime = await startWorkerd(new URL('../apps/broker/test/guest-link-worker.mjs', import.meta.url), { env: {} });
const check = async (action, packet, context, extra = {}) => {
  const response = await runtime.dispatchFetch('https://local-guest-link.invalid/', { method: 'POST', redirect: 'manual',
    body: JSON.stringify({ action, packet, context, ...extra }) });
  if (response.status === 400) return undefined;
  assert.equal(response.status, 200);
  return (await response.json()) ?? undefined;
};
const verify = (packet, context) => check('pop', packet, context);
const directory = mkdtempSync(join(tmpdir(), 'mitomein-registration-pop-'));
chmodSync(directory, 0o700);
const now = Math.floor(Date.now() / 1000);
const request = {
  brokerOrigin: 'https://broker.invalid', challenge: randomBytes(32).toString('base64url'),
  issuedAt: now - 1, expiresAt: now + 240, host: 'host-registration-test', vm: 'vm-test', workload: 'workload-test',
};
const call = (action, input) => spawnSync(binary, ['guest-key', action, '--store-dir', directory], {
  input: JSON.stringify(input), encoding: 'utf8', env: { HOME: join(directory, 'unused-home'), XDG_RUNTIME_DIR: join(directory, 'unused-runtime') },
});
const reject = output => {
  assert.equal(output.status, 2);
  assert.equal(output.stdout, '');
  assert(!output.stderr.includes(request.challenge));
};
try {
  const onceScratch = join(directory, 'once-scratch');
  mkdirSync(onceScratch, { mode: 0o700 });
  const once = args => spawnSync(process.execPath, ['scripts/hyperv-peer/guest-link-once.mjs', ...args], {
    cwd: root, encoding: 'utf8', timeout: 15000, env: { ...process.env, TMPDIR: onceScratch },
  });
  const onceArgs = ['--vm', '12345678-1234-1234-1234-123456789abc', '--port', '50099'];
  const offline = once(['--offline-only', ...onceArgs]);
  assert.equal(offline.status, 0);
  assert.equal(offline.stderr, '');
  const ready = JSON.parse(offline.stdout);
  assert.equal(ready.result, 'trial-guest-link-offline-ready');
  assert.equal(ready.guestPossessionVerified, true);
  assert.equal(ready.transportAttempted, false);
  assert.equal(ready.observationVerified, false);
  for (const [key, value] of Object.entries(ready)) if (key !== 'result') assert.equal(typeof value, 'boolean');
  assert.deepEqual(readdirSync(onceScratch), [], 'offline-only must remove its temporary guest key');
  // None of these argument combinations permits transport; never test a valid send here.
  for (const args of [onceArgs, ['--send-once', ...onceArgs],
    ['--send-once', '--fingerprint', '0'.repeat(64), '--vm', onceArgs[1], '--port', '50098'],
    ['--send-once', '--fingerprint', 'invalid', ...onceArgs],
    ['--offline-only', '--send-once', '--fingerprint', '0'.repeat(64), ...onceArgs],
    ['--offline-only', '--vm', 'invalid', '--port', '50099']]) {
    const refused = once(args);
    assert.equal(refused.status, 1);
    assert.equal(refused.stdout, '');
    assert.deepEqual(JSON.parse(refused.stderr), {
      result: 'trial-guest-link-not-verified', transportAttempted: false, productRegistration: false,
    });
    assert.deepEqual(readdirSync(onceScratch), []);
  }
  reject(call('registration-pop', request));
  const keyPath = join(directory, 'mitomein-guest/identity');
  assert(!existsSync(keyPath), 'signing must not initialize a missing key');
  const initialized = call('init');
  assert.equal(initialized.status, 0);
  const publicInfo = JSON.parse(initialized.stdout);
  const stored = readFileSync(keyPath);
  const signed = call('registration-pop', request);
  assert.equal(signed.status, 0);
  assert.equal(signed.stderr, '');
  const packet = JSON.parse(signed.stdout);
  const context = { ...request, uid: process.getuid(), now };
  const result = await verify(packet, context);
  assert(result, 'real Rust signature must verify in the real Broker module');
  assert.equal(result.thumbprint, publicInfo.thumbprint);
  assert.deepEqual(result.publicJwk, publicInfo.publicJwk);
  assert.equal(result.uid, process.getuid());
  const guestThumbprint = publicInfo.thumbprint;
  const prepared = await check('prepare', packet, context, { guestThumbprint });
  const digest = createHash('sha256').update(JSON.stringify([
    'mitomein-hyperv-guest-link-trial-v1', packet.payload, packet.signature,
  ]), 'utf8').digest('hex');
  assert.equal(prepared.challenge, digest);
  const hostKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const publicPoint = Buffer.from(await crypto.subtle.exportKey('raw', hostKey.publicKey));
  // Pin is obtained from the separately held host public key, never the response.
  const fingerprint = createHash('sha256').update(publicPoint).digest('hex');
  const vm = '12345678-1234-1234-1234-123456789abc';
  // Re-sign through the real CLI with the VM selected independently by the verifier.
  const linkRequest = { ...request, vm };
  const linkContext = { ...context, vm };
  const linkedPacket = JSON.parse(call('registration-pop', linkRequest).stdout);
  const linkedDigest = (await check('prepare', linkedPacket, linkContext, { guestThumbprint })).challenge;
  const observe = async (challenge = linkedDigest, observedVm = vm, observedAt = now, lifetime = 60) => {
    const payload = Buffer.from(JSON.stringify(['mitomein-hyperv-host-evidence-v1', 'synthetic-probe-host',
      'synthetic-request-digest', challenge, observedVm, 'synthetic-run-generation',
      'synthetic-workload', 'synthetic-presenter-key', observedAt, observedAt + lifetime]));
    const signature = Buffer.from(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, hostKey.privateKey, payload));
    return JSON.stringify({ publicKey: publicPoint.toString('base64'), payload: payload.toString('base64'), signature: signature.toString('base64') });
  };
  const observation = await observe();
  const link = (p = linkedPacket, c = linkContext, extra = {}) => check('link', p, c,
    { guestThumbprint, observation, fingerprint, ...extra });
  const linked = await link();
  assert.equal(linked.result, 'trial-guest-link-verified');
  assert.equal(linked.vm, vm);
  assert.equal(linked.uidClaim, process.getuid());
  assert.equal(linked.guestThumbprint, guestThumbprint);
  assert.equal(linked.presenterPossessionVerified, true);
  assert.equal(linked.validUntil, now + 60);
  for (const field of ['hostObservedUid', 'relayExcluded', 'humanApprovalVerified', 'productRegistration', 'tpmProvenanceVerified'])
    assert.equal(linked[field], false, field);
  const tampered = JSON.parse(observation);
  const changedHostSignature = Buffer.from(tampered.signature, 'base64');
  changedHostSignature[0] ^= 1;
  tampered.signature = changedHostSignature.toString('base64');
  assert.equal(await link(linkedPacket, linkContext, { observation: JSON.stringify(tampered) }), undefined);
  for (const badObservation of [await observe(digest), await observe(linkedDigest, '22345678-1234-1234-1234-123456789abc'),
    await observe(linkedDigest, vm, now - 60), await observe(linkedDigest, vm, now + 6), await observe(linkedDigest, vm, now, 61)])
    assert.equal(await link(linkedPacket, linkContext, { observation: badObservation }), undefined);
  assert.equal(await link(linkedPacket, linkContext, { fingerprint: '0'.repeat(64) }), undefined);
  assert.equal(await link(linkedPacket, linkContext, { guestThumbprint: 'other-key' }), undefined);
  assert.equal(await link(linkedPacket, { ...linkContext, now: request.expiresAt }), undefined);
  assert.equal((await link(linkedPacket, { ...linkContext, now: request.expiresAt - 1 },
    { observation: await observe(linkedDigest, vm, request.expiresAt - 1) })).validUntil, request.expiresAt);
  const changedGuestSignature = Buffer.from(linkedPacket.signature, 'base64url');
  changedGuestSignature[0] ^= 1;
  assert.equal(await link({ ...linkedPacket, signature: changedGuestSignature.toString('base64url') }), undefined);
  const secondRequest = { ...linkRequest, challenge: randomBytes(32).toString('base64url') };
  const secondPacket = JSON.parse(call('registration-pop', secondRequest).stdout);
  const secondContext = { ...linkContext, challenge: secondRequest.challenge };
  assert(await verify(secondPacket, secondContext));
  assert.equal(await link(secondPacket, secondContext), undefined, 'another valid registration PoP must not reuse the observation');
  const otherDirectory = join(directory, 'other-key');
  mkdirSync(otherDirectory, { mode: 0o700 });
  const otherCall = action => spawnSync(binary, ['guest-key', action, '--store-dir', otherDirectory], {
    input: JSON.stringify(linkRequest), encoding: 'utf8', env: { HOME: join(directory, 'unused-home') },
  });
  assert.equal(otherCall('init').status, 0);
  const otherPacket = JSON.parse(otherCall('registration-pop').stdout);
  assert(await verify(otherPacket, linkContext), 'second key is a valid PoP, but not the expected guest key');
  assert.equal(await link(otherPacket), undefined);
  assert(!('humanId' in result) && !('osUser' in result) && !('status' in result));
  // This intentionally stateless verifier cannot authorize enrollment or consume a challenge.
  assert(await verify(packet, context));
  for (const [field, replacement] of Object.entries({
    brokerOrigin: 'https://other.invalid', challenge: Buffer.alloc(32, 8).toString('base64url'),
    issuedAt: now - 2, expiresAt: now + 239, host: 'other-host', vm: 'other-vm', uid: process.getuid() + 1, workload: 'other-workload',
    now: request.expiresAt,
  })) assert.equal(await verify(packet, { ...context, [field]: replacement }), undefined, field);
  const original = JSON.parse(Buffer.from(packet.payload, 'base64url').toString());
  // Fixed layout is the protocol contract, independent of the Rust serializer.
  assert.deepEqual(original.slice(0, 9), [
    'mitomein-hyperv-guest-registration-v1', request.brokerOrigin, request.challenge,
    request.issuedAt, request.expiresAt, request.host, request.vm, process.getuid(), request.workload,
  ]);
  assert.equal(original[9], publicInfo.publicJwk.pub);
  for (let index = 0; index < original.length; index++) {
    const changed = [...original];
    changed[index] = typeof changed[index] === 'number' ? changed[index] + 1 : `${changed[index]}x`;
    assert.equal(await verify({ ...packet, payload: Buffer.from(JSON.stringify(changed)).toString('base64url') }, context), undefined);
  }
  const signature = Buffer.from(packet.signature, 'base64url');
  signature[0] ^= 1;
  assert.equal(await verify({ ...packet, signature: signature.toString('base64url') }, context), undefined);
  assert.equal(await verify({ ...packet, thumbprint: 'wrong' }, context), undefined);
  assert.equal(await verify({ ...packet, payload: `${packet.payload}=` }, context), undefined);
  for (const input of [
    { ...request, payload: 'arbitrary bytes' }, { ...request, uid: process.getuid() + 1 },
    { ...request, challenge: 'not-a-challenge' }, { ...request, brokerOrigin: 'http://broker.invalid' },
    { ...request, expiresAt: now - 1 }, { ...request, expiresAt: now + 301 },
    { ...request, issuedAt: now + 100 }, { ...request, workload: '' },
    { ...request, host: 'x'.repeat(5000) },
  ]) reject(call('registration-pop', input));
  chmodSync(keyPath, 0o644);
  reject(call('registration-pop', request));
  assert.deepEqual(readFileSync(keyPath), stored, 'signing/rejection must not replace or repair the identity');
  assert(!Buffer.from(signed.stdout).includes(stored.subarray(9, 41)), 'secret seed must not appear in output');
  assert(!existsSync(join(directory, 'unused-home')) && !existsSync(join(directory, 'unused-runtime')));
  console.log('Guest registration PoP/link: real CLI/Broker workerd crypto, pinned synthetic observations and rejection checks passed; no VM transport or enrollment.');
} finally {
  await runtime.dispose();
  rmSync(directory, { recursive: true, force: true });
}
