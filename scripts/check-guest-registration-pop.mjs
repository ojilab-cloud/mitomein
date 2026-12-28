import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'vite';

// A single real CLI -> Broker-module interoperability check; no transport,
// registry, DB, external service, or replacement crypto implementation.
assert.equal(process.platform, 'linux');
const root = fileURLToPath(new URL('../', import.meta.url));
const built = spawnSync('cargo', ['build', '--locked', '--offline', '-p', 'mitomein'], { cwd: root, encoding: 'utf8' });
assert.equal(built.status, 0, built.stderr);
const binary = join(root, 'target/debug/mitomein');
const bundle = await build({
  configFile: false, logLevel: 'warn',
  build: { write: false, minify: false, lib: {
    entry: join(root, 'apps/broker/src/domain/hyperv-guest-registration-pop.ts'), formats: ['es'],
  } },
});
const bundles = Array.isArray(bundle) ? bundle : [bundle];
assert.equal(bundles.length, 1);
const chunks = bundles[0].output.filter(item => item.type === 'chunk');
assert.equal(chunks.length, 1);
const { verifyGuestRegistrationPoP: verify } = await import(`data:text/javascript;base64,${Buffer.from(chunks[0].code).toString('base64')}`);
const directory = mkdtempSync(join(tmpdir(), 'mitomein-registration-pop-'));
chmodSync(directory, 0o700);
const now = Math.floor(Date.now() / 1000);
const request = {
  brokerOrigin: 'https://broker.invalid', challenge: Buffer.alloc(32, 7).toString('base64url'),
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
  console.log('Guest registration PoP: real CLI/Broker interoperability, binding and rejection checks passed; no enrollment performed.');
} finally {
  rmSync(directory, { recursive: true, force: true });
}
