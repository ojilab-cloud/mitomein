import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// Offline: real C# host registration signer (Mono) on a synthetic CNG with a published key,
// real Console packet reader, real Broker router and verifier (local D1).
assert.equal(process.platform, 'linux');
const [flag, mono, ...extra] = process.argv.slice(2);
assert(flag === '--mono-root' && mono && !extra.length, 'usage: check.mjs --mono-root <extracted Mono 6.8 root>');
const peer = fileURLToPath(new URL('../../', import.meta.url)), root = fileURLToPath(new URL('../../../../', import.meta.url));
const { Miniflare } = createRequire(join(root, 'apps/broker/package.json'))('miniflare');

const temporary = mkdtempSync(join(tmpdir(), 'mitomein-service-enrollment-'));
chmodSync(temporary, 0o700);
let server, mf;
try {
  const runtime = join(mono, 'usr/bin/mono-sgen'), libraries = join(mono, 'usr/lib/mono/4.5');
  const env = { MONO_PATH: libraries, LD_LIBRARY_PATH: join(mono, 'usr/lib'), MONO_CFG_DIR: join(mono, 'etc'), HOME: temporary, LC_ALL: 'C.UTF-8' };
  const cng = join(temporary, 'libfake.so'), fixture = join(temporary, 'SyntheticEnrollment.exe');
  const run = (command, args, options) => {
    const result = spawnSync(command, args, { encoding: 'utf8', ...options });
    assert.equal(result.status, 0, String(result.error ?? result.stdout + result.stderr));
    return result.stdout;
  };
  run('cc', ['-shared', '-fPIC', '-Wall', '-Wextra', '-Werror', '-o', cng, join(peer, 'service-signer/tests/fake-cng.c'), '-lcrypto']);
  run(runtime, [join(libraries, 'mcs.exe'), '-langversion:5', '-platform:x64', '-warn:4', '-warnaserror', `-out:${fixture}`,
    ...['HyperVHostKeyInspection.cs', 'HyperVHostSetupPolicy.cs', 'service-runtime/StopCode.cs',
      'service-runtime/ServiceLifecycle.cs', 'service-runtime/SigningWindow.cs',
      'service-wire/GuestRegistrationObservation.cs', 'service-signer/PlatformHostKey.cs',
      'service-enrollment/HostRegistrationPayload.cs', 'service-enrollment/HostRegistrationSigner.cs',
      'service-signer/tests/SyntheticIdentity.cs', 'service-signer/tests/SyntheticHostKey.cs',
      'service-signer/tests/SyntheticLifecycle.cs',
      'service-enrollment/tests/SyntheticEnrollment.cs'].map(file => join(peer, file))], { env });
  writeFileSync(`${fixture}.config`, `<configuration>${['fake', 'ncrypt.dll', 'bcrypt.dll', 'tbs.dll']
    .map(dll => `<dllmap dll="${dll}" target="${cng}"/>`).join('')}</configuration>`);
  const sign = cases => {
    const input = cases.map(c => [c.origin, c.fingerprint, c.text, c.clock, c.after ?? c.clock]
      .map(v => Buffer.from(String(v)).toString('base64')).join(' ')).join('\n') + '\n';
    const lines = run(runtime, [fixture], { env, input }).trimEnd().split('\n');
    assert.equal(lines.length, cases.length);
    return lines;
  };

  server = await createServer({
    root, configFile: false, logLevel: 'error', appType: 'custom', optimizeDeps: { noDiscovery: true },
    server: { middlewareMode: true, ws: false, hmr: false, watch: null },
  });
  const load = path => server.ssrLoadModule(path);
  const { createBroker } = await load('/apps/broker/src/app.ts');
  const { ConsoleLoginStore, hashCredential } = await load('/apps/broker/src/store/login.ts');
  const { HYPERV_PROTECTION_REPORT } = await load('/apps/broker/src/domain/hyperv-registration.ts');
  const { readMigrations, splitSql } = await load('/apps/broker/test/support/migrations.ts');
  const { inspectPacket } = await load('/apps/console/src/hyperv/api.ts');

  mf = new Miniflare({
    workers: [{ config: { name: 'service-enrollment', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'empty.js', modules: { 'empty.js': { type: 'esm', contents: 'export default {};' } } },
      env: { DB: { type: 'd1', id: 'isolated-service-enrollment' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
    cf: false, // The default downloads and caches this machine's connection details.
  });
  const db = await mf.getD1Database('DB');
  for (const migration of readMigrations()) await db.batch(splitSql(migration).map(sql => db.prepare(sql)));
  await db.prepare("INSERT INTO humans VALUES ('owner','https://op.invalid','subject')").run();

  const origin = 'https://console.invalid', otherOrigin = 'https://other.invalid';
  let now = Math.floor(Date.now() / 1000);
  const token = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  await new ConsoleLoginStore(db).createSession({ id: 'console', humanId: 'owner', expiresAt: now + 3600 }, await hashCredential(token));
  const broker = createBroker({ database: db, now: () => now, consoleLogin: { issuer: 'https://op.invalid', clientId: 'broker',
    clientSecret: 'synthetic', hostedDomain: 'example.invalid', algorithms: ['RS256'], consoleOrigin: origin,
    sessionLifetimeSeconds: 3600, loginLifetimeSeconds: 120 } });
  const post = (path, body) => broker.fetch(new Request(`${origin}/v1/console/hyperv/hosts${path}`, { method: 'POST',
    headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }));
  const issue = async () => {
    const response = await post('/challenges', {});
    assert.equal(response.status, 201);
    return response.json();
  };
  // The public example key of RFC 6979 A.2.5, the one inside fake-cng.c. Holding it here lets
  // each altered packet differ from the real one in a single item and still be signed correctly.
  const url = hex => Buffer.from(hex, 'hex').toString('base64url');
  const x = '60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6', y = '7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299';
  const algorithm = { name: 'ECDSA', namedCurve: 'P-256' };
  const hostKey = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: url(x), y: url(y),
    d: url('C9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721') }, algorithm, false, ['sign']);
  const otherKey = await crypto.subtle.generateKey(algorithm, false, ['sign', 'verify']);
  const hash = async point => Buffer.from(await crypto.subtle.digest('SHA-256', point)).toString('hex');
  const point = Buffer.from(`04${x}${y}`, 'hex'), fingerprint = await hash(point);
  const otherFingerprint = await hash(await crypto.subtle.exportKey('raw', otherKey.publicKey));
  const resign = async (key, payload) => ({ payload: Buffer.from(payload).toString('base64url'), signature: Buffer.from(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, Buffer.from(payload))).toString('base64url') });
  const register = async (packet, claimed = fingerprint) => (await post('', { ...packet, fingerprint: claimed, confirmedPhysicalTpm: true })).status;
  const registered = async () => (await db.prepare('SELECT count(*) AS n FROM hyperv_hosts').first()).n;

  const challenge = await issue();
  const input = { origin, fingerprint, text: JSON.stringify(challenge), clock: now };

  // Refusals inside C#: no packet is returned. Key conditions are covered by service-signer/tests.
  const zeroBits = 'AEIMQUYcgkosw048', last = challenge.challenge.at(-1);
  const loose = challenge.challenge.slice(0, -1) + 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[zeroBits.indexOf(last) * 4 + 1];
  const text = changes => ({ text: JSON.stringify({ ...challenge, ...changes }) });
  const refusals = {
    Configuration: ['', 'http://console.invalid', `${origin}/`, `${origin}:443`, 'https://Console.invalid', `${origin}\n`].map(value => ({ origin: value })),
    Challenge: [{ text: '' }, { text: `${input.text}\n` }, { text: `${input.text.slice(0, -1)},"extra":0}` },
      text({ brokerOrigin: otherOrigin }), { origin: otherOrigin }, text({ challenge: 'short' }), text({ challenge: loose }),
      text({ issuedAt: -1 }), text({ expiresAt: challenge.issuedAt }), text({ expiresAt: challenge.issuedAt + 301 }),
      text({ issuedAt: 9007199254740990, expiresAt: 9007199254740992 })],
    Clock: [{ clock: challenge.issuedAt - 1 }, { clock: challenge.expiresAt }, { clock: -1 }, { after: challenge.expiresAt }],
    'key PublicKey': [{ fingerprint: otherFingerprint }],
  };
  const cases = Object.entries(refusals).flatMap(([refusal, changes]) => changes.map(change => ({ refusal, change })));
  for (const [index, line] of sign(cases.map(({ change }) => ({ ...input, ...change }))).entries())
    assert.equal(line, `refused ${cases[index].refusal}`, `case ${index}: ${JSON.stringify(cases[index].change)}`);

  // Each Broker refusal below changes one thing while the same challenge stays live.
  const [good, misconfigured] = sign([input, { ...input, origin: otherOrigin, ...text({ brokerOrigin: otherOrigin }) }])
    .map(line => { assert.match(line, /^packet /); return line.slice(7); });
  const packet = JSON.parse(good), payload = Buffer.from(packet.payload, 'base64url').toString();
  assert.equal(payload, JSON.stringify(['mitomein-hyperv-host-registration-v1', origin, challenge.challenge,
    challenge.issuedAt, challenge.expiresAt, point.toString('base64url'), HYPERV_PROTECTION_REPORT]));
  assert.equal((await inspectPacket(good, challenge)).fingerprint, fingerprint, 'Console must accept the text and display the confirmed fingerprint');

  for (const purpose of ['mitomein-hyperv-guest-observation-v1', 'mitomein-hyperv-guest-registration-v1'])
    assert.equal(await register(await resign(hostKey, JSON.stringify(JSON.parse(payload).with(0, purpose)))), 409, purpose);
  assert.equal(await register(JSON.parse(misconfigured)), 409, 'another origin');
  assert.equal(await register(packet, otherFingerprint), 409, 'another fingerprint');
  assert.equal(await register(await resign(otherKey.privateKey, payload)), 409, 'another signing key');
  assert.equal(await registered(), 0);

  now = challenge.expiresAt;
  assert.equal(await register(packet), 409, 'the deadline itself is expired');
  now = challenge.expiresAt - 1;
  assert.equal(await register(packet), 201, 'the unchanged packet must register before the deadline');
  assert.equal(await register(packet), 409, 'the challenge is spent');
  assert.equal(await registered(), 1);
  console.log(`Service enrollment: 1 packet from the C# signer registered by Broker, 7 altered, late or repeated submissions refused, ${cases.length} refusals in C#; synthetic only.`);
} finally {
  await mf?.dispose();
  await server?.close();
  rmSync(temporary, { recursive: true, force: true });
}
