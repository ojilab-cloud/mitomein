import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// Offline: synthetic key readings and P-256 keys, real C# payload builder (Mono),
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
  const env = { MONO_PATH: libraries, MONO_CFG_DIR: join(mono, 'etc'), HOME: temporary, LC_ALL: 'C.UTF-8' };
  const fixture = join(temporary, 'SyntheticEnrollment.exe');
  const compiled = spawnSync(runtime, [join(libraries, 'mcs.exe'), '-langversion:5', '-platform:x64', '-warn:4', '-warnaserror',
    `-out:${fixture}`, ...['HyperVHostKeyInspection.cs', 'HyperVHostSetupPolicy.cs', 'service-wire/GuestRegistrationObservation.cs',
      'service-enrollment/HostRegistrationPayload.cs', 'service-enrollment/tests/SyntheticEnrollment.cs'].map(file => join(peer, file))],
  { env, encoding: 'utf8' });
  assert.equal(compiled.status, 0, String(compiled.error ?? compiled.stdout + compiled.stderr));
  const build = cases => {
    const input = cases.map(c => [c.origin, c.text, c.clock, c.blob, c.reading ?? 'none']
      .map(v => Buffer.from(String(v)).toString('base64')).join(' ')).join('\n') + '\n';
    const run = spawnSync(runtime, [fixture], { env, input, encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const lines = run.stdout.trimEnd().split('\n');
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
  const makeKey = async () => {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const point = Buffer.from(await crypto.subtle.exportKey('raw', pair.publicKey));
    // BCRYPT_ECCKEY_BLOB: "ECS1", the coordinate length, X and Y.
    const blob = Buffer.concat([Buffer.from('ECS1'), Buffer.from([32, 0, 0, 0]), point.subarray(1)]).toString('base64');
    return { pair, point, blob };
  };
  const sign = async (key, payload) => ({ payload: Buffer.from(payload).toString('base64url'), signature: Buffer.from(
    await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.pair.privateKey, payload)).toString('base64url') });
  const parse = line => {
    const [kind, payload, fingerprint, expiresAt] = line.split(' ');
    assert.equal(kind, 'payload', line);
    return { payload: Buffer.from(payload, 'base64'), fingerprint, expiresAt: Number(expiresAt) };
  };
  const register = async (packet, fingerprint) => (await post('', { ...packet, fingerprint, confirmedPhysicalTpm: true })).status;
  const registered = async () => (await db.prepare('SELECT count(*) AS n FROM hyperv_hosts').first()).n;

  const key = await makeKey(), otherKey = await makeKey(), challenge = await issue();
  const input = { origin, text: JSON.stringify(challenge), clock: now, blob: key.blob };

  // Refusals inside C#: nothing is produced to sign.
  const zeroBits = 'AEIMQUYcgkosw048', last = challenge.challenge.at(-1);
  const loose = challenge.challenge.slice(0, -1) + 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'[zeroBits.indexOf(last) * 4 + 1];
  const text = changes => ({ text: JSON.stringify({ ...challenge, ...changes }) });
  const refusals = {
    Configuration: ['', 'http://console.invalid', `${origin}/`, `${origin}:443`, 'https://Console.invalid', `${origin}\n`].map(value => ({ origin: value })),
    Challenge: [{ text: '' }, { text: `${input.text}\n` }, { text: `${input.text.slice(0, -1)},"extra":0}` },
      text({ brokerOrigin: otherOrigin }), { origin: otherOrigin }, text({ challenge: 'short' }), text({ challenge: loose }),
      text({ issuedAt: -1 }), text({ expiresAt: challenge.issuedAt }), text({ expiresAt: challenge.issuedAt + 301 }),
      text({ issuedAt: 9007199254740990, expiresAt: 9007199254740992 })],
    Clock: [{ clock: challenge.issuedAt - 1 }, { clock: challenge.expiresAt }, { clock: -1 }],
    Protection: ['nothing-read', 'provider-missing', 'provider-software', 'implementation-missing', 'implementation-software',
      'implementation-both', 'tpm-missing', 'tpm-1.2', 'name-missing', 'name-empty', 'name-algorithm', 'type-missing', 'type-user',
      'export-missing', 'export-allowed', 'usage-missing', 'usage-all', 'access-missing', 'access-other-service'].map(reading => ({ reading })),
    PublicKey: ['blob-missing', 'blob-short'].map(reading => ({ reading })),
  };
  const cases = Object.entries(refusals).flatMap(([refusal, changes]) => changes.map(change => ({ refusal, change })));
  for (const [index, line] of build(cases.map(({ change }) => ({ ...input, ...change }))).entries())
    assert.equal(line, `refused ${cases[index].refusal}`, `case ${index}: ${JSON.stringify(cases[index].change)}`);

  // Each Broker refusal below changes one thing while the same challenge stays live.
  const [goodLine, misconfiguredLine] = build([input, { ...input, origin: otherOrigin, ...text({ brokerOrigin: otherOrigin }) }]);
  const good = parse(goodLine), misconfigured = parse(misconfiguredLine);
  assert.equal(good.payload.toString(), JSON.stringify(['mitomein-hyperv-host-registration-v1', origin, challenge.challenge,
    challenge.issuedAt, challenge.expiresAt, key.point.toString('base64url'), HYPERV_PROTECTION_REPORT]));
  assert.equal(good.expiresAt, challenge.expiresAt);
  const packet = await sign(key, good.payload);
  assert.equal((await inspectPacket(JSON.stringify(packet), challenge)).fingerprint, good.fingerprint, 'Console must display the host fingerprint');

  for (const purpose of ['mitomein-hyperv-guest-observation-v1', 'mitomein-hyperv-host-evidence-v1']) {
    const payload = Buffer.from(JSON.stringify(JSON.parse(good.payload).with(0, purpose)));
    assert.equal(await register(await sign(key, payload), good.fingerprint), 409, purpose);
  }
  assert.equal(await register(await sign(key, misconfigured.payload), misconfigured.fingerprint), 409, 'another origin');
  const [otherLine] = build([{ ...input, blob: otherKey.blob }]);
  assert.equal(await register(packet, parse(otherLine).fingerprint), 409, 'another fingerprint');
  assert.equal(await register(await sign(otherKey, good.payload), good.fingerprint), 409, 'another signing key');
  assert.equal(await registered(), 0);

  now = challenge.expiresAt;
  assert.equal(await register(packet, good.fingerprint), 409, 'the deadline itself is expired');
  now = challenge.expiresAt - 1;
  assert.equal(await register(packet, good.fingerprint), 201, 'the unchanged packet must register before the deadline');
  assert.equal(await register(packet, good.fingerprint), 409, 'the challenge is spent');
  assert.equal(await registered(), 1);
  console.log(`Service enrollment: 1 generated payload registered by Broker, 7 altered, late or repeated submissions refused, ${cases.length} refusals in C#; synthetic only.`);
} finally {
  await mf?.dispose();
  await server?.close();
  rmSync(temporary, { recursive: true, force: true });
}
