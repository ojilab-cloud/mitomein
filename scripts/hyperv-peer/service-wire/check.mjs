import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// Offline: synthetic guest identity (real CLI), synthetic host key (Web Crypto),
// real C# payload builder (Mono), real Broker matcher and registry (SQLite).
assert.equal(process.platform, 'linux');
const [flag, mono, ...extra] = process.argv.slice(2);
assert(flag === '--mono-root' && mono && !extra.length, 'usage: check.mjs --mono-root <extracted Mono 6.8 root>');
const here = fileURLToPath(new URL('./', import.meta.url)), root = fileURLToPath(new URL('../../../', import.meta.url));
const matcher = 'apps/broker/src/domain/hyperv-guest-observation.ts';
// #148 is not merged into this base. Use its exact blob until the file exists here.
const reviewed = '57cd17e631ffa188e1c0e7e565be2e05e12bab65';
const local = existsSync(join(root, matcher));
const matcherSource = local ? undefined : execFileSync('git', ['show', `${reviewed}:${matcher}`], { cwd: root, encoding: 'utf8' });

const temporary = mkdtempSync(join(tmpdir(), 'mitomein-service-wire-'));
chmodSync(temporary, 0o700);
let server, db;
try {
  const runtime = join(mono, 'usr/bin/mono-sgen'), libraries = join(mono, 'usr/lib/mono/4.5');
  const env = { MONO_PATH: libraries, MONO_CFG_DIR: join(mono, 'etc'), HOME: temporary, LC_ALL: 'C.UTF-8' };
  const fixture = join(temporary, 'SyntheticFixture.exe');
  const compiled = spawnSync(runtime, [join(libraries, 'mcs.exe'), '-langversion:5', '-warn:4', '-warnaserror', `-out:${fixture}`,
    join(here, 'GuestRegistrationObservation.cs'), join(here, 'SyntheticFixture.cs')], { env, encoding: 'utf8' });
  assert.equal(compiled.status, 0, String(compiled.error ?? compiled.stdout + compiled.stderr));
  const observe = cases => {
    const input = cases.map(c => [c.origin, c.host, c.accepted, c.inventory, c.state, c.before, c.after, c.payload, c.signature,
      c.approvedVm, c.approvedChallenge, c.approvedIssuedAt, c.approvedExpiresAt]
      .map(v => Buffer.from(String(v)).toString('base64')).join(' ')).join('\n') + '\n';
    const run = spawnSync(runtime, [fixture], { env, input, encoding: 'utf8' });
    assert.equal(run.status, 0, run.stderr);
    const lines = run.stdout.trimEnd().split('\n');
    assert.equal(lines.length, cases.length);
    return lines;
  };

  const built = spawnSync('cargo', ['build', '--locked', '--offline', '-p', 'mitomein'], { cwd: root, encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const guest = (action, input) => {
    const run = spawnSync(join(root, 'target/debug/mitomein'), ['guest-key', action, '--store-dir', temporary],
      { input: JSON.stringify(input ?? {}), encoding: 'utf8', env: { HOME: join(temporary, 'unused') } });
    assert.equal(run.status, 0, `guest-key ${action} failed`);
    return JSON.parse(run.stdout);
  };
  const { thumbprint } = guest('init');

  server = await createServer({
    root, configFile: false, logLevel: 'error', appType: 'custom', optimizeDeps: { noDiscovery: true },
    server: { middlewareMode: true, ws: false, hmr: false, watch: null },
    plugins: local ? [] : [{
      name: 'reviewed-matcher', enforce: 'pre',
      resolveId: id => id === `/${matcher}` ? join(root, matcher) : undefined,
      load: id => id === join(root, matcher) ? matcherSource : undefined,
    }],
  });
  const { matchGuestRegistrationObservation: match } = await server.ssrLoadModule(`/${matcher}`);
  const { HypervRegistry } = await server.ssrLoadModule('/apps/broker/src/store/hyperv-registry.ts');
  const { migratedSqlite, sqliteAdapter } = await server.ssrLoadModule('/apps/broker/test/support/sqlite.ts');

  db = migratedSqlite();
  db.prepare('INSERT INTO humans VALUES (?,?,?)').run('human', 'https://op.invalid', 'subject');
  const unavailable = async () => ({ status: 'unavailable', reason: 'No enrollment authority' });
  const registry = new HypervRegistry(sqliteAdapter(db), { verifyHost: unavailable, verifyGuest: unavailable, verifyRemoval: unavailable });

  const now = Math.floor(Date.now() / 1000), vm = crypto.randomUUID(), otherVm = crypto.randomUUID();
  const prepare = async (host, workload, brokerOrigin) => {
    const hostKey = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const point = Buffer.from(await crypto.subtle.exportKey('raw', hostKey.publicKey)).toString('base64url');
    db.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').run(host, 'human', point, 1);
    const request = { brokerOrigin, challenge: Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url'),
      issuedAt: now - 30, expiresAt: now + 270, host, vm, workload };
    const pop = guest('registration-pop', request);
    return { pop, hostKey, target: { ...request, humanId: 'human', uid: process.getuid(), thumbprint },
      input: { origin: brokerOrigin, host, accepted: vm, inventory: vm, state: 'Running', before: now, after: now,
        payload: pop.payload, signature: pop.signature,
        approvedVm: vm, approvedChallenge: request.challenge, approvedIssuedAt: request.issuedAt, approvedExpiresAt: request.expiresAt } };
  };
  const verify = async (f, payload, clock) => {
    const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, f.hostKey.privateKey, payload));
    return match({ pop: f.pop, observation: { payload, signature }, target: f.target }, { registry, now: () => clock });
  };
  const bytes = line => {
    assert.match(line, /^payload /);
    return new Uint8Array(Buffer.from(line.slice(8), 'base64'));
  };

  const plain = await prepare(crypto.randomUUID(), 'workload-test', 'https://broker.invalid');
  // Quotes and backslashes are permitted identifiers and must survive Rust -> C# -> Broker.
  const escaped = await prepare('parent"\\id', 'work"\\load', 'https://broker.invalid:8443');
  for (const f of [plain, escaped]) {
    const { issuedAt, expiresAt } = f.target;
    const instants = [[issuedAt, issuedAt], [now, now + 1], [expiresAt - 1, expiresAt - 1]];
    const lines = observe(instants.map(([before, after]) => ({ ...f.input, before, after })));
    for (const [index, [observedAt, clock]] of instants.entries()) {
      const payload = bytes(lines[index]);
      const popDigest = createHash('sha256').update(JSON.stringify(
        ['mitomein-hyperv-guest-pop-digest-v1', f.pop.payload, f.pop.signature])).digest('hex');
      assert.equal(Buffer.from(payload).toString(), JSON.stringify(['mitomein-hyperv-guest-observation-v1', f.target.brokerOrigin,
        f.target.host, vm, f.target.challenge, popDigest, observedAt, expiresAt]));
      const result = await verify(f, payload, clock);
      assert(result, 'the real Broker matcher must accept the generated payload');
      assert.deepEqual([result.kind, result.host, result.vm, result.workload, result.thumbprint, result.popDigest, result.observedAt, result.validUntil],
        ['guest-registration-observation-match', f.target.host, vm, f.target.workload, thumbprint, popDigest, observedAt, expiresAt]);
      assert.equal(await verify(f, payload, expiresAt), undefined, 'the generated deadline must expire at Broker');
    }
  }
  // Same VM and key, but a payload for one challenge/parent cannot support the other PoP.
  const [plainLine] = observe([plain.input]);
  assert.equal(await verify(escaped, bytes(plainLine), now), undefined);

  const { input, target } = plain;
  const original = JSON.parse(Buffer.from(input.payload, 'base64url'));
  const zero = '00000000-0000-0000-0000-000000000000';
  const encode = text => Buffer.from(text).toString('base64url');
  const changed = (index, value) => ({ payload: encode(JSON.stringify(original.with(index, value))) });
  const trailingBits = text => text.slice(0, -1) + 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'['AEIMQUYcgkosw048'.indexOf(text.at(-1)) * 4 + 1];
  // A 32-byte challenge leaves two unused bits, so this decodes to the same bytes.
  const looseChallenge = trailingBits(target.challenge);
  assert.deepEqual(Buffer.from(looseChallenge, 'base64url'), Buffer.from(target.challenge, 'base64url'));
  const unsafeTimes = { before: 9007199254740992, after: 9007199254740992,
    payload: encode(JSON.stringify(original.with(3, 9007199254740992).with(4, 9007199254740994))) };
  const refusals = {
    Configuration: [{ origin: '' }, { origin: 'http://broker.invalid' }, { origin: 'https://broker.invalid/' }, { origin: 'https://broker.invalid\n' },
      { origin: 'https://Broker.invalid' }, { origin: 'https://user@broker.invalid' }, { origin: 'https://broker.invalid:443' },
      { origin: 'https://broker.invalid:65536' }, { origin: 'https://127.1' }, { origin: 'https://broker.invalid?x' },
      { host: '' }, { host: 'a b' }, { host: 'é' }, { host: 'x'.repeat(257) }, { host: `${input.host}\n` },
      { approvedVm: zero }, { approvedChallenge: '' }, { approvedChallenge: looseChallenge }, { approvedChallenge: `${target.challenge}\n` },
      { approvedIssuedAt: -1 }, { approvedIssuedAt: target.expiresAt }, { approvedIssuedAt: target.expiresAt - 301 }],
    Request: [{ payload: '' }, { payload: `${input.payload}=` }, { payload: `${input.payload}\n` },
      { signature: '' }, { signature: input.signature.slice(4) }, { signature: `${input.signature}=` },
      { payload: encode(' ' + JSON.stringify(original)) }, { payload: encode(JSON.stringify(original) + '\n') },
      { payload: encode(JSON.stringify([...original, 0])) }, { payload: encode(JSON.stringify(original.slice(0, 9))) },
      { payload: encode(JSON.stringify(original).replace('workload', '\\u0077orkload')) }, changed(8, 'é'),
      // #146 trial, runtime evidence and this service's own output are different purposes.
      ...['mitomein-hyperv-guest-link-trial-v1', 'mitomein-hyperv-host-evidence-v1', 'mitomein-hyperv-guest-observation-v1'].map(v => changed(0, v)),
      changed(2, 'short'), changed(2, looseChallenge), changed(3, String(target.issuedAt)), changed(3, target.issuedAt + 0.5), changed(3, -1),
      changed(3, target.expiresAt), changed(3, target.expiresAt - 301), unsafeTimes,
      changed(7, 4294967296), changed(8, ''), changed(8, 'x'.repeat(257)), changed(9, original[9].slice(4))],
    Target: [{ origin: 'https://other.invalid' }, { host: 'other-parent' }, { accepted: otherVm }, { accepted: otherVm, inventory: otherVm },
      { accepted: zero, inventory: zero, ...changed(6, zero) }, changed(1, 'https://other.invalid'), changed(5, 'other-parent'),
      changed(6, otherVm), changed(6, `{${vm}}`), changed(6, `${vm.slice(0, 35)}X`)],
    // A well-formed PoP from a running VM is still refused unless exactly this challenge was approved for it.
    Approval: [{ approvedVm: otherVm }, { accepted: otherVm, inventory: otherVm, ...changed(6, otherVm) },
      { approvedChallenge: escaped.target.challenge }, changed(2, escaped.target.challenge),
      { approvedIssuedAt: target.issuedAt + 1 }, changed(3, target.issuedAt + 1),
      { approvedExpiresAt: target.expiresAt - 1 }, changed(4, target.expiresAt - 1)],
    Clock: [{ before: target.issuedAt - 1 }, { before: target.expiresAt, after: target.expiresAt }, { after: now - 1 },
      { after: target.expiresAt }, { before: -1 }],
    Inventory: [{ inventory: otherVm }, { inventory: 'absent' }, ...['Off', 'Paused', 'Saved', 'running', 'Running ', ''].map(state => ({ state }))],
  };
  const cases = Object.entries(refusals).flatMap(([refusal, changes]) => changes.map(change => ({ refusal, change })));
  const lines = observe(cases.map(({ change }) => ({ ...input, ...change })));
  for (const [index, { refusal, change }] of cases.entries())
    // Only a request that is approved and current may cause an inventory lookup.
    assert.equal(lines[index], `refused ${refusal} ${Number(refusal === 'Inventory' || refusal === 'Clock' && !('before' in change))}`, `${refusal} case ${index}: ${Object.keys(change)}`);

  for (const table of ['hyperv_guests', 'hyperv_registration_actions', 'grants', 'issuances'])
    assert.equal(db.prepare(`SELECT count(*) AS n FROM ${table}`).get().n, 0);
  console.log(`Service wire: 6 generated payloads matched by Broker (${local ? 'working tree' : reviewed.slice(0, 7)}), ${cases.length} refusals; synthetic only, nothing registered.`);
} finally {
  db?.close();
  await server?.close();
  rmSync(temporary, { recursive: true, force: true });
}
