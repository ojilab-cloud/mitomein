import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmodSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';

// Offline: synthetic guest and host keys (Web Crypto), real C# payload builder (Mono),
// real Broker request verifier with its product path and purpose, and registry (SQLite).
// Run and login generations are synthetic.
assert.equal(process.platform, 'linux');
const [flag, mono, ...extra] = process.argv.slice(2);
assert(flag === '--mono-root' && mono && !extra.length, 'usage: check.mjs --mono-root <extracted Mono 6.8 root>');
const here = fileURLToPath(new URL('./', import.meta.url)), root = fileURLToPath(new URL('../../../../', import.meta.url));

const temporary = mkdtempSync(join(tmpdir(), 'mitomein-service-binding-'));
chmodSync(temporary, 0o700);
let server, db;
try {
  const runtime = join(mono, 'usr/bin/mono-sgen'), libraries = join(mono, 'usr/lib/mono/4.5');
  const env = { MONO_PATH: libraries, MONO_CFG_DIR: join(mono, 'etc'), HOME: temporary, LC_ALL: 'C.UTF-8' };
  const fixture = join(temporary, 'SyntheticBinding.exe');
  const compiled = spawnSync(runtime, [join(libraries, 'mcs.exe'), '-langversion:5', '-platform:x64', '-warn:4', '-warnaserror', `-out:${fixture}`,
    join(here, '../GuestRuntimeBinding.cs'), join(here, 'SyntheticBinding.cs')], { env, encoding: 'utf8' });
  assert.equal(compiled.status, 0, String(compiled.error ?? compiled.stdout + compiled.stderr));
  const bind = cases => {
    const input = cases.map(c => [c.host, c.guest, c.vm, c.workload, c.key, c.accepted, c.body, c.deadline, c.generation, c.generationAfter,
      c.login, c.loginAfter, c.change, c.fault, c.inventory, c.before, c.after, c.answered].map(v => Buffer.from(typeof v === 'number' ? String(v) : v).toString('base64')).join(' ')).join('\n') + '\n';
    const run = spawnSync(runtime, [fixture], { env, input, encoding: 'utf8' });
    assert.equal(run.status, 0, `fixture exit ${run.status}: ${run.stderr}`);
    const lines = run.stdout.trimEnd().split('\n');
    assert.equal(lines.length, cases.length);
    return lines;
  };

  server = await createServer({ root, configFile: false, logLevel: 'error', appType: 'custom', optimizeDeps: { noDiscovery: true },
    server: { middlewareMode: true, ws: false, hmr: false, watch: null } });
  const load = path => server.ssrLoadModule(`/apps/broker/${path}`);
  const { verifyHypervRequest, hypervRequestTrial } = await load('src/http/hyperv-request.ts');
  const { hypervGuestUses: { credential: product, challenge: challengeUse } } = await load('src/http/hyperv-guest.ts');
  const { canonicalJson } = await load('src/domain/request-content.ts');
  const { createSigner } = await load('test/support/signer.ts');
  const { migratedSqlite, sqliteAdapter } = await load('test/support/sqlite.ts');

  const now = Math.floor(Date.now() / 1000), generation = 'synthetic-run-"1\\';
  const random = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64url');
  const login = random(), nextLogin = random();
  const configuration = { publicOrigin: 'https://broker.example', clockSkewSeconds: 0, maxValiditySeconds: 60 };
  db = migratedSqlite();
  db.prepare('INSERT INTO humans VALUES (?,?,?)').run('owner', 'https://op.invalid', 'subject');

  const prepare = async (host, guest, workload, operation = {}) => {
    const signer = await createSigner(), vm = crypto.randomUUID(), challenge = random();
    // One physical host has one registration, so each synthetic parent gets its own key.
    const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const point = Buffer.from(await crypto.subtle.exportKey('raw', key.publicKey)).toString('base64url');
    db.prepare('INSERT INTO hyperv_hosts VALUES (?,?,?,?,NULL)').run(host, 'owner', point, 1);
    db.prepare('INSERT INTO hyperv_guests VALUES (?,?,?,?,?,?,?,?,NULL)')
      .run(guest, host, vm, '1000', workload, JSON.stringify(signer.publicJwk), signer.keyId, 1);
    const document = { purpose: product.purpose, host, guest, challenge, operation: {
      context: { request: random(), delegator: { kind: 'human', id: 'owner' }, delegatee: workload, recipient: workload, useMode: 'direct' },
      permissions: ['contents', 'metadata'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` })),
      ttl: 20, redelegates: false, parentId: null, approvalId: null, ...operation } };
    const body = canonicalJson(document);
    return { signer, key, document, body, input: { host, guest, vm, workload, key: signer.keyId, accepted: vm, body, deadline: now + 45,
      generation, generationAfter: generation, login, loginAfter: login, change: 'never', fault: 'none', inventory: vm,
      before: now, after: now, answered: now } };
  };
  const payloadOf = line => {
    assert.match(line, /^payload \S+ glrtigltcglts$/);
    return new Uint8Array(Buffer.from(line.split(' ')[1], 'base64'));
  };
  // The guest signs `body` for `signedFor` and Broker receives it as `use`; the host evidence may
  // concern other bytes. Defaults are the valid request, so each refusal changes only what it names.
  const verify = async (f, payload, { body = f.body, challenge = f.document.challenge, signer = f.signer, key = f.key,
    use = product, signedFor = use } = {}) => {
    const signature = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key.privateKey, payload));
    const signed = await signer.sign(now, { method: 'POST', url: configuration.publicOrigin + signedFor.path, body, nonce: random() });
    const request = new Request(configuration.publicOrigin + use.path, { method: 'POST', headers: signed.headers, body });
    return verifyHypervRequest(sqliteAdapter(db), request, { payload, signature },
      { status: 'verified', value: { humanId: 'owner', host: f.input.host, guest: f.input.guest, challenge } }, configuration, now, use);
  };

  const plain = await prepare(crypto.randomUUID(), crypto.randomUUID(), 'workload');
  // Quotes and backslashes are permitted identifiers; the longest ones must still fit Broker's payload limit.
  const longest = await prepare('"'.repeat(256), 'guest"\\id', '\\'.repeat(256),
    { permissions: [], approvalId: 'approval "1"', redelegates: true, ttl: 0 });
  longest.input.generation = longest.input.generationAfter = '"'.repeat(128);
  const padded = length => prepare(crypto.randomUUID(), crypto.randomUUID(), 'workload',
    { permissions: [{ resource: 'r'.repeat(length), operation: 'read' }] });
  const largest = await padded(1 + 16384 - (await padded(1)).body.length);
  assert.equal(largest.body.length, 16384);
  let accepted = 0;
  // A restart that finished before the attempt is harmless: the request arrives in the new run.
  const [restarted] = bind([{ ...plain.input, generation: 'synthetic-run-2', generationAfter: 'synthetic-run-2' }]);
  assert.equal(JSON.parse(Buffer.from(payloadOf(restarted)).toString())[5], 'synthetic-run-2');
  for (const f of [plain, longest, largest]) {
    // The request deadline shortens the evidence but never extends it past 60 seconds.
    const deadlines = [[now + 1, now + 1], [now + 45, now + 45], [now + 60, now + 60], [now + 61, now + 60], [Number.MAX_SAFE_INTEGER, now + 60]];
    const lines = bind(deadlines.map(([deadline]) => ({ ...f.input, deadline })));
    for (const [index, [, validUntil]] of deadlines.entries()) {
      const payload = payloadOf(lines[index]);
      const digest = createHash('sha256').update(f.body).digest('base64url');
      assert.equal(Buffer.from(payload).toString(), JSON.stringify(['mitomein-hyperv-host-evidence-v2', f.input.host, digest,
        f.document.challenge, f.input.vm, f.input.generation, login, f.input.workload, f.signer.keyId, now, validUntil]));
      assert(payload.length <= 2048, 'the use response and Broker limit the payload');
      const result = await verify(f, payload);
      assert.equal(result.status, 'verified', 'the real Broker verifier must accept the generated payload');
      const { attestation, request, guest } = result.value;
      assert.deepEqual([attestation.vm, attestation.runGeneration, attestation.loginGeneration, attestation.observedAt, attestation.validUntil, request.requestDigest, guest.id],
        [f.input.vm, f.input.generation, login, now, validUntil, digest, f.input.guest]);
      assert.deepEqual(request.operation, f.document.operation);
      accepted++;
    }
  }

  // The same guest key signs another request; evidence for the first one must not cover it.
  const payload = payloadOf(bind([plain.input])[0]);
  const { document, input } = plain;
  const altered = canonicalJson({ ...document, operation: { ...document.operation, ttl: 21 } });
  const nextChallenge = random(), renewed = canonicalJson({ ...document, challenge: nextChallenge });
  const zero = '00000000-0000-0000-0000-000000000000', otherVm = crypto.randomUUID();
  // The service was configured with values that differ from the Broker registration.
  const misconfigured = change => payloadOf(bind([{ ...input, ...change }])[0]);
  const otherWorkload = canonicalJson({ ...document, operation: { ...document.operation,
    context: { ...document.operation.context, delegatee: 'other' } } });
  // The service refuses a trial body and never makes v1, so its evidence is rewritten here to
  // leave only the named difference.
  const trialBody = canonicalJson({ ...document, purpose: hypervRequestTrial.purpose });
  const rewritten = (evidence, change) => {
    const fields = JSON.parse(Buffer.from(evidence).toString());
    change(fields);
    return new TextEncoder().encode(JSON.stringify(fields));
  };
  const asV1 = fields => { fields[0] = 'mitomein-hyperv-host-evidence-v1'; fields.splice(6, 1); };
  const trialPayload = rewritten(payload, fields => { fields[2] = createHash('sha256').update(trialBody).digest('base64url'); });
  const payloadV1 = rewritten(payload, asV1), trialPayloadV1 = rewritten(trialPayload, asV1);
  assert.equal((await verify(plain, trialPayloadV1, { body: trialBody, use: hypervRequestTrial })).status, 'verified');
  const mismatches = {
    'altered body': [payload, { body: altered }],
    'renewed challenge': [payload, { body: renewed, challenge: nextChallenge }],
    'other guest key': [payload, { signer: longest.signer }],
    'evidence for another guest key': [misconfigured({ key: longest.signer.keyId })],
    'other host key': [payload, { key: longest.key }],
    'unregistered VM': [misconfigured({ vm: otherVm, accepted: otherVm, inventory: otherVm })],
    'unregistered workload': [misconfigured({ workload: 'other', body: otherWorkload }), { body: otherWorkload }],
    'trial purpose and path': [trialPayload, { body: trialBody, signedFor: hypervRequestTrial }],
    'trial purpose': [trialPayload, { body: trialBody }],
    'trial path': [payload, { signedFor: hypervRequestTrial }],
    'product purpose for trial': [payloadV1, { use: hypervRequestTrial }],
    'v1 evidence for the product': [payloadV1],
    'v2 evidence for the trial': [trialPayload, { body: trialBody, use: hypervRequestTrial }],
  };
  for (const [name, [evidence, options]] of Object.entries(mismatches))
    assert.equal((await verify(plain, evidence, options)).status, 'unavailable', name);

  const changed = change => ({ body: canonicalJson({ ...document, ...change }) });
  const operation = change => changed({ operation: { ...document.operation, ...change } });
  const context = change => operation({ context: { ...document.operation.context, ...change } });
  const { body } = plain, next = 'synthetic-run-2';
  // The last character of a 32-byte value has two unused bits; this one decodes to the same bytes.
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  const loose = text => text.slice(0, -1) + alphabet[alphabet.indexOf(text.at(-1)) + 1];
  assert.deepEqual(Buffer.from(loose(document.challenge), 'base64url'), Buffer.from(document.challenge, 'base64url'));
  // Expected steps up to each refusal: g run generation, l login generation, r receive, t clock,
  // i inventory, c confirm the second nonce, s respond.
  const refusals = [
    ['Configuration', '', [{ host: '' }, { host: 'a b' }, { host: 'x'.repeat(257) }, { guest: '' }, { guest: 'é' }, { vm: zero },
      { workload: '' }, { workload: `${input.workload}\n` }, { key: '' }, { key: loose(input.key) }, { key: `${input.key}\n` }]],
    ['Request', 'glr', [{ body: '' }, { body: ` ${body}` }, { body: `${body} ` }, { body: `${body}\n` }, { body: `﻿${body}` },
      { body: JSON.stringify(document) }, { body: body.replace('"challenge":', '"challenge":"duplicate","challenge":') },
      { body: body.replace('"host"', '"\\u0068ost"') }, { body: body.replace('"ttl":20', '"ttl":20.0') },
      { body: Buffer.concat([Buffer.from(body.slice(0, -2)), Buffer.from([0xff]), Buffer.from('"}')]) },
      changed({ extra: true }), changed({ purpose: hypervRequestTrial.purpose }), changed({ purpose: challengeUse.purpose }), changed({ purpose: 'mitomein-hyperv-host-evidence-v1' }),
      changed({ challenge: '' }), changed({ challenge: 'short' }), changed({ challenge: loose(document.challenge) }), changed({ host: 1 }),
      // Neither the VM nor its generation has a place in the request.
      changed({ vm: input.vm }), changed({ runGeneration: generation }), changed({ loginGeneration: login }),
      operation({ runGeneration: generation }), operation({ parentId: 'parent' }), operation({ ttl: -1 }), operation({ approvalId: '' }),
      { body: body.replace('"ttl":20', '"ttl":9007199254740992') }, operation({ permissions: [{ resource: 'x', operation: 1 }] }),
      context({ delegator: { kind: 'workload', id: 'owner' } }), context({ useMode: 'other' }), context({ request: 'é' }), context({ request: 'x\u007f' }),
      context({ request: 'x'.repeat(16384) })]],
    ['Target', '', [{ accepted: otherVm }, { accepted: otherVm, inventory: otherVm }, { accepted: zero, inventory: zero }, { vm: otherVm }]],
    ['Target', 'glr', [{ host: 'other-host' }, { guest: 'other-guest' }, { workload: 'other' }, changed({ host: 'other-host' }), changed({ guest: 'other-guest' }),
      context({ delegatee: 'other' })]],
    ['Clock', 'glrt', [{ before: -1 }, { before: Number.MAX_SAFE_INTEGER }, { deadline: now }, { deadline: now - 1 }, { deadline: -1 }]],
    ['Generation', 'g', ['absent', 'throws', '', ' ', 'a b', 'é', 'x\n', 'x'.repeat(129), zero, input.vm, input.vm.toUpperCase(), `{${input.vm}}`,
      input.vm.replaceAll('-', '')].map(value => ({ generation: value, generationAfter: value }))],
    ['Login', 'gl', ['absent', 'throws', '', 'short', loose(login), `${login}\n`, `${login}=`].map(value => ({ login: value, loginAfter: value }))],
    ['Inventory', 'glrti', [{ inventory: 'absent' }, { inventory: 'throws' }, { inventory: otherVm }, { inventory: zero }]],
    // The VM restarts, or the login ends, right after the named step and stays changed.
    ['Generation', 'glrtig', ['g', 'l', 'r', 't', 'i'].flatMap(change =>
      [next, 'absent', 'throws'].map(generationAfter => ({ change, generationAfter })))],
    ['Login', 'glrtigl', ['l', 'r', 't', 'i'].flatMap(change =>
      [nextLogin, 'absent', 'throws'].map(loginAfter => ({ change, loginAfter })))],
    // While signing or while the guest returns the second nonce.
    ['Generation', 'glrtigltcg', [next, 'absent', 'throws'].map(generationAfter => ({ change: 'c', generationAfter }))],
    ['Login', 'glrtigltcgl', [nextLogin, 'absent', 'throws'].map(loginAfter => ({ change: 'c', loginAfter }))],
    ['Reception', 'glr', [{ fault: 'receive-throws' }, { fault: 'receive-null' }]],
    ['Clock', 'glrtiglt', [{ after: now - 1 }, { after: input.deadline }, { deadline: now + 600, after: now + 60 }]],
    ['Response', 'glrtigltc', [{ fault: 'confirm-throws' }]],
    ['Clock', 'glrtigltcglt', [{ answered: now - 1 }, { answered: input.deadline }, { deadline: now + 600, answered: now + 60 }]],
    ['Response', 'glrtigltcglts', [{ fault: 'respond-throws' }]],
  ];
  const cases = refusals.flatMap(([refusal, steps, changes]) => changes.map(change => ({ expected: `refused ${refusal} ${steps}`, change })));
  const lines = bind(cases.map(({ change }) => ({ ...input, ...change })));
  for (const [index, { expected, change }] of cases.entries())
    assert.equal(lines[index], expected, `case ${index}: ${Object.keys(change)}`);

  console.log(`Service binding: ${accepted} generated payloads accepted by Broker, ${Object.keys(mismatches).length} mismatches and ${cases.length} inputs refused; synthetic only.`);
} finally {
  db?.close();
  await server?.close();
  rmSync(temporary, { recursive: true, force: true });
}
