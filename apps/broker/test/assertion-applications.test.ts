import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, beforeAll, expect, it } from 'vitest';
import { createBroker } from '../src/app.js';
import { signPresentation } from '../src/http/delegation-presentation.js';
import { integrationCondition } from '../src/store/verified-issuance.js';
import type { AuthenticatedSubject } from '../src/domain/authenticated-subject.js';
import { createAssertionSigner, type DelegationAssertion } from '../src/domain/delegation-assertion.js';
import { principalNames } from '../src/domain/principal-names.js';
import { createAssertionApplicationHandlers } from '../src/http/assertion-applications.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { AssertionIssuer } from '../src/store/assertion-issuance.js';
import type { StoreDatabase } from '../src/store/index.js';
import { createSigner } from './support/signer.js';
import { contents, metadata as read, managedPolicies } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const now = 1000, sessionEnd = 9000, maxAcceptanceSeconds = 600;
const url = 'https://broker.example/v1/requests';
const signature = { publicOrigin: 'https://broker.example', clockSkewSeconds: 0, maxValiditySeconds: 60 };
const actor = { humanId: 'owner', sessionId: 'console' };
const entry = (permission: typeof read) => ({ permission, conditions: [] as { type: string; value: string }[] });
const body = { applicationId: 'application', audience: 'verifier', expiresAt: now + 500, requests: [entry(read)], intent: null as string | null };

type Signer = Awaited<ReturnType<typeof createSigner>>;
let a: Signer, b: Signer, da: Signer, signAssertion: (assertion: DelegationAssertion) => Promise<string>;
// Long enough for real names; what remains is what MAX_ENTRY_BYTES leaves for them.
const long = (name: string) => `https://${name}.${'x'.repeat(80)}.example`;
beforeAll(async () => {
  [a, b] = await Promise.all([createSigner(), createSigner()]);
  da = await createSigner();
  signAssertion = await createAssertionSigner(long('da'), da.keys);
});
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

/** The real signature check, store and issuer behind the real Broker. Only session `ws-a` is delegated to. */
async function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('owner', 'https://op.test', 'owner');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', ${sessionEnd});`);
  for (const [name, { publicJwk, keyId }] of Object.entries({ a, b })) {
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES (?, 'owner', 'cli', ?)").run(`cli-${name}`, sessionEnd);
    db.prepare("INSERT INTO workload_sessions VALUES (?, ?, ?, ?, 'ml-dsa-65', ?, NULL)").run(`ws-${name}`, `cli-${name}`, JSON.stringify(publicJwk), keyId, sessionEnd);
  }
  const adapter = sqliteAdapter(db);
  const database: StoreDatabase = { prepare: sql => adapter.prepare(sql), async batch(statements) {
    db.exec('BEGIN');
    try { for (const s of statements) await s.all(); db.exec('COMMIT'); } catch (error) { db.exec('ROLLBACK'); throw error; }
  } };
  const clock = { time: now }, basis = new AssertionBasisStore(database);
  const management = managedPolicies(database, now);
  const policy = (rule: 'Permit' | 'ApprovalRequest', permissions: typeof read[]) =>
    management.create(permissions, rule, null, { kind: 'cli-session', sessionId: 'ws-a' });
  const authority = { issuer: long('da'), sign: signAssertion, approvalRequired: () => false, audience: body.audience, accepts: async () => true,
    identify: principalNames({ delegators: long('humans'), delegatees: new Map([['cli', long('sessions')]]) }) };
  const handlers = createAssertionApplicationHandlers({ maxAcceptanceSeconds, now: () => clock.time,
    issuer: new AssertionIssuer(database, { ...authority, clock: () => clock.time }) });
  const broker = createBroker({ database, signature, now: () => clock.time, authority,
    applicationWindowSeconds: maxAcceptanceSeconds });
  let nonce = 0;
  const sign = (signer: Signer, content: unknown) => signer.sign(clock.time, { method: 'POST', url, body: JSON.stringify(content), nonce: `nonce-${nonce++}` });
  const submit = async (signer: Signer, content: unknown) => {
    const response = await broker.fetch(await sign(signer, content)), text = await response.text();
    return { status: response.status, text, json: JSON.parse(text) as { status: unknown; id?: string; assertions?: (string | null)[] } };
  };
  const count = (table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'];
  return { db, basis, clock, handlers, broker, policy, revoke: management.revoke, sign, submit, count };
}

const identities = ['ws-a', 'ws-b', 'cli-a', 'owner', 'cli'];
const declared = fc.oneof(fc.constantFrom(...identities), fc.string({ unit: 'grapheme', minLength: 1, maxLength: 30 }).filter(s => !s.includes('\0')));

it('only identifies the authenticated human’s live GitHub registration for the exact target', async () => {
  const { broker, db } = await fixture();
  db.exec(`INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
    VALUES ('mine', 1, 2, 'owner', 'authorized', 90)`);
  const endpoint = `${signature.publicOrigin}/v1/github/installation-binding`;
  let nonce = 0;
  const lookup = async (installationId: number, organizationId: number) => broker.fetch(await a.sign(now, {
    method: 'POST', url: endpoint, body: JSON.stringify({ installationId, organizationId }), nonce: `lookup-${nonce++}` }));
  expect((await broker.fetch(new Request(endpoint, { method: 'POST' }))).status).toBe(401);
  expect(await (await lookup(1, 2)).json()).toEqual({ bindingId: 'mine' });
  expect((await lookup(3, 2)).status).toBe(404);
  expect((await lookup(1, 4)).status).toBe(404);
  expect((await lookup(1, -2)).status).toBe(400);
  db.exec(`UPDATE github_installation_bindings SET unbound_at = 900, unbound_by = 'owner' WHERE id = 'mine'`);
  expect((await lookup(1, 2)).status).toBe(404);
});

it('checks the issued response on a separate verifier with no DA records and no implicit Provider', async () => {
  const { policy, basis, submit } = await fixture();
  await policy('ApprovalRequest', [read]);
  const pending = await submit(a, body);
  await basis.decide(pending.json.id!, 'approved', actor, now);
  const issued = await submit(a, body);
  const assertions = issued.json.assertions!.map(token => { if (!token) throw new Error('Missing assertion'); return token; });
  const endpoint = 'https://verifier.example/v1/credentials';
  const db = migratedSqlite();
  databases.push(db);
  const database = sqliteAdapter(db);
  const verifier = (keys: Signer[]) => createBroker({ database, now: () => now, verifier: {
    url: endpoint, audience: body.audience, providers: new Map(), holds: () => undefined,
    trusted: keys.map(key => ({ issuer: long('da'), publicKey: (key.publicJwk as { pub: string }).pub })),
  } });
  const present = () => signPresentation(endpoint, { recipient: { issuer: long('sessions'), subject: 'ws-a' },
    permissions: [read], assertions }, a.keys, { createdAt: now, expiresAt: now + 60 });
  const signed = await present();
  const send = async (broker: ReturnType<typeof createBroker>, message = signed) => (await broker.fetch(new Request(endpoint, message))).status;
  expect(await send(createBroker({ database }))).toBe(404);
  expect(await send(verifier([b]))).toBe(401);
  // A verified presentation is consumed before the missing Provider is discovered.
  expect(await send(verifier([b, da]))).toBe(503);
  expect(await send(verifier([da]))).toBe(409);
  await basis.withdrawApproval(pending.json.id!, actor, now);
  expect((await submit(a, body)).status).toBe(403);
  const again = await present();
  expect(await send(verifier([da]), again)).toBe(503);
  expect(await send(verifier([]), again)).toBe(401);
  expect(db.prepare('SELECT count(*) AS n FROM presentation_replays').get()!.n).toBe(2);
  expect(db.prepare('SELECT count(*) AS n FROM verified_issuances').get()!.n).toBe(0);
  const refused = db.prepare(`SELECT reason, json_extract(delegations, '$[0].delegationId') AS id FROM presentation_refusals`).all();
  expect(refused).toHaveLength(2);
  for (const row of refused) expect(row.reason).toBe('rules-unavailable');
});

it('traces both granted permissions back to one review after delivery, even on a new presentation after withdrawal', async () => {
  const { db: records, basis, policy, submit } = await fixture();
  const permissions = [contents, read];
  const policyId = await policy('ApprovalRequest', permissions);
  const application = { ...body, requests: permissions.map(entry) };
  const pending = await submit(a, application);
  expect(await submit(a, application)).toEqual(pending);
  const review = pending.json.id!;
  await basis.decide(review, 'approved', actor, now);
  const issued = await submit(a, application);
  expect(await submit(a, application)).toEqual(issued);
  const assertions = issued.json.assertions!.map(token => { if (!token) throw new Error('Missing assertion'); return token; });
  const db = migratedSqlite();
  databases.push(db);
  const endpoint = 'https://verifier.example/v1/credentials';
  const delegator = { issuer: long('humans'), subject: 'owner' };
  const verifier = createBroker({ database: sqliteAdapter(db), now: () => now, verifier: {
    url: endpoint, audience: body.audience, holds: () => undefined,
    trusted: [{ issuer: long('da'), publicKey: (da.publicJwk as { pub: string }).pub }],
    providers: new Map([[read.rprv, {
      condition: integrationCondition`i.integration = 'link' AND i.delegator_subject = 'owner'`, maxLifetime: 600,
      resolve: async () => ({ integration: 'link', approvals: [], authority: { status: 'verified', value: {
        delegator, requested: [contents], permissions: permissions.map(permission => ({ permission, held: true, approvalRequired: false })),
      } }, issue: async () => ({ status: 'issued', expiresAt: now + 500, credential: { reveal: () => 'example' },
        observed: () => ({ status: 'verified', value: permissions }), revoke: async () => 'confirmed' }) }),
    }]]),
  } });
  const present = async (tokens: string[]) => {
    const signed = await signPresentation(endpoint, { recipient: { issuer: long('sessions'), subject: 'ws-a' },
      permissions: [contents], assertions: tokens }, a.keys, { createdAt: now, expiresAt: now + 60 });
    return verifier.fetch(new Request(endpoint, signed));
  };
  expect((await present(assertions.slice(0, 1))).status).toBe(403);
  const denied = db.prepare(`SELECT json_extract(delegations, '$[0].issuer') AS issuer,
    json_extract(delegations, '$[0].delegationId') AS id FROM presentation_refusals WHERE reason = 'not-authorized'`).get();
  expect(denied).toEqual(records.prepare(`SELECT issuer, id FROM assertion_delegations
    WHERE application_id = ? AND approval_id = ? AND request_index = 0`).get(review, review));
  const deliver = async () => {
    const response = await present(assertions);
    expect(response.status).toBe(201);
    const { issuanceId } = await response.json() as { issuanceId: string };
    const grounds = db.prepare(`SELECT json_extract(g.value,'$.issuer') AS issuer, json_extract(g.value,'$.delegationId') AS id
      FROM verified_issuances i, json_each(i.grounds) g WHERE i.id = ? ORDER BY id`).all(issuanceId);
    expect(grounds).toHaveLength(2);
    expect(grounds).toEqual(records.prepare(`SELECT issuer, id FROM assertion_delegations
      WHERE application_id = ? AND approval_id = ? AND policy_id = ? ORDER BY id`).all(review, review, policyId));
  };
  await deliver();
  // Even a subset or a change to the declared intent must have its own review.
  const grounds = records.prepare(`SELECT d.approval_id, json_extract(a.requests, '$[' || d.request_index || '].permission') AS permission
    FROM assertion_delegations d JOIN assertion_applications a ON a.id = d.application_id WHERE a.id = ? ORDER BY d.request_index`);
  for (const next of [
    { ...application, applicationId: 'same' },
    { ...application, applicationId: 'subset', requests: [entry(read)] },
    { ...application, applicationId: 'intent', intent: 'another purpose' },
  ]) {
    const { status, json } = await submit(a, next);
    expect(status).toBe(202);
    expect(grounds.all(json.id!)).toEqual([]);
    await basis.decide(json.id!, 'approved', actor, now);
    expect((await submit(a, next)).json.assertions).toHaveLength(next.requests.length);
    expect(grounds.all(json.id!).map(row => [row.approval_id, JSON.parse(String(row.permission))]))
      .toEqual(next.requests.map(({ permission }) => [json.id, permission]));
  }
  await basis.withdrawApproval(review, actor, now);
  expect((await submit(a, application)).status).toBe(403);
  await deliver();
});

it('takes the applicant only from the signature, whatever is declared, and repeats one response', async () => {
  const { db, policy, submit, count } = await fixture();
  await policy('Permit', [read]);
  let run = 0;
  await fc.assert(fc.asyncProperty(declared, fc.option(declared), async (key, intent) => {
    const content = { ...body, applicationId: `${run++}:${key}`, intent };
    const first = await submit(a, content);
    expect(first).toMatchObject({ status: 200, json: { status: 'issued', assertions: [expect.any(String)] } });
    expect(await submit(a, content)).toEqual(first);
    // The same words under another registration are another application, without the delegation.
    expect(await submit(b, content)).toMatchObject({ status: 403, json: { status: 'refused' } });
    expect(db.prepare('SELECT principal, binding_id, key_thumbprint, human_id, intent FROM assertion_applications WHERE application_key = ? ORDER BY principal').all(content.applicationId))
      .toEqual([['ws-a', a], ['ws-b', b]].map(([id, signer]) => ({ principal: id, binding_id: id, key_thumbprint: (signer as Signer).keyId, human_id: 'owner', intent })));
  }), { numRuns: 25 });
  expect(count('assertion_delegations')).toBe(run);
});

it('accepts no body other than the one signed', async () => {
  const { policy, sign, broker, count } = await fixture();
  await policy('Permit', [read, contents]);
  const changes = fc.constantFrom({ applicationId: 'other' }, { audience: 'other' }, { expiresAt: body.expiresAt + 1 }, { requests: [entry(contents)] },
    { requests: [entry(read), entry(contents)] }, { requests: [{ ...entry(read), conditions: [{ type: 't', value: 'v' }] }] }, { intent: 'other' }, { applicant: 'ws-b' });
  await fc.assert(fc.asyncProperty(changes, async change => {
    const signed = await sign(a, body);
    expect((await broker.fetch(new Request(signed.url, { method: 'POST', headers: signed.headers, body: JSON.stringify({ ...body, ...change }) }))).status).toBe(401);
  }), { numRuns: 20 });
  expect(count('assertion_applications')).toBe(0);
});

it('asks for one approval, and conflicts with any other content under the same identifier', async () => {
  const { basis, policy, submit, count } = await fixture();
  await policy('ApprovalRequest', [read, contents]);
  const pending = await submit(a, body);
  expect(pending).toMatchObject({ status: 202, json: { status: 'pending' } });
  expect(await submit(a, body)).toEqual(pending);
  expect((await basis.pending('owner', now)).map(({ id }) => id)).toEqual([pending.json.id]);
  await basis.decide(pending.json.id!, 'approved', actor, now);
  expect((await submit(a, body)).status).toBe(200);
  expect((await submit(a, { ...body, audience: 'other' })).status).toBe(403);
  for (const change of [{ expiresAt: body.expiresAt - 1 }, { requests: [entry(contents)] }, { intent: 'other' }]) {
    expect(await submit(a, { ...body, ...change })).toMatchObject({ status: 409, json: { status: 'conflict' } });
  }
  // The approval is for that application only.
  expect((await submit(a, { ...body, applicationId: 'next' })).status).toBe(202);
  expect(count('assertion_delegations')).toBe(1);
});

it('returns every assertion of an application or none, once any basis has ended', async () => {
  for (const ended of [0, 1]) {
    const { revoke, policy, submit, count } = await fixture();
    const policies = [await policy('Permit', [read]), await policy('Permit', [contents])];
    const both = { ...body, requests: [entry(read), entry(contents)] };
    expect((await submit(a, both)).json.assertions).toEqual([expect.any(String), expect.any(String)]);
    await revoke(policies[ended]!);
    expect(await submit(a, both)).toMatchObject({ status: 403, json: { status: 'ended' } });
    expect((await submit(a, both)).text).not.toContain('.');
    expect(count('assertion_delegations')).toBe(2);
  }
});

it('accepts a deadline only ahead of now, within the limit and the registration', async () => {
  const { policy, clock, submit } = await fixture();
  await policy('Permit', [read]);
  let run = 0;
  await fc.assert(fc.asyncProperty(fc.constantFrom(now, sessionEnd - maxAcceptanceSeconds, sessionEnd - 100), fc.boolean(), fc.integer({ min: -2, max: 2 }),
    async (time, atStart, offset) => {
      clock.time = time;
      const latest = Math.min(time + maxAcceptanceSeconds, sessionEnd), expiresAt = (atStart ? time : latest) + offset;
      const { status } = await submit(a, { ...body, applicationId: `${run++}`, expiresAt });
      expect(status).toBe(expiresAt > latest ? 400 : expiresAt <= time ? 403 : 200);
    }), { numRuns: 40 });
});

it('signs full-sized entries without truncation, and refuses oversized applications', async () => {
  const { basis, policy, submit, count } = await fixture();
  const filled = (permission: typeof read, size = 1536) => {
    const condition = { type: 't', value: '' };
    const rest = size - Buffer.byteLength(JSON.stringify({ audience: body.audience, permission, conditions: [condition] }));
    condition.value = '権'.repeat(Math.floor(rest / 3)) + 'x'.repeat(rest % 3);
    return { permission, conditions: [condition] };
  };
  const requests = [filled(contents), filled(read)];
  await policy('Permit', [contents, read]);
  const largest = { ...body, requests, applicationId: '識'.repeat(256), intent: '意'.repeat(2000) };
  const { status, text, json } = await submit(a, largest);
  expect(status).toBe(200);
  expect(json.assertions).toHaveLength(2);
  for (const assertion of json.assertions!) expect(assertion!.length).toBeLessThanOrEqual(8192);
  expect(Buffer.byteLength(text)).toBeLessThanOrEqual(64 * 1024);

  const recorded = count('assertion_applications');
  for (const change of [{ requests: Array.from({ length: 8 }, (_, i) => entry({ ...read, operation: `${i}` })) }, { requests: [filled(read, 1537)] }, { applicationId: 'x'.repeat(257) }, { intent: 'x'.repeat(2001) },
    { requests: [{ ...entry(read), conditions: [{ type: 't', value: 'x'.repeat(1536) }] }] }]) {
    expect((await submit(a, { ...largest, applicationId: 'over', ...change })).status).toBe(400);
  }
  expect((await submit(a, { ...body, requests: [], padding: 'x'.repeat(65536) })).status).toBe(400);
  expect(count('assertion_applications')).toBe(recorded);
  expect(await basis.pending('owner', now)).toEqual([]);
});

it('records nothing for input it does not fully understand', async () => {
  const { policy, submit, count } = await fixture();
  await policy('Permit', [read]);
  const { intent: _, ...incomplete } = body;
  for (const content of [null, [], incomplete, { ...body, applicationId: '' }, { ...body, applicationId: 'a\0' }, { ...body, audience: ['verifier'] }, { ...body, intent: '' },
    { ...body, intent: '\ud800' }, { ...body, expiresAt: `${body.expiresAt}` }, { ...body, expiresAt: now + 0.5 }, { ...body, requests: [] }, { ...body, requests: [entry(read), entry(read)] },
    { ...body, requests: [{ permission: read }] }, { ...body, requests: [entry({ ...read, resource: '' })] }, { ...body, requests: [{ ...entry(read), conditions: [{ type: 't' }] }] },
    ...['principal', 'delegator', 'binding', 'applicant', 'keyThumbprint', 'presenterKey', 'policyIds'].map(name => ({ ...body, [name]: 'ws-a' }))]) {
    expect((await submit(a, content)).status, JSON.stringify(content)).toBe(400);
  }
  expect(count('assertion_applications')).toBe(0);
});

const post = () => new Request(url, { method: 'POST', body: JSON.stringify(body) });
const subject = (method: string, id = 'ws-a'): AuthenticatedSubject =>
  ({ principal: id, delegator: 'owner', binding: { method, id, keyThumbprint: a.keyId, validUntil: sessionEnd } });

it('treats a subject without a CLI session alike, but never as the CLI registration of the same name', async () => {
  const name = fc.string({ minLength: 1 });
  await fc.assert(fc.asyncProperty(fc.record({ principal: name, delegator: name, binding: fc.record({ method: name, id: name, keyThumbprint: name, validUntil: fc.constant(sessionEnd) }) }),
    fc.constantFrom('rejected', 'refused', 'conflict'), async (applicant, status) => {
      const seen: unknown[] = [];
      const handlers = createAssertionApplicationHandlers({ maxAcceptanceSeconds, now: () => now, issuer: { issue: (...given) => { seen.push(given); return Promise.resolve({ status } as const); } } });
      expect(await (await handlers.submit(post(), applicant)).json()).toEqual({ status });
      expect(seen).toEqual([[{ id: body.applicationId, audience: body.audience, expiresAt: body.expiresAt, requests: body.requests, applicant }, null]]);
    }));
  const { handlers, policy, count } = await fixture();
  await policy('Permit', [read]);
  expect((await handlers.submit(post(), subject('other'))).status).toBe(403);
  expect(count('assertion_applications')).toBe(0);
  expect((await handlers.submit(post(), subject('cli'))).status).toBe(200);
});

it('accepts nothing while a setting is missing, and reports an unknown outcome as such', async () => {
  let calls = 0;
  const issuer = { issue: () => { calls++; return Promise.reject(new Error('secret detail')); } };
  const ready = { issuer, maxAcceptanceSeconds, now: () => now };
  for (const missing of [{ issuer: undefined }, { maxAcceptanceSeconds: undefined }, { maxAcceptanceSeconds: 0 }, { maxAcceptanceSeconds: NaN }, { now: () => NaN }]) {
    expect((await createAssertionApplicationHandlers({ ...ready, ...missing }).submit(post(), subject('cli'))).status).toBe(503);
  }
  expect(calls).toBe(0);
  const failed = await createAssertionApplicationHandlers(ready).submit(post(), subject('cli'));
  expect([failed.status, calls]).toEqual([503, 1]);
  expect(await failed.text()).not.toContain('secret');
});
