import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import { createConsoleApi } from '../../console/src/requests/api.js';
import { createBroker } from '../src/app.js';
import { createConsoleAssertionBasisHandlers } from '../src/http/console-assertion-basis.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { hashCredential } from '../src/store/login.js';
import { contents, managedPolicies, metadata } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const origin = 'https://broker.test', token = 'a'.repeat(43);
const config: ConsoleLoginConfig = { issuer: 'https://issuer.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 600, loginLifetimeSeconds: 300 };
const checks = { audience: 'verifier', accepts: async () => true, approvalRequired: () => false };
const applicant = { principal: 'workload', delegator: 'alice', binding: { method: 'cli', id: 'workload', keyThumbprint: 'thumb', validUntil: 1500 } };
const cookie = { Cookie: `__Host-mitomein-session=${token}` };
const get = (query = '', headers: Record<string, string> = {}) => new Request(`${origin}/${query}`, { headers: { ...cookie, ...headers } });
const post = (body: unknown, headers: Record<string, string> = {}) => new Request(`${origin}/`, { method: 'POST', body: JSON.stringify(body),
  headers: { ...cookie, Origin: origin, 'Content-Type': 'application/json', ...headers } });
let db: DatabaseSync, now: number, handlers: ReturnType<typeof createConsoleAssertionBasisHandlers>, store: AssertionBasisStore;
let management: ReturnType<typeof managedPolicies>, api: ReturnType<typeof createConsoleApi>;
beforeEach(async () => {
  db = migratedSqlite(); now = 200;
  db.exec(`INSERT INTO humans VALUES ('alice','issuer','alice');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'alice', 'cli', 2000);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public', 'thumb', 'ml-dsa-65', 1500, NULL)`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console','alice','console',2000,?)").run(await hashCredential(token));
  const database = sqliteAdapter(db);
  handlers = createConsoleAssertionBasisHandlers({ database, config, now: () => now });
  store = new AssertionBasisStore(database);
  management = managedPolicies(database, now, 'alice');
  const broker = createBroker({ database, consoleLogin: config, now: () => now,
    authority: { issuer: 'urn:da', ...checks, identify: () => null,
      sign: async () => { throw new Error('Console actions must not sign assertions'); } } });
  api = createConsoleApi(async (input, init) => {
    const headers = new Headers(init?.headers);
    headers.set('Cookie', cookie.Cookie);
    if (init?.method === 'POST') headers.set('Origin', origin);
    return broker.fetch(new Request(new URL(String(input), origin), { ...init, headers }));
  });
});
afterEach(() => db.close());

async function received(permissions: typeof contents[], id = 'chosen by the applicant', at = now): Promise<string> {
  const receipt = await store.receive({ id, audience: checks.audience, expiresAt: 300,
    requests: permissions.map(permission => ({ permission, conditions: [] })), applicant }, 'release', at, checks);
  if (receipt.status !== 'received') throw new Error(receipt.status);
  return receipt.id;
}

it('shows verified and declared facts separately and withdraws only the decision on this application', async () => {
  const asked = await management.create([contents], 'ApprovalRequest', 280);
  const permit = await management.create([metadata], 'Permit');
  const id = await received([contents, metadata]);
  const pending = await api.review(id);
  expect(pending).toMatchObject({ id, receivedAt: now, expiresAt: 300, audience: 'verifier', state: 'pending', decision: null,
    verified: { method: 'cli', principal: 'workload', bindingId: 'workload', keyThumbprint: 'thumb', delegator: 'alice' },
    declared: { applicationId: 'chosen by the applicant', intent: 'release' },
    requests: [{ permission: contents, conditions: [], policy: { id: asked, rule: 'ApprovalRequest', validUntil: 280 } },
      { permission: metadata, conditions: [], policy: { id: permit, rule: 'Permit', validUntil: null } }] });
  expect((await api.pending()).applications).toEqual([pending]);
  expect(await api.withdrawApproval(id)).toBe('not_approved');
  expect(await api.decide(id, 'approve', pending.reviewHash)).toBeNull();
  expect(await api.decide(id, 'reject', pending.reviewHash)).toBe('already_decided');
  const act = { sessionId: 'console', at: now };
  expect(await api.review(id)).toMatchObject({ state: 'approved', decision: { outcome: 'approved', ...act, withdrawn: null } });
  expect(await api.withdrawApproval(id)).toBeNull();
  expect(await api.withdrawApproval(id)).toBe('already_withdrawn');
  const withdrawn = { ...pending, state: 'withdrawn', decision: { outcome: 'approved', ...act, withdrawn: act } };
  expect((await api.history()).applications).toEqual([withdrawn]);
  expect((await api.pending()).applications).toEqual([]);
  expect((await store.policies('alice')).map(p => p.withdrawn)).toEqual([null, null]);
});

it('never decides an application by what was shown of another, even one with the same content', async () => {
  await management.create([contents], 'ApprovalRequest');
  const first = await received([contents], 'first'), second = await received([contents], 'second');
  const { reviewHash } = await api.review(first);
  for (const action of ['approve', 'reject'] as const) expect(await api.decide(second, action, reviewHash)).toBe('review_changed');
  expect(await api.decide(first, 'approve', reviewHash)).toBeNull();
  expect((await api.review(second)).state).toBe('pending');
});

it('excludes partly supported applications and rechecks a withdrawn policy at approval', async () => {
  const asked = await management.create([contents], 'ApprovalRequest');
  const id = await received([contents]), partly = await received([contents, metadata], 'partly');
  const partial = await api.review(partly);
  expect(partial).toMatchObject({ state: 'not_awaiting_decision', requests: [{ policy: { id: asked } }, { policy: null }] });
  expect(await api.decide(partly, 'approve', partial.reviewHash)).toBe('not_awaiting_decision');
  expect((await api.pending()).applications.map(item => item.id)).toEqual([id]);
  const { reviewHash } = await api.review(id);
  await management.revoke(asked);
  expect(await api.review(id)).toMatchObject({ reviewHash, requests: [{ policy: { withdrawn: { sessionId: 'console', at: now } } }] });
  expect(await api.decide(id, 'approve', reviewHash)).toBe('basis_changed');
  expect(await api.decide(id, 'reject', reviewHash)).toBeNull();
});

it('pages through every application once, newest first', async () => {
  await management.create([contents], 'ApprovalRequest');
  const ids: string[] = [];
  for (let i = 0; i < 203; i++) ids.push(await received([contents], `application-${i}`, now + i % 3));
  const seen: { id: string; receivedAt: number }[] = [], sizes: number[] = [];
  let page = await api.history();
  for (;;) {
    seen.push(...page.applications);
    sizes.push(page.applications.length);
    if (!page.next) break;
    page = await api.history(page.next);
  }
  expect(sizes).toEqual([100, 100, 3]);
  expect(seen.map(a => a.id).sort()).toEqual(ids.sort());
  expect(seen.map(a => a.receivedAt)).toEqual(seen.map(a => a.receivedAt).sort((a, b) => b - a));
  for (const query of ['?before=', '?before=1', '?other=1', `?before=1.${'a'.repeat(43)}&before=1.${'a'.repeat(43)}`]) {
    expect((await handlers.history(get(query))).status, query).toBe(400);
  }
});

it('requires the existing Console session and origin for every operation', async () => {
  await management.create([contents], 'ApprovalRequest');
  const id = await received([contents]), { reviewHash } = await api.review(id);
  const refused = async (headers: Record<string, string>, status: number, reads = false) => {
    const responses = await Promise.all([handlers.decide(post({ action: 'approve', reviewHash }, headers), id), handlers.withdrawApproval(post({}, headers), id),
      ...(reads ? [handlers.pending(get('', headers)), handlers.history(get('', headers)), handlers.review(get('', headers), id)] : [])]);
    expect(responses.map(r => r.status)).toEqual(responses.map(() => status));
  };
  await refused({ Origin: 'https://evil.test' }, 403);
  await refused({ 'Content-Type': 'text/plain' }, 403);
  await refused({ Cookie: '' }, 401, true);
  db.exec("UPDATE human_sessions SET revoked_at = 150 WHERE id = 'console'");
  await refused({}, 401, true);
  expect((await store.review(id, 'alice'))?.decision).toBeNull();
});

it('distinguishes storage failures from forbidden withdrawals and hidden reviews', async () => {
  expect((await handlers.withdrawApproval(post({}), 'missing')).status).toBe(403);
  expect((await handlers.review(get(), 'missing')).status).toBe(404);
  await management.create([contents], 'ApprovalRequest');
  const id = await received([contents]), { reviewHash } = await api.review(id);
  db.exec("CREATE TRIGGER offline BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'offline'); END");
  expect((await handlers.decide(post({ action: 'approve', reviewHash }), id)).status).toBe(503);
  expect((await store.review(id, 'alice'))?.decision).toBeNull();
});

it('round trips declared intent and conditions through the Console without changing the reviewed facts', async () => {
  const policyId = await management.create([contents], 'ApprovalRequest');
  const text = fc.string({ minLength: 1, maxLength: 20, unit: 'grapheme' });
  let n = 0;
  await fc.assert(fc.asyncProperty(text, fc.option(text), async (value, intent) => {
    const conditions = [{ type: 'github:installation-binding', value }];
    const receipt = await store.receive({ id: `application ${n++}`, audience: checks.audience, expiresAt: now + 100,
      requests: [{ permission: contents, conditions }], applicant }, intent, now, checks);
    if (receipt.status !== 'received') throw new Error(receipt.status);
    expect(await api.review(receipt.id)).toMatchObject({ declared: { intent }, requests: [{ permission: contents, conditions, policy: { id: policyId } }] });
  }), { numRuns: 30 });
});

it('tells only the delegator that review is available without reading applications', async () => {
  db.exec('DROP VIEW managed_applications');
  await api.probe();
  const probe = (headers: Record<string, string>, url = `${origin}/`) => handlers.probe(new Request(url, { method: 'HEAD', headers }));
  const found = await probe(cookie);
  expect([found.status, found.body, found.headers.get('Cache-Control')]).toEqual([200, null, 'no-store']);
  expect((await probe({})).status).toBe(401);
  expect((await probe(cookie, `${origin}/?a=1`)).status).toBe(400);
  expect((await probe(cookie, 'https://other.test/')).status).toBe(403);
  db.exec("INSERT INTO humans VALUES ('bob','issuer','bob')");
  expect((await probe(cookie)).status).toBe(401);
});
