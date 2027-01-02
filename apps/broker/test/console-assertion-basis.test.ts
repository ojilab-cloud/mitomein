import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import { createAssertionsApi } from '../../console/src/assertions/api.js';
import { consoleAssertionRoutes, createConsoleAssertionBasisHandlers } from '../src/http/console-assertion-basis.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const origin = 'https://broker.test', token = 'a'.repeat(43);
let now = 200;
const config: ConsoleLoginConfig = { issuer: 'https://issuer.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 2000, loginLifetimeSeconds: 600 };
const permission = (operation: string) => ({ rprv: 'rprv', resource: 'repository', operation });
const draft = { condition: { kind: 'cli' }, audiences: ['verifier'], permissions: [permission('read')], conditions: [], rule: 'Permit', validUntil: null };
// 'admin' needs an approval, and anything else but 'read' is not known.
const approvalRequired = ({ operation }: { operation: string }) => operation === 'read' ? false : operation === 'admin' ? true : undefined;

let db: DatabaseSync, handlers: ReturnType<typeof createConsoleAssertionBasisHandlers>, store: AssertionBasisStore;
const get = (query = '', headers: Record<string, string> = {}) => new Request(`${origin}/${query}`, { headers: { Cookie: `__Host-mitomein-session=${token}`, ...headers } });
const post = (body: unknown, headers: Record<string, string> = {}) => new Request(`${origin}/`, { method: 'POST', body: JSON.stringify(body),
  headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json', ...headers } });
const count = (table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n;
beforeEach(async () => {
  db = migratedSqlite(); now = 200;
  db.exec("INSERT INTO humans VALUES ('alice','issuer','alice')");
  db.exec(`INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'alice', 'cli', 2000);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public', 'thumb', 'ml-dsa-65', 1500, NULL)`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console','alice','console',2000,?)").run(await hashCredential(token));
  handlers = createConsoleAssertionBasisHandlers({ database: sqliteAdapter(db), config, now: () => now, approvalRequired });
  store = new AssertionBasisStore(sqliteAdapter(db));
});
afterEach(() => db.close());

it('records what the delegator confirmed unchanged, and withdraws it once', async () => {
  const text = fc.string({ minLength: 1, maxLength: 20, unit: 'grapheme' });
  await fc.assert(fc.asyncProperty(fc.record({
    condition: fc.constant({ kind: 'cli' }), audiences: fc.uniqueArray(text, { minLength: 1, maxLength: 3 }),
    permissions: fc.uniqueArray(fc.record({ rprv: text, resource: text, operation: text }),
      { minLength: 1, maxLength: 3, selector: p => JSON.stringify([p.rprv, p.resource, p.operation]) }),
    conditions: fc.array(fc.record({ type: text, value: fc.string() }), { maxLength: 2 }),
    rule: fc.constant('ApprovalRequest'), validUntil: fc.option(fc.integer({ min: now + 1, max: 2 ** 40 })),
  }), async body => {
    const confirmed = await handlers.confirmPolicy(post(body));
    expect(confirmed.status).toBe(201);
    const { id } = await confirmed.json() as { id: string };
    expect(await store.activePolicies('alice', now)).toEqual([{ ...body, id, delegator: 'alice', validFrom: now, active: true }]);
    expect((await handlers.withdrawPolicy(post({}), id)).status).toBe(200);
    expect(await store.activePolicies('alice', now)).toEqual([]);
    expect((await handlers.withdrawPolicy(post({}), id)).status).toBe(409);
  }), { numRuns: 50 });
});

it('confirms a Permit only where no approval is known to be required', async () => {
  for (const [operations, status] of [[['read'], 201], [['read', 'admin'], 400], [['read', 'unknown'], 400]] as const) {
    expect((await handlers.confirmPolicy(post({ ...draft, permissions: operations.map(permission) }))).status).toBe(status);
  }
  expect(count('assertion_policies')).toBe(1);
});

it('records nothing for input it does not fully understand', async () => {
  for (const change of [{ extra: 1 }, { audiences: [] }, { audiences: ['a', 'a'] }, { audiences: ['\ud800'] }, { permissions: [] },
    { permissions: [permission('read'), permission('read')] }, { permissions: [{ ...permission('read'), extra: 1 }] },
    { conditions: [{ type: '', value: '' }] }, { condition: { kind: 'other' } }, { rule: 'Deny' }, { validUntil: now }, { validUntil: 1e99 }]) {
    expect((await handlers.confirmPolicy(post({ ...draft, ...change }))).status, JSON.stringify(change)).toBe(400);
  }
  expect(count('assertion_policies')).toBe(0);
});

async function policy(operations: string[], changes: object = {}): Promise<string> {
  const response = await handlers.confirmPolicy(post({ ...draft, rule: 'ApprovalRequest', permissions: operations.map(permission), ...changes }));
  expect(response.status).toBe(201);
  return (await response.json() as { id: string }).id;
}
async function received(operations: string[], id = 'chosen by the applicant', at = now): Promise<string> {
  const receipt = await store.receive({ id, audience: 'verifier', expiresAt: 300, requests: operations.map(o => ({ permission: permission(o), conditions: [] })),
    applicant: { principal: 'workload', delegator: 'alice', binding: { method: 'cli', id: 'workload', keyThumbprint: 'thumb', validUntil: 1500 } } },
  'release', at, approvalRequired);
  if (receipt.status !== 'received') throw new Error(receipt.status);
  return receipt.id;
}
interface Shown { content: { id: string; requests: unknown[] }; reviewHash: string; state: string; decision: unknown; policyWithdrawals: unknown[] }
const shown = async (id: string) => (await (await handlers.review(get(), id)).json() as { application: Shown }).application;
const decide = async (id: string, action: string, reviewHash?: string) => {
  const response = await handlers.decide(post({ action, reviewHash: reviewHash ?? (await shown(id)).reviewHash }), id);
  return [response.status, (await response.json() as { reason?: string }).reason];
};

it('shows what was verified apart from what was declared, then keeps one decision and its withdrawal', async () => {
  const asked = await policy(['admin'], { validUntil: 280 }), permit = await policy(['read'], { rule: 'Permit' });
  const id = await received(['admin', 'read']);
  const content = { id, receivedAt: now, expiresAt: 300, audience: 'verifier',
    verified: { method: 'cli', principal: 'workload', bindingId: 'workload', keyThumbprint: 'thumb', delegator: 'alice' },
    declared: { applicationId: 'chosen by the applicant', intent: 'release' },
    requests: [{ permission: permission('admin'), conditions: [], policy: { id: asked, rule: 'ApprovalRequest', validUntil: 280 } },
      { permission: permission('read'), conditions: [], policy: { id: permit, rule: 'Permit', validUntil: null } }] };
  const pending = { content, state: 'pending', decision: null, policyWithdrawals: [null, null], reviewHash: expect.any(String) };
  expect(await shown(id)).toEqual(pending);
  expect(await (await handlers.pending(get())).json()).toEqual({ now, applications: [pending] });
  expect((await handlers.withdrawApproval(post({}), id)).status).toBe(409);

  expect(await decide(id, 'approve')).toEqual([200, undefined]);
  expect(await decide(id, 'reject')).toEqual([409, 'already_decided']);
  const act = { sessionId: 'console', at: now };
  expect(await shown(id)).toMatchObject({ state: 'approved', decision: { outcome: 'approved', ...act, withdrawn: null } });
  expect((await handlers.withdrawApproval(post({}), id)).status).toBe(200);
  expect((await handlers.withdrawApproval(post({}), id)).status).toBe(409);
  const withdrawn = { ...pending, state: 'withdrawn', decision: { outcome: 'approved', ...act, withdrawn: act } };
  expect(await (await handlers.history(get())).json()).toEqual({ now, applications: [withdrawn], next: null });
  expect(await (await handlers.pending(get())).json()).toEqual({ now, applications: [] });
  const { policies } = await (await handlers.policies(get())).json() as { policies: { withdrawn: unknown }[] };
  expect(policies.map(p => p.withdrawn)).toEqual([null, null]);
});

it('never decides an application by what was shown of another, even one with the same content', async () => {
  await policy(['admin']);
  const [first, second] = [await received(['admin'], 'first'), await received(['admin'], 'second')];
  const { reviewHash } = await shown(first);
  for (const action of ['approve', 'reject']) expect(await decide(second, action, reviewHash)).toEqual([409, 'review_changed']);
  expect(await decide(first, 'approve', reviewHash)).toEqual([200, undefined]);
  expect((await shown(second)).state).toBe('pending');
  expect(count('assertion_decisions')).toBe(1);
});

it('tells why an approval is refused, and still records a rejection while the application is open', async () => {
  const asked = await policy(['admin']);
  const id = await received(['admin']), partly = await received(['admin', 'other'], 'partly'), unsupported = await received(['other'], 'unsupported');
  expect((await shown(partly)).content.requests).toMatchObject([{ policy: { id: asked } }, { policy: null }]);
  expect(await decide(partly, 'approve')).toEqual([409, 'basis_changed']);
  expect((await shown(unsupported)).state).toBe('not_awaiting_decision');
  expect(await decide(unsupported, 'reject')).toEqual([409, 'not_awaiting_decision']);
  // The hash covers only what cannot change, so a withdrawal is reported as such.
  const { reviewHash } = await shown(id);
  await handlers.withdrawPolicy(post({}), asked);
  expect(await shown(id)).toMatchObject({ state: 'pending', reviewHash, policyWithdrawals: [{ sessionId: 'console', at: now }] });
  expect(await decide(id, 'approve', reviewHash)).toEqual([409, 'basis_changed']);
  expect(await decide(id, 'reject', reviewHash)).toEqual([200, undefined]);
  now = 300;
  expect((await shown(partly)).state).toBe('expired');
  expect(await decide(partly, 'reject')).toEqual([409, 'not_awaiting_decision']);
});

it('pages through every application once, newest first', async () => {
  await policy(['admin']);
  const ids: string[] = [];
  for (let i = 0; i < 203; i++) ids.push(await received(['admin'], `application-${i}`, now + i % 3));
  const seen: { id: string; receivedAt: number }[] = [], sizes: number[] = [];
  for (let next: string | null = ''; next !== null;) {
    const body = await (await handlers.history(get(next && `?before=${next}`))).json() as { applications: { content: { id: string; receivedAt: number } }[]; next: string | null };
    seen.push(...body.applications.map(a => a.content));
    sizes.push(body.applications.length);
    next = body.next;
  }
  expect(sizes).toEqual([100, 100, 3]);
  expect(seen.map(a => a.id).sort()).toEqual(ids.sort());
  expect(seen.map(a => a.receivedAt)).toEqual(seen.map(a => a.receivedAt).sort((a, b) => b - a));
  for (const query of ['?before=', '?before=1', '?other=1', `?before=1.${'a'.repeat(43)}&before=1.${'a'.repeat(43)}`]) {
    expect((await handlers.history(get(query))).status, query).toBe(400);
  }
});

it('requires the existing Console session and origin for every operation', async () => {
  const asked = await policy(['admin']), id = await received(['admin']), { reviewHash } = await shown(id);
  const refused = async (headers: Record<string, string>, status: number, reads = false) => {
    const responses = await Promise.all([handlers.confirmPolicy(post(draft, headers)), handlers.withdrawPolicy(post({}, headers), asked),
      handlers.decide(post({ action: 'approve', reviewHash }, headers), id), handlers.withdrawApproval(post({}, headers), id),
      ...(reads ? [handlers.policies(get('', headers)), handlers.pending(get('', headers)), handlers.history(get('', headers)), handlers.review(get('', headers), id)] : [])]);
    expect(responses.map(r => r.status)).toEqual(responses.map(() => status));
  };
  await refused({ Origin: 'https://evil.test' }, 403);
  await refused({ 'Content-Type': 'text/plain' }, 403);
  await refused({ Cookie: '' }, 401, true);
  db.exec("UPDATE human_sessions SET revoked_at = 150 WHERE id = 'console'");
  await refused({}, 401, true);
  expect(['assertion_policies', 'assertion_policy_withdrawals', 'assertion_decisions'].map(count)).toEqual([1, 0, 0]);
});

it('reports an outage as such, and a target that is not the caller\'s as forbidden', async () => {
  expect((await handlers.withdrawPolicy(post({}), 'missing')).status).toBe(403);
  expect((await handlers.withdrawApproval(post({}), 'missing')).status).toBe(403);
  expect((await handlers.review(get(), 'missing')).status).toBe(404);
  db.exec("CREATE TRIGGER offline BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'offline'); END");
  expect((await handlers.confirmPolicy(post(draft))).status).toBe(503);
  expect(count('assertion_policies')).toBe(0);
});

it('speaks the same contract as the Console, whatever the identifiers hold', async () => {
  const routes = consoleAssertionRoutes({ database: sqliteAdapter(db), config, now: () => now, approvalRequired }), used = new Set<unknown>();
  const api = createAssertionsApi(async (input, init) => {
    const url = new URL(String(input), origin), headers = new Headers(init?.headers);
    headers.set('Cookie', `__Host-mitomein-session=${token}`);
    if (init?.method === 'POST') headers.set('Origin', origin);
    const request = new Request(url, { method: init?.method ?? 'GET', headers, body: init?.body ?? null });
    // The router's own rule: an :id is exactly 43 base64url characters.
    const matching = routes.flatMap(route => {
      const found = new RegExp(`^${route.pattern.replace(':id', '(?<id>[A-Za-z0-9_-]{43})')}$`).exec(url.pathname);
      return found && route.method === request.method ? [{ route, params: { ...found.groups } }] : [];
    });
    expect(matching).toHaveLength(1);
    const { route, params } = matching[0]!;
    expect(route.auth).toBe('cookie');
    used.add(route);
    return route.handle(request, params);
  });
  await api.probe();
  const text = fc.string({ minLength: 1, maxLength: 20, unit: 'grapheme' });
  let n = 0;
  await fc.assert(fc.asyncProperty(text, text, fc.array(fc.record({ type: text, value: fc.string() }), { maxLength: 2 }),
    fc.option(fc.string({ unit: 'grapheme' })), fc.integer({ min: now + 1, max: Number.MAX_SAFE_INTEGER }), fc.boolean(), async (rprv, operation, conditions, intent, expiresAt, approve) => {
      const asked = { rprv, resource: 'admin', operation };
      const body = { condition: { kind: 'cli' }, audiences: ['verifier'], permissions: [asked], conditions, rule: 'ApprovalRequest', validUntil: null } as const;
      expect(await api.confirmPolicy(body)).toBeNull();
      const confirmed = (await api.policies()).policies.find(p => !p.withdrawn)!;
      expect(confirmed).toMatchObject(body);
      const receipt = await store.receive({ id: `application ${n++}`, audience: 'verifier', expiresAt, requests: [{ permission: asked, conditions }],
        applicant: { principal: 'workload', delegator: 'alice', binding: { method: 'cli', id: 'workload', keyThumbprint: 'thumb', validUntil: 1500 } } }, intent, now, approvalRequired);
      if (receipt.status !== 'received') throw new Error(receipt.status);
      const { id } = receipt, [listed] = (await api.pending()).applications, reviewed = await api.review(id);
      expect(reviewed).toEqual(listed);
      expect(reviewed).toMatchObject({ id, expiresAt, state: 'pending', declared: { intent }, requests: [{ permission: asked, conditions, policy: { id: confirmed.id, withdrawn: null } }] });
      expect(await api.decide(id, approve ? 'approve' : 'reject', 'x'.repeat(43))).toBe('review_changed');
      expect(await api.decide(id, approve ? 'approve' : 'reject', reviewed.reviewHash)).toBeNull();
      expect(await api.decide(id, 'reject', reviewed.reviewHash)).toBe('already_decided');
      expect(await api.withdrawApproval(id)).toBe(approve ? null : 'not_approved');
      expect(await api.withdrawPolicy(confirmed.id)).toBeNull();
      expect(await api.withdrawPolicy(confirmed.id)).toBe('already_withdrawn');
      const final = await api.review(id);
      expect(final.state).toBe(approve ? 'withdrawn' : 'rejected');
      expect(final.requests[0]!.policy!.withdrawn).toEqual({ sessionId: 'console', at: now });
    }), { numRuns: 30 });
  const first = await api.history();
  expect(first.applications).toHaveLength(Math.min(n, 100));
  expect(first.next).toBeNull();
  expect(used.size).toBe(routes.length);
});

it('tells only the delegator that the basis can be managed here, without reading it', async () => {
  db.exec('DROP TABLE assertion_policies');
  const probe = (headers: Record<string, string>, url = `${origin}/`) => handlers.probe(new Request(url, { method: 'HEAD', headers }));
  const cookie = { Cookie: `__Host-mitomein-session=${token}` };
  const found = await probe(cookie);
  expect([found.status, found.body, found.headers.get('Cache-Control')]).toEqual([200, null, 'no-store']);
  expect((await probe({})).status).toBe(401);
  expect((await probe(cookie, `${origin}/?a=1`)).status).toBe(400);
  expect((await probe(cookie, 'https://other.test/')).status).toBe(403);
  db.exec("INSERT INTO humans VALUES ('bob','issuer','bob')");
  expect((await probe(cookie)).status).toBe(401);
});
