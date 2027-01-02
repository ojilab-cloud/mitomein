import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, beforeEach, expect, it } from 'vitest';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import { createConsoleAssertionBasisHandlers } from '../src/http/console-assertion-basis.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const origin = 'https://broker.test', token = 'a'.repeat(43), now = 200;
const config: ConsoleLoginConfig = { issuer: 'https://issuer.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 2000, loginLifetimeSeconds: 600 };
const permission = (operation: string) => ({ rprv: 'rprv', resource: 'repository', operation });
const draft = { condition: { kind: 'cli' }, audiences: ['verifier'], permissions: [permission('read')], conditions: [], rule: 'Permit', validUntil: null };
// 'admin' needs an approval, and anything else but 'read' is not known.
const approvalRequired = ({ operation }: { operation: string }) => operation === 'read' ? false : operation === 'admin' ? true : undefined;

let db: DatabaseSync, handlers: ReturnType<typeof createConsoleAssertionBasisHandlers>, store: AssertionBasisStore;
const post = (body: unknown, headers: Record<string, string> = {}) => new Request(`${origin}/`, { method: 'POST', body: JSON.stringify(body),
  headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json', ...headers } });
const count = (table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n;
beforeEach(async () => {
  db = migratedSqlite();
  db.exec("INSERT INTO humans VALUES ('alice','issuer','alice')");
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

it('requires the existing Console session and origin for both operations', async () => {
  const { id } = await (await handlers.confirmPolicy(post(draft))).json() as { id: string };
  const refused = async (headers: Record<string, string>, status: number) => {
    expect((await handlers.confirmPolicy(post(draft, headers))).status).toBe(status);
    expect((await handlers.withdrawPolicy(post({}, headers), id)).status).toBe(status);
  };
  await refused({ Origin: 'https://evil.test' }, 403);
  await refused({ 'Content-Type': 'text/plain' }, 403);
  await refused({ Cookie: '' }, 401);
  db.exec("UPDATE human_sessions SET revoked_at = 150 WHERE id = 'console'");
  await refused({}, 401);
  expect([count('assertion_policies'), count('assertion_policy_withdrawals')]).toEqual([1, 0]);
});

it('reports an outage as such, and a target that is not the caller\'s as forbidden', async () => {
  expect((await handlers.withdrawPolicy(post({}), 'missing')).status).toBe(403);
  db.exec("CREATE TRIGGER offline BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'offline'); END");
  expect((await handlers.confirmPolicy(post(draft))).status).toBe(503);
  expect(count('assertion_policies')).toBe(0);
});
