import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { DatabaseSync } from 'node:sqlite';
import { createConsoleAdminHandlers } from '../src/http/console-admin.js';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import type { VerifiedCaller } from '../src/http/signature.js';
import { hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
const origin = 'https://broker.test', token = 'a'.repeat(43);
const config: ConsoleLoginConfig = { issuer: 'https://issuer.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 2000, loginLifetimeSeconds: 600 };
const caller: VerifiedCaller = { workloadSessionId: 'workload', humanSessionId: 'cli', humanId: 'alice', keyThumbprint: 'thumb', sessionExpiresAt: 1500, nonce: 'nonce' };
const set = { kind: 'set_create', name: 'Read', description: '', permissions: [{ provider: 'github', resource: 'github:repository:42', operation: 'github:contents:read' }] };
let db: DatabaseSync, handlers: ReturnType<typeof createConsoleAdminHandlers>, now: number;
function request(body?: unknown, extra: Record<string, string> = {}) {
  return new Request(`${origin}/v1/console/delegation`, { method: body === undefined ? 'GET' : 'POST',
    headers: { Cookie: `__Host-mitomein-session=${token}`, ...(body === undefined ? {} : { Origin: origin, 'Content-Type': 'application/json' }), ...extra },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
}
beforeEach(async () => {
  db = migratedSqlite(); now = 200;
  db.exec(`INSERT INTO humans VALUES ('alice','issuer','alice');
    INSERT INTO human_sessions(id,human_id,kind,expires_at) VALUES ('cli','alice','cli',2000);
    INSERT INTO workload_sessions VALUES ('workload','cli','public','thumb','ml-dsa-65',1500,NULL);`);
  db.prepare("INSERT INTO human_sessions(id,human_id,kind,expires_at,token_hash) VALUES ('console','alice','console',2000,?)").run(await hashCredential(token));
  handlers = createConsoleAdminHandlers({ database: sqliteAdapter(db), config, now: () => now });
});
afterEach(() => db.close());
describe('delegation HTTP wire', () => {
  it('revokes only the chosen session, records the Console actor and leaves token status unconfirmed', async () => {
    db.exec(`INSERT INTO workload_sessions VALUES ('other','cli','public2','thumb2','ml-dsa-65',1500,NULL);`);
    expect((await handlers.sessions(request())).status).toBe(200);
    const response = await handlers.sessions(request({ sessionId: 'workload' }));
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ sessionId: 'workload', sessionRevoked: true, tokenRevocation: 'unconfirmed' });
    expect(await (await handlers.sessions(request())).json()).toEqual({ sessions: [{ id: 'other', label: '', expiresAt: 1500 }] });
    expect(db.prepare('SELECT human_id, human_session_id, target_kind, target_id FROM revocations').all()).toEqual([
      { human_id: 'alice', human_session_id: 'console', target_kind: 'workload_session', target_id: 'workload' },
    ]);
    expect((await handlers.sessions(request({ sessionId: 'workload' }))).status).toBe(409);
  });
  it('preserves session mutation guards and rolls back when audit cannot be recorded', async () => {
    expect((await handlers.sessions(request({ sessionId: 'workload' }, { Origin: 'https://evil.test' }))).status).toBe(403);
    expect((await handlers.sessions(request(undefined, { Cookie: '' }))).status).toBe(401);
    expect((await handlers.sessions(request({ sessionId: 'missing' }))).status).toBe(409);
    expect((await handlers.sessions(request({ sessionId: 'workload', extra: true }))).status).toBe(400);
    db.exec("CREATE TRIGGER unavailable BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'offline'); END;");
    expect((await handlers.sessions(request({ sessionId: 'workload' }))).status).toBe(503);
    expect(db.prepare("SELECT revoked_at FROM workload_sessions WHERE id='workload'").get()).toEqual({ revoked_at: null });
  });
  it('returns exact empty catalog without discovering provider permissions', async () => {
    const response = await handlers.delegation(request());
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ now: 200, humanId: 'alice', sets: [], policies: [], proposals: [], sessions: [{ id: 'workload', label: '', expiresAt: 1500 }] });
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(await (await handlers.permissions(request())).json()).toEqual({ permissions: [] });
  });
  it('creates broker IDs and treats direct creation as final approval', async () => {
    const response = await handlers.delegation(request(set));
    expect(response.status).toBe(201);
    const { id } = await response.json() as { id: string };
    expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
    const p = await handlers.delegation(request({ kind: 'policy_create', name: 'Read', description: '', condition: { kind: 'cli' }, permissionSetId: id, rule: 'Permit', expiresAt: null }));
    expect(p.status).toBe(201);
    const catalog = await (await handlers.delegation(request())).json() as { policies: { maxGrantDuration: number; revokedAt: null }[] };
    expect(catalog.policies).toHaveLength(1);
    expect(catalog.policies[0]).toMatchObject({ maxGrantDuration: 600, revokedAt: null });
  });
  it('CLI changes only propose; Console accepts once and returns target ID', async () => {
    const proposed = await handlers.delegation(request(set), caller);
    expect(proposed.status).toBe(202);
    const { id: proposalId } = await proposed.json() as { id: string };
    expect((await (await handlers.delegation(request())).json() as { sets: unknown[] }).sets).toEqual([]);
    const accepted = await handlers.delegation(request({ kind: 'proposal_accept', proposalId }));
    expect(accepted.status).toBe(201);
    expect(await accepted.json()).toEqual({ id: expect.stringMatching(/^[A-Za-z0-9_-]{43}$/) });
    expect((await handlers.delegation(request({ kind: 'proposal_accept', proposalId }))).status).toBe(409);
    expect((await handlers.delegation(request({ kind: 'proposal_accept', proposalId }), caller)).status).toBe(400);
  });
  it('revalidates expired proposals and source sessions', async () => {
    const proposed = await handlers.delegation(request(set), caller);
    const { id: proposalId } = await proposed.json() as { id: string };
    db.exec("UPDATE workload_sessions SET revoked_at=201 WHERE id='workload'");
    expect((await handlers.delegation(request({ kind: 'proposal_accept', proposalId }))).status).toBe(409);
    now = 1100;
    expect((await handlers.delegation(request({ kind: 'proposal_accept', proposalId }))).status).toBe(409);
  });
  it('preserves authentication, CSRF, strict input and conflict failures', async () => {
    expect((await handlers.delegation(request(set, { Origin: 'https://evil.test' }))).status).toBe(403);
    expect((await handlers.delegation(request(set, { 'Content-Type': 'text/plain' }))).status).toBe(403);
    expect((await handlers.delegation(request(undefined, { Cookie: '' }))).status).toBe(401);
    expect((await handlers.delegation(request({ ...set, id: 'client' }))).status).toBe(400);
    expect((await handlers.delegation(request({ kind: 'policy_revoke', id: 'missing' }))).status).toBe(409);
    expect((await handlers.delegation(request(), { ...caller, sessionExpiresAt: 200 })).status).toBe(401);
  });
  it('returns conflict for referenced retirement and invalid for mandatory Permit', async () => {
    const { id } = await (await handlers.delegation(request(set))).json() as { id: string };
    const policy = { kind: 'policy_create', name: 'Read', description: '', condition: { kind: 'cli' }, permissionSetId: id, rule: 'Permit', expiresAt: null };
    expect((await handlers.delegation(request(policy))).status).toBe(201);
    expect((await handlers.delegation(request({ kind: 'set_retire', id }))).status).toBe(409);
    const mandatory = { ...set, permissions: [{ ...set.permissions[0], operation: 'github:workflows:write' }] };
    const { id: mandatorySet } = await (await handlers.delegation(request(mandatory))).json() as { id: string };
    expect((await handlers.delegation(request({ ...policy, permissionSetId: mandatorySet }))).status).toBe(400);
  });
  it('never labels operational errors as conflicts', async () => {
    db.exec("CREATE TRIGGER unavailable BEFORE INSERT ON delegation_actions BEGIN SELECT RAISE(ABORT,'offline'); END;");
    expect((await handlers.delegation(request(set))).status).toBe(503);
  });
});
