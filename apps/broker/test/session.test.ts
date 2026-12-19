import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { createBroker, type BrokerDependencies } from '../src/app.js';
import { createSessionHandlers } from '../src/http/session.js';
import { verifySignedRequest } from '../src/http/signature.js';
import { BrokerStore } from '../src/store/index.js';
import { hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { createSigner } from './support/signer.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const origin = 'https://broker.test';
const now = 100;
const token = 'c'.repeat(43);
const caller = { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1100, nonce: 'nonce' };
async function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  const signer = await createSigner(), other = await createSigner();
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES
      ('cli', 'human', 'cli', 1000), ('cli2', 'human', 'cli', 1000);`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console', 'human', 'console', 1000, ?)")
    .run(await hashCredential(token));
  for (const [id, humanSession, key] of [['ws', 'cli', signer], ['ws2', 'cli2', other]] as const) {
    db.prepare("INSERT INTO workload_sessions VALUES (?, ?, ?, ?, 'ml-dsa-65', 1000, NULL)")
      .run(id, humanSession, JSON.stringify(key.publicJwk), key.keyId);
  }
  const capabilities = ['metadata:read', 'contents:write', 'workflows:write'].map(operation => ({ resource: 'github:repository:3', operation: `github:${operation}` }));
  db.prepare('INSERT INTO delegation_permissions VALUES (?, ?, 1, ?, ?, 1000, NULL)')
    .run('dp', 'human', JSON.stringify({ capabilities }), 'admin');
  db.prepare("INSERT INTO policy_versions VALUES ('pv-full', 'policy-full', 1, ?, 1000, NULL)")
    .run(JSON.stringify({ delegator: 'human', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 0,
      maxGrantDuration: 300, rules: capabilities.map(c => ({ ...c, effect: 'Permit' })) }));
  db.exec("INSERT INTO policy_approvals VALUES ('pa-full', 'pv-full', 'human', 'admin', 0, 1000, NULL)");
  const database = sqliteAdapter(db);
  const dependencies: BrokerDependencies = { database, now: () => now,
    signature: { publicOrigin: origin, clockSkewSeconds: 0, maxValiditySeconds: 60 },
    limits: { approvalDurationSeconds: 100, maxGrantDurationSeconds: 300, permitMaxIssuances: 3 },
    resolveGithubScope: async value => ({ status: 'verified', value }),
    consoleLogin: { issuer: 'https://op.test', clientId: 'client', clientSecret: 'synthetic', hostedDomain: 'example.test',
      algorithms: ['RS256' as const], consoleOrigin: origin, sessionLifetimeSeconds: 600, loginLifetimeSeconds: 300 },
  };
  const broker = createBroker(dependencies);
  let nonce = 0;
  const signedRequest = (path: string, method = 'GET', body?: string, key = signer) => key.sign(now, {
    url: origin + path, method, nonce: String(nonce++), ...(body === undefined ? {} : { body }),
  });
  const send = async (path: string, method = 'GET', body?: string, key = signer) => broker.fetch(await signedRequest(path, method, body, key));
  const create = async (key: string, workflow = false) => {
    const response = await send('/v1/requests', 'POST', JSON.stringify({ idempotencyKey: key, intent: 'test', environment: 'offline',
      github: { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: workflow ? { metadata: 'read', workflows: 'write' } : { metadata: 'read', contents: 'write' } },
      grantDurationSeconds: 240 }));
    expect(response.status).toBe(201);
    return await response.json() as { requestId: string; contentHash: string; grantId: string | null };
  };
  const logout = () => send('/v1/session/logout', 'POST', '{}');
  return { db, database, dependencies, broker, store: new BrokerStore(database), send, signedRequest, create, logout, other };
}

describe('signed CLI logout', () => {
  it('revokes only the caller’s CLI Human Session, records its owner, and rejects subsequent operations', async () => {
    const { db, send, create, logout, other } = await fixture();
    const permit = await create('permit');
    expect(permit.grantId).toBe(permit.requestId);
    const response = await logout();
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.json()).toEqual({ humanSessionId: 'cli' });
    expect(db.prepare('SELECT target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at FROM revocations').all())
      .toEqual([expect.objectContaining({ target_kind: 'human_session', target_id: 'cli', human_id: 'human',
        authority_reference: 'human-session:cli', human_session_id: 'cli', revoked_at: now })]);
    for (const [path, method, body] of [
      ['/v1/session', 'GET'], ['/v1/requests', 'POST', '{}'],
      [`/v1/grants/${permit.grantId}/credentials`, 'POST', '{"acquisitionId":"after"}'],
      ['/v1/session/logout', 'POST', '{}'],
    ]) expect((await send(path!, method!, body)).status).toBe(401);
    expect((await send('/v1/session', 'GET', undefined, other)).status).toBe(200);
    expect((await send('/v1/requests', 'POST', JSON.stringify({ idempotencyKey: 'other-session', intent: 'test', environment: 'offline',
      github: { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read', contents: 'write' } },
      grantDurationSeconds: 240 }), other)).status).toBe(201);
    expect(db.prepare("SELECT id FROM human_sessions WHERE revoked_at IS NULL ORDER BY id").all())
      .toEqual([{ id: 'cli2' }, { id: 'console' }]);
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(1);
  });

  it('does not revive a pending individual approval through Console after CLI logout', async () => {
    const { db, broker, create, logout } = await fixture();
    const pending = await create('pending', true);
    expect(pending.grantId).toBeNull();
    expect((await logout()).status).toBe(200);
    const response = await broker.fetch(new Request(`${origin}/v1/console/requests/${pending.requestId}/decision`, {
      method: 'POST', headers: { Cookie: `__Host-mitomein-session=${token}`, Origin: origin, 'Content-Type': 'application/json' },
      body: JSON.stringify({ action: 'approve', contentHash: pending.contentHash }),
    }));
    expect(response.status).toBe(409);
    expect(db.prepare('SELECT count(*) AS n FROM grants').get()!['n']).toBe(0);
    expect(db.prepare('SELECT count(*) AS n FROM request_approvals').get()!['n']).toBe(0);
    expect((await broker.fetch(new Request(origin + '/v1/console/session', {
      headers: { Cookie: `__Host-mitomein-session=${token}` },
    }))).status).toBe(200);
  });

  it('rechecks the live basis in claim, deliver and grantPermit after successful signature verification', async () => {
    const { db, store, create, dependencies, signedRequest, logout } = await fixture();
    const permit = await create('permit');
    const unclaimed = await create('unclaimed-permit');
    expect(await store.claim('issued', permit.requestId, 'first', 'ws', now)).toBe(true);
    expect(await store.recordProviderResult('issued', 'issued', 500, now)).toBe(true);
    // A pending Permit represents evaluation finished before its Grant write.
    db.prepare(`INSERT INTO permission_requests
      SELECT 'pending-permit', session_id, content_hash, content, created_at, approval_expires_at,
        grant_expires_at, max_issuances, 'pending', NULL, NULL FROM permission_requests WHERE id = ?`).run(permit.requestId);
    db.prepare(`INSERT INTO decisions SELECT 'pending-decision', 'pending-permit', delegation_permission_id,
      policies, reason, status, outcome, evaluated_at FROM decisions WHERE request_id = ?`).run(permit.requestId);
    const verified = await verifySignedRequest(await signedRequest(`/v1/grants/${unclaimed.requestId}/credentials`, 'POST', '{"acquisitionId":"race"}'), dependencies, now);
    expect(verified.ok).toBe(true);
    expect((await logout()).status).toBe(200);
    expect(await store.claim('after', unclaimed.requestId, 'after', 'ws', now)).toBe(false);
    expect(await store.deliver('issued', 'ws', now)).toBe(false);
    expect(await store.grantPermit('pending-permit', permit.contentHash, now)).toBe(false);
    expect(db.prepare("SELECT state FROM issuances WHERE id = 'issued'").get()!['state']).toBe('issued');
  });

  it.each(['null', '[]', '{"humanSessionId":"console"}', '{', '""'])('rejects invalid logout body %s without revoking', async body => {
    const { db, send } = await fixture();
    expect((await send('/v1/session/logout', 'POST', body)).status).toBe(400);
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(0);
  });

  it('does not authorize a Console Human Session or mismatched caller even at the internal handler boundary', async () => {
    const { db, database } = await fixture();
    const handlers = createSessionHandlers({ database, now: () => now });
    for (const invalid of [{ ...caller, humanSessionId: 'console' }, { ...caller, humanId: 'other' },
      { ...caller, humanSessionId: 'cli2' }]) {
      expect((await handlers.logout(new Request(origin + '/v1/session/logout', { method: 'POST', body: '{}' }), invalid)).status).toBe(401);
    }
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(0);
  });

  it('rejects invalid signatures and body tampering without revoking', async () => {
    const { db, broker, signedRequest } = await fixture();
    const signed = await signedRequest('/v1/session/logout', 'POST', '{}');
    expect((await broker.fetch(new Request(signed.url, { method: 'POST', headers: signed.headers, body: '{ }' }))).status).toBe(401);
    expect((await broker.fetch(new Request(signed.url, { method: 'POST', body: '{}' }))).status).toBe(401);
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(0);
  });
});
