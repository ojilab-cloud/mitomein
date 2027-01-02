import { readFileSync } from 'node:fs';
import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { validateAudit } from '../../console/src/audit/model.js';
import { createBroker } from '../src/app.js';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import { canonicalJson, hash, type RequestContent } from '../src/domain/request-content.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { VerifiedIssuanceStore } from '../src/store/verified-issuance.js';
import { HistoricalActivity } from './support/historical-activity.js';
import { hashCredential } from '../src/store/login.js';
import { contents as permission, managedPolicies, seedDelegation } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const pending = JSON.parse(readFileSync(new URL('../../../fixtures/console-api/pending.json', import.meta.url), 'utf8'));
const origin = 'https://broker.test', token = 'a'.repeat(43);
const config: ConsoleLoginConfig = { issuer: 'https://op.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin,
  sessionLifetimeSeconds: 600, loginLifetimeSeconds: 300 };
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
function http(path: string, cookie = `__Host-mitomein-session=${token}`, method = 'GET') {
  return new Request(`${origin}/v1/console/${path}`, { method, headers: { Cookie: cookie } });
}
async function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans (id, issuer, subject) VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 10000);
    INSERT INTO workload_sessions (id, human_session_id, public_key, key_thumbprint, signature_algorithm, expires_at)
      VALUES ('workload', 'cli', 'key', 'thumb', 'ml-dsa-65', 10000);`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console', 'human', 'console', 10000, ?)")
    .run(await hashCredential(token));
  seedDelegation(db, { permissions: pending.content.capabilities, rule: 'ApprovalRequest', maxGrantDuration: 300 });
  let now = 30;
  const queries: string[] = [];
  const database = sqliteAdapter(db, { beforeAll: sql => { queries.push(sql); } });
  const store = new HistoricalActivity(database);
  const broker = createBroker({ database, consoleLogin: config, now: () => now });
  async function request(id: string, outcome: 'require_approval' | 'permit' | 'deny' = 'require_approval', createdAt = 10) {
    const content: RequestContent = { ...pending.content, requestId: id, intent: `intent-${id}` };
    const contentHash = await hash(canonicalJson(content));
    expect(await store.recordRequest({ id, sessionId: 'workload', content: canonicalJson(content), contentHash,
      createdAt, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 })).toBe(true);
    expect(await store.recordDecision({ id: `decision-${id}`, requestId: id, status: 'evaluated', outcome,
      reason: 'synthetic', evaluatedAt: createdAt,
      policies: [{ policyId: 'policy', capabilities: pending.content.capabilities }] })).toBe(true);
    return contentHash;
  }
  async function issuance(id: string, state: 'claimed' | 'unknown' | 'issued' | 'delivered' | 'failed', expiresAt = 90) {
    const contentHash = await request(id);
    expect(await store.approve(id, contentHash, 'console', 20)).toBe(true);
    expect(await store.claim(`token-${id}`, id, `acquisition-${id}`, 'workload', 21)).toBe(true);
    if (state !== 'claimed') expect(await store.recordProviderResult(`token-${id}`, state === 'delivered' ? 'issued' : state,
      state === 'issued' || state === 'delivered' ? expiresAt : null, 22)).toBe(true);
    if (state === 'delivered') expect(await store.deliver(`token-${id}`, 'workload', 23)).toBe(true);
  }
  return { db, store, broker, request, issuance, queries, setNow: (value: number) => { now = value; } };
}

const actor = { humanId: 'human', sessionId: 'console' };
async function applications(db: DatabaseSync) {
  const basis = new AssertionBasisStore(sqliteAdapter(db));
  const policyId = await managedPolicies(sqliteAdapter(db), 5, actor.humanId).create([permission], 'ApprovalRequest');
  async function submit(id: string, at: number) {
    const receipt = await basis.receive({ id, applicant: { principal: 'workload', delegator: 'human',
      binding: { method: 'cli', id: 'workload', keyThumbprint: 'thumb', validUntil: 10000 } }, audience: 'verifier',
      expiresAt: 100, requests: [{ permission, conditions: [] }] }, null, at,
    { audience: 'verifier', accepts: async () => true, approvalRequired: () => false });
    if (receipt.status !== 'received') throw Error('Missing receipt');
    return receipt.id;
  }
  return { basis, policyId, submit };
}

describe('Console historical audit', () => {
  it('traces every verified ground after withdrawal and distinguishes recipient reports from Provider confirmation', async () => {
    const { broker, db, setNow } = await fixture();
    const { basis, policyId, submit } = await applications(db);
    const delegator = { issuer: 'humans', subject: 'human' }, delegatee = { issuer: 'cli', subject: 'workload' };
    const requestId = await submit('application', 10), delegationId = 'd'.repeat(43);
    await basis.decide(requestId, 'approved', actor, 11);
    db.prepare(`INSERT INTO assertion_delegations VALUES (?, ?, 0, ?, ?, 'da', ?, ?, 12, 60)`)
      .run(delegationId, requestId, policyId, requestId, canonicalJson(delegator), canonicalJson(delegatee));
    const ground = { issuer: 'da', delegationId, permission, approvalRequired: false };
    const records = new VerifiedIssuanceStore(sqliteAdapter(db), new Map());
    const id = 'v'.repeat(43), withheld = 'w'.repeat(43), foreign = 'f'.repeat(43);
    for (const key of [id, withheld, foreign]) {
      db.prepare("INSERT INTO presentation_replays VALUES ('verifier', 'thumb', ?, 60)").run(key);
      db.prepare(`INSERT INTO verified_issuances VALUES (?, 'verifier', 'thumb', ?, 'humans', 'human', 'cli', 'workload',
        'github', 'integration', ?, 90, 15)`).run(key, key, JSON.stringify(key === foreign ? [ground, { ...ground, issuer: 'other' }] : [ground]));
      expect(await records.recordProviderResult(key, 'issued', 90, 16)).toBe(true);
    }
    db.prepare("INSERT INTO verified_issuance_events (issuance_id, step, outcome, occurred_at) VALUES (?, 'handover', 'delivered', 17)").run(id);
    await records.withhold(withheld, 'scope-mismatch', 17);
    await records.recordRevocation(withheld, 'requested', 'broker', 18);
    await records.recordRevocation(withheld, 'confirmed', 'broker', 19);
    await basis.withdrawApproval(requestId, actor, 20);
    const grounds = [{ ...ground, requestId, policyId, approvalBasis: 'approved' }];
    expect(await (await broker.fetch(http('tokens'))).json()).toEqual({ now: 30, tokens: [
      { kind: 'issuance', id, grounds, issuedAt: 16, expiresAt: 90, status: 'active' }] });
    expect(await records.reportRevocation(id, { keyThumbprint: 'thumb', principal: delegatee }, 'confirmed', 31)).toBe(true);
    setNow(32);
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ tokens: { count: 0, uncertain: 1, nextExpiry: null } });
    setNow(100);
    expect(await (await broker.fetch(http('tokens'))).json()).toMatchObject({ tokens: [] });
    expect(await (await broker.fetch(http('audit'))).json()).toMatchObject({ rows: [withheld, id].map(id => ({ kind: 'issuance', id })) });
    expect((await broker.fetch(http(`tokens/${foreign}/audit`))).status).toBe(404);
    const detail = await (await broker.fetch(http(`tokens/${id}/audit`))).json();
    expect(detail).toEqual({ kind: 'issuance', grounds, authorityEvidence: 'not_recorded', issuance: { id, state: 'delivered', claimedAt: 15,
      providerResultAt: 16, expiresAt: 90, deliveredAt: 17, withheldReason: null, withheldAt: null,
      revocationState: 'confirmed', revocationActor: 'recipient', revocationUpdatedAt: 31 } });
    expect(await (await broker.fetch(http(`tokens/${withheld}/audit`))).json()).toMatchObject({ issuance: {
      state: 'issued', withheldReason: 'scope-mismatch', withheldAt: 17, revocationState: 'confirmed', revocationActor: 'broker' } });
  });
  it('follows immutable issuance basis after policy and session revocation without writes or secrets', async () => {
    const { broker, issuance, db } = await fixture();
    await issuance('h'.repeat(37), 'delivered', 90);
    db.exec("UPDATE delegation_policies SET revoked_at = 25 WHERE id = 'policy'; UPDATE human_sessions SET revoked_at = 25 WHERE id = 'cli'");
    const before = db.prepare('SELECT count(*) AS n FROM audit_events').get();
    const response = await broker.fetch(http('tokens/token-' + 'h'.repeat(37) + '/audit'));
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    const body = validateAudit(await response.json(), 'token-' + 'h'.repeat(37), 'issuance');
    expect(body).toMatchObject({ request: { id: 'h'.repeat(37), workload: 'workload', delegator: 'human' },
      decision: { outcome: 'require_approval' }, approval: { humanId: 'human', sessionId: 'console', at: 20 },
      policies: [{ id: 'policy', revokedAt: 25, capabilities: pending.content.capabilities,
        permissionSet: { id: 'set-policy' }, creation: null }],
      issuances: [{ id: 'token-' + 'h'.repeat(37), state: 'delivered', deliveredAt: 23, revocationState: 'not_requested' }],
      authorityEvidence: 'not_recorded' });
    expect(db.prepare('SELECT count(*) AS n FROM audit_events').get()).toEqual(before);
    for (const secret of [token, 'acquisition-', 'public_key', 'token_hash', 'submission']) expect(JSON.stringify(body)).not.toContain(secret);
  });

  it('separates policy Deny, evaluation failure and individual rejection, including absent grants', async () => {
    const { broker, request, store } = await fixture();
    const rejectedHash = await request('r'.repeat(43));
    expect(await store.reject('r'.repeat(43), rejectedHash, 'console', 20)).toBe(true);
    await request('d'.repeat(43), 'deny');
    for (const id of ['r'.repeat(43), 'd'.repeat(43)]) {
      const response = await broker.fetch(http(`requests/${id}/audit`));
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ request: { id, state: id === 'd'.repeat(43) ? 'pending' : 'rejected' },
        decision: { outcome: id === 'd'.repeat(43) ? 'deny' : 'require_approval' }, approval: null, grant: null, issuances: [] });
    }
  });

  it('reads a large historical composition without per-policy queries or omitted references', async () => {
    const { broker, db, store, queries } = await fixture();
    const id = 'm'.repeat(43);
    const content: RequestContent = { ...pending.content, requestId: id };
    const refs = Array.from({ length: 120 }, (_, i) => ({ policyId: `many-${i}`, capabilities: pending.content.capabilities }));
    for (const ref of refs) seedDelegation(db, { policyId: ref.policyId, permissions: ref.capabilities, rule: 'ApprovalRequest' });
    expect(await store.recordRequest({ id, sessionId: 'workload', contentHash: await hash(canonicalJson(content)),
      content: canonicalJson(content), createdAt: 10, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 })).toBe(true);
    expect(await store.recordDecision({ id: `decision-${id}`, requestId: id, status: 'evaluated', outcome: 'require_approval',
      reason: 'synthetic', evaluatedAt: 11, policies: [refs[0]!, ...refs.slice(1)] })).toBe(true);
    queries.length = 0;
    const response = await broker.fetch(http(`requests/${id}/audit`));
    expect(response.status).toBe(200);
    expect(validateAudit(await response.json(), id, 'request').policies).toHaveLength(120);
    expect(queries.length).toBeLessThanOrEqual(4);
  });

  it('indexes past issuances and denied requests independently of the active token inventory', async () => {
    const { broker, issuance, request, setNow } = await fixture();
    await issuance('h'.repeat(37), 'delivered', 90);
    await request('d'.repeat(43), 'deny');
    setNow(100);
    expect(await (await broker.fetch(http('tokens'))).json()).toMatchObject({ tokens: [] });
    const response = await broker.fetch(http('audit'));
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(await response.json()).toEqual({ rows: [
      { id: 'h'.repeat(37), createdAt: 10, status: 'evaluated', outcome: 'require_approval', issuanceCount: 1 },
      { id: 'd'.repeat(43), createdAt: 10, status: 'evaluated', outcome: 'deny', issuanceCount: 0 },
    ], next: null });
    for (const path of ['audit?before=bad', 'audit?other=1', 'audit?before=0.' + 'x'.repeat(43) + '&before=x']) {
      expect((await broker.fetch(http(path))).status).toBe(400);
    }
    expect((await broker.fetch(http('audit', ''))).status).toBe(401);
  });

  it('paginates all history with stable timestamp ties and no duplicated request', async () => {
    const { broker, request } = await fixture();
    for (let i = 0; i < 101; i++) await request(String(i).padStart(43, '0'), 'deny');
    const first = await (await broker.fetch(http('audit'))).json() as { rows: { id: string }[]; next: string };
    expect(first.rows).toHaveLength(100);
    const second = await (await broker.fetch(http(`audit?before=${encodeURIComponent(first.next)}`))).json() as { rows: { id: string }[]; next: null };
    expect(second).toMatchObject({ rows: [{ id: '0'.repeat(43) }], next: null });
    expect(new Set([...first.rows, ...second.rows].map(row => row.id)).size).toBe(101);
  });

  it('requires a live Console session and historical ownership without exposing existence', async () => {
    const { broker, issuance, db } = await fixture();
    await issuance('o'.repeat(37), 'unknown');
    expect((await broker.fetch(http('tokens/token-' + 'o'.repeat(37) + '/audit', ''))).status).toBe(401);
    expect((await broker.fetch(http('tokens/token-' + 'o'.repeat(37) + '/audit?humanId=human'))).status).toBe(400);
    expect((await broker.fetch(http('tokens/' + 'z'.repeat(43) + '/audit'))).status).toBe(404);
    expect((await broker.fetch(http('requests/' + 'z'.repeat(43) + '/audit'))).status).toBe(404);
    db.exec("INSERT INTO humans VALUES ('other', 'issuer', 'other')");
    expect((await broker.fetch(http('tokens/token-' + 'o'.repeat(37) + '/audit'))).status).toBe(401);
  });
});

describe('Console read-only overview and token inventory', () => {
  it('returns an empty authenticated inventory with no cache and no writes', async () => {
    const { broker, db } = await fixture();
    const before = db.prepare('SELECT count(*) AS n FROM audit_events').get();
    for (const path of ['overview', 'tokens']) {
      const response = await broker.fetch(http(path));
      expect(response.status).toBe(200);
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      expect(await response.json()).toEqual(path === 'overview'
        ? { now: 30, requests: [], tokens: { count: 0, uncertain: 0, nextExpiry: null } }
        : { now: 30, tokens: [] });
    }
    expect(db.prepare('SELECT count(*) AS n FROM audit_events').get()).toEqual(before);
  });

  it('shows the first five undecided applications, never a legacy request or an expired application', async () => {
    const { broker, db, request, setNow } = await fixture();
    await request('legacy');
    const { submit, basis } = await applications(db);
    await basis.decide(await submit('resolved', 9), 'rejected', actor, 10);
    const expected = [];
    for (let i = 0; i < 6; i++) expected.push({ id: await submit(`application-${i}`, 11 + i),
      intent: null, state: 'pending', createdAt: 11 + i, approvalExpiresAt: 100 });
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ requests: expected.slice(0, 5) });
    setNow(100);
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ requests: [] });
  });

  it('separates delivered tokens from uncertain issuance and nonconfirmed revocation without leaking internal fields', async () => {
    const { broker, issuance, store } = await fixture();
    for (const state of ['claimed', 'unknown', 'issued', 'delivered', 'failed'] as const) await issuance(state, state);
    for (const state of ['requested', 'confirmed', 'failed', 'unknown'] as const) {
      await issuance(`revocation-${state}`, 'delivered', 80);
      await store.recordRevocation(`token-revocation-${state}`, 'requested', 'recipient', 24, 'workload');
      if (state !== 'requested') await store.recordRevocation(`token-revocation-${state}`, state, 'recipient', 25, 'workload');
    }
    await issuance('soon', 'delivered', 60);
    await issuance('withheld', 'issued', 75);
    await store.withhold('token-withheld', 'scope-mismatch', 24);
    const response = await broker.fetch(http('tokens'));
    const body = await response.json() as { tokens: { id: string; status: string }[] };
    expect(body.tokens).toHaveLength(9);
    expect(body.tokens.find((t: { id: string }) => t.id === 'token-delivered')).toEqual({
      id: 'token-delivered', requestId: 'delivered', intent: 'intent-delivered',
      repositoryIds: pending.content.github.repositoryIds, permissions: pending.content.github.permissions,
      issuedAt: 22, expiresAt: 90, status: 'active',
    });
    expect(body.tokens.find((t: { id: string }) => t.id === 'token-claimed')).toMatchObject({ issuedAt: 21, expiresAt: null, status: 'uncertain' });
    expect(body.tokens.find((t: { id: string }) => t.id === 'token-unknown')).toMatchObject({ issuedAt: 22, expiresAt: null, status: 'uncertain' });
    expect(body.tokens.filter((t: { status: string }) => t.status === 'active')).toHaveLength(2);
    for (const item of body.tokens) expect(Object.keys(item).sort()).toEqual([
      'id', 'requestId', 'intent', 'repositoryIds', 'permissions', 'issuedAt', 'expiresAt', 'status',
    ].sort());
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ tokens: { count: 2, uncertain: 7, nextExpiry: 60 } });
    const text = JSON.stringify(body);
    for (const secret of [token, 'acquisition-', 'contentHash', 'delegator', 'withheldReason', 'revocationActor']) expect(text).not.toContain(secret);
  });

  it('uses provider lifetime rather than Grant/session validity and retains unbounded in-flight claims', async () => {
    const { broker, issuance, setNow, db } = await fixture();
    await issuance('active', 'delivered', 90);
    await issuance('unknown', 'unknown');
    await issuance('claimed', 'claimed');
    db.exec("UPDATE human_sessions SET revoked_at = 25 WHERE id = 'cli'");
    setNow(89);
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ tokens: { count: 1, uncertain: 2, nextExpiry: 90 } });
    setNow(90);
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ tokens: { count: 0, uncertain: 2, nextExpiry: null } });
    setNow(3621);
    expect(await (await broker.fetch(http('tokens'))).json()).toMatchObject({ tokens: [expect.anything(), expect.anything()] });
    setNow(3622);
    expect(await (await broker.fetch(http('tokens'))).json()).toMatchObject({ tokens: [{ id: 'token-claimed', expiresAt: null, status: 'uncertain' }] });
  });

  it.each(['', `__Host-mitomein-session=${'b'.repeat(43)}`, `__Host-mitomein-session=${token}; __Host-mitomein-session=${token}`])(
    'requires an unambiguous valid browser cookie: %s', async cookie => {
      const { broker, queries } = await fixture();
      for (const path of ['overview', 'tokens']) expect((await broker.fetch(http(path, cookie))).status).toBe(401);
      expect(queries.some(sql => sql.includes('FROM issuances'))).toBe(false);
    });

  it('rejects revoked and expired sessions, invalid clock, queries and unsupported methods', async () => {
    const { broker, db, setNow } = await fixture();
    for (const path of ['overview', 'tokens']) {
      expect((await broker.fetch(http(`${path}?humanId=human`))).status).toBe(400);
      expect((await broker.fetch(http(path, undefined, 'POST'))).status).toBe(405);
      expect((await createBroker().fetch(http(path))).status).toBe(503);
    }
    setNow(Number.NaN);
    expect((await broker.fetch(http('overview'))).status).toBe(503);
    setNow(10000);
    expect((await broker.fetch(http('tokens'))).status).toBe(401);
    setNow(30);
    db.exec("UPDATE human_sessions SET revoked_at = 29 WHERE id = 'console'");
    expect((await broker.fetch(http('overview'))).status).toBe(401);
  });

  it('fails closed without exposing altered stored content', async () => {
    const { broker, store } = await fixture();
    const content = { ...pending.content, requestId: 'altered', intent: 'private-altered-content' };
    expect(await store.recordRequest({ id: 'altered', sessionId: 'workload', contentHash: 'incorrect',
      content: canonicalJson(content), createdAt: 10, approvalExpiresAt: 100, grantExpiresAt: 200, maxIssuances: 1 })).toBe(true);
    expect(await store.recordDecision({ id: 'decision-altered', requestId: 'altered', status: 'evaluated', outcome: 'require_approval',
      reason: 'synthetic', evaluatedAt: 10, policies: [{ policyId: 'policy', capabilities: pending.content.capabilities }] })).toBe(true);
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ requests: [] });
    expect(await store.approve('altered', 'incorrect', 'console', 20)).toBe(true);
    expect(await store.claim('token-altered', 'altered', 'acquisition-altered', 'workload', 21)).toBe(true);
    expect(await (await broker.fetch(http('overview'))).json()).toMatchObject({ requests: [] });
    const response = await broker.fetch(http('tokens'));
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain(content.intent);
  });

  it('returns generic noncacheable errors without storage diagnostics or HEAD bodies', async () => {
    const secret = 'private-database-diagnostic';
    const broker = createBroker({ database: { prepare() { throw new Error(secret); } }, consoleLogin: config, now: () => 30 });
    for (const path of ['overview', 'tokens', 'delegation']) {
      const response = await broker.fetch(http(path, undefined, path === 'delegation' ? 'HEAD' : 'GET'));
      expect(response.status).toBe(503);
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      const text = await response.text();
      expect(text).not.toContain(secret);
      if (path === 'delegation') expect(text).toBe('');
    }
  });

  it('rejects multiple registered Humans without exposing private inventory', async () => {
    const { broker, db, request, issuance } = await fixture();
    await request('private-request');
    await issuance('private-token', 'delivered');
    // Multiple registered Humans fail closed before any private inventory is read.
    db.exec("INSERT INTO humans (id, issuer, subject) VALUES ('other', 'issuer', 'other')");
    for (const path of ['overview', 'tokens']) {
      const response = await broker.fetch(http(path));
      expect(response.status).toBe(401);
      expect(await response.text()).not.toContain('private-');
    }
  });
});

describe('Lightweight delegation navigation probe', () => {
  it('authenticates HEAD with the same guards but never loads the catalog', async () => {
    const { broker, queries, db, setNow } = await fixture();
    const response = await broker.fetch(http('delegation', undefined, 'HEAD'));
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(await response.text()).toBe('');
    expect(queries.some(sql => /permission_sets|delegation_policies|management_proposals/.test(sql))).toBe(false);
    for (const cookie of ['', `__Host-mitomein-session=${'b'.repeat(43)}`]) {
      const rejected = await broker.fetch(http('delegation', cookie, 'HEAD'));
      expect(rejected.status).toBe(401);
      expect(await rejected.text()).toBe('');
    }
    expect((await broker.fetch(http('delegation?catalog=1', undefined, 'HEAD'))).status).toBe(400);
    const foreign = new Request('https://other.test/v1/console/delegation', { method: 'HEAD', headers: { Cookie: `__Host-mitomein-session=${token}` } });
    expect((await broker.fetch(foreign)).status).toBe(403);
    setNow(10000);
    expect((await broker.fetch(http('delegation', undefined, 'HEAD'))).status).toBe(401);
    setNow(30);
    db.exec("UPDATE human_sessions SET revoked_at = 29 WHERE id = 'console'");
    expect((await broker.fetch(http('delegation', undefined, 'HEAD'))).status).toBe(401);
    const missing = await createBroker().fetch(http('delegation', undefined, 'HEAD'));
    expect(missing.status).toBe(503);
    expect(await missing.text()).toBe('');
  });
});
