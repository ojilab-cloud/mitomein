import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { DatabaseSync } from 'node:sqlite';
import { createBroker } from '../src/app.js';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import { evaluatePolicy, type Capability } from '../src/domain/policy.js';
import { BrokerStore } from '../src/store/index.js';
import type { AuthorityState } from '../src/store/authority.js';
import { hashCredential } from '../src/store/login.js';
import { RequestSnapshotStore } from '../src/store/snapshot.js';
import { migratedSqlite, sqliteAdapter, type SqliteHooks } from './support/sqlite.js';

const origin = 'https://broker.test', token = 'a'.repeat(43), other = 'b'.repeat(43), cli = 'c'.repeat(43);
const adminId = 'A'.repeat(43);
const config: ConsoleLoginConfig = { issuer: 'https://issuer.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 2000, loginLifetimeSeconds: 600 };
const read = { resource: 'github:repository:1', operation: 'github:contents:read' };
const write = { resource: 'github:repository:1', operation: 'github:contents:write' };
const mandatory = { resource: 'github:repository:1', operation: 'github:workflows:write' };
const denied = { resource: 'github:repository:1', operation: 'github:issues:write' };
const policy = (rules = [{ ...read, effect: 'Permit' }]) => ({ delegator: 'alice',
  principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 100, maxGrantDuration: 60, rules });
let db: DatabaseSync, now: number, seq: number, hooks: SqliteHooks;
let broker: ReturnType<typeof createBroker>;
function request(body?: unknown, credential = token, headers: Record<string, string> = {}) {
  return new Request(`${origin}/v1/console/admin${body === undefined ? '' : '/actions'}`, {
    method: body === undefined ? 'GET' : 'POST', headers: { Cookie: `__Host-mitomein-session=${credential}`,
      ...(body === undefined ? {} : { Origin: origin, 'Content-Type': 'application/json' }), ...headers },
    ...(body === undefined ? {} : { body: JSON.stringify(body) }),
  });
}
function command(kind = 'delegation_set', overrides: Record<string, unknown> = {}) {
  return { id: String(++seq).padStart(43, '0'), kind, targetHumanId: 'alice', targetId: `basis-${seq}`,
    ...(kind === 'delegation_set' ? { capabilities: [read], expiresAt: 1000 } : {}),
    ...(kind === 'policy_version_create' ? { policy: policy(), expiresAt: 1000 } : {}),
    ...(kind === 'policy_approve' ? { expiresAt: 1000 } : {}), ...overrides };
}
const send = (body: unknown, credential = token) => broker.fetch(request(body, credential));
const count = (table: string) => Number(db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n);
async function setAndApprove(content = policy(), capabilities = [read]) {
  const delegation = command('delegation_set', { capabilities });
  expect((await send(delegation)).status).toBe(201);
  const draft = command('policy_version_create', { policy: content });
  expect((await send(draft)).status).toBe(201);
  const approval = command('policy_approve', { targetId: draft.targetId });
  expect((await send(approval)).status).toBe(201);
  return { delegation, draft, approval };
}
async function evaluate(capabilities: Capability[], mandatoryApproval: Capability[] = []) {
  const snapshot = await new RequestSnapshotStore(sqliteAdapter(db)).read('workload', 'alice', 'cli', now);
  return evaluatePolicy({ ...snapshot, now, request: { status: 'verified', value: { id: 'request',
    delegator: 'alice', workload: 'workload', recipient: 'workload', session: 'workload', expiresAt: now + 30,
    grantExpiresAt: now + 30, effectiveCapabilities: { status: 'verified', value: capabilities } } },
  mandatoryApproval: { status: 'verified', value: mandatoryApproval } });
}
beforeEach(async () => {
  db = migratedSqlite(); now = 200; seq = 0; hooks = {};
  db.exec(`INSERT INTO humans VALUES ('alice', 'issuer', 'alice'), ('bob', 'issuer', 'bob');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'alice', 'cli', 2000);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public', 'thumb', 'ml-dsa-65', 2000, NULL);`);
  for (const [id, humanId, value] of [['console', 'alice', token], ['other', 'bob', other]]) {
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES (?, ?, 'console', 2000, ?)")
      .run(id!, humanId!, await hashCredential(value!));
  }
  db.prepare("INSERT INTO administrators (id, human_id, authority_reference, granted_at) VALUES (?, 'alice', 'bootstrap:explicit-owner-decision', 100)")
    .run(adminId);
  broker = createBroker({ database: sqliteAdapter(db, hooks), consoleLogin: config, now: () => now });
});
afterEach(() => db.close());

describe('Console administrator HTTP authentication and input boundary', () => {
  it('reads state only for an explicit administrator, never automatically enrolls another Human', async () => {
    const response = await broker.fetch(request());
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(await response.json()).toMatchObject({ administratorId: adminId, now: 200,
      humans: [{ id: 'alice', issuer: 'issuer', subject: 'alice' }, { id: 'bob', issuer: 'issuer', subject: 'bob' }],
      actions: [], delegations: [], policies: [], approvals: [] });
    expect((await broker.fetch(request(undefined, other))).status).toBe(403);
    expect((await send(command(), other)).status).toBe(403);
    expect(count('administrators')).toBe(1);
    expect(count('authority_actions')).toBe(0);
  });
  it.each(['', 'invalid', cli])('refuses unauthenticated and CLI Cookies: %s', async credential => {
    expect((await broker.fetch(request(undefined, credential))).status).toBe(401);
    expect((await send(command(), credential)).status).toBe(401);
    expect(count('authority_actions')).toBe(0);
  });
  it('does not treat a Workload signature or bearer value as a Console credential', async () => {
    const response = await broker.fetch(new Request(`${origin}/v1/console/admin/actions`, { method: 'POST',
      headers: { Origin: origin, 'Content-Type': 'application/json', Authorization: `Bearer ${token}`,
        Signature: 'sig1=:synthetic:' }, body: JSON.stringify(command()) }));
    expect(response.status).toBe(401);
  });
  it.each(['expired', 'revoked'])('rejects %s Console sessions', async state => {
    db.exec(state === 'expired' ? "UPDATE human_sessions SET expires_at = 200 WHERE id = 'console'"
      : "UPDATE human_sessions SET revoked_at = 199 WHERE id = 'console'");
    expect((await send(command())).status).toBe(401);
  });
  it.each([{ Origin: '' }, { Origin: 'https://attacker.test' }, { 'Content-Type': 'text/plain' }])('checks CSRF before any mutation: %j', async headers => {
    const response = await broker.fetch(request(command(), token, headers));
    expect(response.status).toBe(403);
    expect(count('authority_actions')).toBe(0);
  });
  it('rejects a wrong request origin, missing dependencies, invalid clock and malformed JSON', async () => {
    expect((await broker.fetch(new Request('https://other.test/v1/console/admin', { headers: { Cookie: `__Host-mitomein-session=${token}` } }))).status).toBe(403);
    for (const dependencies of [{}, { database: sqliteAdapter(db) }]) {
      const unconfigured = createBroker(dependencies);
      expect((await unconfigured.fetch(request())).status).toBe(503);
      expect((await unconfigured.fetch(request(command()))).status).toBe(503);
    }
    now = NaN;
    expect((await broker.fetch(request())).status).toBe(503);
    now = 200;
    const malformed = request(command());
    expect((await broker.fetch(new Request(malformed, { body: '{' }))).status).toBe(400);
  });
  it.each([{ expiresAt: 200 }, { expiresAt: 199 }, { expiresAt: null }, { expiresAt: undefined },
    { actorHumanId: 'bob' }, { capabilities: [read, read] }, { capabilities: [{ resource: 'github:repository:*', operation: read.operation }] }])(
    'rejects invalid content and required expiry: %j', async overrides => {
      expect((await send(command('delegation_set', overrides))).status).toBe(400);
      expect(count('authority_actions')).toBe(0);
    });
  it('requires an explicit expiry on draft and approval, and validates mandatory Permit', async () => {
    expect((await send(command('policy_version_create', { expiresAt: undefined }))).status).toBe(400);
    expect((await send(command('policy_approve', { expiresAt: undefined }))).status).toBe(400);
    expect((await send(command('policy_version_create', { policy: policy([{ ...mandatory, effect: 'Permit' }]) }))).status).toBe(400);
    expect(count('policy_versions')).toBe(0);
  });
});

describe('authority mutations, replay, scope and evaluation integration', () => {
  it('allows self-configuration and self-approval, applies Permit, RequireApproval and Deny', async () => {
    await setAndApprove(policy([{ ...read, effect: 'Permit' }, { ...mandatory, effect: 'RequireApproval' }, { ...denied, effect: 'Deny' }]), [read, mandatory, denied]);
    expect(await evaluate([read])).toMatchObject({ decision: 'Permit' });
    expect(await evaluate([mandatory], [mandatory])).toMatchObject({ decision: 'RequireApproval' });
    expect(await evaluate([denied])).toMatchObject({ decision: 'Deny', reason: 'explicit-deny' });
    expect(await evaluate([write])).toMatchObject({ decision: 'Deny', reason: 'authority-out-of-scope' });
    const state = await (await broker.fetch(request())).json() as AuthorityState;
    expect(state.actions).toHaveLength(3);
    expect(state.actions[0]).toMatchObject({ actorHumanId: 'alice', targetHumanId: 'alice', actorSessionId: 'console', actorAdministratorId: adminId });
    expect(count('audit_events')).toBe(3);
  });
  it('does not apply an unapproved draft', async () => {
    expect((await send(command())).status).toBe(201);
    expect((await send(command('policy_version_create'))).status).toBe(201);
    expect(await evaluate([read])).toMatchObject({ decision: 'Deny', reason: 'no-whole-request-policy' });
  });
  it('returns the immutable result on equivalent retry, rejects different input and preserves expired successful replays', async () => {
    const body = command();
    const first = await (await send(body)).json();
    now = 210;
    const replay = await send({ ...body, replacesId: null });
    expect(replay.status).toBe(200);
    expect(await replay.json()).toEqual(first);
    expect((await send({ ...body, expiresAt: 1001 })).status).toBe(409);
    expect((await send({ ...body, capabilities: [write] })).status).toBe(409);
    now = 1000;
    expect((await send(body)).status).toBe(200);
    expect(count('authority_actions')).toBe(1);
  });
  it('replays from a new current session of the same administrator but not another administrator', async () => {
    const body = command(); expect((await send(body)).status).toBe(201);
    const secondToken = 'd'.repeat(43);
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console2', 'alice', 'console', 2000, ?)")
      .run(await hashCredential(secondToken));
    const response = await send(body, secondToken);
    expect(response.status).toBe(200);
    expect(await response.json()).toMatchObject({ action: { actorSessionId: 'console' } });
    expect((await send(command('administrator_grant', { targetHumanId: 'bob', targetId: 'B'.repeat(43) }))).status).toBe(201);
    expect((await send(body, other)).status).toBe(409);
  });
  it('handles identical parallel submissions without duplicate effects', async () => {
    const body = command();
    const responses = await Promise.all(Array.from({ length: 8 }, () => send(body)));
    expect(responses.map(r => r.status).sort()).toEqual([200, 200, 200, 200, 200, 200, 200, 201]);
    expect(count('delegation_permissions')).toBe(1);
    expect(count('authority_actions')).toBe(1);
  });
  it('rejects unknown Humans and stale replacements atomically', async () => {
    expect((await send(command('delegation_set', { targetHumanId: 'missing' }))).status).toBe(409);
    const first = command(); expect((await send(first)).status).toBe(201);
    expect((await send(command())).status).toBe(409);
    const next = command('delegation_set', { replacesId: first.targetId });
    expect((await send(next)).status).toBe(201);
    expect((await send(command('delegation_set', { replacesId: first.targetId }))).status).toBe(409);
    expect(count('authority_actions')).toBe(2);
    expect(count('revocations')).toBe(1);
  });
  it.each(['Permit', 'RequireApproval'])('rejects %s rules outside current delegation at approval', async effect => {
    expect((await send(command())).status).toBe(201);
    const draft = command('policy_version_create', { policy: policy([{ ...write, effect }]) });
    expect((await send(draft)).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: draft.targetId }))).status).toBe(409);
    expect(count('policy_approvals')).toBe(0);
    expect(count('authority_actions')).toBe(2);
  });
  it('allows Deny outside delegation but refuses approval with no current authority', async () => {
    const draft = command('policy_version_create', { policy: policy([{ ...write, effect: 'Deny' }]) });
    expect((await send(draft)).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: draft.targetId }))).status).toBe(409);
    expect((await send(command())).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: draft.targetId }))).status).toBe(201);
  });
  it('rechecks delegation at commit even if it shrinks after HTTP validation', async () => {
    const { delegation } = await setAndApprove();
    const draft = command('policy_version_create'); expect((await send(draft)).status).toBe(201);
    hooks.beforeAll = sql => {
      if (!sql.startsWith('INSERT INTO authority_actions')) return;
      delete hooks.beforeAll;
      db.prepare('UPDATE delegation_permissions SET revoked_at = 200 WHERE id = ?').run(delegation.targetId);
    };
    expect((await send(command('policy_approve', { targetId: draft.targetId, replacesId: 'basis-2' }))).status).toBe(409);
  });
  it('replaces a Policy without ambiguous snapshots, and re-evaluates narrowed delegation', async () => {
    const { delegation, draft } = await setAndApprove();
    const next = command('policy_version_create'); expect((await send(next)).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: next.targetId }))).status).toBe(409);
    expect((await send(command('policy_approve', { targetId: next.targetId, replacesId: draft.targetId }))).status).toBe(201);
    expect(await evaluate([read])).toMatchObject({ decision: 'Permit' });
    expect((await send(command('delegation_set', { replacesId: delegation.targetId, capabilities: [] }))).status).toBe(201);
    expect(await evaluate([read])).toMatchObject({ decision: 'Deny', reason: 'authority-out-of-scope' });
  });
  it('requires the actual Policy deadline, refuses expired approval and invalid legacy mandatory Permit', async () => {
    expect((await send(command())).status).toBe(201);
    const draft = command('policy_version_create'); expect((await send(draft)).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: draft.targetId, expiresAt: 999 }))).status).toBe(409);
    now = 1000;
    expect((await send(command('policy_approve', { targetId: draft.targetId, expiresAt: 1500 }))).status).toBe(409);
    now = 200;
    db.prepare('INSERT INTO policy_versions (id, policy_id, version, content, expires_at) VALUES (?, ?, 1, ?, 1000)')
      .run('legacy', 'legacy-policy', JSON.stringify(policy([{ ...mandatory, effect: 'Permit' }])));
    expect((await send(command('policy_approve', { targetId: 'legacy' }))).status).toBe(400);
    expect(count('policy_approvals')).toBe(0);
  });
  it('appoints/removes administrators, preserves their decisions, and protects the last administrator', async () => {
    await setAndApprove();
    expect((await send(command('administrator_revoke', { targetId: adminId }))).status).toBe(409);
    const grant = command('administrator_grant', { targetHumanId: 'bob', targetId: 'B'.repeat(43) });
    expect((await send(grant)).status).toBe(201);
    expect((await broker.fetch(request(undefined, other))).status).toBe(200);
    expect((await send(command('administrator_revoke', { targetId: adminId }), other)).status).toBe(201);
    expect((await send(command())).status).toBe(403);
    expect((await broker.fetch(request())).status).toBe(403);
    expect(await evaluate([read])).toMatchObject({ decision: 'Permit' });
  });
  it('rechecks session revocation at the mutation boundary', async () => {
    hooks.beforeAll = sql => {
      if (!sql.startsWith('INSERT INTO authority_actions')) return;
      delete hooks.beforeAll;
      db.exec("UPDATE human_sessions SET revoked_at = 200 WHERE id = 'console'");
    };
    expect((await send(command())).status).toBe(403);
    expect(count('authority_actions')).toBe(0);
  });
  it('rechecks administrator removal at the mutation boundary', async () => {
    expect((await send(command('administrator_grant', { targetHumanId: 'bob', targetId: 'B'.repeat(43) }))).status).toBe(201);
    hooks.beforeAll = sql => {
      if (!sql.startsWith('INSERT INTO authority_actions')) return;
      delete hooks.beforeAll;
      db.prepare(`INSERT INTO authority_actions (id, kind, actor_human_id, actor_administrator_id,
        actor_session_id, target_human_id, target_id, replaces_id, payload, expires_at, occurred_at)
        VALUES (?, 'administrator_revoke', 'bob', ?, 'other', 'alice', ?, NULL, '{}', NULL, 200)`)
        .run('z'.repeat(43), 'B'.repeat(43), adminId);
    };
    expect((await send(command())).status).toBe(403);
    expect(count('authority_actions')).toBe(2);
    expect(count('delegation_permissions')).toBe(0);
  });
  it('rolls back replacement and revocation if the audit write fails, returning storage failure not conflict', async () => {
    const first = command(); expect((await send(first)).status).toBe(201);
    db.exec("CREATE TRIGGER fail_authority_audit BEFORE INSERT ON audit_events WHEN NEW.event = 'authority_delegation_set' BEGIN SELECT RAISE(ABORT, 'audit offline'); END");
    expect((await send(command('delegation_set', { replacesId: first.targetId }))).status).toBe(503);
    expect(count('authority_actions')).toBe(1);
    expect(count('delegation_permissions')).toBe(1);
    expect(count('revocations')).toBe(0);
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions').get()!.revoked_at).toBeNull();
  });
  it.each(['delegation_revoke', 'policy_revoke'])('revoking through %s stops a pending issuance claim', async kind => {
    const { delegation, draft, approval } = await setAndApprove();
    const store = new BrokerStore(sqliteAdapter(db));
    await store.recordRequest({ id: 'request', sessionId: 'workload', contentHash: 'hash', content: '{}',
      createdAt: 200, approvalExpiresAt: 500, grantExpiresAt: 600, maxIssuances: 2 });
    await store.recordDecision({ id: 'decision', requestId: 'request', status: 'evaluated', outcome: 'permit', reason: 'test',
      evaluatedAt: 200, delegationPermissionId: delegation.targetId, policies: [{ policyVersionId: draft.targetId, policyApprovalId: approval.id }] });
    expect(await store.grantPermit('request', 'hash', 200)).toBe(true);
    const revoke = command(kind, { targetId: kind === 'delegation_revoke' ? delegation.targetId : draft.targetId });
    expect((await send(revoke)).status).toBe(201);
    expect((await send(command(kind, { targetId: revoke.targetId }))).status).toBe(409);
    expect(await store.claim('issuance', 'request', 'acquisition', 'workload', 201)).toBe(false);
    expect(count('revocations')).toBe(1);
  });
});
