import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { DatabaseSync } from 'node:sqlite';
import { createBroker } from '../src/app.js';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';
import { BrokerStore } from '../src/store/index.js';
import type { AuthorityState } from '../src/store/authority.js';
import { hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter, type SqliteHooks } from './support/sqlite.js';
import { readMigrations } from './support/migrations.js';

const origin = 'https://broker.test', token = 'a'.repeat(43);
const config: ConsoleLoginConfig = { issuer: 'https://issuer.test', clientId: 'client', clientSecret: 'synthetic',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 2000, loginLifetimeSeconds: 600 };
const read = { resource: 'github:repository:1', operation: 'github:contents:read' };
const write = { resource: 'github:repository:1', operation: 'github:contents:write' };
const mandatory = { resource: 'github:repository:1', operation: 'github:workflows:write' };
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
function command(kind = 'policy_version_create', overrides: Record<string, unknown> = {}) {
  return { id: String(++seq).padStart(43, '0'), kind, targetHumanId: 'alice', targetId: `basis-${seq}`,
    ...(kind === 'policy_version_create' ? { policy: policy(), expiresAt: 1000 } : {}),
    ...(kind === 'policy_approve' ? { expiresAt: 1000 } : {}), ...overrides };
}
const send = (body: unknown, credential = token) => broker.fetch(request(body, credential));
const count = (table: string) => Number(db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n);
async function approve(content = policy(), replacesId: string | null = null) {
  const draft = command('policy_version_create', { policy: content });
  expect((await send(draft)).status).toBe(201);
  const approval = command('policy_approve', { targetId: draft.targetId, replacesId });
  expect((await send(approval)).status).toBe(201);
  return { draft, approval, delegationId: `self-policy:${draft.targetId}` };
}
async function grant() {
  const basis = await approve();
  const store = new BrokerStore(sqliteAdapter(db));
  await store.recordRequest({ id: 'request', sessionId: 'workload', contentHash: 'hash', content: '{}',
    createdAt: 200, approvalExpiresAt: 500, grantExpiresAt: 600, maxIssuances: 2 });
  await store.recordDecision({ id: 'decision', requestId: 'request', status: 'evaluated', outcome: 'permit', reason: 'test',
    evaluatedAt: 200, delegationPermissionId: basis.delegationId,
    policies: [{ policyVersionId: basis.draft.targetId, policyApprovalId: basis.approval.id }] });
  expect(await store.grantPermit('request', 'hash', 200)).toBe(true);
  return { ...basis, store };
}
beforeEach(async () => {
  db = migratedSqlite(); now = 200; seq = 0; hooks = {};
  db.exec(`INSERT INTO humans VALUES ('alice', 'issuer', 'alice');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'alice', 'cli', 2000);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public', 'thumb', 'ml-dsa-65', 2000, NULL);`);
  db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('console', 'alice', 'console', 2000, ?)")
    .run(await hashCredential(token));
  broker = createBroker({ database: sqliteAdapter(db, hooks), consoleLogin: config, now: () => now });
});
afterEach(() => db.close());

describe('permission sets', () => {
  const preset = { provider: 'github', name: 'review', permissions: ['metadata:read', 'contents:read'], baseVersion: 0 };
  const binding = { provider: 'github', name: 'review', version: 1, resource: read.resource, effect: 'Permit' };
  const frozen = { ...policy(preset.permissions.map(p => ({ ...read, operation: `github:${p}`, effect: 'Permit' }))), presetBindings: [binding] };
  const presets = (body?: unknown, credential = token) => broker.fetch(new Request(`${origin}/v1/console/presets`, request(body, credential)));
  it('retains the exact approved permissions across replacement and archival of the preset', async () => {
    expect((await presets(preset)).status).toBe(201);
    const draft = command('policy_version_create', { policy: frozen });
    expect((await send(draft)).status).toBe(201);
    expect((await presets({ ...preset, baseVersion: 1, permissions: ['metadata:read', 'contents:write'] })).status).toBe(201);
    expect((await presets({ ...preset, baseVersion: 1 })).status).toBe(409);
    expect((await presets({ ...preset, baseVersion: 2, permissions: [] })).status).toBe(201);
    expect((await presets(preset)).status).toBe(409);
    expect((await send(command('policy_approve', { targetId: draft.targetId }))).status).toBe(201);
    const stored = db.prepare('SELECT content FROM policy_versions').get()!;
    expect(JSON.parse(stored.content as string)).toEqual(frozen);
    const scope = JSON.parse(db.prepare('SELECT scope FROM delegation_permissions').get()!.scope as string);
    expect(scope.capabilities.map((c: typeof read) => c.operation).sort()).toEqual(['github:contents:read', 'github:metadata:read']);
    expect((await (await presets()).json() as {presets: unknown[]}).presets).not.toContainEqual(expect.objectContaining({ name: 'review' }));
  });
  it('rejects mislabelled rules, fabricated references and tampering with builtins', async () => {
    expect((await presets(preset, 'b'.repeat(43))).status).toBe(401);
    expect((await presets({ ...preset, name: 'developer', baseVersion: 1 })).status).toBe(409);
    expect((await presets(preset)).status).toBe(201);
    for (const changes of [{ version: 2 }, { name: 'developer' }, { effect: 'Deny' }, { resource: 'github:repository:2' }]) {
      const content = { ...frozen, presetBindings: [{ ...binding, ...changes }] };
      expect((await send(command('policy_version_create', { policy: content }))).status).toBe(400);
    }
    expect(count('policy_versions')).toBe(0);
  });
});

describe('single Human self-policy HTTP boundary', () => {
  it('allows the sole Human without administrator or delegation rows and preserves the UI shape', async () => {
    const response = await broker.fetch(request());
    expect(response.status).toBe(200);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(await response.json()).toMatchObject({ administratorId: 'alice', now: 200,
      humans: [{ id: 'alice', issuer: 'issuer', subject: 'alice' }],
      administrators: [], actions: [], delegations: [], policies: [], approvals: [] });
    expect((await send(command())).status).toBe(201);
    expect(count('administrators')).toBe(0);
    expect(count('delegation_permissions')).toBe(0);
  });
  it('fails closed with multiple registered Humans', async () => {
    db.exec("INSERT INTO humans VALUES ('bob', 'issuer', 'bob')");
    expect([401, 403]).toContain((await broker.fetch(request())).status);
    expect([401, 403]).toContain((await send(command())).status);
    expect(count('self_policy_actions')).toBe(0);
  });
  it.each(['delegation_set', 'delegation_revoke', 'administrator_grant', 'administrator_revoke'])('rejects legacy action %s', async kind => {
    expect((await send(command(kind))).status).toBe(400);
    expect(count('authority_actions')).toBe(0);
    expect(count('self_policy_actions')).toBe(0);
  });
  it.each(['bob', 'missing'])('rejects another target %s', async targetHumanId => {
    expect((await send(command('policy_version_create', { targetHumanId, policy: { ...policy(), delegator: targetHumanId } }))).status).toBe(403);
    expect(count('policy_versions')).toBe(0);
  });
  it.each(['', 'invalid'])('refuses unauthenticated Cookies: %s', async credential => {
    expect((await broker.fetch(request(undefined, credential))).status).toBe(401);
    expect((await send(command(), credential)).status).toBe(401);
  });
  it('does not accept a bearer token or Workload signature as a Console credential', async () => {
    expect((await broker.fetch(new Request(`${origin}/v1/console/admin/actions`, { method: 'POST',
      headers: { Origin: origin, 'Content-Type': 'application/json', Authorization: `Bearer ${token}`,
        Signature: 'sig1=:synthetic:' }, body: JSON.stringify(command()) }))).status).toBe(401);
  });
  it.each(['expired', 'revoked'])('rejects %s Console sessions', async state => {
    db.exec(state === 'expired' ? "UPDATE human_sessions SET expires_at = 200 WHERE id = 'console'"
      : "UPDATE human_sessions SET revoked_at = 199 WHERE id = 'console'");
    expect((await send(command())).status).toBe(401);
  });
  it.each([{ Origin: '' }, { Origin: 'https://attacker.test' }, { 'Content-Type': 'text/plain' }])('checks CSRF: %j', async headers => {
    expect((await broker.fetch(request(command(), token, headers))).status).toBe(403);
    expect(count('self_policy_actions')).toBe(0);
  });
  it.each([{ expiresAt: 200 }, { expiresAt: null }, { expiresAt: undefined }, { actorHumanId: 'bob' },
    { policy: policy([{ ...mandatory, effect: 'Permit' }]) }])('rejects invalid content: %j', async overrides => {
    expect((await send(command('policy_version_create', overrides))).status).toBe(400);
    expect(count('policy_versions')).toBe(0);
  });
  it('returns 503 for invalid clock or missing configuration', async () => {
    now = NaN;
    expect((await broker.fetch(request())).status).toBe(503);
    expect((await createBroker({}).fetch(request())).status).toBe(503);
  });
});

describe('self-policy approval, replay and revocation', () => {
  it('derives only Permit/RequireApproval capabilities at approval, with no manual authority', async () => {
    const { delegationId, draft } = await approve(policy([
      { ...read, effect: 'Permit' }, { ...mandatory, effect: 'RequireApproval' }, { ...write, effect: 'Deny' },
    ]));
    const row = db.prepare('SELECT * FROM delegation_permissions WHERE id = ?').get(delegationId)!;
    expect(row.authority_reference).toBe(`self-policy:${draft.targetId}`);
    expect(JSON.parse(String(row.scope))).toEqual({ capabilities: [read, mandatory] });
    expect(row.expires_at).toBe(1000);
    const state = await (await broker.fetch(request())).json() as AuthorityState;
    expect(state.administrators).toEqual([]);
    expect(state.delegations).toEqual([]);
    expect(state.actions).toHaveLength(2);
    expect(state.actions[0]).toMatchObject({ actorHumanId: 'alice', actorAdministratorId: 'alice', actorSessionId: 'console' });
  });
  it('replays immutable results even after expiry and from a new session, rejecting changed input', async () => {
    const body = command();
    const first = await (await send(body)).json();
    const secondToken = 'd'.repeat(43);
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('second', 'alice', 'console', 2000, ?)")
      .run(await hashCredential(secondToken));
    now = 1000;
    const replay = await send(body, secondToken);
    expect(replay.status).toBe(200);
    expect(await replay.json()).toEqual(first);
    expect((await send({ ...body, expiresAt: 1001 })).status).toBe(409);
    expect(count('self_policy_actions')).toBe(1);
  });
  it('handles identical parallel submissions without duplicate effects', async () => {
    const body = command();
    expect((await Promise.all(Array.from({ length: 8 }, () => send(body)))).map(r => r.status).sort())
      .toEqual([200, 200, 200, 200, 200, 200, 200, 201]);
    expect(count('policy_versions')).toBe(1);
  });
  it('retires legacy permission and approval bases during upgrade without altering their historical attribution', () => {
    const legacy = new DatabaseSync(':memory:');
    try {
      const migrations = readMigrations();
      for (const migration of migrations.slice(0, 11)) legacy.exec(migration);
      legacy.exec("INSERT INTO humans VALUES ('alice', 'issuer', 'alice')");
      legacy.prepare('INSERT INTO delegation_permissions VALUES (?, ?, 1, ?, ?, ?, NULL)')
        .run('legacy-permission', 'alice', JSON.stringify({ capabilities: [read] }), 'legacy-human-decision', 9999999999);
      legacy.prepare('INSERT INTO policy_versions VALUES (?, ?, 1, ?, ?, NULL)')
        .run('legacy-version', 'human:alice', JSON.stringify(policy()), 9999999999);
      legacy.prepare('INSERT INTO policy_approvals VALUES (?, ?, ?, ?, 100, ?, NULL)')
        .run('legacy-approval', 'legacy-version', 'alice', 'legacy-human-decision', 9999999999);
      legacy.exec(migrations[11]!);
      expect(legacy.prepare('SELECT revoked_at FROM delegation_permissions').get()!.revoked_at).not.toBeNull();
      expect(legacy.prepare('SELECT revoked_at FROM policy_approvals').get()!.revoked_at).not.toBeNull();
      expect(legacy.prepare('SELECT authority_reference FROM policy_approvals').get()!.authority_reference).toBe('legacy-human-decision');
    } finally { legacy.close(); }
  });
  it('requires the exact deadline and a live unapproved target', async () => {
    const draft = command(); expect((await send(draft)).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: draft.targetId, expiresAt: 999 }))).status).toBe(409);
    expect((await send(command('policy_approve', { targetId: 'missing' }))).status).toBe(409);
    expect((await send(command('policy_approve', { targetId: draft.targetId }))).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: draft.targetId }))).status).toBe(409);
  });
  it('rejects stale replacements and revokes the replaced permission so old grants cannot issue', async () => {
    const { draft, delegationId, store } = await grant();
    const next = command(); expect((await send(next)).status).toBe(201);
    expect((await send(command('policy_approve', { targetId: next.targetId }))).status).toBe(409);
    expect((await send(command('policy_approve', { targetId: next.targetId, replacesId: draft.targetId }))).status).toBe(201);
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions WHERE id = ?').get(delegationId)!.revoked_at).toBe(200);
    expect(db.prepare('SELECT revoked_at FROM policy_versions WHERE id = ?').get(draft.targetId)!.revoked_at).toBe(200);
    expect(await store.claim('issuance', 'request', 'acquisition', 'workload', 201)).toBe(false);
    expect((await send(command('policy_approve', { targetId: next.targetId, replacesId: draft.targetId }))).status).toBe(409);
  });
  it('revokes policy and derived permission, stopping a pending issuance claim', async () => {
    const { draft, delegationId, store } = await grant();
    expect((await send(command('policy_revoke', { targetId: draft.targetId }))).status).toBe(201);
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions WHERE id = ?').get(delegationId)!.revoked_at).toBe(200);
    expect(await store.claim('issuance', 'request', 'acquisition', 'workload', 201)).toBe(false);
    expect((await send(command('policy_revoke', { targetId: draft.targetId }))).status).toBe(409);
  });
  it.each(['session', 'human'])('rechecks the %s boundary atomically at commit', async boundary => {
    hooks.beforeAll = sql => {
      if (!sql.startsWith('INSERT INTO self_policy_actions')) return;
      delete hooks.beforeAll;
      db.exec(boundary === 'session' ? "UPDATE human_sessions SET revoked_at = 200 WHERE id = 'console'"
        : "INSERT INTO humans VALUES ('bob', 'issuer', 'bob')");
    };
    expect((await send(command())).status).toBe(403);
    expect(count('self_policy_actions')).toBe(0);
    expect(count('policy_versions')).toBe(0);
  });
  it('rolls back policy/permission replacement and audit together on failure', async () => {
    const { draft, delegationId } = await approve();
    const next = command(); expect((await send(next)).status).toBe(201);
    db.exec("CREATE TRIGGER fail_self_audit BEFORE INSERT ON audit_events WHEN NEW.event = 'self_policy_approve' BEGIN SELECT RAISE(ABORT, 'audit offline'); END");
    expect((await send(command('policy_approve', { targetId: next.targetId, replacesId: draft.targetId }))).status).toBe(503);
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions WHERE id = ?').get(delegationId)!.revoked_at).toBeNull();
    expect(count('policy_approvals')).toBe(1);
    expect(count('self_policy_actions')).toBe(3);
    expect(count('revocations')).toBe(0);
  });
});
