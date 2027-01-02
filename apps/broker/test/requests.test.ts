import type { DatabaseSync } from 'node:sqlite';
import { seedDelegation } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { afterEach, describe, expect, it } from 'vitest';
import { createRequestHandlers, type VerifiedCaller } from '../src/http/requests.js';
import { canonicalJson, hash, requestId } from '../src/domain/request-content.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const caller: VerifiedCaller = { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1100, nonce: 'nonce' };
const other = { ...caller, workloadSessionId: 'ws2', humanSessionId: 'cli2', keyThumbprint: 'thumb2' };
const github = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read', contents: 'write' } };
const body = { idempotencyKey: 'key', intent: 'test intent', environment: 'test environment', github, grantDurationSeconds: 40 };
const metadata = { resource: 'github:repository:3', operation: 'github:metadata:read' };
const capability = { resource: 'github:repository:3', operation: 'github:contents:write' };
const workflow = { resource: 'github:repository:3', operation: 'github:workflows:write' };
const limits = { approvalDurationSeconds: 30, maxGrantDurationSeconds: 50, permitMaxIssuances: 3 };
const post = (value: unknown = body) => new Request('https://broker.test/v1/requests', {
  method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(value),
});
function fixture(options: { rules?: readonly { resource: string; operation: string; effect: string }[];
  condition?: { kind: 'cli' } | { kind: 'cli-session'; sessionId: string }; expiresAt?: number | null;
  unresolved?: boolean; missingLimits?: boolean; revokeAfterDecision?: boolean; interruptGrant?: boolean } = {}) {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at, revoked_at) VALUES ('cli', 'human', 'cli', 1000, NULL), ('cli2', 'human', 'cli', 1000, NULL);
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000, NULL),
      ('ws2', 'cli2', 'key2', 'thumb2', 'ml-dsa-65', 1000, NULL);`);
  const rules = options.rules ?? [metadata, capability, workflow].map(c => ({ ...c,
    effect: c === workflow ? 'ApprovalRequest' : 'Permit' }));
  rules.forEach(({ resource, operation, effect }, index) => {
    seedDelegation(db, { policyId: `policy-${index}`, permissions: [{ resource, operation }],
      rule: effect === 'Permit' ? 'Permit' : 'ApprovalRequest',
      ...(options.condition ? { condition: options.condition } : {}),
      ...(options.expiresAt !== undefined ? { expiresAt: options.expiresAt } : {}) });
  });
  let now = 10;
  let interrupted = false;
  const adapter = sqliteAdapter(db, {
    beforeAll(sql) {
      if (options.interruptGrant && !interrupted && sql.includes("SET state = 'approved'")) {
        interrupted = true;
        throw new Error('simulated storage outage');
      }
    },
    afterAll(sql) {
      if (sql.startsWith('INSERT INTO decisions') && options.revokeAfterDecision && !interrupted) {
        interrupted = true;
        db.exec("UPDATE delegation_policies SET revoked_at = 11 WHERE id = 'policy-0'");
      }
    },
  });
  const handlers = createRequestHandlers({ database: adapter, now: () => now,
    ...(options.missingLimits ? {} : { limits }),
    ...(options.unresolved ? {} : { resolveGithubScope: async input => ({ status: 'verified' as const, value: input }) }),
  });
  const count = (table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'];
  return { db, handlers, count, advance: () => { now++; }, setNow: (value: number) => { now = value; } };
}

describe('GitHub organization repository policies', () => {
  const read = { metadata: 'read', contents: 'read' };
  const group = ['metadata', 'contents'].map(name => ({ resource: 'github:repositories:2', operation: `github:${name}:read`, effect: 'Permit' }));
  const query = (organizationId: number, permissions: Record<string, string> = read) => post({ ...body, github: { ...github, organizationId, repositoryIds: [3, 57], permissions } });
  it('covers newly selected repositories but stores only exact rights for this request', async () => {
    const { handlers, db } = fixture({ rules: group });
    expect(await (await handlers.create(query(2), caller)).json()).toMatchObject({ decision: 'permit' });
    const content = JSON.parse(db.prepare('SELECT content FROM permission_requests').get()!.content as string);
    expect(content.github.repositoryIds).toEqual([3, 57]);
    expect(content.capabilities).toHaveLength(4);
    expect(content.capabilities.every((c: typeof metadata) => ['github:repository:3', 'github:repository:57'].includes(c.resource))).toBe(true);
  });
  it('narrows organization-wide write rules to exact requested repositories and permissions', async () => {
    const rules = [{ resource: 'github:repositories:2', operation: 'github:metadata:read', effect: 'Permit' },
      { resource: 'github:repositories:2', operation: 'github:contents:write', effect: 'Permit' },
      { resource: 'github:repositories:2', operation: 'github:issues:write', effect: 'Permit' }];
    const { handlers, db } = fixture({ rules });
    expect(await (await handlers.create(query(2, { ...read, contents: 'write' }), caller)).json()).toMatchObject({ decision: 'permit' });
    const grant = JSON.parse(db.prepare('SELECT r.content FROM grants g JOIN permission_requests r ON r.id = g.request_id').get()!.content as string);
    expect(grant.capabilities).toEqual([
      { resource: 'github:repository:3', operation: 'github:metadata:read' },
      { resource: 'github:repository:57', operation: 'github:metadata:read' },
      { resource: 'github:repository:3', operation: 'github:contents:write' },
      { resource: 'github:repository:57', operation: 'github:contents:write' },
    ]);
  });
  it.each(['Permit', 'ApprovalRequest'])('retains mandatory approval for organization-wide workflows with %s', async effect => {
    const rules = [...group, { resource: 'github:repositories:2', operation: 'github:workflows:write', effect }];
    const { handlers, count } = fixture({ rules });
    expect(await (await handlers.create(query(2, { ...read, workflows: 'write' }), caller)).json()).toMatchObject({ decision: 'require_approval' });
    expect(count('grants')).toBe(0);
  });
  it.each([[27, read], [2, { ...read, contents: 'write' }]] as const)('does not cover organization %i with %j', async (org, permissions) => {
    const { handlers, count } = fixture({ rules: group });
    expect(await (await handlers.create(query(org, permissions), caller)).json()).toMatchObject({ decision: 'deny' });
    expect(count('grants')).toBe(0);
  });
  it('keeps Permit when a repository-specific ApprovalRequest overlaps an organization Permit', async () => {
    const { handlers, count } = fixture({ rules: [...group, { ...metadata, effect: 'ApprovalRequest' }] });
    expect(await (await handlers.create(query(2), caller)).json()).toMatchObject({ decision: 'permit' });
    expect(count('grants')).toBe(1);
  });
  it('requires approval when an atom has only ApprovalRequest coverage', async () => {
    const { handlers, count } = fixture({ rules: [group[0]!, { ...group[1]!, effect: 'ApprovalRequest' }] });
    expect(await (await handlers.create(query(2), caller)).json()).toMatchObject({ decision: 'require_approval' });
    expect(count('grants')).toBe(0);
  });
});

describe('signed request orchestration with offline providers', () => {
  it('binds CLI Session delegation to the exact workload session, not another session of the owner', async () => {
    const { handlers, count } = fixture({ condition: { kind: 'cli-session', sessionId: 'ws' } });
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'permit' });
    expect(await (await handlers.create(post(), other)).json()).toMatchObject({ decision: 'deny', grantId: null });
    expect(count('grants')).toBe(1);
  });
  it('allows owner CLI delegation across independent active workload sessions', async () => {
    const { handlers, count } = fixture();
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'permit' });
    expect(await (await handlers.create(post(), other)).json()).toMatchObject({ decision: 'permit' });
    expect(count('grants')).toBe(2);
  });
  it('does not extend a fixed Grant deadline for a policy with no expiry', async () => {
    const { handlers, db, advance } = fixture({ expiresAt: null });
    const result = await (await handlers.create(post(), caller)).json();
    expect(result).toMatchObject({ decision: 'permit' });
    const before = db.prepare('SELECT expires_at FROM grants').get();
    advance();
    expect(await (await handlers.create(post(), caller)).json()).toEqual(result);
    expect(db.prepare('SELECT expires_at FROM grants').get()).toEqual(before);
  });
  it('creates one Permit Grant, no Request Approval, and resumes identical retries without extending deadlines', async () => {
    const { handlers, count, advance } = fixture();
    const first = await handlers.create(post(), caller);
    expect(first.status).toBe(201);
    const result = await first.json() as { requestId: string };
    expect(result).toMatchObject({ decision: 'permit', grantId: result.requestId, approvalPath: null });
    advance();
    expect(await (await handlers.create(post(), caller)).json()).toEqual(result);
    expect(count('grants')).toBe(1);
    expect(count('request_approvals')).toBe(0);
  });
  it('locates an individual approval through the Console fragment on create and get', async () => {
    const { handlers, count } = fixture();
    const submission = { ...body, github: { ...github, permissions: { ...github.permissions, workflows: 'write' } } };
    const id = await requestId(caller.workloadSessionId, submission.idempotencyKey);
    const expected = { requestId: id, decision: 'require_approval', approvalPath: '/#request=' + id, grantId: null };
    expect(await (await handlers.create(post(submission), caller)).json()).toMatchObject(expected);
    expect(await (await handlers.get(id, caller)).json()).toMatchObject(expected);
    expect(count('grants')).toBe(0);
  });
  it.each([40, 41])('persists expiry on get at time %i, exactly once across eight concurrent reads', async now => {
    const { handlers, db, setNow, count } = fixture();
    const submission = { ...body, github: { ...github, permissions: { metadata: 'read', workflows: 'write' } } };
    const { requestId: id } = await (await handlers.create(post(submission), caller)).json() as { requestId: string };
    setNow(39);
    expect(await (await handlers.get(id, caller)).json()).toMatchObject({ state: 'pending' });
    expect(count('audit_events')).toBe(0);
    setNow(now);
    const responses = await Promise.all(Array.from({ length: 8 }, () => handlers.get(id, caller)));
    for (const response of responses) {
      expect(response.status).toBe(200);
      expect(await response.json()).toMatchObject({ state: 'expired', grantId: null });
    }
    expect((await handlers.cancel(id, caller)).status).toBe(409);
    expect(db.prepare("SELECT state, resolved_at FROM permission_requests WHERE id = ?").get(id))
      .toMatchObject({ state: 'expired', resolved_at: now });
    expect(db.prepare("SELECT event, occurred_at FROM audit_events WHERE entity_id = ?").all(id))
      .toEqual([expect.objectContaining({ event: 'expired', occurred_at: now })]);
    expect(count('grants')).toBe(0);
  });
  it('persists expiry before cancel even without a preceding get, and hides it from another session', async () => {
    const { handlers, setNow, count } = fixture();
    const submission = { ...body, github: { ...github, permissions: { metadata: 'read', workflows: 'write' } } };
    const { requestId: id } = await (await handlers.create(post(submission), caller)).json() as { requestId: string };
    setNow(40);
    expect((await handlers.get(id, other)).status).toBe(404);
    expect((await handlers.cancel(id, other)).status).toBe(404);
    expect(count('audit_events')).toBe(0);
    expect((await handlers.cancel(id, caller)).status).toBe(409);
    expect(await (await handlers.get(id, caller)).json()).toMatchObject({ state: 'expired' });
    expect(count('audit_events')).toBe(1);
  });
  it.each(['permit', 'deny', 'failed'] as const)('does not expire a %s Decision on get', async decision => {
    const { handlers, db, setNow } = fixture({ unresolved: decision === 'failed' });
    const submission = decision === 'deny' ? { ...body, github: { ...github, permissions: { unknown: 'write' } } } : body;
    const initial = await (await handlers.create(post(submission), caller)).json() as { requestId: string };
    setNow(41);
    expect(await (await handlers.get(initial.requestId, caller)).json()).toEqual(initial);
    expect(db.prepare("SELECT * FROM audit_events WHERE event = 'expired'").all()).toEqual([]);
  });
  it('resumes after Decision persistence when Grant creation was interrupted', async () => {
    const { handlers, count, advance } = fixture({ interruptGrant: true });
    expect((await handlers.create(post(), caller)).status).toBe(503);
    expect(count('decisions')).toBe(1);
    expect(count('grants')).toBe(0);
    advance();
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'permit', state: 'approved' });
    expect(count('grants')).toBe(1);
  });
  it('enforces idempotency content and handles parallel fresh-signature retries once', async () => {
    const { handlers, count } = fixture();
    const responses = await Promise.all([handlers.create(post(), caller), handlers.create(post(), { ...caller, nonce: 'new' })]);
    expect(responses.map(r => r.status)).toEqual([201, 201]);
    expect(count('grants')).toBe(1);
    expect((await handlers.create(post({ ...body, intent: 'different' }), caller)).status).toBe(409);
  });
  it.each([
    { ...body, extra: true }, { ...body, github: { ...github, extra: true } },
    { ...body, grantDurationSeconds: 51 }, { ...body, intent: 'x'.repeat(2001) },
    { ...body, grantDurationSeconds: true }, { ...body, intent: false },
    { ...body, github: { ...github, permissions: { contents: true } } },
  ])('rejects malformed or unknown members without persisting requests', async value => {
    const { handlers, count } = fixture();
    expect((await handlers.create(post(value), caller)).status).toBe(400);
    expect(count('permission_requests')).toBe(0);
  });
  it('records unresolved target failure distinctly from Deny', async () => {
    const { handlers, count, db } = fixture({ unresolved: true });
    const result = await (await handlers.create(post(), caller)).json();
    expect(result).toMatchObject({ decision: 'failed', reason: 'effectiveCapabilities', grantId: null });
    expect(JSON.parse(db.prepare('SELECT content FROM permission_requests').get()!['content'] as string).github).toBeNull();
    expect(count('grants')).toBe(0);
  });
  it('denies unsupported permissions', async () => {
    const { handlers, count } = fixture();
    expect(await (await handlers.create(post({ ...body, github: { ...github, permissions: { unknown: 'write' } } }), caller)).json())
      .toMatchObject({ decision: 'deny', reason: 'unsupported-or-empty-permissions', grantId: null });
    expect(count('grants')).toBe(0);
  });
  it('denies when all delegation policies are revoked', async () => {
    const { handlers, db } = fixture();
    db.exec("UPDATE delegation_policies SET revoked_at = 1");
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'deny', reason: 'authority-out-of-scope', grantId: null });
  });
  it('treats independent overlapping policies additively rather than as duplicate authority', async () => {
    const { handlers, db, count } = fixture();
    seedDelegation(db, { policyId: 'overlap', permissions: [metadata, capability] });
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'permit' });
    expect(count('grants')).toBe(1);
  });
  it.each(['broken-set', 'broken-condition', 'legacy-recipients'])('fails closed on %s', async kind => {
    const { handlers, db, count } = fixture();
    // Simulate corrupt storage while preserving production immutability protections.
    const table = kind === 'broken-set' ? 'permission_sets' : 'delegation_policies';
    for (const row of db.prepare("SELECT name FROM sqlite_master WHERE type = 'trigger' AND tbl_name = ?").all(table)) {
      db.exec(`DROP TRIGGER "${String(row.name).replaceAll('"', '""')}"`);
    }
    db.exec('PRAGMA ignore_check_constraints = ON');
    if (kind === 'broken-set') db.exec("UPDATE permission_sets SET permissions = '{'");
    else db.prepare('UPDATE delegation_policies SET condition = ?').run(kind === 'broken-condition' ? '{'
      : JSON.stringify({ kind: 'cli', recipients: ['ws2'] }));
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'failed', grantId: null });
    expect(count('grants')).toBe(0);
  });
  it('requires approval for workflows despite an explicit Permit rule', async () => {
    const { handlers, count } = fixture();
    expect(await (await handlers.create(post({ ...body, github: { ...github, permissions: { metadata: 'read', workflows: 'write' } } }), caller)).json())
      .toMatchObject({ decision: 'require_approval', grantId: null });
    expect(count('grants')).toBe(0);
    expect(count('request_approvals')).toBe(0);
  });
  it('does not create a Grant when the basis is revoked after evaluation', async () => {
    const { handlers, count } = fixture({ revokeAfterDecision: true });
    expect(await (await handlers.create(post(), caller)).json()).toMatchObject({ decision: 'permit', reason: 'basis-changed', grantId: null });
    expect(count('grants')).toBe(0);
  });
  it('hides GET and cancel from another session, including the same Human', async () => {
    const { handlers, count } = fixture();
    const result = await (await handlers.create(post({ ...body, github: { ...github, permissions: { metadata: 'read', workflows: 'write' } } }), caller)).json() as { requestId: string };
    expect((await handlers.get(result.requestId, other)).status).toBe(404);
    expect((await handlers.cancel(result.requestId, other)).status).toBe(404);
    expect((await handlers.get(result.requestId, caller)).status).toBe(200);
    expect((await handlers.cancel(result.requestId, caller)).status).toBe(200);
    expect(count('grants')).toBe(0);
  });
  it('refuses all handlers when H2 is missing', async () => {
    const { handlers, count } = fixture({ missingLimits: true });
    expect((await handlers.create(post(), caller)).status).toBe(503);
    expect((await handlers.get('x', caller)).status).toBe(503);
    expect((await handlers.cancel('x', caller)).status).toBe(503);
    expect(count('permission_requests')).toBe(0);
  });
  it('uses canonical safe-integer JSON and domain-separated deterministic IDs', async () => {
    expect(canonicalJson({ z: 1, a: ['x', null, true, false] })).toBe('{"a":["x",null,true,false],"z":1}');
    expect(() => canonicalJson(1.5)).toThrow();
    expect(() => canonicalJson('\ud800')).toThrow();
    expect(await requestId('ws', 'key')).toBe(await hash('mitomein-request-v1\0ws\0key'));
    expect(await requestId('ws2', 'key')).not.toBe(await requestId('ws', 'key'));
  });
});
