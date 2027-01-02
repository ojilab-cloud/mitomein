import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { afterEach, expect, it } from 'vitest';
import type { CurrentRegistration } from '../src/domain/authenticated-subject.js';
import { cliCondition, evaluateDelegation, evaluatePolicy, type ConditionRule, type DelegationPolicy, type EvaluationInput, type PolicyCondition } from '../src/domain/policy.js';
import { createRequestHandlers, type VerifiedCaller } from '../src/http/requests.js';
import { seedDelegation } from './support/delegation.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const verified = <T>(value: T) => ({ status: 'verified' as const, value });
const now = 100;
const read = { resource: 'resource', operation: 'read' }, write = { resource: 'resource', operation: 'write' };
const id = fc.constantFrom('a', 'b', 'c');
const registration: fc.Arbitrary<CurrentRegistration> = fc.record({ principal: id, delegator: id, active: fc.constant(true),
  binding: fc.record({ method: fc.constantFrom('cli', 'synthetic'), id, keyThumbprint: id, validUntil: fc.integer({ min: 200, max: 400 }) }) });

function input<C>(r: CurrentRegistration, policies: DelegationPolicy<C>[], changes: Partial<EvaluationInput<C>> = {}): EvaluationInput<C> {
  return { now, request: verified({ id: 'request', delegator: r.delegator, workload: r.principal, recipient: r.principal,
    binding: r.binding, expiresAt: 150, grantExpiresAt: 200, effectiveCapabilities: verified([read, write]) }),
  registration: verified(r), policies: verified(policies), mandatoryApproval: verified([]), ...changes };
}
const policy = <C>(delegator: string, condition: C, changes: Partial<DelegationPolicy<C>> = {}): DelegationPolicy<C> => ({
  id: 'policy', delegator, permissionSetId: 'set', condition, rule: 'Permit', validFrom: 0, validUntil: null,
  maxGrantDuration: 100, permissions: [read, write], ...changes });
/** A condition a future adapter could support. It exists only here, not as a product permission. */
const exactRegistration: ConditionRule<{ method: string; id: string }> = (c, { binding }) => c.method === binding.method && c.id === binding.id;
const conditionFor = ({ binding }: CurrentRegistration) => ({ method: binding.method, id: binding.id });

it('reaches the same decision for the same facts whichever method authenticated the subject', async () => {
  const rule = fc.constantFrom('Permit' as const, 'ApprovalRequest' as const);
  await fc.assert(fc.property(registration, rule, rule, fc.boolean(), fc.boolean(), fc.integer({ min: 98, max: 102 }),
    (r, readRule, writeRule, omitWrite, mandatory, maxGrantDuration) => {
      const decide = (method: string) => {
        const subject = { ...r, binding: { ...r.binding, method } };
        const condition = conditionFor(subject);
        return evaluateDelegation(input(subject, [
          policy(r.delegator, condition, { id: 'read', rule: readRule, permissions: [read] }),
          ...(omitWrite ? [] : [policy(r.delegator, condition, { id: 'write', rule: writeRule, permissions: [write], maxGrantDuration })]),
        ], { mandatoryApproval: verified(mandatory ? [write] : []) }), exactRegistration);
      };
      const expected = omitWrite || maxGrantDuration < 100 ? 'Deny'
        : mandatory || readRule === 'ApprovalRequest' || writeRule === 'ApprovalRequest' ? 'RequireApproval' : 'Permit';
      expect(decide('synthetic')).toMatchObject({ status: 'evaluated', decision: expected });
      expect(decide('cli')).toEqual(decide('synthetic'));
    }));
});

it('requires the authenticated binding to equal the current registration, regardless of method', async () => {
  await fc.assert(fc.property(registration, registration, (authenticated, current) => {
    const { request } = input(authenticated, []);
    const value = input(current, [policy(current.delegator, conditionFor(current))], { request });
    const facts = ({ principal, delegator, binding }: CurrentRegistration) =>
      [principal, delegator, binding.method, binding.id, binding.keyThumbprint].join();
    expect(evaluateDelegation(value, exactRegistration)).toMatchObject(facts(authenticated) === facts(current)
      ? { decision: 'Permit' } : { decision: 'Deny', reason: 'session-mismatch' });
  }));
  // Random pairs rarely differ in one fact only, so each fact is also isolated.
  const r = { principal: 'a', delegator: 'a', active: true, binding: { method: 'synthetic', id: 'a', keyThumbprint: 'a', validUntil: 300 } };
  const { request } = input(r, []);
  for (const current of [{ ...r, principal: 'b' }, { ...r, delegator: 'b' },
    ...(['method', 'id', 'keyThumbprint'] as const).map(key => ({ ...r, binding: { ...r.binding, [key]: 'b' } }))]) {
    expect(evaluateDelegation(input(current, [policy(current.delegator, conditionFor(current))], { request }), exactRegistration))
      .toMatchObject({ decision: 'Deny', reason: 'session-mismatch' });
  }
});

it('stops at revocation and at the earlier of the authenticated and recorded deadlines', async () => {
  const time = fc.integer({ min: 90, max: 210 });
  await fc.assert(fc.property(registration, time, time, fc.boolean(), (r, authenticatedUntil, recordedUntil, active) => {
    const at = (validUntil: number) => ({ ...r, active, binding: { ...r.binding, validUntil } });
    const { request } = input(at(authenticatedUntil), []);
    const deadline = Math.min(authenticatedUntil, recordedUntil);
    expect(evaluateDelegation(input(at(recordedUntil), [policy(r.delegator, conditionFor(r))], { request }), exactRegistration))
      .toMatchObject(!active || deadline <= now ? { decision: 'Deny', reason: 'session-inactive' }
        : deadline < 200 ? { decision: 'Deny', reason: 'authority-out-of-scope' } : { decision: 'Permit' });
  }));
});

it('applies CLI conditions only to CLI registrations, even when identifiers coincide', async () => {
  const condition: fc.Arbitrary<PolicyCondition> = fc.oneof(fc.constant({ kind: 'cli' as const }),
    id.map(sessionId => ({ kind: 'cli-session' as const, sessionId })));
  await fc.assert(fc.property(registration, condition, (r, c) => {
    const holds = r.binding.method === 'cli' && (c.kind === 'cli' || c.sessionId === r.binding.id);
    expect(evaluatePolicy(input(r, [policy(r.delegator, c)]))).toMatchObject({ decision: holds ? 'Permit' : 'Deny' });
  }));
  const r = { principal: 'a', delegator: 'a', active: true, binding: { method: 'synthetic', id: 'a', keyThumbprint: 'a', validUntil: 300 } };
  expect(evaluateDelegation(input(r, [policy('a', { kind: 'unknown' } as unknown as PolicyCondition)]), cliCondition))
    .toMatchObject({ status: 'failed', stage: 'policies' });
});

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

it('keeps a CLI session delegation from a re-registered session and from another key', async () => {
  const db = migratedSqlite();
  databases.push(db);
  const caller = (suffix: string): VerifiedCaller => ({ workloadSessionId: `ws-${suffix}`, humanSessionId: `cli-${suffix}`,
    humanId: 'human', keyThumbprint: `thumb-${suffix}`, sessionExpiresAt: 1000, nonce: 'nonce' });
  const first = caller('first'), second = caller('second');
  db.exec("INSERT INTO humans VALUES ('human', 'issuer', 'subject')");
  const register = (c: VerifiedCaller) => {
    db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES (?, 'human', 'cli', 1000)").run(c.humanSessionId);
    db.prepare("INSERT INTO workload_sessions VALUES (?, ?, ?, ?, 'ml-dsa-65', 1000, NULL)")
      .run(c.workloadSessionId, c.humanSessionId, `public-${c.keyThumbprint}`, c.keyThumbprint);
  };
  register(first);
  seedDelegation(db, { permissions: [{ resource: 'github:repository:3', operation: 'github:metadata:read' }],
    condition: { kind: 'cli-session', sessionId: first.workloadSessionId } });
  const handlers = createRequestHandlers({ database: sqliteAdapter(db), now: () => 10,
    limits: { approvalDurationSeconds: 30, maxGrantDurationSeconds: 50, permitMaxIssuances: 3 },
    resolveGithubScope: async value => ({ status: 'verified', value }) });
  const create = async (c: VerifiedCaller, idempotencyKey: string) => (await handlers.create(new Request('https://broker.test/v1/requests', {
    method: 'POST', body: JSON.stringify({ idempotencyKey, intent: 'same', environment: 'same-name', grantDurationSeconds: 40,
      github: { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read' } } }),
  }), c)).json();
  expect(await create(first, 'original')).toMatchObject({ decision: 'permit' });
  expect(await create({ ...first, keyThumbprint: second.keyThumbprint }, 'other-key'))
    .toMatchObject({ decision: 'deny', reason: 'session-mismatch', grantId: null });
  db.prepare('UPDATE workload_sessions SET revoked_at = 10 WHERE id = ?').run(first.workloadSessionId);
  register(second);
  expect(await create(second, 'registered-again')).toMatchObject({ decision: 'deny', reason: 'authority-out-of-scope', grantId: null });
  expect(db.prepare('SELECT count(*) AS n FROM grants').get()!['n']).toBe(1);
});
