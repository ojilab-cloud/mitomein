import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { DatabaseSync } from 'node:sqlite';
import { AuthorityStore, type AuthorityAction } from '../src/store/authority.js';
import { BrokerStore } from '../src/store/index.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const policy = (effect = 'Permit', operation = 'github:contents:read') => ({
  delegator: 'alice', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 100,
  maxGrantDuration: 60, rules: [{ resource: 'github:repository:1', operation, effect }],
});
let db: DatabaseSync, store: AuthorityStore, sequence: number;
function action(overrides: Partial<AuthorityAction> = {}): AuthorityAction {
  sequence += 1;
  return { id: String(sequence).padStart(43, '0'), kind: 'policy_version_create', actorHumanId: 'alice',
    actorAdministratorId: 'alice', actorSessionId: 'console', targetHumanId: 'alice',
    targetId: `policy-${sequence}`, replacesId: null, payload: JSON.stringify(policy()),
    expiresAt: 1000, occurredAt: 200, ...overrides };
}
function raw(a: AuthorityAction): void {
  db.prepare(`INSERT INTO self_policy_actions (id, kind, actor_human_id, actor_administrator_id,
    actor_session_id, target_human_id, target_id, replaces_id, payload, expires_at, occurred_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(a.id, a.kind, a.actorHumanId, a.actorAdministratorId,
    a.actorSessionId, a.targetHumanId, a.targetId, a.replacesId, a.payload, a.expiresAt, a.occurredAt);
}
async function draft(targetId = 'policy-1', content = policy()): Promise<void> {
  await store.record(action({ targetId, payload: JSON.stringify(content) }));
}
async function approve(targetId = 'policy-1', replacesId: string | null = null): Promise<AuthorityAction> {
  const a = action({ kind: 'policy_approve', targetId, replacesId, payload: '{}' });
  await store.record(a);
  return a;
}
const count = (table: string) => Number(db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n);
beforeEach(() => {
  db = migratedSqlite(); sequence = 0; store = new AuthorityStore(sqliteAdapter(db));
  db.exec(`INSERT INTO humans VALUES ('alice', 'issuer', 'alice');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES
      ('console', 'alice', 'console', 2000), ('cli', 'alice', 'cli', 2000);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public', 'thumbprint', 'ml-dsa-65', 1500, NULL);`);
});
afterEach(() => db.close());

describe('self-policy persistence boundary', () => {
  it.each([{ actorHumanId: 'missing' }, { actorSessionId: 'cli' }, { actorSessionId: 'workload' },
    { actorSessionId: 'missing' }, { occurredAt: 2000, expiresAt: 3000 }])('rejects an invalid actor: %j', async overrides => {
    await expect(store.record(action(overrides))).rejects.toThrow('authority actor forbidden');
    expect(count('self_policy_actions')).toBe(0);
    expect(count('policy_versions')).toBe(0);
    expect(count('audit_events')).toBe(0);
  });
  it('rejects a second Human even through direct SQL and never returns cross-human state', async () => {
    db.exec("INSERT INTO humans VALUES ('bob', 'issuer', 'bob')");
    expect(() => raw(action())).toThrow('authority actor forbidden');
    await expect(store.state()).rejects.toThrow('authority actor forbidden');
  });
  it('rejects a mismatched Console session and a revoked session', async () => {
    db.exec("UPDATE human_sessions SET revoked_at = 190 WHERE id = 'console'");
    await expect(store.record(action())).rejects.toThrow('authority actor forbidden');
  });
  it('prevents action rewriting and returns the immutable saved result', async () => {
    const a = action(); await store.record(a);
    expect(() => db.exec("UPDATE self_policy_actions SET payload = '{}' ")).toThrow('append only');
    expect(() => db.exec('DELETE FROM self_policy_actions')).toThrow('append only');
    await expect(store.record(a)).rejects.toThrow();
    expect(await store.action(a.id)).toEqual(a);
    expect(await store.action('missing')).toBeNull();
  });
  it.each([null, 200, 199])('requires a future explicit expiry: %s', async expiresAt => {
    await expect(store.record(action({ expiresAt }))).rejects.toThrow('authority expiry required');
  });
  it.each([
    { ...policy(), delegator: 'bob' }, { ...policy(), principalSet: { kind: 'everyone' } },
    { ...policy(), maxGrantDuration: 0 }, { ...policy(), validFrom: null },
    { ...policy(), rules: [{ effect: 'Permit' }] }, { ...policy(), extra: true },
  ])('rejects malformed policy in SQL: %j', content => {
    expect(() => raw(action({ payload: JSON.stringify(content) }))).toThrow('policy content invalid');
    expect(count('policy_versions')).toBe(0);
  });
  it('does not allow mandatory individual approval permissions to become Permit', async () => {
    for (const permission of ['workflows', 'administration', 'members', 'secrets', 'organization_hooks']) {
      await expect(draft(`policy-${permission}`, policy('Permit', `github:${permission}:write`)))
        .rejects.toThrow('policy requires individual approval');
    }
    db.prepare("INSERT INTO policy_versions VALUES ('legacy', 'human:alice', 1, ?, 1000, NULL)")
      .run(JSON.stringify(policy('Permit', 'github:workflows:write')));
    await expect(approve('legacy')).rejects.toThrow('policy requires individual approval');
    expect(count('policy_approvals')).toBe(0);
  });
  it('rolls back replacement when nested revocation audit fails', async () => {
    await draft(); await approve(); await draft('policy-2');
    db.exec(`CREATE TRIGGER reject_revocation_audit BEFORE INSERT ON audit_events
      WHEN NEW.event = 'policy_revoked' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    await expect(approve('policy-2', 'policy-1')).rejects.toThrow('audit unavailable');
    expect(count('policy_approvals')).toBe(1);
    expect(count('self_policy_actions')).toBe(3);
    expect(count('revocations')).toBe(0);
    expect(db.prepare("SELECT revoked_at FROM policy_versions WHERE id = 'policy-1'").get()!.revoked_at).toBeNull();
  });
  it('caps the recent action history at 100 while keeping historical versions', async () => {
    for (let n = 0; n < 101; n += 1) await draft(`draft-${n}`);
    const state = await store.state();
    expect(state.humans).toHaveLength(1);
    expect(state.administrators).toEqual([]);
    expect(state.delegations).toEqual([]);
    expect(state.policies).toHaveLength(101);
    expect(state.actions).toHaveLength(100);
  });
  it.each(['policy_revoke', 'policy_approve'] as const)('stops delivery after %s invalidates the basis', async kind => {
    await draft(); const approval = await approve();
    const broker = new BrokerStore(sqliteAdapter(db));
    await broker.recordRequest({ id: 'request', sessionId: 'workload', contentHash: 'hash', content: 'canonical',
      createdAt: 210, approvalExpiresAt: 500, grantExpiresAt: 600, maxIssuances: 3 });
    await broker.recordDecision({ id: 'decision', requestId: 'request', reason: 'policy-evaluated', status: 'evaluated',
      outcome: 'permit', delegationPermissionId: 'self-policy:policy-1',
      policies: [{ policyVersionId: 'policy-1', policyApprovalId: approval.id }], evaluatedAt: 210 });
    expect(await broker.grantPermit('request', 'hash', 210)).toBe(true);
    expect(await broker.claim('issuance', 'request', 'get', 'workload', 211)).toBe(true);
    expect(await broker.recordProviderResult('issuance', 'issued', 500, 212)).toBe(true);
    if (kind === 'policy_approve') {
      await draft('policy-2');
      await store.record(action({ kind, targetId: 'policy-2', replacesId: 'policy-1', payload: '{}', occurredAt: 220 }));
    } else {
      await store.record(action({ kind, targetId: 'policy-1', payload: '{}', expiresAt: null, occurredAt: 220 }));
    }
    expect(await broker.deliver('issuance', 'workload', 221)).toBe(false);
  });
});
