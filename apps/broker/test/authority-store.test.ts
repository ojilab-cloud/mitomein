import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { DatabaseSync } from 'node:sqlite';
import { AuthorityStore, type AuthorityAction } from '../src/store/authority.js';
import { RequestSnapshotStore } from '../src/store/snapshot.js';
import { BrokerStore } from '../src/store/index.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const id = (character: string) => character.repeat(43);
const adminId = id('A');
const scope = { capabilities: [{ resource: 'github:repository:1', operation: 'github:contents:read' }] };
const policy = (effect = 'Permit', operation = 'github:contents:read') => ({
  delegator: 'alice', principalSet: { kind: 'delegator-cli-workloads' }, validFrom: 100,
  maxGrantDuration: 60, rules: [{ resource: 'github:repository:1', operation, effect }],
});
let db: DatabaseSync;
let store: AuthorityStore;
let sequence: number;
function action(overrides: Partial<AuthorityAction> = {}): AuthorityAction {
  sequence += 1;
  return { id: String(sequence).padStart(43, '0'), kind: 'delegation_set', actorHumanId: 'alice',
    actorAdministratorId: adminId, actorSessionId: 'alice-console', targetHumanId: 'alice',
    targetId: `delegation-${sequence}`, replacesId: null, payload: JSON.stringify(scope),
    expiresAt: 1000, occurredAt: 200, ...overrides };
}
function raw(a: AuthorityAction): void {
  db.prepare(`INSERT INTO authority_actions (id, kind, actor_human_id, actor_administrator_id,
    actor_session_id, target_human_id, target_id, replaces_id, payload, expires_at, occurred_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`).run(a.id, a.kind, a.actorHumanId, a.actorAdministratorId,
    a.actorSessionId, a.targetHumanId, a.targetId, a.replacesId, a.payload, a.expiresAt, a.occurredAt);
}
const command = (kind: AuthorityAction['kind'], targetId: string, targetHumanId = 'alice') =>
  action({ kind, targetId, targetHumanId, payload: '{}', expiresAt: null });
async function draft(targetId = 'policy-1', content = policy()): Promise<void> {
  await store.record(action({ kind: 'policy_version_create', targetId, payload: JSON.stringify(content) }));
}
async function approve(targetId = 'policy-1', replacesId: string | null = null): Promise<AuthorityAction> {
  const a = action({ kind: 'policy_approve', targetId, replacesId, payload: '{}' });
  await store.record(a);
  return a;
}
function count(table: string): number {
  return Number(db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!.n);
}

beforeEach(() => {
  db = migratedSqlite();
  sequence = 0;
  store = new AuthorityStore(sqliteAdapter(db));
  db.exec(`INSERT INTO humans VALUES ('alice', 'issuer', 'alice'), ('bob', 'issuer', 'bob');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES
      ('alice-console', 'alice', 'console', 2000), ('alice-cli', 'alice', 'cli', 2000),
      ('bob-console', 'bob', 'console', 2000);
    INSERT INTO workload_sessions VALUES ('workload', 'alice-cli', 'public', 'thumbprint', 'ml-dsa-65', 1500, NULL);`);
  db.prepare(`INSERT INTO administrators (id, human_id, authority_reference, granted_at)
    VALUES (?, 'alice', 'bootstrap:owner-decision', 100)`).run(adminId);
});
afterEach(() => db.close());

describe('explicit administrator trust and Console-only mutations', () => {
  it('does not automatically enroll Humans and recognizes only the current Console session', async () => {
    expect(count('administrators')).toBe(1);
    expect(await store.administrator('alice', 'alice-console', 200)).toMatchObject({ id: adminId, humanId: 'alice' });
    expect(await store.administrator('alice', 'alice-cli', 200)).toBeNull();
    expect(await store.administrator('bob', 'bob-console', 200)).toBeNull();
    expect(await store.administrator('alice', 'bob-console', 200)).toBeNull();
    expect(await store.administrator('alice', 'alice-console', 2000)).toBeNull();
    expect(await store.administrator('alice', 'alice-console', 99)).toBeNull();
  });

  it.each([
    { actorHumanId: 'bob', actorSessionId: 'bob-console' },
    { actorSessionId: 'bob-console' },
    { actorSessionId: 'alice-cli' },
    { actorSessionId: 'workload' },
    { actorSessionId: 'missing' },
    { actorAdministratorId: id('Z') },
    { occurredAt: 2000, expiresAt: 3000 },
    { occurredAt: 99 },
  ])('rejects an invalid actor/basis without partial effects: %j', async overrides => {
    await expect(store.record(action(overrides))).rejects.toThrow('authority actor forbidden');
    expect(count('authority_actions')).toBe(0);
    expect(count('delegation_permissions')).toBe(0);
    expect(count('audit_events')).toBe(0);
  });

  it('rejects a revoked session', async () => {
    db.exec("UPDATE human_sessions SET revoked_at = 190 WHERE id = 'alice-console'");
    await expect(store.record(action())).rejects.toThrow('authority actor forbidden');
  });

  it('allows bootstrap only while no live administrator exists and records its explicit reference', () => {
    expect(() => db.prepare(`INSERT INTO administrators (id, human_id, authority_reference, granted_at)
      VALUES (?, 'bob', 'bootstrap:another-decision', 200)`).run(id('B'))).toThrow('invalid administrator bootstrap');
    expect(() => db.prepare(`INSERT INTO administrators (id, human_id, authority_reference, granted_at)
      VALUES (?, 'bob', 'inferred-from-login', 200)`).run(id('B'))).toThrow('invalid administrator bootstrap');
    expect(() => db.prepare(`INSERT INTO administrators
      (id, human_id, granted_by_action_id, authority_reference, granted_at)
      VALUES (?, 'bob', ?, 'authority-action:forged', 200)`).run(id('B'), id('C')))
      .toThrow('administrator grant action mismatch');
  });

  it('appoints and removes administrators atomically, preserves their past approvals, and protects the last administrator', async () => {
    await store.record(action());
    await draft();
    await approve();
    const grant = command('administrator_grant', id('B'), 'bob');
    await store.record(grant);
    expect(await store.administrator('bob', 'bob-console', 201)).toMatchObject({
      id: id('B'), grantedByActionId: grant.id, authorityReference: `authority-action:${grant.id}`,
    });
    const revoke = command('administrator_revoke', adminId);
    revoke.actorHumanId = 'bob'; revoke.actorSessionId = 'bob-console'; revoke.actorAdministratorId = id('B');
    await store.record(revoke);
    expect(await store.administrator('alice', 'alice-console', 201)).toBeNull();
    await expect(store.record(action())).rejects.toThrow('authority actor forbidden');
    const last = { ...command('administrator_revoke', id('B'), 'bob'),
      actorHumanId: 'bob', actorSessionId: 'bob-console', actorAdministratorId: id('B') };
    await expect(store.record(last)).rejects.toThrow('administrator target conflict');
    expect(db.prepare('SELECT revoked_at FROM policy_versions').get()!.revoked_at).toBeNull();
    expect(db.prepare('SELECT revoked_at FROM policy_approvals').get()!.revoked_at).toBeNull();
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions').get()!.revoked_at).toBeNull();
    expect(db.prepare('SELECT revoked_by_action_id FROM administrators WHERE id = ?').get(adminId)!.revoked_by_action_id)
      .toBe(revoke.id);
  });

  it('rejects duplicate appointments and mismatched revocation targets', async () => {
    await expect(store.record(command('administrator_grant', id('B')))).rejects.toThrow('administrator target conflict');
    await store.record(command('administrator_grant', id('B'), 'bob'));
    await expect(store.record(command('administrator_revoke', id('B')))).rejects.toThrow('administrator target conflict');
  });

  it('prevents history rewriting and direct administrator revocation', async () => {
    const a = action(); await store.record(a);
    expect(() => db.exec("UPDATE authority_actions SET payload = '{}' ")).toThrow('append only');
    expect(() => db.exec('DELETE FROM authority_actions')).toThrow('append only');
    expect(() => db.exec("UPDATE administrators SET authority_reference = 'other'")).toThrow('immutable');
    expect(() => db.exec('UPDATE administrators SET revoked_at = 200')).toThrow('immutable');
    expect(() => db.exec('DELETE FROM administrators')).toThrow('immutable');
    await expect(store.record(a)).rejects.toThrow();
    expect(await store.action(a.id)).toEqual(a);
    expect(await store.action(id('Z'))).toBeNull();
  });
});

describe('delegation versions, optimistic concurrency and attribution', () => {
  it('permits explicit self-configuration and records both actor and target', async () => {
    const a = action(); await store.record(a);
    expect(await store.action(a.id)).toEqual(a);
    expect(db.prepare('SELECT * FROM delegation_permissions').get()).toMatchObject({
      id: a.targetId, human_id: 'alice', version: 1, scope: JSON.stringify(scope),
      authority_reference: `administrator:${adminId}`, expires_at: 1000, revoked_at: null,
    });
    expect(db.prepare('SELECT entity_id, event, occurred_at FROM audit_events').all()).toEqual([
      { entity_id: a.targetId, event: 'authority_delegation_set', occurred_at: 200 },
    ]);
  });

  it('configures another registered Human without confusing the actor and target', async () => {
    const a = action({ targetHumanId: 'bob' }); await store.record(a);
    expect(await store.action(a.id)).toMatchObject({ actorHumanId: 'alice', targetHumanId: 'bob' });
    expect(db.prepare('SELECT human_id FROM delegation_permissions').get()!.human_id).toBe('bob');
    await expect(store.record(action({ targetHumanId: 'missing' }))).rejects.toThrow();
  });

  it('replaces the exact live version, records revocation provenance, and refuses stale concurrent writes', async () => {
    const first = action(); await store.record(first);
    const next = action({ replacesId: first.targetId }); await store.record(next);
    const stale = action({ replacesId: first.targetId });
    await expect(store.record(stale)).rejects.toThrow('delegation replacement conflict');
    expect(count('authority_actions')).toBe(2);
    expect(db.prepare('SELECT id, version FROM delegation_permissions WHERE revoked_at IS NULL').all())
      .toEqual([{ id: next.targetId, version: 2 }]);
    expect(db.prepare('SELECT * FROM revocations').get()).toMatchObject({ target_kind: 'delegation',
      target_id: first.targetId, human_id: 'alice', authority_reference: `administrator:${adminId}`,
      human_session_id: 'alice-console', revoked_at: 200 });
    await expect(store.record(action())).rejects.toThrow('delegation replacement conflict');
    await expect(store.record(action({ replacesId: next.targetId, targetHumanId: 'bob' })))
      .rejects.toThrow('delegation replacement conflict');
  });

  it('replaces legacy rows without changing their schema or inventing their creation attribution', async () => {
    db.exec(`INSERT INTO delegation_permissions VALUES ('legacy', 'alice', 7,
      '{"capabilities":[]}', 'manual-record', 1000, NULL)`);
    const a = action({ replacesId: 'legacy' }); await store.record(a);
    expect(db.prepare('SELECT version FROM delegation_permissions WHERE id = ?').get(a.targetId)!.version).toBe(8);
    const state = await store.state();
    expect(state.delegations.find(row => row.id === 'legacy')!.authorityReference).toBe('manual-record');
    expect(state.actions).toHaveLength(1);
  });

  it('accepts a fresh version after expiry without replacing an expired version', async () => {
    const first = action({ expiresAt: 250 }); await store.record(first);
    await store.record(action({ occurredAt: 250 }));
    expect(count('revocations')).toBe(0);
    expect(count('delegation_permissions')).toBe(2);
  });

  it('revokes only a matching target, with audit, and rejects repeated revocation', async () => {
    const a = action(); await store.record(a);
    await expect(store.record(command('delegation_revoke', a.targetId, 'bob'))).rejects.toThrow('delegation target conflict');
    const revoke = command('delegation_revoke', a.targetId); await store.record(revoke);
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions').get()!.revoked_at).toBe(200);
    expect(db.prepare("SELECT event FROM audit_events WHERE event LIKE '%revok%' ORDER BY event").all()).toEqual([
      { event: 'authority_delegation_revoke' }, { event: 'delegation_revoked' },
    ]);
    await expect(store.record(command('delegation_revoke', a.targetId))).rejects.toThrow('delegation target conflict');
  });

  it.each([null, 200, 199])('requires a future explicit expiry: %s', async expiresAt => {
    await expect(store.record(action({ expiresAt }))).rejects.toThrow('authority expiry required');
    await expect(store.record(action({ kind: 'policy_version_create', payload: JSON.stringify(policy()), expiresAt })))
      .rejects.toThrow('authority expiry required');
  });

  it.each(['{}', '{"capabilities":null}', '{"capabilities":[{}]}', '{"capabilities":[],"other":true}'])
    ('rejects malformed delegation JSON %s', async payload => {
      await expect(store.record(action({ payload }))).rejects.toThrow('delegation scope invalid');
    });
});

describe('Policy creation, approval scope and replacement', () => {
  it('creates immutable unapproved versions and permits explicit self-approval', async () => {
    await store.record(action()); await draft();
    expect(count('policy_approvals')).toBe(0);
    const approval = await approve();
    expect(db.prepare('SELECT * FROM policy_approvals').get()).toMatchObject({ id: approval.id,
      policy_version_id: 'policy-1', human_id: 'alice', authority_reference: `administrator:${adminId}`, expires_at: 1000 });
    expect(db.prepare('SELECT policy_id, version FROM policy_versions').get()).toEqual({ policy_id: 'human:alice', version: 1 });
    const snapshot = await new RequestSnapshotStore(sqliteAdapter(db)).read('workload', 'alice', 'alice-cli', 200);
    expect(snapshot.authority.status).toBe('verified');
    expect(snapshot.policies).toMatchObject({ status: 'verified', value: [{ id: 'policy-1', approvalId: approval.id }] });
    expect(await store.action(approval.id)).toMatchObject({ actorHumanId: 'alice', targetHumanId: 'alice' });
  });

  it('replaces only the current approved version, keeping one unambiguous evaluation basis', async () => {
    await store.record(action()); await draft(); await approve(); await draft('policy-2');
    await expect(approve('policy-2')).rejects.toThrow('policy replacement conflict');
    await approve('policy-2', 'policy-1');
    await draft('policy-3');
    await expect(approve('policy-3', 'policy-1')).rejects.toThrow('policy replacement conflict');
    await expect(approve('policy-2', 'policy-2')).rejects.toThrow('policy target conflict');
    const snapshot = await new RequestSnapshotStore(sqliteAdapter(db)).read('workload', 'alice', 'alice-cli', 200);
    expect(snapshot.policies).toMatchObject({ status: 'verified', value: [{ id: 'policy-2' }] });
    expect(db.prepare("SELECT target_kind, target_id FROM revocations WHERE target_kind = 'policy'").all())
      .toEqual([{ target_kind: 'policy', target_id: 'policy-1' }]);
  });

  it.each(['Permit', 'RequireApproval'])('does not approve out-of-scope %s rules, even through raw SQL', async effect => {
    await store.record(action()); await draft('policy-1', policy(effect, 'github:contents:write'));
    const a = action({ kind: 'policy_approve', targetId: 'policy-1', payload: '{}' });
    expect(() => raw(a)).toThrow('policy exceeds delegation authority');
    expect(count('policy_approvals')).toBe(0);
    expect(await store.action(a.id)).toBeNull();
  });

  it('allows Deny rules outside the authority without expanding it', async () => {
    await store.record(action()); await draft('policy-1', policy('Deny', 'github:contents:write')); await approve();
    expect(count('policy_approvals')).toBe(1);
  });

  it('rejects absent, expired, revoked and ambiguous delegation at approval time', async () => {
    await draft();
    await expect(approve()).rejects.toThrow('policy exceeds delegation authority');
    const d = action({ expiresAt: 201 }); await store.record(d);
    await expect(store.record(action({ kind: 'policy_approve', targetId: 'policy-1', occurredAt: 201, payload: '{}' })))
      .rejects.toThrow('policy exceeds delegation authority');
    await store.record(command('delegation_revoke', d.targetId));
    await expect(approve()).rejects.toThrow('policy exceeds delegation authority');
    db.exec(`INSERT INTO delegation_permissions VALUES ('one', 'alice', 2, '{"capabilities":[]}', 'legacy', 1000, NULL),
      ('two', 'alice', 3, '{"capabilities":[]}', 'legacy', 1000, NULL)`);
    await expect(approve()).rejects.toThrow('policy exceeds delegation authority');
  });

  it('does not permit mandatory individual approval to become Permit', async () => {
    for (const permission of ['workflows', 'administration', 'members', 'secrets', 'organization_hooks']) {
      await expect(draft(`policy-${permission}`, policy('Permit', `github:${permission}:write`)))
        .rejects.toThrow('policy requires individual approval');
    }
    // Legacy versions are also checked by the store at approval, not just on creation.
    db.prepare("INSERT INTO policy_versions VALUES ('legacy', 'human:alice', 1, ?, 1000, NULL)")
      .run(JSON.stringify(policy('Permit', 'github:workflows:write')));
    await expect(approve('legacy')).rejects.toThrow('policy requires individual approval');
    expect(count('policy_approvals')).toBe(0);
  });

  it('preserves RequireApproval for mandatory operations', async () => {
    await store.record(action({ payload: JSON.stringify({ capabilities: [
      { resource: 'github:repository:1', operation: 'github:workflows:write' },
    ] }) }));
    await draft('policy-1', policy('RequireApproval', 'github:workflows:write')); await approve();
    expect(count('policy_approvals')).toBe(1);
  });

  it('rejects expired/mismatched policy approvals and wrong target Humans', async () => {
    await store.record(action()); await draft();
    await expect(store.record(action({ kind: 'policy_approve', targetId: 'policy-1', payload: '{}', expiresAt: 999 })))
      .rejects.toThrow('policy target conflict');
    await expect(store.record(action({ kind: 'policy_approve', targetId: 'policy-1', payload: '{}', targetHumanId: 'bob' })))
      .rejects.toThrow('policy target conflict');
    await expect(store.record(action({ kind: 'policy_approve', targetId: 'policy-1', payload: '{}', occurredAt: 1000, expiresAt: 1100 })))
      .rejects.toThrow('policy target conflict');
  });

  it('revokes approved and draft policies using the existing atomic revocation path', async () => {
    await store.record(action()); await draft(); await approve(); await draft('draft');
    await expect(store.record(command('policy_revoke', 'policy-1', 'bob'))).rejects.toThrow('policy target conflict');
    await store.record(command('policy_revoke', 'policy-1'));
    await store.record(command('policy_revoke', 'draft'));
    expect(db.prepare('SELECT revoked_at FROM policy_versions').all()).toEqual([{ revoked_at: 200 }, { revoked_at: 200 }]);
    await expect(approve()).rejects.toThrow('policy target conflict');
    const snapshot = await new RequestSnapshotStore(sqliteAdapter(db)).read('workload', 'alice', 'alice-cli', 200);
    expect(snapshot.policies).toEqual({ status: 'verified', value: [] });
  });

  it.each([
    { ...policy(), delegator: 'bob' }, { ...policy(), principalSet: { kind: 'everyone' } },
    { ...policy(), maxGrantDuration: 0 }, { ...policy(), validFrom: null },
    { ...policy(), rules: [{ effect: 'Permit' }] }, { ...policy(), extra: true },
  ])('rejects invalid policy structure in SQL: %j', content => {
    expect(() => raw(action({ kind: 'policy_version_create', targetId: 'bad', payload: JSON.stringify(content) })))
      .toThrow('policy content invalid');
    expect(count('policy_versions')).toBe(0);
  });
});

describe('existing Grant liveness after administrator actions', () => {
  it.each(['delegation_revoke', 'policy_revoke', 'delegation_set', 'policy_approve'] as const)
    ('stops claim and delivery when %s invalidates an existing basis', async kind => {
      const delegation = action(); await store.record(delegation);
      await draft(); const approval = await approve();
      const broker = new BrokerStore(sqliteAdapter(db));
      expect(await broker.recordRequest({ id: 'request', sessionId: 'workload', contentHash: 'hash',
        content: 'canonical', createdAt: 210, approvalExpiresAt: 500, grantExpiresAt: 600, maxIssuances: 3 })).toBe(true);
      expect(await broker.recordDecision({ id: 'decision', requestId: 'request', reason: 'policy-evaluated',
        status: 'evaluated', outcome: 'permit', delegationPermissionId: delegation.targetId,
        policies: [{ policyVersionId: 'policy-1', policyApprovalId: approval.id }], evaluatedAt: 210 })).toBe(true);
      expect(await broker.grantPermit('request', 'hash', 210)).toBe(true);
      expect(await broker.claim('issuance', 'request', 'get', 'workload', 211)).toBe(true);
      expect(await broker.recordProviderResult('issuance', 'issued', 500, 212)).toBe(true);
      if (kind === 'delegation_set') {
        await store.record(action({ replacesId: delegation.targetId, occurredAt: 220 }));
      } else if (kind === 'policy_approve') {
        await draft('policy-2');
        await store.record(action({ kind, targetId: 'policy-2', replacesId: 'policy-1', payload: '{}', occurredAt: 220 }));
      } else {
        await store.record({ ...command(kind, kind === 'policy_revoke' ? 'policy-1' : delegation.targetId), occurredAt: 220 });
      }
      expect(await broker.claim('later-issuance', 'request', 'later-get', 'workload', 221)).toBe(false);
      expect(await broker.deliver('issuance', 'workload', 221)).toBe(false);
    });
});

describe('atomic rollback and append-only audit', () => {
  it('rolls back replacement, revocation, new basis and action if the final audit fails', async () => {
    const first = action(); await store.record(first);
    const beforeAudit = count('audit_events');
    db.exec(`CREATE TRIGGER reject_authority_audit BEFORE INSERT ON audit_events
      WHEN NEW.event = 'authority_delegation_set' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    const second = action({ replacesId: first.targetId });
    await expect(store.record(second)).rejects.toThrow('audit unavailable');
    expect(count('delegation_permissions')).toBe(1);
    expect(db.prepare('SELECT revoked_at FROM delegation_permissions').get()!.revoked_at).toBeNull();
    expect(count('revocations')).toBe(0);
    expect(count('authority_actions')).toBe(1);
    expect(count('audit_events')).toBe(beforeAudit);
  });

  it('rolls back policy replacement when the nested revocation audit fails', async () => {
    await store.record(action()); await draft(); await approve(); await draft('policy-2');
    const beforeActions = count('authority_actions');
    db.exec(`CREATE TRIGGER reject_revocation_audit BEFORE INSERT ON audit_events
      WHEN NEW.event = 'policy_revoked' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    await expect(approve('policy-2', 'policy-1')).rejects.toThrow('audit unavailable');
    expect(count('policy_approvals')).toBe(1);
    expect(count('authority_actions')).toBe(beforeActions);
    expect(count('revocations')).toBe(0);
    expect(db.prepare("SELECT revoked_at FROM policy_versions WHERE id = 'policy-1'").get()!.revoked_at).toBeNull();
  });

  it('rolls back administrator appointment and removal if their audit cannot be recorded', async () => {
    db.exec(`CREATE TRIGGER reject_authority_audit BEFORE INSERT ON audit_events
      WHEN NEW.event = 'authority_administrator_grant' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    await expect(store.record(command('administrator_grant', id('B'), 'bob'))).rejects.toThrow('audit unavailable');
    expect(count('administrators')).toBe(1);
    expect(count('authority_actions')).toBe(0);
    db.exec('DROP TRIGGER reject_authority_audit');
    await store.record(command('administrator_grant', id('B'), 'bob'));
    db.exec(`CREATE TRIGGER reject_authority_audit BEFORE INSERT ON audit_events
      WHEN NEW.event = 'authority_administrator_revoke' BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END;`);
    await expect(store.record(command('administrator_revoke', id('B'), 'bob'))).rejects.toThrow('audit unavailable');
    expect(db.prepare('SELECT revoked_at FROM administrators WHERE id = ?').get(id('B'))!.revoked_at).toBeNull();
    expect(count('authority_actions')).toBe(1);
  });

  it('returns complete historical state and caps recent action history at 100', async () => {
    for (let n = 0; n < 101; n += 1) await draft(`draft-${n}`);
    const state = await store.state();
    expect(state.humans).toHaveLength(2);
    expect(state.administrators).toHaveLength(1);
    expect(state.policies).toHaveLength(101);
    expect(state.approvals).toEqual([]);
    expect(state.actions).toHaveLength(100);
  });
});
