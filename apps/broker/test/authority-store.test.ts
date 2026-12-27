import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import type { DatabaseSync } from 'node:sqlite';
import { ManagementStore } from '../src/store/management.js';
import type { Change } from '../src/domain/authority.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
let db: DatabaseSync, store: ManagementStore;
const set: Change = { kind: 'set_create', name: 'Read', description: '', permissions: [{ provider: 'github', resource: 'github:repository:42', operation: 'github:contents:read' }] };
const policy: Change = { kind: 'policy_create', name: 'Read', description: '', condition: { kind: 'cli-session', sessionId: 'workload' }, permissionSetId: 's', rule: 'Permit', expiresAt: null, maxGrantDuration: 600 };
beforeEach(() => {
  db = migratedSqlite(); store = new ManagementStore(sqliteAdapter(db));
  db.exec(`INSERT INTO humans VALUES ('alice','issuer','alice');
    INSERT INTO human_sessions(id,human_id,kind,expires_at) VALUES ('console','alice','console',2000),('cli','alice','cli',2000);
    INSERT INTO workload_sessions VALUES ('workload','cli','public','thumb','ml-dsa-65',1500,NULL);`);
});
afterEach(() => db.close());
describe('delegation management persistence', () => {
  it('creates independent immutable policies and blocks retirement until all references end', async () => {
    await store.save('s', 'alice', 'console', set, 200);
    await store.save('p1', 'alice', 'console', policy, 200);
    await store.save('p2', 'alice', 'console', policy, 200);
    await expect(store.save('a1', 'alice', 'console', { kind: 'set_retire', id: 's' }, 201)).rejects.toThrow();
    await store.save('a2', 'alice', 'console', { kind: 'policy_revoke', id: 'p1' }, 201);
    expect((await store.catalog('alice', 201)).policies.find(p => p.id === 'p2')?.revokedAt).toBeNull();
    await expect(store.save('a3', 'alice', 'console', { kind: 'set_retire', id: 's' }, 201)).rejects.toThrow();
    await store.save('a4', 'alice', 'console', { kind: 'policy_revoke', id: 'p2' }, 202);
    await store.save('a5', 'alice', 'console', { kind: 'set_retire', id: 's' }, 202);
    expect((await store.catalog('alice', 202)).sets[0]?.retiredAt).toBe(202);
    expect(() => db.exec("UPDATE permission_sets SET name='changed'")).toThrow();
    expect(() => db.exec('UPDATE delegation_policies SET revoked_at=NULL')).toThrow();
  });
  it('proposals never mutate authority and acceptance is atomic single use', async () => {
    await store.propose('proposal', 'alice', 'workload', set, 200);
    expect((await store.catalog('alice', 200)).sets).toEqual([]);
    expect(await store.accept('proposal', 'alice', 'console', 's', 201)).toBe('s');
    await expect(store.accept('proposal', 'alice', 'console', 's2', 201)).rejects.toThrow();
    expect((await store.catalog('alice', 201)).sets).toHaveLength(1);
    expect((await store.catalog('alice', 201)).proposals).toEqual([]);
  });
  it('rechecks source session and rejects stale acceptance', async () => {
    await store.propose('proposal', 'alice', 'workload', set, 200);
    db.exec("UPDATE workload_sessions SET revoked_at=201 WHERE id='workload'");
    await expect(store.accept('proposal', 'alice', 'console', 's', 202)).rejects.toThrow();
    expect((await store.catalog('alice', 202)).sets).toEqual([]);
  });
  it('does not permit mandatory permissions or bind policies to inactive or different sessions', async () => {
    await store.save('s', 'alice', 'console', { ...set, permissions: [{ provider: 'github', resource: 'github:repository:42', operation: 'github:workflows:write' }] }, 200);
    await expect(store.save('p', 'alice', 'console', policy, 200)).rejects.toThrow('Mandatory approval');
    await expect(store.save('p', 'alice', 'console', { ...policy, rule: 'ApprovalRequest', condition: { kind: 'cli-session', sessionId: 'label' } }, 200)).rejects.toThrow('Inactive session');
    await store.save('p', 'alice', 'console', { ...policy, rule: 'ApprovalRequest' }, 200);
  });
  it('rolls back mutation and proposal consumption if audit persistence fails', async () => {
    await store.propose('proposal', 'alice', 'workload', set, 200);
    db.exec("CREATE TRIGGER fail_delegation_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;");
    await expect(store.accept('proposal', 'alice', 'console', 's', 201)).rejects.toThrow('audit unavailable');
    const catalog = await store.catalog('alice', 201);
    expect(catalog.sets).toEqual([]);
    expect(catalog.proposals).toHaveLength(1);
    expect(db.prepare('SELECT count(*) AS n FROM delegation_actions').get()!.n).toBe(0);
  });
  it('rejects concurrent acceptance except for one winner', async () => {
    await store.propose('proposal', 'alice', 'workload', set, 200);
    const outcomes = await Promise.allSettled(Array.from({ length: 8 }, (_, i) => store.accept('proposal', 'alice', 'console', `s${i}`, 201)));
    expect(outcomes.filter(o => o.status === 'fulfilled')).toHaveLength(1);
    expect((await store.catalog('alice', 201)).sets).toHaveLength(1);
  });
  it('allows retirement after every referencing policy has expired', async () => {
    await store.save('s', 'alice', 'console', set, 200);
    await store.save('p', 'alice', 'console', { ...policy, expiresAt: 201 }, 200);
    await store.save('a', 'alice', 'console', { kind: 'set_retire', id: 's' }, 201);
    expect((await store.catalog('alice', 201)).sets[0]?.retiredAt).toBe(201);
  });
});
