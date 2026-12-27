import type { DatabaseSync } from 'node:sqlite';
import { afterEach, expect, it } from 'vitest';
import { migratedSqlite } from './support/sqlite.js';

const databases: DatabaseSync[] = [];
const permission = { provider: 'github', resource: 'github:repository:42', operation: 'github:contents:read' };
const createSet = { kind: 'set_create', name: 'Development', description: '', permissions: [permission] };
const createPolicy = { kind: 'policy_create', name: 'Read', description: '', condition: { kind: 'cli' },
  permissionSetId: 'set', rule: 'Permit', expiresAt: null, maxGrantDuration: 600 };
function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject'), ('other', 'issuer', 'other');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES
      ('console', 'human', 'console', 1000), ('cli', 'human', 'cli', 1000), ('other', 'other', 'console', 1000);
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000, NULL);`);
  const action = (id: string, change: unknown, now = 10, proposal: string | null = null, actor = 'console') =>
    db.prepare('INSERT INTO delegation_actions VALUES (?, ?, ?, ?, ?, ?)')
      .run(id, 'human', actor, proposal, JSON.stringify(change), now);
  const proposal = (id: string, change: unknown) => db.prepare('INSERT INTO delegation_proposals VALUES (?, ?, ?, ?, ?, ?, NULL)')
    .run(id, 'human', 'ws', JSON.stringify(change), 1, 901);
  return { db, action, proposal };
}
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

it('contains no legacy policy, approval, administrator or authority objects', () => {
  const { db } = fixture();
  const names = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table'").all().map(row => row['name']);
  for (const name of ['policy_versions', 'policy_approvals', 'delegation_permissions', 'administrators', 'authority_actions', 'policy_proposals']) {
    expect(names).not.toContain(name);
  }
});

it('creates independent versionless policies sharing an immutable set, and forbids live set retirement', () => {
  const { db, action } = fixture();
  action('set', createSet);
  action('policy', createPolicy);
  action('policy2', { ...createPolicy, rule: 'ApprovalRequest' });
  expect(db.prepare('SELECT count(*) AS n FROM delegation_policies').get()).toEqual({ n: 2 });
  expect(() => action('retire', { kind: 'set_retire', id: 'set' })).toThrow('set still referenced');
  expect(db.prepare("SELECT retired_at FROM permission_sets WHERE id = 'set'").get()).toEqual({ retired_at: null });
  expect(db.prepare("SELECT id FROM delegation_actions WHERE id = 'retire'").get()).toBeUndefined();
  expect(() => db.exec("UPDATE permission_sets SET permissions = '[]'")).toThrow('immutable');
  expect(() => db.exec("UPDATE delegation_policies SET rule = 'ApprovalRequest'")).toThrow('immutable');
  action('revoke', { kind: 'policy_revoke', id: 'policy' }, 20);
  expect(() => action('retire2', { kind: 'set_retire', id: 'set' }, 21)).toThrow('set still referenced');
  action('revoke2', { kind: 'policy_revoke', id: 'policy2' }, 22);
  action('retire3', { kind: 'set_retire', id: 'set' }, 23);
  expect(db.prepare('SELECT target_kind, target_id, human_session_id FROM revocations ORDER BY target_id').all()).toEqual([
    { target_kind: 'policy', target_id: 'policy', human_session_id: 'console' },
    { target_kind: 'policy', target_id: 'policy2', human_session_id: 'console' },
  ]);
  expect(() => db.exec('UPDATE delegation_policies SET revoked_at = NULL')).toThrow('immutable');
  expect(() => db.exec('UPDATE permission_sets SET retired_at = NULL')).toThrow('immutable');
  expect(() => action('newpolicy', createPolicy, 24)).toThrow('target conflict');
});

it('allows retirement after the last finite policy expires, but never mutates old policy references', () => {
  const { db, action } = fixture();
  action('set', createSet);
  action('policy', { ...createPolicy, expiresAt: 20 });
  expect(() => action('early', { kind: 'set_retire', id: 'set' }, 19)).toThrow('set still referenced');
  action('retire', { kind: 'set_retire', id: 'set' }, 20);
  expect(db.prepare('SELECT permission_set_id, expires_at FROM delegation_policies').get())
    .toEqual({ permission_set_id: 'set', expires_at: 20 });
});

it('CLI proposals do not grant authority and require exactly one live explicit Console acceptance', () => {
  const { db, action, proposal } = fixture();
  proposal('proposal', createSet);
  expect(db.prepare('SELECT count(*) AS n FROM permission_sets').get()).toEqual({ n: 0 });
  expect(() => action('wrong-cli', createSet, 10, 'proposal', 'cli')).toThrow('forbidden actor');
  expect(() => action('wrong-owner', createSet, 10, 'proposal', 'other')).toThrow('forbidden actor');
  expect(() => action('wrong-change', { ...createSet, name: 'Altered' }, 10, 'proposal')).toThrow('proposal conflict');
  action('set', createSet, 10, 'proposal');
  expect(db.prepare('SELECT accepted_at FROM delegation_proposals').get()).toEqual({ accepted_at: 10 });
  expect(() => action('again', createSet, 11, 'proposal')).toThrow('proposal conflict');
  expect(() => db.exec('UPDATE delegation_proposals SET accepted_at = NULL')).toThrow('immutable');
  expect(() => db.exec("UPDATE delegation_actions SET change = '{}' ")).toThrow('append only');
});

it.each(['expired-proposal', 'expired-session', 'revoked-workload', 'revoked-human'])('rejects acceptance against %s', state => {
  const { db, action, proposal } = fixture();
  proposal('proposal', createSet);
  if (state === 'expired-session') db.exec("UPDATE human_sessions SET expires_at = 10 WHERE id = 'cli'");
  if (state === 'revoked-workload') db.exec("UPDATE workload_sessions SET revoked_at = 10 WHERE id = 'ws'");
  if (state === 'revoked-human') db.exec("UPDATE human_sessions SET revoked_at = 10 WHERE id = 'cli'");
  expect(() => action('set', createSet, state === 'expired-proposal' ? 901 : 10, 'proposal')).toThrow('proposal conflict');
  expect(db.prepare('SELECT accepted_at FROM delegation_proposals').get()).toEqual({ accepted_at: null });
  expect(db.prepare('SELECT count(*) AS n FROM permission_sets').get()).toEqual({ n: 0 });
});

it('rolls back mutation, proposal acceptance, action and audit together on audit failure', () => {
  const { db, action, proposal } = fixture();
  proposal('proposal', createSet);
  db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END");
  expect(() => action('set', createSet, 10, 'proposal')).toThrow('injected audit failure');
  for (const table of ['permission_sets', 'delegation_actions', 'audit_events']) {
    expect(db.prepare(`SELECT count(*) AS n FROM ${table}`).get()).toEqual({ n: 0 });
  }
  expect(db.prepare('SELECT accepted_at FROM delegation_proposals').get()).toEqual({ accepted_at: null });
});

it('revalidates exact session IDs, set ownership and nullable policy expiry at acceptance', () => {
  const { db, action } = fixture();
  action('set', createSet);
  expect(() => action('label', { ...createPolicy, condition: { kind: 'cli-session', sessionId: 'label' } })).toThrow('invalid change');
  action('bound', { ...createPolicy, condition: { kind: 'cli-session', sessionId: 'ws' } });
  expect(() => action('expired', { ...createPolicy, expiresAt: 10 })).toThrow('invalid change');
  expect(() => action('huge', { ...createPolicy, maxGrantDuration: 3601 })).toThrow('invalid change');
  db.exec("INSERT INTO permission_sets VALUES ('other-set', 'other', 'Other', '', '[{}]', 0, NULL)");
  expect(() => action('otherpolicy', { ...createPolicy, permissionSetId: 'other-set' })).toThrow('target conflict');
});

it('rejects duplicate permissions and legacy revocation kinds', () => {
  const { db, action } = fixture();
  expect(() => action('set', { ...createSet, permissions: [permission, permission] })).toThrow('invalid change');
  for (const kind of ['delegation', 'policy_approval']) {
    expect(() => db.prepare('INSERT INTO revocations VALUES (?, ?, ?, ?, ?, ?)')
      .run(kind, 'missing', 'human', 'human', 'console', 10)).toThrow();
  }
});
