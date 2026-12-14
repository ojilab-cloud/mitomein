import type { DatabaseSync } from 'node:sqlite';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { afterEach, describe, expect, it } from 'vitest';
import { BrokerStore, type IssuanceState, type RevocationState } from '../src/store/index.js';
import { ConsoleLoginStore } from '../src/store/login.js';
const databases: DatabaseSync[] = [];
const revoker = { humanId: 'human', authorityReference: 'successor-admin-authority', humanSessionId: 'console' };

const issuanceTransitions: Record<IssuanceState, readonly IssuanceState[]> = {
  claimed: ['issued', 'unknown', 'failed'], issued: ['delivered'],
  delivered: [], unknown: [], failed: [],
};
const revocationTransitions: Record<RevocationState, readonly RevocationState[]> = {
  not_requested: ['requested'], requested: ['confirmed', 'failed', 'unknown'],
  failed: ['requested'], unknown: ['requested'], confirmed: [],
};

async function issuanceFixture(state: IssuanceState = 'issued') {
  const { db, store } = fixture('permit', 4);
  await store.grantPermit('request', 'hash', 10);
  await store.claim('i', 'request', 'get', 'ws', 11);
  if (state !== 'claimed') await store.recordProviderResult('i', state === 'delivered' ? 'issued' : state,
    state === 'issued' || state === 'delivered' ? 80 : null, 12);
  if (state === 'delivered') await store.deliver('i', 'ws', 13);
  return { db, store };
}

function audit(db: DatabaseSync) {
  return db.prepare('SELECT entity_id, event, occurred_at FROM audit_events ORDER BY id').all();
}

function fixture(outcome = 'require_approval', max = 1, expiringTable = '') {
  const db = migratedSqlite();
  databases.push(db);
  const adapter = sqliteAdapter(db);
  db.exec(`
    INSERT INTO humans VALUES ('human', 'issuer', 'subject'), ('other', 'issuer', 'other');
    INSERT INTO delegation_permissions VALUES ('dp', 'human', 1, 'scope', 'admin-decision', ${expiringTable === 'delegation_permissions' ? 10 : 100}, NULL);
    INSERT INTO policy_versions VALUES ('pv', 'policy', 1, 'policy-content', ${expiringTable === 'policy_versions' ? 10 : 100}, NULL);
    INSERT INTO policy_approvals VALUES ('pa', 'pv', 'other', 'admin-authority', 0, ${expiringTable === 'policy_approvals' ? 10 : 100}, NULL);
    INSERT INTO human_sessions (id, human_id, kind, expires_at, revoked_at) VALUES ('cli', 'human', 'cli', 100, NULL),
      ('console', 'human', 'console', 100, NULL), ('other-console', 'other', 'console', 100, NULL),
      ('cli2', 'human', 'cli', 100, NULL);
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 100, NULL),
      ('ws2', 'cli2', 'public2', 'thumb2', 'ml-dsa-65', 100, NULL);
    INSERT INTO permission_requests VALUES ('request', 'ws', 'hash', 'canonical', 0, 20, 90, ${max}, 'pending', NULL, NULL);
  `);
  db.exec(`
    INSERT INTO policy_versions VALUES ('pv2', 'policy2', 1, 'second-policy', ${expiringTable === 'policy_versions2' ? 10 : 80}, NULL);
    INSERT INTO policy_approvals VALUES ('pa2', 'pv2', 'other', 'admin-authority', 0, ${expiringTable === 'policy_approvals2' ? 10 : 70}, NULL);
  `);
  db.prepare(`INSERT INTO decisions VALUES ('decision', 'request', 'dp', ?, 'policy-evaluated', 'evaluated', ?, 1)`)
    .run(JSON.stringify([{ policyVersionId: 'pv', policyApprovalId: 'pa' },
      { policyVersionId: 'pv2', policyApprovalId: 'pa2' }]), outcome);
  return { db, store: new BrokerStore(adapter) };
}
function count(db: DatabaseSync, table: string): number {
  return db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'] as number;
}
function permutations<T>(items: T[]): T[][] {
  if (items.length === 0) return [[]];
  return items.flatMap((item, index) => permutations(items.filter((_, i) => i !== index)).map(rest => [item, ...rest]));
}
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

describe('D1 store SQL executed by node:sqlite', () => {
  it('accepts a nonce only once in every ordering, and scopes it to its session', async () => {
    for (const order of permutations([0, 1, 2])) {
      const { db, store } = fixture();
      const results = [];
      for (const _ of order) results.push(await store.consumeNonce('ws', 'nonce', 30, 10));
      expect(results).toEqual([true, false, false]);
      expect(await store.consumeNonce('ws2', 'nonce', 30, 10)).toBe(true);
      expect(await store.consumeNonce('ws', 'expired', 10, 10)).toBe(false);
      expect(count(db, 'used_nonces')).toBe(2);
    }
  });

  it('fixes exactly one outcome for every approval/rejection/cancellation/expiration ordering', async () => {
    for (const order of permutations(['approve', 'reject', 'cancel', 'expire'] as const)) {
      const { db, store } = fixture();
      const results = [];
      for (const operation of order) {
        results.push(await ({
          approve: () => store.approve('request', 'hash', 'console', 10),
          reject: () => store.reject('request', 'hash', 'console', 10),
          cancel: () => store.cancel('request', 'ws', 10),
          expire: () => store.expire('request', 20),
        }[operation])());
      }
      expect(results).toEqual([true, false, false, false]);
      expect(count(db, 'grants')).toBe(order[0] === 'approve' ? 1 : 0);
      expect(count(db, 'request_approvals')).toBe(order[0] === 'approve' ? 1 : 0);
    }
  });

  it('expires only pending individual approvals at the deadline, once with one audit event', async () => {
    const { db, store } = fixture();
    expect(await store.expire('request', 19)).toBe(false);
    const results = await Promise.all(Array.from({ length: 8 }, () => store.expire('request', 20)));
    expect(results.filter(Boolean)).toHaveLength(1);
    expect(await store.expire('request', 21)).toBe(false);
    expect(await store.approve('request', 'hash', 'console', 21)).toBe(false);
    expect(await store.reject('request', 'hash', 'console', 21)).toBe(false);
    expect(await store.cancel('request', 'ws', 21)).toBe(false);
    expect(audit(db)).toEqual([{ entity_id: 'request', event: 'expired', occurred_at: 20 }]);
    expect(count(db, 'grants')).toBe(0);
  });

  it.each(['permit', 'deny', 'failed', 'undecided'])('never expires %s rows or records misleading expiry audit', async outcome => {
    const { db, store } = fixture(outcome === 'permit' ? 'permit' : 'deny');
    if (outcome === 'failed' || outcome === 'undecided') {
      await store.recordRequest({ id: 'unresolved', sessionId: 'ws', contentHash: 'h', content: 'c', createdAt: 1,
        approvalExpiresAt: 20, grantExpiresAt: 90, maxIssuances: 1 });
      if (outcome === 'failed') await store.recordDecision({ id: 'failed', requestId: 'unresolved', status: 'failed',
        outcome: null, delegationPermissionId: null, policies: [], reason: 'unavailable', evaluatedAt: 2 });
    }
    const id = outcome === 'failed' || outcome === 'undecided' ? 'unresolved' : 'request';
    // Permit without a Grant must also stay distinct from an expired individual approval.
    expect(await store.expire(id, 20)).toBe(false);
    if (outcome === 'permit') expect(await store.grantPermit(id, 'hash', 19)).toBe(true);
    expect(await store.expire(id, 21)).toBe(false);
    expect(db.prepare('SELECT state FROM permission_requests WHERE id = ?').get(id)!['state'])
      .toBe(outcome === 'permit' ? 'approved' : 'pending');
    expect(audit(db).filter(row => row['event'] === 'expired')).toEqual([]);
  });

  it('rejects stale content, other people, CLI approval, expired Console sessions, and Deny', async () => {
    const { db, store } = fixture();
    expect(await store.approve('request', 'old-hash', 'console', 10)).toBe(false);
    expect(await store.approve('request', 'hash', 'other-console', 10)).toBe(false);
    expect(await store.approve('request', 'hash', 'cli', 10)).toBe(false);
    db.exec("UPDATE human_sessions SET expires_at = 10 WHERE id = 'console'");
    expect(await store.approve('request', 'hash', 'console', 10)).toBe(false);
    expect(await store.approve('request', 'hash', 'console', 20)).toBe(false);
    const denied = fixture('deny');
    expect(await denied.store.grantPermit('request', 'hash', 10)).toBe(false);
    expect(await denied.store.approve('request', 'hash', 'console', 10)).toBe(false);
    expect(count(db, 'grants')).toBe(0);
  });

  it('never duplicates Grant or approval when approval is retried', async () => {
    const { db, store } = fixture('require_approval', 100);
    expect(await store.approve('request', 'hash', 'console', 10)).toBe(true);
    expect(await store.approve('request', 'hash', 'console', 10)).toBe(false);
    expect(count(db, 'grants')).toBe(1);
    expect(db.prepare('SELECT max_issuances FROM grants').get()!['max_issuances']).toBe(1);
    expect(await store.claim('i1', 'request', 'get1', 'ws', 11)).toBe(true);
    expect(await store.recordProviderResult('i1', 'unknown', null, 11)).toBe(true);
    expect(await store.claim('i2', 'request', 'get2', 'ws', 11)).toBe(false);
  });

  it('enforces Permit limits and acquisition idempotency in all claimant orderings', async () => {
    for (const order of permutations(['a', 'b', 'c'])) {
      const { db, store } = fixture('permit', 2);
      expect(await store.grantPermit('request', 'hash', 10)).toBe(true);
      expect(count(db, 'request_approvals')).toBe(0);
      let accepted = 0;
      for (const id of order) {
        if (await store.claim(id, 'request', id, 'ws', 11)) {
          accepted++;
          expect(await store.claim(`duplicate-${id}`, 'request', id, 'ws', 11)).toBe(false);
          expect(await store.recordProviderResult(id, 'issued', 80, 11)).toBe(true);
          expect(await store.deliver(id, 'ws', 12)).toBe(true);
          expect(await store.deliver(id, 'ws', 12)).toBe(false);
          expect(await store.claim(`retry-${id}`, 'request', id, 'ws', 12)).toBe(false);
        }
      }
      expect(accepted).toBe(2);
      expect(count(db, 'issuances')).toBe(2);
      expect(db.prepare('SELECT claim_count FROM grants').get()!['claim_count']).toBe(2);
    }
  });

  const bases = [
    ['grant', 'request'], ['delegation', 'dp'], ['policy', 'pv'], ['policy_approval', 'pa'],
    ['policy', 'pv2'], ['policy_approval', 'pa2'],
    ['request_approval', 'request'], ['human_session', 'cli'], ['workload_session', 'ws'],
  ] as const;
  for (const [kind, id] of bases) {
    it(`stops claims and delivery after ${kind} revocation at every provider-operation boundary`, async () => {
      // All possible interleavings respecting claim -> provider response -> delivery.
      for (let position = 0; position <= 3; position++) {
        const { store } = fixture();
        await store.approve('request', 'hash', 'console', 10);
        let revoked = false;
        const operations = [
          async () => { expect(await store.claim('i', 'request', 'get', 'ws', 11)).toBe(!revoked); },
          async () => { await store.recordProviderResult('i', 'issued', 80, 11); },
          async () => { expect(await store.deliver('i', 'ws', 12)).toBe(!revoked); },
        ];
        operations.splice(position, 0, async () => { expect(await store.revoke(kind, id, 11, revoker)).toBe(true); revoked = true; });
        for (const operation of operations) await operation();
        expect(await store.claim('later', 'request', 'later', 'ws', 12)).toBe(false);
        expect(await store.deliver('i', 'ws', 12)).toBe(false);
      }
    });
  }

  it('attributes every kind of revocation once, without changing the original approver', async () => {
    for (const [kind, id] of bases) {
      const { db, store } = fixture();
      await store.approve('request', 'hash', 'console', 10);
      const before = audit(db);
      expect(await store.revoke(kind, id, 11, revoker)).toBe(true);
      expect(db.prepare('SELECT * FROM revocations').all()).toEqual([{
        target_kind: kind, target_id: id, human_id: 'human', authority_reference: 'successor-admin-authority',
        human_session_id: 'console', revoked_at: 11,
      }]);
      expect(audit(db)).toEqual([...before, { entity_id: id, event: `${kind}_revoked`, occurred_at: 11 }]);
      expect(await store.revoke(kind, id, 12, { humanId: 'other', authorityReference: 'new-authority',
        humanSessionId: 'other-console' })).toBe(false);
      expect(await store.revoke(kind, 'missing', 12, revoker)).toBe(false);
      expect(count(db, 'revocations')).toBe(1);
      expect(audit(db)).toHaveLength(before.length + 1);
      expect(db.prepare("SELECT human_id, authority_reference FROM policy_approvals WHERE id = 'pa'").get())
        .toEqual({ human_id: 'other', authority_reference: 'admin-authority' });
      expect(() => db.exec("UPDATE revocations SET authority_reference = 'changed'")).toThrow('append only');
      expect(() => db.exec('DELETE FROM revocations')).toThrow('append only');
    }
  });

  it('rolls back attribution, revoked_at and audit together when a revocation trigger fails', async () => {
    const targets = {
      grant: ['grants', 'id'], delegation: ['delegation_permissions', 'id'], policy: ['policy_versions', 'id'],
      policy_approval: ['policy_approvals', 'id'], request_approval: ['request_approvals', 'request_id'],
      human_session: ['human_sessions', 'id'], workload_session: ['workload_sessions', 'id'],
    } as const;
    for (const [kind, id] of bases) {
      const { db, store } = fixture();
      await store.approve('request', 'hash', 'console', 10);
      const before = audit(db);
      db.exec(`CREATE TRIGGER fail_revocation AFTER INSERT ON audit_events
        WHEN NEW.event = '${kind}_revoked' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
      await expect(store.revoke(kind, id, 11, revoker)).rejects.toThrow('injected failure');
      const [table, key] = targets[kind];
      expect(db.prepare(`SELECT revoked_at FROM ${table} WHERE ${key} = ?`).get(id)).toEqual({ revoked_at: null });
      expect(count(db, 'revocations')).toBe(0);
      expect(audit(db)).toEqual(before);
      db.exec('DROP TRIGGER fail_revocation');
      expect(await store.revoke(kind, id, 12, revoker)).toBe(true);
    }
  });

  it('rejects missing authority and inconsistent actor sessions without leaving attribution or state', async () => {
    const { db, store } = fixture();
    for (const actor of [
      { ...revoker, authorityReference: '' },
      { ...revoker, humanId: 'other' },
      { ...revoker, humanSessionId: 'missing' },
    ]) {
      await expect(store.revoke('policy', 'pv', 11, actor)).rejects.toThrow();
      expect(count(db, 'revocations')).toBe(0);
      expect(count(db, 'audit_events')).toBe(0);
      expect(db.prepare("SELECT revoked_at FROM policy_versions WHERE id = 'pv'").get()).toEqual({ revoked_at: null });
    }
    expect(() => db.prepare('INSERT INTO revocations VALUES (?, ?, ?, ?, ?, ?)')
      .run('policy', 'missing', 'human', 'admin', 'console', 11)).toThrow('target is not live');
  });

  it('records Console logout as the Human acting on their own session', async () => {
    const { db } = fixture();
    const login = new ConsoleLoginStore(sqliteAdapter(db));
    const session = { id: 'console', humanId: 'human', expiresAt: 100 };
    await login.revokeSession(session, 11);
    await login.revokeSession(session, 12);
    expect(db.prepare('SELECT * FROM revocations').all()).toEqual([{
      target_kind: 'human_session', target_id: 'console', human_id: 'human',
      authority_reference: 'human-session:console', human_session_id: 'console', revoked_at: 11,
    }]);
    expect(audit(db)).toEqual([{ entity_id: 'console', event: 'human_session_revoked', occurred_at: 11 }]);
    expect(db.prepare("SELECT revoked_at FROM human_sessions WHERE id = 'console'").get()).toEqual({ revoked_at: 11 });
    await login.revokeSession({ ...session, id: 'cli' }, 12);
    await login.revokeSession({ ...session, id: 'other-console' }, 12);
    expect(count(db, 'revocations')).toBe(1);
  });

  it('makes approval and basis revocation obey the same atomic ordering', async () => {
    for (const [kind, id] of bases.filter(([kind]) => kind !== 'grant' && kind !== 'request_approval')) {
      for (const order of permutations(['approve', 'revoke'] as const)) {
        const { db, store } = fixture();
        for (const operation of order) {
          if (operation === 'revoke') expect(await store.revoke(kind, id, 10, revoker)).toBe(true);
          else expect(await store.approve('request', 'hash', 'console', 10)).toBe(order[0] === 'approve');
        }
        expect(count(db, 'grants')).toBe(order[0] === 'approve' ? 1 : 0);
        expect(await store.claim('i', 'request', 'get', 'ws', 11)).toBe(false);
      }
    }
  });

  it('checks all basis expiries at the exact deadline for approval, claim and delivery', async () => {
    for (const table of ['human_sessions', 'workload_sessions', 'delegation_permissions', 'policy_versions', 'policy_approvals', 'policy_versions2', 'policy_approvals2']) {
      const { db, store } = fixture('require_approval', 1, table);
      if (table.endsWith('sessions')) db.exec(`UPDATE ${table} SET expires_at = 10`);
      expect(await store.approve('request', 'hash', 'console', 10)).toBe(false);
      const issued = fixture('require_approval', 1, table);
      await issued.store.approve('request', 'hash', 'console', 9);
      if (table.endsWith('sessions')) issued.db.exec(`UPDATE ${table} SET expires_at = 10`);
      expect(await issued.store.claim('i', 'request', 'get', 'ws', 9)).toBe(true);
      await issued.store.recordProviderResult('i', 'issued', 80, 9);
      expect(await issued.store.deliver('i', 'ws', 10)).toBe(false);
      expect(await issued.store.claim('i2', 'request', 'get2', 'ws', 10)).toBe(false);
    }
  });

  it('fails closed on unknown or in-flight Permit issuance and mismatched recipients', async () => {
    const { store } = fixture('permit', 4);
    await store.grantPermit('request', 'hash', 10);
    expect(await store.claim('wrong', 'request', 'get', 'ws2', 11)).toBe(false);
    expect(await store.claim('i', 'request', 'get', 'ws', 11)).toBe(true);
    expect(await store.claim('i2', 'request', 'get2', 'ws', 11)).toBe(false);
    await store.recordProviderResult('i', 'issued', 80, 11);
    expect(await store.deliver('i', 'ws2', 12)).toBe(false);
    expect(await store.deliver('i', 'ws', 80)).toBe(false);
    expect(await store.recordProviderResult('i', 'unknown', null, 11)).toBe(false);
    await expect(store.recordRevocation('i', 'unknown', 'broker', 12, null)).rejects.toThrow('invalid revocation');
    expect(await store.recordRevocation('i', 'requested', 'broker', 12, null)).toBe(true);
    expect(await store.recordRevocation('i', 'unknown', 'broker', 12, null)).toBe(true);
    await expect(store.recordRevocation('i', 'confirmed', 'broker', 12, null)).rejects.toThrow('invalid revocation');
    expect(await store.recordRevocation('i', 'requested', 'broker', 12, null)).toBe(true);
    expect(await store.recordRevocation('i', 'confirmed', 'broker', 12, null)).toBe(true);
    await expect(store.recordRevocation('i', 'failed', 'broker', 12, null)).rejects.toThrow('invalid revocation');
    const unknown = fixture('permit', 4);
    await unknown.store.grantPermit('request', 'hash', 10);
    await unknown.store.claim('i', 'request', 'get', 'ws', 11);
    await unknown.store.recordProviderResult('i', 'unknown', null, 11);
    expect(await unknown.store.claim('next', 'request', 'new', 'ws', 12)).toBe(false);
  });

  it('rolls back the entire approval if Grant insertion fails', async () => {
    const { db, store } = fixture();
    db.exec("CREATE TRIGGER fail_grant BEFORE INSERT ON grants BEGIN SELECT RAISE(ABORT, 'injected failure'); END");
    await expect(store.approve('request', 'hash', 'console', 10)).rejects.toThrow('injected failure');
    expect(db.prepare('SELECT state FROM permission_requests').get()!['state']).toBe('pending');
    expect(count(db, 'request_approvals')).toBe(0);
    expect(count(db, 'audit_events')).toBe(0);
  });

  it('does not persist a counter increment when issuance insertion fails', async () => {
    const { db, store } = fixture('permit', 3);
    await store.grantPermit('request', 'hash', 10);
    db.exec("CREATE TRIGGER fail_claim AFTER INSERT ON issuances BEGIN SELECT RAISE(ABORT, 'injected failure'); END");
    await expect(store.claim('i', 'request', 'get', 'ws', 11)).rejects.toThrow('injected failure');
    expect(db.prepare('SELECT claim_count FROM grants').get()!['claim_count']).toBe(0);
    expect(count(db, 'issuances')).toBe(0);
  });

  it('keeps request content, decisions and audit records immutable', async () => {
    const { db, store } = fixture();
    expect(() => db.exec("UPDATE permission_requests SET content = 'changed'")).toThrow('immutable');
    expect(() => db.exec("UPDATE decisions SET outcome = 'permit'")).toThrow('immutable');
    expect(() => db.exec('UPDATE decision_policies SET policy_version_id = \'pv2\'')).toThrow('immutable');
    expect(() => db.exec('DELETE FROM decision_policies')).toThrow('immutable');
    expect(() => db.exec("INSERT INTO decision_policies VALUES ('decision', 'pv', 'pa2')")).toThrow('immutable');
    await store.approve('request', 'hash', 'console', 10);
    expect(() => db.exec("UPDATE audit_events SET event = 'changed'")).toThrow('append only');
    expect(() => db.exec('DELETE FROM audit_events')).toThrow('append only');
  });

  it('records failed evaluations distinctly and never grants from them', async () => {
    const { db, store } = fixture();
    await store.recordRequest({ id: 'failed', sessionId: 'ws', contentHash: 'h', content: 'c', createdAt: 1,
      approvalExpiresAt: 20, grantExpiresAt: 90, maxIssuances: 1 });
    const decision = { id: 'failed-decision', requestId: 'failed', delegationPermissionId: null,
      policies: [], reason: 'policy-read', evaluatedAt: 2,
      status: 'failed', outcome: null } as const;
    expect(await store.recordDecision(decision)).toBe(true);
    expect(await store.recordDecision({ ...decision, status: 'evaluated', outcome: 'permit',
      delegationPermissionId: 'dp', policies: [{ policyVersionId: 'pv', policyApprovalId: 'pa' }] })).toBe(false);
    expect(await store.grantPermit('failed', 'h', 10)).toBe(false);
    expect(await store.approve('failed', 'h', 'console', 10)).toBe(false);
    expect(await store.reject('failed', 'h', 'console', 10)).toBe(false);
    expect(await store.claim('i', 'failed', 'get', 'ws', 11)).toBe(false);
    expect(db.prepare("SELECT status, outcome, reason FROM decisions WHERE id = 'failed-decision'").get())
      .toMatchObject({ status: 'failed', outcome: null, reason: 'policy-read' });
    expect(count(db, 'grants')).toBe(0);
    expect(count(db, 'request_approvals')).toBe(0);
    expect(count(db, 'audit_events')).toBe(0);
  });

  it('records Deny without authority and keeps the reason without creating positive audit events', async () => {
    const { db, store } = fixture();
    await store.recordRequest({ id: 'denied', sessionId: 'ws', contentHash: 'h', content: 'c', createdAt: 1,
      approvalExpiresAt: 20, grantExpiresAt: 90, maxIssuances: 1 });
    expect(await store.recordDecision({ id: 'denial', requestId: 'denied', delegationPermissionId: null,
      policies: [], reason: 'no-delegation', evaluatedAt: 2, status: 'evaluated', outcome: 'deny' })).toBe(true);
    expect(db.prepare("SELECT status, outcome, reason FROM decisions WHERE id = 'denial'").get())
      .toMatchObject({ status: 'evaluated', outcome: 'deny', reason: 'no-delegation' });
    expect(await store.grantPermit('denied', 'h', 10)).toBe(false);
    expect(await store.approve('denied', 'h', 'console', 10)).toBe(false);
    expect(await store.reject('denied', 'h', 'console', 10)).toBe(false);
    expect(await store.claim('i', 'denied', 'get', 'ws', 11)).toBe(false);
    expect(count(db, 'grants')).toBe(0);
    expect(count(db, 'request_approvals')).toBe(0);
    expect(count(db, 'audit_events')).toBe(0);
  });

  it('enforces positive authority, policy basis and reasons at the SQL boundary', () => {
    for (const outcome of ['permit', 'require_approval']) {
      const { db } = fixture();
      db.exec("INSERT INTO permission_requests SELECT 'new', session_id, content_hash, content, created_at, approval_expires_at, grant_expires_at, max_issuances, 'pending', NULL, NULL FROM permission_requests WHERE id = 'request'");
      const insert = db.prepare("INSERT INTO decisions VALUES ('new', 'new', ?, ?, ?, 'evaluated', ?, 1)");
      const policies = JSON.stringify([{ policyVersionId: 'pv', policyApprovalId: 'pa' }]);
      expect(() => insert.run('dp', '[]', 'ok', outcome)).toThrow('CHECK');
      expect(() => insert.run(null, policies, 'ok', outcome)).toThrow('CHECK');
      expect(() => insert.run('dp', policies, null, outcome)).toThrow('NOT NULL');
      expect(() => insert.run('dp', policies, '', outcome)).toThrow('CHECK');
      expect(() => insert.run('dp', '[{}]', 'ok', outcome)).toThrow();
      expect(() => insert.run('dp', '[{"policyVersionId":"pv","policyApprovalId":"pa2"}]', 'ok', outcome)).toThrow('FOREIGN KEY');
      expect(() => insert.run('dp', '[{"policyVersionId":"missing","policyApprovalId":"pa"}]', 'ok', outcome)).toThrow('FOREIGN KEY');
      expect(count(db, 'decisions')).toBe(1);
      expect(count(db, 'decision_policies')).toBe(2);
      expect(count(db, 'audit_events')).toBe(0);
    }
  });

  it('records all Policy references atomically and uses their earliest expiry', async () => {
    const { db, store } = fixture();
    await store.recordRequest({ id: 'new', sessionId: 'ws', contentHash: 'h', content: 'c', createdAt: 1,
      approvalExpiresAt: 20, grantExpiresAt: 90, maxIssuances: 1 });
    const decision = { id: 'new', requestId: 'new', delegationPermissionId: 'dp',
      policies: [{ policyVersionId: 'pv', policyApprovalId: 'pa' },
        { policyVersionId: 'pv2', policyApprovalId: 'pa2' }],
      reason: 'matched', evaluatedAt: 2, status: 'evaluated', outcome: 'permit' } as const;
    db.exec("CREATE TRIGGER fail_reference BEFORE INSERT ON decision_policies WHEN NEW.policy_version_id = 'pv2' BEGIN SELECT RAISE(ABORT, 'injected failure'); END");
    await expect(store.recordDecision(decision)).rejects.toThrow('injected failure');
    expect(count(db, 'decisions')).toBe(1);
    expect(count(db, 'decision_policies')).toBe(2);
    db.exec('DROP TRIGGER fail_reference');
    expect(await store.recordDecision(decision)).toBe(true);
    expect(count(db, 'decision_policies')).toBe(4);
    expect(db.prepare("SELECT valid_until FROM live_request_basis WHERE request_id = 'new'").get()!['valid_until']).toBe(70);
    expect(await store.grantPermit('new', 'h', 10)).toBe(true);
    expect(await store.claim('i', 'new', 'get', 'ws', 69)).toBe(true);
    await store.recordProviderResult('i', 'issued', 80, 69);
    expect(await store.deliver('i', 'ws', 70)).toBe(false);
  });

  it('never treats audit history as permission after a reference is revoked', async () => {
    const { db, store } = fixture('permit');
    db.exec("INSERT INTO audit_events (entity_id, event, occurred_at) VALUES ('request', 'approved', 1)");
    await store.revoke('policy', 'pv2', 2, revoker);
    expect(await store.grantPermit('request', 'hash', 10)).toBe(false);
    expect(count(db, 'grants')).toBe(0);
  });

  it('stops Permit claims and delivery after revocation of either referenced version or approval', async () => {
    for (const [kind, id] of bases.filter(([kind]) => kind === 'policy' || kind === 'policy_approval')) {
      for (let position = 0; position <= 3; position++) {
        const { store } = fixture('permit', 2);
        expect(await store.grantPermit('request', 'hash', 10)).toBe(true);
        let revoked = false;
        const operations = [
          async () => { expect(await store.claim('i', 'request', 'get', 'ws', 11)).toBe(!revoked); },
          async () => { await store.recordProviderResult('i', 'issued', 80, 11); },
          async () => { expect(await store.deliver('i', 'ws', 12)).toBe(!revoked); },
        ];
        operations.splice(position, 0, async () => { await store.revoke(kind, id, 11, revoker); revoked = true; });
        for (const operation of operations) await operation();
        expect(await store.claim('later', 'request', 'later', 'ws', 12)).toBe(false);
        expect(await store.deliver('i', 'ws', 12)).toBe(false);
      }
    }
  });

  it('stops Permit creation after revocation of either referenced version or approval', async () => {
    for (const [kind, id] of bases.filter(([kind]) => kind === 'policy' || kind === 'policy_approval')) {
      for (const order of permutations(['permit', 'revoke'] as const)) {
        const { db, store } = fixture('permit');
        for (const operation of order) {
          if (operation === 'revoke') expect(await store.revoke(kind, id, 10, revoker)).toBe(true);
          else expect(await store.grantPermit('request', 'hash', 10)).toBe(order[0] === 'permit');
        }
        expect(count(db, 'grants')).toBe(order[0] === 'permit' ? 1 : 0);
        expect(await store.claim('i', 'request', 'get', 'ws', 11)).toBe(false);
      }
    }
  });

  it('does not revive a revoked or expired basis by mutating its version or session', async () => {
    const { db, store } = fixture();
    await store.approve('request', 'hash', 'console', 10);
    await store.revoke('policy', 'pv', 11, revoker);
    expect(() => db.exec("UPDATE policy_versions SET revoked_at = NULL")).toThrow('immutable');
    expect(() => db.exec("UPDATE delegation_permissions SET scope = 'broader'")).toThrow('immutable');
    expect(() => db.exec('UPDATE grants SET max_issuances = 10')).toThrow('immutable');
    expect(() => db.exec("UPDATE workload_sessions SET human_session_id = 'cli2' WHERE id = 'ws'")).toThrow('renewed');
    expect(() => db.exec('UPDATE human_sessions SET expires_at = 200')).toThrow('renewed');
  });

  it('never delivers a credential whose revocation was already requested', async () => {
    const { store } = fixture();
    await store.approve('request', 'hash', 'console', 10);
    await store.claim('i', 'request', 'get', 'ws', 11);
    await store.recordProviderResult('i', 'issued', 80, 11);
    await store.recordRevocation('i', 'requested', 'broker', 12, null);
    expect(await store.deliver('i', 'ws', 12)).toBe(false);
  });

  it('records requests idempotently without replacing their fixed contents', async () => {
    const { db, store } = fixture();
    const request = { id: 'new', sessionId: 'ws', contentHash: 'h', content: 'c', createdAt: 10,
      approvalExpiresAt: 20, grantExpiresAt: 90, maxIssuances: 2 };
    expect(await store.recordRequest(request)).toBe(true);
    expect(await store.recordRequest({ ...request, content: 'different' })).toBe(false);
    expect(db.prepare("SELECT content FROM permission_requests WHERE id = 'new'").get()!['content']).toBe('c');
    await expect(store.recordRequest({ ...request, maxIssuances: 0 })).rejects.toThrow('explicit');
    expect(await store.recordRequest({ ...request, id: 'expired', createdAt: 100, approvalExpiresAt: 110, grantExpiresAt: 120 })).toBe(false);
  });
});

describe('issuance tracking state machine', () => {
  for (const from of Object.keys(issuanceTransitions) as IssuanceState[]) {
    for (const to of Object.keys(issuanceTransitions) as IssuanceState[]) {
      it(`state ${from} → ${to}: ${issuanceTransitions[from].includes(to) ? 'accept' : 'ABORT'}`, async () => {
        const { db } = await issuanceFixture(from);
        const before = audit(db);
        const operation = () => db.prepare(`UPDATE issuances SET state = ?,
          provider_result_at = CASE WHEN state = 'claimed' THEN 14 ELSE provider_result_at END,
          provider_expires_at = CASE WHEN state = 'claimed' AND ? = 'issued' THEN 80 ELSE provider_expires_at END,
          delivered_at = CASE WHEN ? = 'delivered' THEN 14 ELSE delivered_at END WHERE id = 'i'`).run(to, to, to);
        if (issuanceTransitions[from].includes(to)) {
          operation();
          expect(audit(db)).toEqual([...before, expect.objectContaining({ entity_id: 'i',
            event: to === 'unknown' ? 'issuance_unknown' : to === 'failed' ? 'issuance_failed' : to, occurred_at: 14 })]);
        } else {
          expect(operation).toThrow();
          expect(audit(db)).toEqual(before);
          expect(db.prepare("SELECT state FROM issuances WHERE id = 'i'").get()!['state']).toBe(from);
        }
      });
    }
  }

  for (const state of Object.keys(issuanceTransitions) as IssuanceState[]) {
    for (const actor of ['broker', 'recipient'] as const) {
      for (const from of Object.keys(revocationTransitions) as RevocationState[]) {
        for (const to of Object.keys(revocationTransitions) as RevocationState[]) {
          // Non-issued states cannot leave not_requested, so other starting states are unreachable.
          if (!['issued', 'delivered'].includes(state) && from !== 'not_requested') continue;
          it(`revocation ${state}/${actor}: ${from} → ${to}`, async () => {
            const { db, store } = await issuanceFixture(state);
            if (from !== 'not_requested') await store.recordRevocation('i', 'requested', 'broker', 14, null);
            if (from !== 'not_requested' && from !== 'requested') {
              await store.recordRevocation('i', from, 'broker', 15, null);
            }
            const before = audit(db);
            const allowed = ['issued', 'delivered'].includes(state) && (actor === 'broker' || state === 'delivered')
              && revocationTransitions[from].includes(to);
            const operation = () => db.prepare(`UPDATE issuances SET revocation_state = ?,
              revocation_actor = ?, revocation_updated_at = 16 WHERE id = 'i'`).run(to, actor);
            if (allowed) {
              operation();
              expect(audit(db)).toEqual([...before, { entity_id: 'i', event: `revocation_${to}`, occurred_at: 16 }]);
            } else {
              expect(operation).toThrow('invalid revocation');
              expect(audit(db)).toEqual(before);
              expect(db.prepare("SELECT revocation_state FROM issuances WHERE id = 'i'").get()!['revocation_state']).toBe(from);
            }
          });
        }
      }
    }
  }

  it('rejects other-session reports and preserves broker confirmation from recipient overwrites', async () => {
    const { db, store } = await issuanceFixture('delivered');
    const before = audit(db);
    for (const result of ['requested', 'confirmed', 'failed', 'unknown'] as const) {
      expect(await store.recordRevocation('i', result, 'recipient', 14, 'ws2')).toBe(false);
      expect(await store.recordRevocation('i', result, 'recipient', 14, null)).toBe(false);
    }
    expect(audit(db)).toEqual(before);
    expect(await store.recordRevocation('i', 'requested', 'recipient', 14, 'ws')).toBe(true);
    expect(await store.recordRevocation('i', 'confirmed', 'broker', 15, null)).toBe(true);
    const confirmed = audit(db);
    for (const result of ['requested', 'confirmed', 'failed', 'unknown'] as const) {
      await expect(store.recordRevocation('i', result, 'recipient', 16, 'ws')).rejects.toThrow('invalid revocation');
    }
    expect(audit(db)).toEqual(confirmed);
    expect(db.prepare("SELECT revocation_actor FROM issuances WHERE id = 'i'").get()!['revocation_actor']).toBe('broker');
  });

  for (const reason of ['scope-mismatch', 'expiry-out-of-range', 'basis-changed'] as const) {
    it(`withholds ${reason} once and never delivers it`, async () => {
      const { db, store } = await issuanceFixture();
      const before = audit(db);
      expect(await store.withhold('i', reason, 14)).toBe(true);
      expect(await store.withhold('i', reason, 15)).toBe(false);
      expect(await store.deliver('i', 'ws', 15)).toBe(false);
      expect(() => db.exec("UPDATE issuances SET state = 'delivered', delivered_at = 15 WHERE id = 'i'"))
        .toThrow('invalid issuance');
      expect(audit(db)).toEqual([...before, { entity_id: 'i', event: 'withheld', occurred_at: 14 }]);
      expect(await store.recordRevocation('i', 'requested', 'broker', 15, null)).toBe(true);
      expect(await store.recordRevocation('i', 'confirmed', 'broker', 16, null)).toBe(true);
    });
  }

  it('only sets withholding on issued rows and rejects invalid reasons and timestamps atomically', async () => {
    for (const state of Object.keys(issuanceTransitions) as IssuanceState[]) {
      const { db, store } = await issuanceFixture(state);
      const before = audit(db);
      if (state !== 'issued') {
        expect(await store.withhold('i', 'basis-changed', 14)).toBe(false);
        expect(() => db.exec("UPDATE issuances SET withheld_reason = 'basis-changed', withheld_at = 14"))
          .toThrow('invalid withholding');
      } else {
        expect(() => db.exec("UPDATE issuances SET withheld_reason = 'untrusted', withheld_at = 14")).toThrow('CHECK');
        expect(() => db.exec("UPDATE issuances SET withheld_reason = 'basis-changed'")).toThrow('invalid withholding');
        expect(() => db.exec('UPDATE issuances SET withheld_at = 14')).toThrow('invalid withholding');
      }
      expect(audit(db)).toEqual(before);
    }
  });

  it('freezes identities and all one-time result fields after they are set', async () => {
    const { db, store } = await issuanceFixture();
    await store.withhold('i', 'scope-mismatch', 14);
    const before = audit(db);
    const mutations = ["id = 'other'", "grant_id = 'other'", "acquisition_id = 'other'", 'claimed_at = 10',
      'provider_expires_at = 90', 'provider_expires_at = NULL', 'provider_result_at = 15', 'provider_result_at = NULL',
      "withheld_reason = 'basis-changed'", 'withheld_reason = NULL', 'withheld_at = 15', 'withheld_at = NULL'];
    for (const mutation of mutations) expect(() => db.exec(`UPDATE issuances SET ${mutation}`)).toThrow();
    expect(() => db.exec('DELETE FROM issuances')).toThrow('immutable');
    expect(() => db.exec("UPDATE issuances SET revocation_actor = 'recipient'")).toThrow('invalid revocation');
    expect(() => db.exec('UPDATE issuances SET revocation_updated_at = 15')).toThrow('invalid revocation');
    expect(audit(db)).toEqual(before);
    const delivered = await issuanceFixture('delivered');
    expect(() => delivered.db.exec('UPDATE issuances SET delivered_at = 15')).toThrow();
    expect(() => delivered.db.exec('UPDATE issuances SET delivered_at = NULL')).toThrow();
  });

  it('requires provider and delivery timestamps and forbids prepopulated results at claim', async () => {
    const { db, store } = await issuanceFixture('claimed');
    const before = audit(db);
    for (const mutation of ["state = 'issued'", "state = 'unknown'", "state = 'failed'",
      'provider_result_at = 14', 'provider_expires_at = 80', 'delivered_at = 14']) {
      expect(() => db.exec(`UPDATE issuances SET ${mutation}`)).toThrow();
      expect(audit(db)).toEqual(before);
    }
    expect(() => store.recordProviderResult('i', 'issued', null, 14)).toThrow('confirmed expiry');
    await expect(store.recordProviderResult('i', 'unknown', 80, 14)).rejects.toThrow('invalid issuance');
    for (const [column, value] of [['provider_result_at', '14'], ['provider_expires_at', '80'],
      ['withheld_reason', "'scope-mismatch'"], ['withheld_at', '14'], ['delivered_at', '14'],
      ['revocation_state', "'requested'"], ['revocation_actor', "'broker'"], ['revocation_updated_at', '14']]) {
      expect(() => db.exec(`INSERT INTO issuances (id, grant_id, acquisition_id, state, claimed_at, ${column})
        VALUES ('other', 'request', 'other', 'claimed', 14, ${value})`)).toThrow('must claim without results');
      expect(audit(db)).toEqual(before);
      expect(db.prepare('SELECT claim_count FROM grants').get()!['claim_count']).toBe(1);
    }
    await store.recordProviderResult('i', 'issued', 80, 14);
    expect(() => db.exec("UPDATE issuances SET state = 'delivered'")).toThrow('invalid issuance');
  });

  it('rolls back provider, withholding and revocation changes if their audit insertion fails', async () => {
    const { db, store } = await issuanceFixture('claimed');
    const before = audit(db);
    db.exec("CREATE TRIGGER fail_tracking_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END");
    await expect(store.recordProviderResult('i', 'issued', 80, 12)).rejects.toThrow('injected audit failure');
    expect(db.prepare('SELECT state, provider_result_at FROM issuances').get()).toMatchObject({ state: 'claimed', provider_result_at: null });
    expect(audit(db)).toEqual(before);
    db.exec('DROP TRIGGER fail_tracking_audit');
    await store.recordProviderResult('i', 'issued', 80, 12);
    const issuedAudit = audit(db);
    db.exec("CREATE TRIGGER fail_tracking_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END");
    await expect(store.withhold('i', 'scope-mismatch', 14)).rejects.toThrow('injected audit failure');
    await expect(store.recordRevocation('i', 'requested', 'broker', 14, null)).rejects.toThrow('injected audit failure');
    expect(db.prepare('SELECT withheld_reason, revocation_state, revocation_actor FROM issuances').get())
      .toMatchObject({ withheld_reason: null, revocation_state: 'not_requested', revocation_actor: null });
    expect(audit(db)).toEqual(issuedAudit);
  });

  it('returns only the recipient status with validity, counters, result bounds and revocation provenance', async () => {
    for (const state of Object.keys(issuanceTransitions) as IssuanceState[]) {
      const { db, store } = await issuanceFixture(state);
      const before = audit(db);
      expect(await store.issuanceStatus('request', 'ws2')).toBeNull();
      expect(await store.issuanceStatus('missing', 'ws')).toBeNull();
      expect(await store.issuanceStatus('request', 'ws')).toEqual({ grantId: 'request', validUntil: 70,
        claimCount: 1, maxIssuances: 4, issuances: [{ issuanceId: 'i', acquisitionId: 'get', state, claimedAt: 11,
          providerResultAt: state === 'claimed' ? null : 12,
          expiresAt: ['issued', 'delivered'].includes(state) ? 80 : null,
          possiblyValidUntil: state === 'unknown' ? 3612 : ['issued', 'delivered'].includes(state) ? 80 : null,
          withheldReason: null, revocation: { state: 'not_requested', actor: null, updatedAt: null } }] });
      expect(audit(db)).toEqual(before);
      await store.revoke('policy', 'pv', 15, revoker);
      expect((await store.issuanceStatus('request', 'ws'))!.validUntil).toBeNull();
    }
    const { store } = await issuanceFixture('delivered');
    await store.recordRevocation('i', 'requested', 'recipient', 14, 'ws');
    await store.recordRevocation('i', 'unknown', 'recipient', 15, 'ws');
    expect((await store.issuanceStatus('request', 'ws'))!.issuances[0]!.revocation)
      .toEqual({ state: 'unknown', actor: 'recipient', updatedAt: 15 });
    const empty = fixture('permit', 4);
    await empty.store.grantPermit('request', 'hash', 10);
    expect(await empty.store.issuanceStatus('request', 'ws')).toEqual({ grantId: 'request', validUntil: 70,
      claimCount: 0, maxIssuances: 4, issuances: [] });
  });

  it('has no token-named columns in issuance or audit persistence', () => {
    const { db } = fixture();
    for (const table of ['issuances', 'audit_events']) {
      const names = db.prepare(`PRAGMA table_info(${table})`).all().map(row => row['name'] as string);
      expect(names.length).toBeGreaterThan(0);
      expect(names.filter(name => /token/i.test(name))).toEqual([]);
    }
  });
});
