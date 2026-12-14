import type { DatabaseSync } from 'node:sqlite';
import { Miniflare } from 'miniflare';
import { afterEach, describe, expect, it } from 'vitest';
import { AuditStore } from '../src/store/audit.js';
import { BrokerStore, type DecisionRecord, type StoreDatabase } from '../src/store/index.js';
import { applyD1Migrations, splitSql } from './support/migrations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const databases: DatabaseSync[] = [];
const runtimes: Miniflare[] = [];
const secrets = ['a'.repeat(64), 'synthetic-provider-token', 'synthetic-cookie-value'];
afterEach(async () => {
  for (const db of databases.splice(0)) db.close();
  await Promise.all(runtimes.splice(0).map(runtime => runtime.dispose()));
});

type Outcome = 'permit' | 'require_approval' | 'deny' | 'failed' | null;
type Backend = 'node:sqlite' | 'local D1';
async function fixtureDatabase(backend: Backend): Promise<StoreDatabase> {
  if (backend === 'node:sqlite') {
    const db = migratedSqlite();
    databases.push(db);
    return sqliteAdapter(db);
  }
  const runtime = new Miniflare({
    workers: [{ config: {
      name: 'audit-test',
      manifest: { mainModule: 'audit-test.js', modules: {
        'audit-test.js': { type: 'esm', contents: 'export default {};' },
      } },
      compatibilityDate: '2026-10-01',
      env: { DB: { type: 'd1', id: 'audit-test' } },
    } }],
    host: '127.0.0.1', port: 0,
  });
  runtimes.push(runtime);
  const db = await runtime.getD1Database('DB');
  await applyD1Migrations(db);
  return db;
}

async function createFixture(backend: Backend, outcome: Outcome = 'permit') {
  const database = await fixtureDatabase(backend);
  const db = {
    async exec(sql: string) {
      for (const statement of splitSql(sql)) await database.prepare(statement).all();
    },
    prepare: database.prepare.bind(database),
  };
  await db.exec(`
    INSERT INTO humans VALUES ('delegator', 'issuer', 'subject'), ('admin-a', 'issuer', 'a'), ('admin-b', 'issuer', 'b');
    INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES
      ('cli', 'delegator', 'cli', 100, NULL),
      ('console', 'delegator', 'console', 100, '${secrets[0]}'),
      ('admin-console', 'admin-b', 'console', 100, NULL);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public-key', 'thumbprint', 'ml-dsa-65', 100, NULL);
    INSERT INTO delegation_permissions VALUES ('delegation-v3', 'delegator', 3, 'scope', 'delegation-authority', 100, NULL);
    INSERT INTO policy_versions VALUES ('policy-v2', 'policy', 2, 'policy-content', 100, NULL),
      ('second-v4', 'second', 4, 'other-content', 100, NULL);
    INSERT INTO policy_approvals VALUES ('approval-a', 'policy-v2', 'admin-a', 'admin-a-authority', 1, 100, NULL),
      ('approval-second', 'second-v4', 'admin-a', 'second-authority', 2, 100, NULL);
  `);
  const store = new BrokerStore(database);
  await store.recordRequest({ id: 'request', sessionId: 'workload', contentHash: 'hash',
    content: JSON.stringify({ submission: { token: secrets[1], cookie: secrets[2] } }),
    createdAt: 3, approvalExpiresAt: 30, grantExpiresAt: 90, maxIssuances: 3 });
  if (outcome) {
    const common = { id: 'decision', requestId: 'request', reason: 'evaluation-reason', evaluatedAt: 4 };
    const decision: DecisionRecord = outcome === 'failed'
      ? { ...common, status: 'failed', outcome: null, delegationPermissionId: null, policies: [] }
      : outcome === 'deny'
        ? { ...common, status: 'evaluated', outcome, delegationPermissionId: null, policies: [] }
        : { ...common, status: 'evaluated', outcome, delegationPermissionId: 'delegation-v3', policies: [
          { policyVersionId: 'policy-v2', policyApprovalId: 'approval-a' },
          { policyVersionId: 'second-v4', policyApprovalId: 'approval-second' },
        ] };
    expect(await store.recordDecision(decision)).toBe(true);
  }
  const reads: string[] = [];
  const audit = new AuditStore({ prepare(sql) {
    reads.push(sql);
    let statement = database.prepare(sql);
    return {
      bind(...values) { statement = statement.bind(...values); return this; },
      async all<T>() {
        const result = await statement.all<T>();
        if (backend === 'local D1') {
          // D1 total_changes() includes internal bookkeeping, unlike application changes.
          expect((result as unknown as D1Result).meta.changes).toBe(0);
        }
        return result;
      },
    };
  } });
  return { db, store, audit, reads };
}

async function issue(store: BrokerStore, id: string, time: number) {
  expect(await store.claim(id, 'request', `acquire-${id}`, 'workload', time)).toBe(true);
  expect(await store.recordProviderResult(id, 'issued', 80, time + 1)).toBe(true);
  expect(await store.deliver(id, 'workload', time + 2)).toBe(true);
}

const revoker = { humanId: 'admin-b', humanSessionId: 'admin-console', authorityReference: 'successor-authority' };

describe.each<Backend>(['node:sqlite', 'local D1'])('historical audit traces (%s)', backend => {
  const fixture = (outcome: Outcome = 'permit') => createFixture(backend, outcome);
  it('traces every Permit issuance to the same Grant, all Policy versions, approvals and delegation version', async () => {
    const { store, audit, reads } = await fixture();
    expect(await store.grantPermit('request', 'hash', 5)).toBe(true);
    await issue(store, 'first', 6);
    await issue(store, 'second', 10);
    const first = await audit.traceIssuance('first');
    const second = await audit.traceIssuance('second');
    expect(first?.issuance).toMatchObject({ id: 'first', grantId: 'request', state: 'delivered', deliveredAt: 8 });
    expect(second?.issuance.id).toBe('second');
    expect(second?.request).toEqual(first?.request);
    const trace = first!.request;
    expect(trace.grant).toMatchObject({ id: 'request', requestId: 'request', decisionId: 'decision' });
    expect(trace.decision).toEqual({ id: 'decision', status: 'evaluated', outcome: 'permit', reason: 'evaluation-reason', evaluatedAt: 4 });
    expect(trace.delegationPermission).toMatchObject({ id: 'delegation-v3', version: 3, humanId: 'delegator', authorityReference: 'delegation-authority' });
    expect(trace.policies).toHaveLength(2);
    expect(trace.policies[0]).toMatchObject({ version: { id: 'policy-v2', policyId: 'policy', version: 2 },
      approval: { id: 'approval-a', humanId: 'admin-a', authorityReference: 'admin-a-authority', approvedAt: 1 } });
    expect(trace.policies[1]?.version.version).toBe(4);
    expect(trace.requestApproval).toBeNull();
    expect(trace.resolutionSession).toBeNull();
    expect(trace.workload).toMatchObject({ id: 'workload', humanSessionId: 'cli' });
    expect(trace.delegator).toMatchObject({ id: 'cli', humanId: 'delegator' });
    expect(trace.issuances.map(i => i.id)).toEqual(['first', 'second']);
    expect(await audit.traceRequest('request')).toEqual(trace);
    expect(reads).toHaveLength(3); // Each operation reads one consistent SQL snapshot.
    expect(reads.every(sql => sql.startsWith('WITH basis AS'))).toBe(true);
  });

  it('traces Request Approval to the approving Console Session and Human even after revocation', async () => {
    const { store, audit } = await fixture('require_approval');
    expect((await audit.traceRequest('request'))?.grant).toBeNull();
    expect(await store.approve('request', 'hash', 'console', 5)).toBe(true);
    await issue(store, 'first', 6);
    expect(await store.revoke('request_approval', 'request', 12, revoker)).toBe(true);
    expect(await store.revoke('human_session', 'console', 13, revoker)).toBe(true);
    const trace = (await audit.traceIssuance('first'))!.request;
    expect(trace.requestApproval).toEqual({ requestId: 'request', approvedAt: 5, revokedAt: 12,
      session: { id: 'console', humanId: 'delegator', kind: 'console', expiresAt: 100, revokedAt: 13 } });
    expect(trace.resolutionSession).toEqual(trace.requestApproval?.session);
    expect(trace.revocations.map(v => v.targetKind)).toEqual(['request_approval', 'human_session']);
    expect(trace.grant?.id).toBe('request');
  });

  it('preserves the approving administrator A separately from revoking administrator B for all seven target kinds', async () => {
    const { store, audit } = await fixture('require_approval');
    await store.approve('request', 'hash', 'console', 5);
    await issue(store, 'first', 6);
    const targets = [ ['policy', 'policy-v2'], ['policy_approval', 'approval-a'],
      ['delegation', 'delegation-v3'], ['grant', 'request'], ['request_approval', 'request'],
      ['workload_session', 'workload'], ['human_session', 'cli'] ] as const;
    for (const [kind, id] of targets) expect(await store.revoke(kind, id, 20, revoker)).toBe(true);
    const trace = (await audit.traceIssuance('first'))!.request;
    expect(trace.policies[0]?.approval.humanId).toBe('admin-a');
    expect(trace.policies[0]?.version.revokedAt).toBe(20);
    expect(trace.policies[0]?.approval.revokedAt).toBe(20);
    expect(trace.revocations).toHaveLength(7);
    for (const entry of trace.revocations) expect(entry).toMatchObject({ humanId: 'admin-b',
      authorityReference: 'successor-authority', humanSessionId: 'admin-console', revokedAt: 20 });
  });

  // These outcomes have independent databases; each test needs only one D1 runtime startup.
  it('traces Policy Deny without attributing a personal rejection or a Grant', async () => {
    const { audit } = await fixture('deny');
    const trace = (await audit.traceRequest('request'))!;
    expect(trace.decision?.outcome).toBe('deny');
    expect(trace.request.state).toBe('pending');
    expect(trace.resolutionSession).toBeNull();
    expect(trace.delegationPermission).toBeNull();
    expect(trace.policies).toEqual([]);
    expect(trace.grant).toBeNull();
    expect(trace.requestApproval).toBeNull();
    expect(trace.issuances).toEqual([]);
  });

  it('traces personal rejection after Require Approval without creating a Grant', async () => {
    const { store, audit } = await fixture('require_approval');
    expect(await store.reject('request', 'hash', 'console', 5)).toBe(true);
    const trace = (await audit.traceRequest('request'))!;
    expect(trace.decision?.outcome).toBe('require_approval');
    expect(trace.request.state).toBe('rejected');
    expect(trace.resolutionSession).toMatchObject({ id: 'console', humanId: 'delegator' });
    expect(trace.grant).toBeNull();
    expect(trace.requestApproval).toBeNull();
    expect(trace.issuances).toEqual([]);
  });

  it('distinguishes evaluation failure from Policy Deny', async () => {
    const { audit } = await fixture('failed');
    expect((await audit.traceRequest('request'))?.decision).toMatchObject({ status: 'failed', outcome: null });
  });

  it('does not fabricate a Decision for an undecided request', async () => {
    const { audit } = await fixture(null);
    expect((await audit.traceRequest('request'))?.decision).toBeNull();
  });

  it('returns Provider outcome and credential revocation metadata without secrets', async () => {
    const { db, store, audit } = await fixture('require_approval');
    await store.approve('request', 'hash', 'console', 5);
    await issue(store, 'first', 6);
    expect(await store.recordRevocation('first', 'requested', 'recipient', 12, 'workload')).toBe(true);
    expect(await store.recordRevocation('first', 'confirmed', 'recipient', 13, 'workload')).toBe(true);
    const snapshot = async () => {
      const tables = (await db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .all<{ name: string }>()).results.filter(row => !row.name.startsWith('_cf_'));
      return Promise.all(tables.map(row => db.prepare(`SELECT * FROM "${row.name.replaceAll('"', '""')}"`).all()
        .then(result => result.results)));
    };
    const beforeRows = await snapshot();
    const before = (await db.prepare('SELECT total_changes() AS n').all()).results;
    for (const trace of [await audit.traceRequest('request'), await audit.traceIssuance('first')]) {
      const json = JSON.stringify(trace);
      for (const secret of [...secrets, 'submission', 'token_hash', 'public-key', 'thumbprint']) expect(json).not.toContain(secret);
    }
    const trace = (await audit.traceIssuance('first'))!;
    expect(trace.issuance).toMatchObject({ providerResultAt: 7, providerExpiresAt: 80, deliveredAt: 8,
      withheldReason: null, withheldAt: null, revocationState: 'confirmed', revocationActor: 'recipient', revocationUpdatedAt: 13 });
    if (backend === 'node:sqlite') {
      expect((await db.prepare('SELECT total_changes() AS n').all()).results).toEqual(before);
    }
    expect(await snapshot()).toEqual(beforeRows);
  });

  it('traces an unknown Provider outcome without inferring delivery or revocation', async () => {
    const unknown = await fixture();
    await unknown.store.grantPermit('request', 'hash', 5);
    await unknown.store.claim('unknown', 'request', 'get', 'workload', 6);
    await unknown.store.recordProviderResult('unknown', 'unknown', null, 7);
    expect((await unknown.audit.traceIssuance('unknown'))?.issuance).toMatchObject({
      state: 'unknown', providerResultAt: 7, providerExpiresAt: null, deliveredAt: null,
      revocationState: 'not_requested', revocationActor: null,
    });
  });

  it('traces a withheld issuance without inferring delivery', async () => {
    const withheld = await fixture();
    await withheld.store.grantPermit('request', 'hash', 5);
    await withheld.store.claim('withheld', 'request', 'get', 'workload', 6);
    await withheld.store.recordProviderResult('withheld', 'issued', 80, 7);
    await withheld.store.withhold('withheld', 'basis-changed', 8);
    expect((await withheld.audit.traceIssuance('withheld'))?.issuance).toMatchObject({
      state: 'issued', withheldReason: 'basis-changed', withheldAt: 8, deliveredAt: null,
    });
  });

  it('does not fabricate attribution for legacy revocations or include unrelated revocation records', async () => {
    const { db, store, audit } = await fixture();
    await store.grantPermit('request', 'hash', 5);
    await db.exec("UPDATE policy_versions SET revoked_at = 10 WHERE id = 'policy-v2'");
    expect(await store.revoke('human_session', 'admin-console', 11, revoker)).toBe(true);
    const trace = (await audit.traceRequest('request'))!;
    expect(trace.policies[0]?.version.revokedAt).toBe(10);
    expect(trace.revocations).toEqual([]);
  });

  it('returns null for missing and SQL-like identifiers without changing any rows', async () => {
    const { audit } = await fixture();
    for (const id of ['missing', "request' OR 1=1 --", '']) {
      expect(await audit.traceRequest(id)).toBeNull();
      expect(await audit.traceIssuance(id)).toBeNull();
    }
  });
});
