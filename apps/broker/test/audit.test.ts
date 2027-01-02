import type { DatabaseSync } from 'node:sqlite';
import { Miniflare } from 'miniflare';
import { afterEach, describe, expect, it } from 'vitest';
import { AuditStore } from '../src/store/audit.js';
import { HistoricalActivity, type DecisionRecord } from './support/historical-activity.js';
import type { StoreDatabase } from '../src/store/index.js';
import { delegationStatements } from './support/delegation.js';
import { applyMigrationsInWorkerd, migrationWorker, splitSql } from './support/migrations.js';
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
type Row = Record<string, unknown>;
interface FixtureDatabase { database: StoreDatabase; readAll(queries: string[]): Promise<Row[][]> }
const tableQuery = "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name";
const quoted = (name: string) => `"${name.replaceAll('"', '""')}"`;

async function fixtureDatabase(backend: Backend): Promise<FixtureDatabase> {
  if (backend === 'node:sqlite') {
    const db = migratedSqlite();
    databases.push(db);
    const database = sqliteAdapter(db);
    return { database, readAll: queries => Promise.all(queries.map(async sql => (await database.prepare(sql).all<Row>()).results)) };
  }
  const runtime = new Miniflare({
    workers: [{ config: {
      name: 'audit-test',
      manifest: { mainModule: 'audit-test.js', modules: {
        'audit-test.js': { type: 'esm', contents: migrationWorker() },
      } },
      compatibilityDate: '2026-10-01',
      env: { DB: { type: 'd1', id: 'audit-test' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  runtimes.push(runtime);
  const db = await runtime.getD1Database('DB');
  await applyMigrationsInWorkerd(runtime);
  return { database: db, async readAll(queries) {
    // One batch avoids a proxied HTTP round trip per result set.
    const results = await db.batch<Row>(queries.map(sql => db.prepare(sql)));
    for (const result of results) expect(result.success).toBe(true);
    return results.map(result => result.results);
  } };
}

// Row counts and the independently migrated table list keep a partial read from matching another partial read.
async function snapshotTables({ database, readAll }: FixtureDatabase): Promise<Record<string, Row[]>> {
  const names = (await database.prepare(tableQuery).all<{ name: string }>()).results
    .map(row => row.name).filter(name => !name.startsWith('_cf_'));
  const reference = migratedSqlite();
  try { expect(names).toEqual(reference.prepare(tableQuery).all().map(row => row.name)); } finally { reference.close(); }
  const results = await readAll([...names.map(name => `SELECT * FROM ${quoted(name)}`),
    `SELECT ${names.map(name => `(SELECT count(*) FROM ${quoted(name)}) AS ${quoted(name)}`).join(', ')}`]);
  expect(results).toHaveLength(names.length + 1);
  const tables = Object.fromEntries(names.map((name, index) => [name, results[index]!]));
  expect(results.at(-1)).toEqual([Object.fromEntries(names.map(name => [name, tables[name]!.length]))]);
  return tables;
}

async function createFixture(backend: Backend, outcome: Outcome = 'permit') {
  const source = await fixtureDatabase(backend);
  const { database } = source;
  const db = {
    async exec(sql: string) {
      for (const statement of splitSql(sql)) await database.prepare(statement).all();
    },
    prepare: database.prepare.bind(database),
  };
  await db.exec(`
    INSERT INTO humans VALUES ('delegator', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES
      ('cli', 'delegator', 'cli', 100, NULL),
      ('console', 'delegator', 'console', 100, '${secrets[0]}'),
      ('admin-console', 'delegator', 'console', 100, NULL);
    INSERT INTO workload_sessions VALUES ('workload', 'cli', 'public-key', 'thumbprint', 'ml-dsa-65', 100, NULL);
  `);
  const policies = [
    { policyId: 'first', capabilities: [{ resource: 'github:repository:1', operation: 'github:contents:read' }] },
    { policyId: 'second', capabilities: [{ resource: 'github:repository:1', operation: 'github:metadata:read' }] },
  ] as const;
  for (const { policyId, capabilities } of policies) {
    for (const { sql, values } of delegationStatements({ humanId: 'delegator', policyId, permissions: [...capabilities],
      rule: outcome === 'require_approval' ? 'ApprovalRequest' : 'Permit', expiresAt: policyId === 'first' ? null : 100 })) {
      await database.prepare(sql).bind(...values).all();
    }
  }
  const store = new HistoricalActivity(database);
  await store.recordRequest({ id: 'request', sessionId: 'workload', contentHash: 'hash',
    content: JSON.stringify({ submission: { token: secrets[1], cookie: secrets[2] } }),
    createdAt: 3, approvalExpiresAt: 30, grantExpiresAt: 90, maxIssuances: 3 });
  if (outcome) {
    const common = { id: 'decision', requestId: 'request', reason: 'evaluation-reason', evaluatedAt: 4 };
    const decision: DecisionRecord = outcome === 'failed'
      ? { ...common, status: 'failed', outcome: null, policies: [] }
      : outcome === 'deny' ? { ...common, status: 'evaluated', outcome, policies: [] }
        : { ...common, status: 'evaluated', outcome, policies };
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
  return { db, store, audit, reads, snapshot: () => snapshotTables(source) };
}

async function issue(store: HistoricalActivity, id: string, time: number) {
  expect(await store.claim(id, 'request', `acquire-${id}`, 'workload', time)).toBe(true);
  expect(await store.recordProviderResult(id, 'issued', 80, time + 1)).toBe(true);
  expect(await store.deliver(id, 'workload', time + 2)).toBe(true);
}

const revoker = { humanId: 'delegator', humanSessionId: 'admin-console', authorityReference: 'successor-authority' };

describe.each<Backend>(['node:sqlite', 'local D1'])('historical audit traces (%s)', backend => {
  const fixture = (outcome: Outcome = 'permit') => createFixture(backend, outcome);
  it('traces each issued capability through its Grant to the specific Policy and Permission Set', async () => {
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
    expect(trace.policies).toMatchObject([
      { policyId: 'first', permissionSetId: 'set-first', humanId: 'delegator', expiresAt: null, rule: 'Permit',
        condition: { kind: 'cli' }, capabilities: [{ resource: 'github:repository:1', operation: 'github:contents:read' }] },
      { policyId: 'second', permissionSetId: 'set-second', expiresAt: 100,
        capabilities: [{ resource: 'github:repository:1', operation: 'github:metadata:read' }] },
    ]);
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

  it('preserves the approving and revoking sessions separately for all revocation kinds', async () => {
    const { store, audit } = await fixture('require_approval');
    await store.approve('request', 'hash', 'console', 5);
    await issue(store, 'first', 6);
    const targets = [ ['policy', 'first'], ['grant', 'request'], ['request_approval', 'request'],
      ['workload_session', 'workload'], ['human_session', 'cli'] ] as const;
    for (const [kind, id] of targets) expect(await store.revoke(kind, id, 20, revoker)).toBe(true);
    const trace = (await audit.traceIssuance('first'))!.request;
    expect(trace.requestApproval?.session.id).toBe('console');
    expect(trace.policies[0]?.revokedAt).toBe(20);
    expect(trace.policies[1]?.revokedAt).toBeNull();
    expect(trace.revocations).toHaveLength(5);
    for (const entry of trace.revocations) expect(entry).toMatchObject({ humanId: 'delegator',
      authorityReference: 'successor-authority', humanSessionId: 'admin-console', revokedAt: 20 });
  });

  // These outcomes have independent databases; each test needs only one D1 runtime startup.
  it('traces Policy Deny without attributing a personal rejection or a Grant', async () => {
    const { audit } = await fixture('deny');
    const trace = (await audit.traceRequest('request'))!;
    expect(trace.decision?.outcome).toBe('deny');
    expect(trace.request.state).toBe('pending');
    expect(trace.resolutionSession).toBeNull();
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
    const { db, store, audit, snapshot } = await fixture('require_approval');
    await store.approve('request', 'hash', 'console', 5);
    await issue(store, 'first', 6);
    expect(await store.recordRevocation('first', 'requested', 'recipient', 12, 'workload')).toBe(true);
    expect(await store.recordRevocation('first', 'confirmed', 'recipient', 13, 'workload')).toBe(true);
    const beforeRows = await snapshot();
    expect(beforeRows.archived_issuances).toHaveLength(1);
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
    await db.exec("UPDATE delegation_policies SET revoked_at = 10 WHERE id = 'first'");
    expect(await store.revoke('human_session', 'admin-console', 11, revoker)).toBe(true);
    const trace = (await audit.traceRequest('request'))!;
    expect(trace.policies[0]?.revokedAt).toBe(10);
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
