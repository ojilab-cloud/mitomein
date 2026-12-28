import { mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { performance } from 'node:perf_hooks';
import { Miniflare } from 'miniflare';
import { describe, expect, it } from 'vitest';
import { inspectAssertion } from './support/da-wire.js';
import { createDaAssertionSigner, verifyOffline } from '../src/domain/da-assertion.js';
import { LocalDaStore, type LocalD1, type QueryMeasurement } from './support/da-d1/store.js';
import type { DaApproval, DaContext, DaDelegation, DaEvidenceReference, DaIssueRequest, DaIssuanceChecks, DaPolicy } from '../src/domain/da-issuance.js';
import type { Evidence } from '../src/domain/policy.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const read = { resource: 'repository:1', operation: 'read' };
const context = (i: number): DaContext => ({ request: `request-${i}`, delegator: { kind: i === 0 ? 'human' : 'workload', id: i === 0 ? 'owner' : `w${i}` },
  delegatee: `w${i + 1}`, recipient: 'local', useMode: 'direct' });
const policy = (i: number): DaPolicy => ({ binding: context(i), allowsRedelegation: true, policy: { id: `policy-${i}`, delegator: 'owner',
  permissionSetId: `set-${i}`, condition: { kind: 'cli' }, rule: 'ApprovalRequest', permissions: [read], validFrom: 0, validUntil: 1000, maxGrantDuration: 100 } });
const approval = (i: number): DaApproval => ({ id: `approval-${i}`, context: context(i), permissions: [read], validFrom: 0, validUntil: 900, allowsRedelegation: true });
const request = (i: number, parentId: string | null = null): DaIssueRequest => ({ context: context(i), permissions: [read], parentId, approvalId: `approval-${i}`, ttl: 50, redelegates: true });
const checks = (r: DaIssueRequest): DaIssuanceChecks => ({ authentication: verified({ context: r.context,
  actor: r.parentId === null ? r.context.delegatee : r.context.delegator.id, sessionId: 'session', sessionUntil: 800 }),
  verifier: verified({ context: r.context, permissions: r.permissions, audience: 'local-broker' }),
  presenter: verified({ context: r.context, presenterKeyRef: `key-${r.context.delegatee}`, sessionUntil: 800 }),
  authority: verified([read]), mandatoryApproval: verified([]) });
const confirmation = (reference: DaEvidenceReference) => verified({ human: 'owner', reference });

function runtime(persistence?: string): Miniflare {
  return new Miniflare({
    workers: [{ config: { name: 'da-d1-experiment', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'empty.js', modules: { 'empty.js': { type: 'esm', contents: 'export default { fetch() { throw new Error("No HTTP in this experiment"); } };' } } },
      env: { DB: { type: 'd1', id: 'isolated-da-experiment' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound access forbidden'); } } } }],
    host: '127.0.0.1', port: 0, ...(persistence ? { resourcePersistencePath: persistence } : {}),
  });
}
async function setup(depth = 4, persistence?: string) {
  const mf = runtime(persistence);
  try {
    const db = await mf.getD1Database('DB');
    const sql = await readFile(new URL('./support/da-d1/schema.sql', import.meta.url), 'utf8');
    await db.exec(sql);
    const store = new LocalDaStore(db);
    await store.initialize({ human: 'owner', maxTtl: 100, now: 1 }, verified({ human: 'owner',
      policies: Array.from({ length: depth + 1 }, (_, i) => policy(i)), approvals: Array.from({ length: depth + 1 }, (_, i) => approval(i)) }));
    return { mf, db, store };
  } catch (error) { await mf.dispose(); throw error; }
}
async function issued(store: LocalDaStore, r: DaIssueRequest, now = 1): Promise<DaDelegation> {
  const result = await store.issue(r, checks(r), now);
  expect(result.status).toBe('issued');
  if (result.status !== 'issued') throw new Error(`Issuance rejected: ${result.reason}`);
  return result.delegation;
}
async function chain(store: LocalDaStore, depth: number): Promise<DaDelegation[]> {
  const records: DaDelegation[] = [];
  for (let i = 0; i < depth; i++) records.push(await issued(store, request(i, records.at(-1)?.id ?? null)));
  return records;
}
async function records(db: LocalD1): Promise<DaDelegation[]> {
  return (await db.prepare('SELECT body FROM da_delegations ORDER BY rowid').all<{ body: string }>()).results.map(r => JSON.parse(r.body) as DaDelegation);
}
// Intercept only the completed snapshot result, not SQL execution or admission.
// The second client commits a real withdrawal before the stale client continues.
function afterSnapshot(db: LocalD1, action: () => Promise<void>): LocalD1 {
  return new Proxy(db, { get(target, key) {
    if (key !== 'prepare') return Reflect.get(target, key);
    return (sql: string) => {
      const statement = target.prepare(sql);
      if (!sql.startsWith('WITH RECURSIVE')) return statement;
      return new Proxy(statement, { get(s, k) {
        if (k === 'bind') return (...args: Parameters<typeof statement.bind>) => {
          const bound = s.bind(...args);
          return new Proxy(bound, { get(b, method) {
            if (method === 'all') return async () => { const value = await b.all(); await action(); return value; };
            const member = Reflect.get(b, method); return typeof member === 'function' ? member.bind(b) : member;
          } });
        };
        return Reflect.get(s, k);
      } });
    };
  } });
}

describe('isolated local D1 DA persistence', () => {
  it('signs only committed verifier/key bindings across a local D1 restart', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'mitomein-da-binding-'));
    let mf: Miniflare | undefined;
    try {
      const setupResult = await setup(1, directory);
      mf = setupResult.mf;
      const root = await issued(setupResult.store, request(0));
      const req = request(1, root.id);
      const input = checks(req);
      const result = await setupResult.store.issue(req, input, 2);
      if (result.status !== 'issued') throw new Error('Expected child issuance');
      const committed = structuredClone(result.delegation);
      expect(committed).toMatchObject({ audience: 'local-broker', presenterKeyRef: 'key-w2' });
      if (input.verifier.status !== 'verified' || input.presenter.status !== 'verified') throw new Error('Expected verified fixture');
      Object.assign(input.verifier.value, { audience: 'another-verifier' });
      Object.assign(input.presenter.value, { presenterKeyRef: 'another-key' });
      Object.assign(result.delegation, { audience: 'another-verifier', presenterKeyRef: 'another-key' });
      await mf.dispose();
      mf = runtime(directory);
      const db = await mf.getD1Database('DB');
      const store = new LocalDaStore(db);
      const pair = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
      const sign = createDaAssertionSigner({ issuer: 'instance-da', kid: 'configured-da-key', privateKey: pair.privateKey, readDelegation: id => store.readDelegation(id) });
      const signed = await sign(committed.id);
      if (!signed) throw new Error('Expected committed assertion');
      expect(inspectAssertion(signed).delegation).toEqual(committed);
      const expected = { audience: 'local-broker', presenterKeyRef: 'key-w2', delegatee: 'w2', recipient: 'local', useMode: 'direct' as const, permissions: [read] };
      const trusted = { issuer: 'instance-da', keys: [{ kid: 'configured-da-key', publicKey: pair.publicKey }] };
      expect(await verifyOffline(signed, trusted, expected, 2)).toBe(true);
      expect(await verifyOffline(signed, trusted, { ...expected, audience: 'another-verifier' }, 2)).toBe(false);
      expect(await verifyOffline(signed, trusted, { ...expected, presenterKeyRef: 'another-key' }, 2)).toBe(false);
      expect(await sign('not-committed')).toBeNull();
      await expect(db.prepare('UPDATE da_delegations SET body = ? WHERE id = ?').bind(JSON.stringify({ ...committed, audience: 'another-verifier' }), committed.id).run()).rejects.toThrow();
      expect(inspectAssertion((await sign(committed.id))!)).toEqual(inspectAssertion(signed));
      expect(await store.readDelegation(committed.id)).toEqual(committed);
    } finally { await mf?.dispose(); await rm(directory, { recursive: true, force: true }); }
  });
  it('persists repeated issuance from one approval, unique concurrent IDs, attenuation and immutable facts', async () => {
    const { mf, db, store } = await setup();
    try {
      const root = await issued(store, request(0));
      const parallel = await Promise.all(Array.from({ length: 8 }, () => issued(new LocalDaStore(db), request(0), 2)));
      expect(new Set([root.id, ...parallel.map(d => d.id)]).size).toBe(9);
      const child = await issued(store, { ...request(1, root.id), ttl: 20 }, 3);
      expect(child).toMatchObject({ parentId: root.id, issuedAt: 3, expiresAt: 23, permissions: [read] });
      expect((await records(db))[0]).toEqual(root);
      await expect(db.prepare('UPDATE da_delegations SET body = ? WHERE id = ?').bind('{}', root.id).run()).rejects.toThrow();
      await expect(db.prepare('DELETE FROM da_approvals').run()).rejects.toThrow();
      await expect(store.withdraw(verified({ human: 'stranger', reference: { kind: 'policy', id: 'policy-0' } }))).rejects.toThrow();
      expect((await records(db)).length).toBe(10);
    } finally { await mf.dispose(); }
  });

  it('fixes request and verified checks before crossing the first await', async () => {
    const { mf, db } = await setup();
    try {
      const r = request(0);
      const input = checks(r);
      const original = structuredClone(r);
      const store = new LocalDaStore(afterSnapshot(db, async () => {
        Object.assign(r.context, { recipient: 'changed-after-read' });
        Object.assign(input, { authority: { status: 'unavailable', reason: 'changed-after-read' } });
      }));
      const result = await store.issue(r, input, 1);
      expect(result.status).toBe('issued');
      expect((await records(db))[0]).toMatchObject({ context: original.context, permissions: original.permissions });
    } finally { await mf.dispose(); }
  });

  it.each([
    { kind: 'policy', id: 'policy-0' }, { kind: 'approval', id: 'approval-0' },
    { kind: 'policy', id: 'policy-2' }, { kind: 'approval', id: 'approval-2' },
  ] as const)('refuses stale descendant issuance after $kind $id withdrawal committed after snapshot', async reference => {
    const { mf, db, store } = await setup();
    try {
      const before = await chain(store, 4);
      const r = request(4, before[3]!.id);
      const stale = new LocalDaStore(afterSnapshot(db, () => new LocalDaStore(db).withdraw(confirmation(reference))));
      expect(await stale.issue(r, checks(r), 2)).toEqual({ status: 'rejected', reason: 'withdrawn-at-commit' });
      expect(await new LocalDaStore(db).issue(r, checks(r), 2)).toEqual({ status: 'rejected', reason: 'ancestor-evidence' });
      expect(await records(db)).toEqual(before);
      await store.withdraw(confirmation(reference));
      expect((await db.prepare('SELECT * FROM da_withdrawals').all()).results).toHaveLength(1);
      await expect(db.prepare('DELETE FROM da_withdrawals').run()).rejects.toThrow();
    } finally { await mf.dispose(); }
  });

  it.each(['policy', 'approval'] as const)('guards the new issuance own %s as well as ancestor evidence', async kind => {
    const { mf, db, store } = await setup();
    try {
      const r = request(0);
      const stale = new LocalDaStore(afterSnapshot(db, () => store.withdraw(confirmation({ kind, id: `${kind}-0` }))));
      expect(await stale.issue(r, checks(r), 1)).toEqual({ status: 'rejected', reason: 'withdrawn-at-commit' });
      expect(await records(db)).toEqual([]);
    } finally { await mf.dispose(); }
  });

  it('retains issuance committed before withdrawal, rejects subsequent dependent requests and preserves independent issuance', async () => {
    const { mf, db, store } = await setup();
    try {
      const before = await chain(store, 4);
      const r = request(4, before[3]!.id);
      const last = await issued(store, r);
      await store.withdraw(confirmation({ kind: 'approval', id: 'approval-2' }));
      expect(await store.issue(r, checks(r), 1)).toMatchObject({ status: 'rejected', reason: 'ancestor-evidence' });
      const independent = await issued(store, request(0));
      expect(await records(db)).toEqual([...before, last, independent]);
    } finally { await mf.dispose(); }
  });

  it('handles simultaneous withdrawal and multiple issuers without permitting any later dependent issuance', async () => {
    const { mf, db, store } = await setup();
    try {
      const before = await chain(store, 4);
      const r = request(4, before[3]!.id);
      const results = await Promise.all([
        ...Array.from({ length: 8 }, () => new LocalDaStore(db).issue(r, checks(r), 2)),
        store.withdraw(confirmation({ kind: 'policy', id: 'policy-0' })).then(() => null),
      ]);
      const accepted = results.filter((x): x is Extract<NonNullable<typeof x>, { status: 'issued' }> => x?.status === 'issued');
      const after = await records(db);
      expect(after.slice(0, before.length)).toEqual(before);
      expect(after.slice(before.length).sort((a, b) => a.id.localeCompare(b.id)))
        .toEqual(accepted.map(x => x.delegation).sort((a, b) => a.id.localeCompare(b.id)));
      for (let i = 0; i < 3; i++) expect(await store.issue(r, checks(r), 2)).toMatchObject({ status: 'rejected' });
      expect((await records(db)).length).toBe(before.length + accepted.length);
    } finally { await mf.dispose(); }
  });

  it('fails closed for missing parents, authority, expired evidence and attempted scope amplification', async () => {
    const { mf, db, store } = await setup();
    try {
      const root = await issued(store, request(0));
      const r = request(1, root.id);
      expect(await store.issue({ ...r, parentId: 'missing' }, checks(r), 2)).toMatchObject({ status: 'rejected' });
      expect(await store.issue(r, { ...checks(r), authority: { status: 'unavailable', reason: 'offline' } }, 2)).toMatchObject({ status: 'rejected', reason: 'unavailable' });
      expect(await store.issue(r, checks(r), 51)).toMatchObject({ status: 'rejected', reason: 'parent' });
      const excess = { ...r, permissions: [read, { ...read, operation: 'write' }] };
      expect(await store.issue(excess, checks(excess), 2)).toMatchObject({ status: 'rejected', reason: 'scope' });
      expect(await store.issue(request(0), checks(request(0)), 900)).toMatchObject({ status: 'rejected' });
      expect(await records(db)).toEqual([root]);
    } finally { await mf.dispose(); }
  });

  it('retains records and withdrawals after the local D1 runtime is stopped and reopened', async () => {
    const directory = await mkdtemp(join(tmpdir(), 'mitomein-da-d1-'));
    let mf: Miniflare | undefined;
    try {
      const setupResult = await setup(4, directory);
      mf = setupResult.mf;
      const before = await chain(setupResult.store, 4);
      await setupResult.store.withdraw(confirmation({ kind: 'approval', id: 'approval-0' }));
      await mf.dispose();
      mf = runtime(directory);
      const db = await mf.getD1Database('DB');
      expect(await records(db)).toEqual(before);
      const r = request(4, before[3]!.id);
      expect(await new LocalDaStore(db).issue(r, checks(r), 2)).toMatchObject({ status: 'rejected', reason: 'ancestor-evidence' });
      expect(await records(db)).toEqual(before);
    } finally { await mf?.dispose(); await rm(directory, { recursive: true, force: true }); }
  });

  it('measures local D1 at depths 1/4/12/32/64 with unrelated instance records excluded', async () => {
    const { mf, db, store } = await setup(64);
    try {
      const ancestors = await chain(store, 64);
      const baselineSnapshotReads = new Map<number, number>();
      for (const depth of [1, 4, 12, 32, 64]) {
        const queries: QueryMeasurement[] = [];
        await issued(new LocalDaStore(db, m => queries.push(m)), request(depth, ancestors[depth - 1]!.id), 2);
        baselineSnapshotReads.set(depth, queries[0]!.rowsRead);
      }
      // Unrelated records make accidental full-instance reads observable in rows_read.
      await db.batch(Array.from({ length: 256 }, (_, i) => {
        const p = policy(i + 1000);
        return db.prepare('INSERT INTO da_policies VALUES (?, ?, ?)').bind(p.policy.id, `unrelated-${i}`, JSON.stringify(p));
      }));
      await db.batch(Array.from({ length: 256 }, (_, i) => db.prepare('INSERT INTO da_approvals VALUES (?, ?)').bind(`unrelated-${i}`, JSON.stringify(approval(i + 1000)))));
      await db.batch(Array.from({ length: 256 }, (_, i) => {
        const d = { ...ancestors[0]!, id: `unrelated-delegation-${i}` };
        return db.prepare('INSERT INTO da_delegations VALUES (?, NULL, ?)').bind(d.id, JSON.stringify(d));
      }));
      const measurements = [];
      for (const depth of [1, 4, 12, 32, 64]) {
        const r = request(depth, ancestors[depth - 1]!.id);
        for (let repetition = 0; repetition < 5; repetition++) {
          const queries: QueryMeasurement[] = [];
          const measured = new LocalDaStore(db, m => queries.push(m));
          const start = performance.now();
          const d = await issued(measured, r, 2);
          const elapsedMs = performance.now() - start;
          expect(d.expiresAt).toBe(51);
          expect(queries.map(q => q.operation)).toEqual(['snapshot', 'commit']);
          expect(queries[0]!.rowsRead).toBe(baselineSnapshotReads.get(depth));
          measurements.push({ depth, repetition, queryCount: queries.length, rowsRead: queries.reduce((n, q) => n + q.rowsRead, 0),
            rowsWritten: queries.reduce((n, q) => n + q.rowsWritten, 0), elapsedMs, queries });
        }
      }
      const outputDirectory = join(process.cwd(), 'target', 'da60-d1');
      await mkdir(outputDirectory, { recursive: true });
      const path = join(outputDirectory, 'measurements.json');
      await writeFile(path, JSON.stringify({ environment: { node: process.version, pnpm: '11.25.0', miniflare: '5.20261019.2-beta', workerd: '1.20261019.1',
        platform: process.platform, arch: process.arch }, caveat: 'Local D1 experiment, not production latency or Cloudflare billing. Five sequential samples per depth; no cache, no network. Setup excluded.',
        unrelated: { policies: 256, approvals: 256, delegations: 256 }, baselineSnapshotReads: Object.fromEntries(baselineSnapshotReads), measurements }, null, 2));
      console.log(`Local D1 measurements: ${path}`);
    } finally { await mf.dispose(); }
  }, 30000);
});
