import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { afterEach, beforeAll, expect, it } from 'vitest';
import { createAssertionSigner, createAssertionVerifier, type DelegationAssertion } from '../src/domain/delegation-assertion.js';
import type { Application } from '../src/domain/delegation-candidate.js';
import worker from '../src/index.js';
import { principalNames } from '../src/domain/principal-names.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { contents, metadata, managedPolicies } from './support/delegation.js';
import { confirmedApprovals } from '../src/store/confirmed-approvals.js';
import { AssertionIssuer, pruneAssertionResponses, type Issuance } from '../src/store/assertion-issuance.js';
import type { StoreDatabase } from '../src/store/index.js';
import { applyMigrationsInWorkerd, migrationWorker } from './support/migrations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const now = 1000;
const actor = { humanId: 'owner', sessionId: 'console' };
const entry = (permission: typeof contents) => ({ permission, conditions: [] });
const application = (changes: Partial<Application> = {}): Application => ({ id: 'application', audience: 'verifier', expiresAt: 5000, requests: [entry(contents), entry(metadata)],
  applicant: { principal: 'a', delegator: 'owner', binding: { method: 'cli', id: 'a', keyThumbprint: 'key-a', validUntil: 9000 } }, ...changes });
const identify = principalNames({ delegators: 'https://mitomein.test/humans', delegatees: new Map([['cli', 'https://mitomein.test/cli']]) });
const seed = [
  "INSERT INTO humans VALUES ('owner', 'https://op.test', 'owner')",
  "INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', 9000), ('cli-a', 'owner', 'cli', 9000)",
  "INSERT INTO workload_sessions VALUES ('a', 'cli-a', 'public-a', 'key-a', 'ml-dsa-65', 9000, NULL)",
];

let signer: (assertion: DelegationAssertion) => Promise<string>;
let verify: Awaited<ReturnType<typeof createAssertionVerifier>>;
beforeAll(async () => {
  const keys = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair;
  const { pub } = await crypto.subtle.exportKey('jwk', keys.publicKey) as { pub: string };
  signer = await createAssertionSigner('da', keys);
  verify = await createAssertionVerifier('verifier', [{ issuer: 'da', publicKey: pub }]);
});

function build(db: StoreDatabase) {
  const da = { issuer: 'da', identify, time: now, clock: () => da.time, sign: (a: DelegationAssertion) => signer(a),
    audience: 'verifier', accepts: async (_: Application['applicant'], request: Application['requests'][number]) => request.conditions.length === 0,
    approvalRequired: (_: typeof contents): boolean | undefined => false };
  return { da, policies: managedPolicies(db, now), basis: new AssertionBasisStore(db), issuer: new AssertionIssuer(db, da) };
}
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
function open() {
  const db = migratedSqlite();
  databases.push(db);
  for (const sql of seed) db.exec(sql);
  const adapter = sqliteAdapter(db);
  // Synchronous, so that nothing else can run inside the transaction.
  const batched: StoreDatabase = { prepare(sql) {
    let values: (string | number | null)[] = [];
    const statement = { bind(...v: typeof values) { values = v; return statement; }, all: <T>() => adapter.prepare(sql).bind(...values).all<T>(),
      run: () => db.prepare(sql).run(...values) };
    return statement;
  }, batch(statements) {
    db.exec('BEGIN');
    try { for (const s of statements as unknown as { run(): void }[]) s.run(); db.exec('COMMIT'); } catch (error) { db.exec('ROLLBACK'); return Promise.reject(error as Error); }
    return Promise.resolve();
  } };
  const count = (table: string) => db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'];
  return { db, database: batched, count, ...build(batched) };
}
type Opened = ReturnType<typeof open>;
/** Two Permissions with different rules, reviewed together. */
async function prepared(approve = true) {
  const facts = open();
  const permit = await facts.policies.create([contents], 'Permit', 1200);
  const asked = await facts.policies.create([metadata], 'ApprovalRequest');
  const waiting = await facts.issuer.issue(application(), null);
  const id = (await facts.basis.pending('owner', now))[0]!.id;
  expect(waiting).toEqual({ status: 'pending', id });
  expect(await facts.issuer.issue(application(), null)).toEqual(waiting);
  if (approve) await facts.basis.decide(id, 'approved', actor, now);
  return { ...facts, permit, asked, id };
}
const assertions = (result: Issuance) => result.status === 'issued' ? result.delegations.map(d => d.assertion) : result.status;

it('establishes one delegation per Permission and repeats the same response', async () => {
  const { db, count, da, issuer, permit, asked, id } = await prepared();
  const first = await issuer.issue(application(), null);
  da.time = now + 100;
  expect(await issuer.issue(application(), null)).toEqual(first);
  da.accepts = async (_, request) => request.permission.operation !== metadata.operation;
  expect(await issuer.issue(application(), null)).toEqual({ status: 'refused' });
  const signed = assertions(first) as string[];
  const principals = { delegator: { issuer: 'https://mitomein.test/humans', subject: 'owner' }, delegatee: { issuer: 'https://mitomein.test/cli', subject: 'a' } };
  const rows = db.prepare('SELECT * FROM assertion_delegations ORDER BY request_index').all() as Record<string, unknown>[];
  for (const [i, [permission, expiresAt, policy, approval]] of ([[contents, 1200, permit, null], [metadata, 1300, asked, id]] as const).entries()) {
    // The record alone leads from (issuer, delegation ID) to the application and its basis.
    expect(rows[i]).toMatchObject({ application_id: id, request_index: i, policy_id: policy, approval_id: approval, issuer: 'da',
      delegator: JSON.stringify(principals.delegator), delegatee: JSON.stringify(principals.delegatee), issued_at: now, expires_at: expiresAt });
    expect(await verify(signed[i]!)).toEqual({ issuer: 'da', audience: 'verifier', presenterKey: 'key-a', issuedAt: now, expiresAt,
      delegation: { id: rows[i]!['id'], ...principals, permission, conditions: [] } });
  }
  expect(JSON.stringify(rows)).not.toContain(signed[0]!.split('.')[2]);
  expect(count('assertion_delegations')).toBe(2);
  expect(db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'assertion_delegation_established'").get()).toEqual({ n: 2 });
  for (const table of ['permission_requests', 'decisions', 'grants', 'issuances']) expect(count(table)).toBe(0);
});

it('publishes only the exact approved delegation, not a Permit or a substituted binding', async () => {
  const { database, issuer } = await prepared();
  const signed = assertions(await issuer.issue(application(), null)) as string[];
  const permit = (await verify(signed[0]!))!, approved = (await verify(signed[1]!))!;
  const substituted = (await verify(await signer({ ...approved, delegation: { ...approved.delegation,
    conditions: [{ type: 'github:installation-binding', value: 'other' }] } })))!;
  const confirm = confirmedApprovals(database);
  expect(await confirm([permit, substituted])).toEqual([]);
  expect(await confirm([approved])).toEqual([{ issuer: approved.issuer, delegationId: approved.delegation.id,
    delegator: approved.delegation.delegator, delegatee: approved.delegation.delegatee, permission: metadata }]);
});

it('issues nothing without support, approval, a known classification or a configured name', async () => {
  const refused = { status: 'refused' };
  const rejected = await prepared(false);
  await rejected.basis.decide(rejected.id, 'rejected', actor, now);
  expect(await rejected.issuer.issue(application(), null)).toEqual({ status: 'rejected' });
  const withdrawn = await prepared();
  await withdrawn.basis.withdrawApproval(withdrawn.id, actor, now);
  expect(await withdrawn.issuer.issue(application(), null)).toEqual(refused);
  const facts = await prepared();
  expect(await facts.issuer.issue(application({ expiresAt: 4999 }), null)).toEqual({ status: 'conflict' });
  expect(await facts.issuer.issue(application({ id: 'unsupported', requests: [entry(contents), entry({ ...contents, operation: 'github:contents:write' })] }), null)).toEqual(refused);
  for (const answer of [true, undefined]) {
    facts.da.approvalRequired = () => answer;
    expect(await facts.issuer.issue(application(), null)).toEqual(refused);
  }
  facts.da.approvalRequired = () => false;
  facts.da.identify = principalNames({ delegators: 'humans', delegatees: new Map([['other', 'others']]) });
  expect(await facts.issuer.issue(application(), null)).toEqual(refused);
  for (const { count } of [rejected, withdrawn, facts]) expect([count('assertion_delegations'), count('assertion_responses')]).toEqual([0, 0]);
});

it.each<[string, (f: Awaited<ReturnType<typeof prepared>>) => unknown]>([
  ['the withdrawal of one policy', f => f.policies.revoke(f.permit)],
  ['the withdrawal of the approval', f => f.basis.withdrawApproval(f.id, actor, now)],
  ['the end of the registration', f => f.db.exec("UPDATE workload_sessions SET revoked_at = 1000 WHERE id = 'a'")],
  ['a registration that now ends earlier', f => f.db.exec("UPDATE workload_sessions SET expires_at = 1100 WHERE id = 'a'")],
])('discards every signature when %s comes before the commit', async (_, change) => {
  const facts = await prepared();
  facts.da.sign = async a => {
    const signed = await signer(a);
    if (a.delegation.permission.operation === metadata.operation) await change(facts);
    return signed;
  };
  expect(await facts.issuer.issue(application(), null)).toEqual({ status: 'refused' });
  expect([facts.count('assertion_delegations'), facts.count('assertion_responses')]).toEqual([0, 0]);
});

it('does not return an assertion whose basis ended or whose time ran out while it was recorded', async () => {
  for (const time of [now - 1, 1200]) {
    const facts = await prepared();
    facts.da.sign = async a => { facts.da.time = time; return signer(a); };
    expect(await facts.issuer.issue(application(), null)).toEqual({ status: 'ended' });
  }
});

it('never issues a second assertion, and returns the first only while the whole basis stands', async () => {
  const act = fc.constantFrom('permit', 'asked', 'approval', 'registration', 'prune', 'issue', 'issue', 'issue');
  const step = fc.record({ act, wait: fc.constantFrom(0, 0, 50, 100, 200) });
  await fc.assert(fc.asyncProperty(fc.array(step, { minLength: 1, maxLength: 8 }), async steps => {
    const facts = await prepared();
    facts.da.sign = a => Promise.resolve(`signed ${a.delegation.id}`);
    const first = assertions(await facts.issuer.issue(application({ expiresAt: 5000 }), null)) as string[];
    expect(new Set(first).size).toBe(2);
    const ended = new Set<string>();
    for (const { act, wait } of steps) {
      facts.da.time += wait;
      const { time } = facts.da;
      if (act === 'prune') await pruneAssertionResponses(facts.database, time);
      else if (act === 'issue') {
        const result = assertions(await facts.issuer.issue(application(), null));
        if (ended.has('registration')) expect(result).toBe('refused');
        else {
          // The Permit ends at 1200, before the assertion that rests on the approval.
          expect(result).toEqual(time < 1200 && ended.size === 0 ? first : 'ended');
        }
      } else if (!ended.has(act)) {
        ended.add(act);
        if (act === 'registration') facts.db.exec("UPDATE workload_sessions SET revoked_at = 1000 WHERE id = 'a'");
        else if (act === 'approval') await facts.basis.withdrawApproval(facts.id, actor, time);
        else await facts.policies.revoke(facts[act], time);
      }
    }
    expect(facts.count('assertion_delegations')).toBe(2);
  }), { numRuns: 60 });
}, 30_000);

it('stops repeating at the deadline of the application, and then deletes only the response', async () => {
  const { issuer, policies, da, count, database }: Opened = open();
  // As in production: no issuer, key or GitHub configuration.
  const scheduled = (time: number) => worker.scheduled({ scheduledTime: time * 1000, cron: '', noRetry() {} }, { DB: database });
  await policies.create([contents], 'Permit');
  const short = application({ expiresAt: 1100, requests: [entry(contents)] });
  expect(assertions(await issuer.issue(short, null))).toEqual([expect.any(String)]);
  await scheduled(1099);
  expect(count('assertion_responses')).toBe(1);
  da.time = 1100;
  expect(await issuer.issue(short, null)).toEqual({ status: 'refused' });
  await scheduled(1100);
  expect([count('assertion_responses'), count('assertion_delegations')]).toEqual([0, 1]);
});

it('stops repeating when the assertion itself expires, even if its basis still stands and it was not deleted', async () => {
  const { issuer, policies, da, count } = open();
  await policies.create([contents], 'Permit');
  const conditions = [{ type: 'binding', value: 'current' }];
  const submitted = application({ requests: [{ permission: contents, conditions }] });
  expect(await issuer.issue(submitted, null)).toEqual({ status: 'refused' });
  da.accepts = async (_, request) => request.conditions[0]?.value === 'current';
  const first = await issuer.issue(submitted, null);
  if (first.status !== 'issued') throw new Error('not issued');
  expect((await verify(first.delegations[0]!.assertion))?.delegation.conditions).toEqual(conditions);
  da.time = now + 299;
  expect(await issuer.issue(submitted, null)).toEqual(first);
  da.time = now + 300;
  expect(await issuer.issue(submitted, null)).toEqual({ status: 'ended' });
  expect([count('assertion_responses'), count('assertion_delegations')]).toEqual([1, 1]);
});

it('keeps delegations and responses from being changed or replaced', async () => {
  const { db, issuer } = await prepared();
  await issuer.issue(application(), null);
  const facts = () => ['assertion_delegations', 'assertion_responses'].map(t => db.prepare(`SELECT * FROM ${t}`).all());
  const before = facts();
  expect(() => db.exec('UPDATE assertion_delegations SET issuer = issuer')).toThrow('immutable');
  expect(() => db.exec('DELETE FROM assertion_delegations')).toThrow('immutable');
  expect(() => db.exec('UPDATE assertion_responses SET assertion = assertion')).toThrow('immutable');
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_responses SELECT delegation_id, 'replaced', expires_at FROM assertion_responses")).toThrow('immutable');
  db.exec(`INSERT OR REPLACE INTO assertion_delegations SELECT 'new' || request_index, application_id, request_index, policy_id, approval_id, 'replaced',
    delegator, delegatee, issued_at, expires_at FROM assertion_delegations`);
  expect(facts()).toEqual(before);
});

it('refuses a delegation without its exact basis from any writer', async () => {
  const establish = ({ db }: Opened, application: string, index: number, policy: string, approval: string | null, issuedAt = now, expiresAt = issuedAt + 1) =>
    db.prepare("INSERT INTO assertion_delegations VALUES ('direct', ?, ?, ?, ?, 'da', '{}', '{}', ?, ?)").run(application, index, policy, approval, issuedAt, expiresAt);
  const undecided = await prepared(false);
  expect(() => establish(undecided, undecided.id, 1, undecided.asked, null)).toThrow('basis changed');
  await undecided.basis.decide(undecided.id, 'rejected', actor, now);
  expect(() => establish(undecided, undecided.id, 1, undecided.asked, undecided.id)).toThrow('basis changed');
  const facts = await prepared();
  const { id, permit, asked } = facts;
  for (const [index, policy, approval] of [[1, permit, null], [0, asked, id], [2, permit, null], [0, permit, id], [1, asked, null]] as const) {
    expect(() => establish(facts, id, index, policy, approval)).toThrow('basis changed');
  }
  expect(() => establish(facts, id, 1, asked, id, 5000)).toThrow('basis changed');
  expect(() => establish(facts, id, 0, permit, null, now, 1201)).toThrow('basis changed');
  establish(facts, id, 1, asked, id, 4999);
  // Even then, a part of an application is never returned.
  expect(await facts.issuer.issue(application(), null)).toEqual({ status: 'ended' });
});

it('names a principal only by an issuer configured for its own namespace', () => {
  const names = principalNames({ delegators: 'humans', delegatees: new Map([['cli', 'sessions'], ['other', 'others']]) });
  const subject = application().applicant;
  const as = (method: string) => names({ ...subject, binding: { ...subject.binding, method } });
  expect(as('cli')).toEqual({ delegator: { issuer: 'humans', subject: 'owner' }, delegatee: { issuer: 'sessions', subject: 'a' } });
  expect(as('other')?.delegatee).toEqual({ issuer: 'others', subject: 'a' });
  expect(as('constructor')).toBeNull();
  for (const [delegators, cli, other] of [['', 'b', 'c'], ['a', '', 'c'], ['a', 'a', 'c'], ['a', 'b', 'b'], ['a', '\ud800', 'c']] as const) {
    expect(() => principalNames({ delegators, delegatees: new Map([['cli', cli], ['other', other]]) })).toThrow('Invalid principal issuers');
  }
});

it('settles concurrent calls on one response, before or after a withdrawal, in D1', async () => {
  const mf = new Miniflare({
    workers: [{ config: { name: 'assertion-issuance', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'migrations.js', modules: { 'migrations.js': { type: 'esm', contents: migrationWorker() } } },
      env: { DB: { type: 'd1', id: 'isolated-assertion-issuance' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
  try {
    await applyMigrationsInWorkerd(mf);
    const d1 = await mf.getD1Database('DB');
    for (const sql of seed) await d1.prepare(sql).run();
    const { policies, issuer, basis } = build(d1 as unknown as StoreDatabase);
    const row = (sql: string, ...values: string[]) => d1.prepare(sql).bind(...values).first<Record<string, unknown>>();
    for (let round = 0; round < 4; round++) {
      const policy = await policies.create([contents, metadata], 'Permit');
      const submitted = application({ id: `round-${round}` });
      const calls = Array.from({ length: 4 }, () => issuer.issue(submitted, null));
      const withdrawal = round % 2 ? new Promise(r => setTimeout(r, 20 * round)).then(() => policies.revoke(policy)) : null;
      const results = (await Promise.all(calls)).map(assertions);
      await withdrawal;
      const returned = new Set(results.flat().filter(a => a !== 'ended' && a !== 'refused'));
      const established = await row('SELECT count(*) AS n, min(id) AS id FROM assertion_delegations WHERE policy_id = ?', policy);
      if (!withdrawal) {
        expect([returned.size, results.flat().length]).toEqual([2, 8]);
        await policies.revoke(policy);
      }
      expect(returned.size).toBeLessThanOrEqual(2);
      expect([0, 2]).toContain(established!['n']);
      if (withdrawal) {
        expect(assertions(await issuer.issue(submitted, null))).toEqual(established!['n'] ? 'ended' : 'refused');
        if (established!['n']) {
          const order = await row(`SELECT (SELECT max(id) FROM audit_events WHERE entity_id IN (SELECT id FROM assertion_delegations WHERE policy_id = ?1))
            < (SELECT id FROM audit_events WHERE entity_id = ?1 AND event = 'policy_revoked') AS before`, policy);
          expect(order).toEqual({ before: 1 });
        }
      }
    }
    const policy = await policies.create([contents, metadata], 'ApprovalRequest');
    for (const phase of ['issue', 'retrieve'] as const) {
      const submitted = application({ id: phase });
      const pending = await issuer.issue(submitted, null);
      if (pending.status !== 'pending') throw new Error('Expected a fresh review');
      const { id } = pending;
      await basis.decide(id, 'approved', actor, now);
      const original = phase === 'retrieve' ? await issuer.issue(submitted, null) : null;
      if (original) expect(original.status).toBe('issued');
      const [result] = await Promise.all([issuer.issue(submitted, null), basis.withdrawApproval(id, actor, now)]);
      const events = await row(`SELECT count(*) AS n, coalesce(max(e.id), 0) <
        (SELECT id FROM audit_events WHERE entity_id = ?1 AND event = 'assertion_approval_withdrawn') AS before
        FROM assertion_delegations d JOIN audit_events e ON e.entity_id = d.id AND e.event = 'assertion_delegation_established'
        WHERE d.application_id = ?1 AND d.approval_id = ?1 AND d.policy_id = ?2`, id, policy);
      expect(events?.before).toBe(1);
      expect(events?.n).toBe(original || result.status === 'issued' || result.status === 'ended' ? 2 : 0);
      if (original && result.status === 'issued') expect(result).toEqual(original);
      expect((await issuer.issue(submitted, null)).status).toBe(events?.n ? 'ended' : 'refused');
    }
  } finally { await mf.dispose(); }
}, 30_000);
