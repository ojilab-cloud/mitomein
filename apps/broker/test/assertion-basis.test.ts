import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { afterEach, expect, it } from 'vitest';
import type { AuthenticatedSubject } from '../src/domain/authenticated-subject.js';
import type { Application } from '../src/domain/delegation-candidate.js';
import { ManagementStore } from '../src/store/management.js';
import { AssertionBasisStore } from '../src/store/assertion-basis.js';
import { contents, managedPolicies, metadata } from './support/delegation.js';
import { applyMigrationsInWorkerd, migrationWorker } from './support/migrations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const now = 100;
const actor = { humanId: 'owner', sessionId: 'console' };
const checks = { audience: 'verifier', accepts: async () => true, approvalRequired: () => false };
const cli = (session: string, key = `key-${session}`, delegator = 'owner'): AuthenticatedSubject =>
  ({ principal: session, delegator, binding: { method: 'cli', id: session, keyThumbprint: key, validUntil: 1000 } });
const application = (changes: Partial<Application> = {}): Application => ({ id: 'application', applicant: cli('a'), audience: checks.audience,
  expiresAt: 200, requests: [{ permission: contents, conditions: [] }, { permission: metadata, conditions: [] }], ...changes });

const seed = [
  "INSERT INTO humans VALUES ('owner', 'https://op.test', 'owner'), ('other', 'https://op.test', 'other')",
  `INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', 1000), ('other-console', 'other', 'console', 1000),
    ('expired-console', 'owner', 'console', 100), ('cli-a', 'owner', 'cli', 1000), ('cli-b', 'owner', 'cli', 1000), ('cli-other', 'other', 'cli', 1000)`,
  "INSERT INTO human_sessions (id, human_id, kind, expires_at, revoked_at) VALUES ('revoked-console', 'owner', 'console', 1000, 50)",
  `INSERT INTO workload_sessions VALUES ('a', 'cli-a', 'public-a', 'key-a', 'ml-dsa-65', 1000, NULL),
    ('b', 'cli-b', 'public-b', 'key-b', 'ml-dsa-65', 1000, NULL), ('c', 'cli-other', 'public-c', 'key-c', 'ml-dsa-65', 1000, NULL)`,
];
const receive = (store: AssertionBasisStore, a: Application, at: number, intent: string | null = null) => store.receive(a, intent, at, checks);
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
function open() {
  const db = migratedSqlite();
  databases.push(db);
  for (const sql of seed) db.exec(sql);
  const database = sqliteAdapter(db);
  return { db, store: new AssertionBasisStore(database), policies: managedPolicies(database, now) };
}

it('keeps prior approvals and delegations for audit without carrying any authority across migration', async () => {
  const mf = runtime();
  try {
    await applyMigrationsInWorkerd(mf, 0, 21);
    const d1 = await mf.getD1Database('DB');
    const database = d1 as unknown as D1Database;
    for (const sql of seed) await d1.prepare(sql).run();
    const policies = managedPolicies(database, now);
    const management = new ManagementStore(database);
    const old = 'old-policy';
    const permissionSetId = await management.save('set', 'owner', 'console', { kind: 'set_create', name: 'set', description: '',
      permissions: [contents, metadata].map(({ resource, operation }) => ({ provider: 'github', resource, operation })) }, now);
    const oldAction = JSON.stringify({ kind: 'policy_create', name: 'policy', description: '', permissionSetId, rule: 'Permit',
      condition: { kind: 'cli' }, expiresAt: null, maxGrantDuration: 600 });
    await d1.prepare(`INSERT INTO delegation_actions VALUES (?, 'owner', 'console', NULL, ?, 100)`).bind(old, oldAction).run();
    await d1.prepare(`INSERT INTO delegation_proposals VALUES ('proposal', 'owner', 'a', ?, 100, 200, NULL)`).bind(oldAction).run();
    await d1.prepare(`INSERT INTO assertion_policies VALUES ('p','owner','console','{"kind":"cli"}','["verifier"]',?,'[]','ApprovalRequest',100,NULL)`)
      .bind(JSON.stringify([contents, metadata])).run();
    await d1.prepare(`INSERT INTO assertion_applications VALUES ('old','cli','a','application','owner','a','key-a','verifier',?,'["p","p"]',NULL,100,200)`)
      .bind(JSON.stringify(application().requests)).run();
    await d1.prepare("INSERT INTO assertion_decisions VALUES ('old','approved','console',100)").run();
    await d1.prepare("INSERT INTO assertion_delegations VALUES ('d','old',0,'p','old','da','{}','{}',100,200)").run();
    await d1.prepare("INSERT INTO assertion_responses VALUES ('d','signed',200)").run();
    await applyMigrationsInWorkerd(mf, 21, 22);
    expect(await management.catalog('owner', now)).toMatchObject({ policies: [], proposals: [], sets: [{ id: permissionSetId }] });
    await expect(management.accept('proposal', 'owner', 'console', 'action', now)).rejects.toThrow('Proposal unavailable');
    await expect(d1.prepare(`INSERT INTO delegation_actions VALUES ('late', 'owner', 'console', NULL, ?, 100)`).bind(oldAction).run()).rejects.toThrow('invalid change');
    for (const sql of ['INSERT INTO permission_requests DEFAULT VALUES', 'INSERT INTO issuances DEFAULT VALUES',
      "UPDATE issuances SET state = 'delivered'"]) await expect(d1.prepare(sql).run()).rejects.toThrow(/view/i);
    const store = new AssertionBasisStore(database);
    expect(await d1.prepare('SELECT revoked_at FROM delegation_policies WHERE id = ?').bind(old).first()).toEqual({ revoked_at: null });
    expect(await d1.prepare('SELECT id FROM archived_assertion_delegations').first()).toEqual({ id: 'd' });
    expect(await d1.prepare('SELECT * FROM assertion_responses').first()).toBeNull();
    expect(await receive(store, application(), now)).toEqual({ status: 'refused' });
    expect(await receive(store, application({ id: 'unsupported' }), now)).toMatchObject({ policyIds: [null, null] });
    await d1.prepare(`UPDATE permission_sets SET retired_at = 100 WHERE id =
      (SELECT permission_set_id FROM delegation_policies WHERE id = ?)`).bind(old).run();
    const fresh = await policies.create([contents, metadata], 'ApprovalRequest');
    expect(await receive(store, application({ id: 'new' }), now)).toMatchObject({ policyIds: [fresh, fresh] });
    expect(await store.pending('owner', now)).toMatchObject([{ decision: null }]);
  } finally { await mf.dispose(); }
}, 30_000);

it('binds an application identifier of a delegatee to what was received first', async () => {
  const text = fc.constantFrom('x', 'y');
  const entry = fc.record({ permission: fc.constantFrom(contents, metadata),
    conditions: fc.array(fc.record({ type: text, value: text }), { maxLength: 1 }) });
  const submitted = fc.record({ id: text, applicant: fc.constantFrom(cli('a'), cli('b')), audience: fc.constant(checks.audience),
    expiresAt: fc.constantFrom(200, 201), requests: fc.array(entry, { minLength: 1, maxLength: 2 }) });
  await fc.assert(fc.asyncProperty(fc.array(submitted, { maxLength: 12 }), async submissions => {
    const { db, store } = open();
    const first = new Map<string, { id: string; content: string }>();
    for (const s of submissions) {
      const key = JSON.stringify([s.applicant.principal, s.id]);
      const content = JSON.stringify([s.expiresAt, s.requests]);
      const result = await receive(store, s, now);
      const known = first.get(key);
      if (known && known.content !== content) expect(result).toEqual({ status: 'conflict' });
      else {
        expect(result).toMatchObject({ status: 'received', application: s });
        if (result.status !== 'received') return;
        if (known) expect(result.id).toBe(known.id);
        else first.set(key, { id: result.id, content });
      }
    }
    expect(db.prepare('SELECT count(*) AS n FROM assertion_applications').get()).toEqual({ n: first.size });
  }), { numRuns: 30 });
}, 30_000);

it('keeps the intent as declared, and the policy adopted at first receipt', async () => {
  const { store, policies } = open();
  const first = await policies.create([contents], 'ApprovalRequest');
  expect(await receive(store, application(), now, 'release')).toMatchObject({ policyIds: [first, null] });
  expect(await receive(store, application(), now, 'cleanup')).toEqual({ status: 'conflict' });
  expect(await receive(store, application({ audience: 'another' }), now)).toEqual({ status: 'refused' });
  await policies.create([contents, metadata], 'Permit');
  await policies.revoke(first);
  expect(await receive(store, application(), now, 'release')).toMatchObject({ policyIds: [first, null] });
});

it.each(['withdrawn', 'expired', 'foreign'])('records nothing on a policy that is %s by the time of the insert', async reason => {
  const { db, store, policies } = open();
  const stale = await policies.create([contents], 'ApprovalRequest', 150);
  const listed = (await store.activePolicies(application(), now)).map(p => ({ ...p, validUntil: null }));
  if (reason === 'withdrawn') await policies.revoke(stale);
  if (reason === 'foreign') {
    const foreign = await managedPolicies(sqliteAdapter(db), now, 'other', 'other-console').create([contents], 'ApprovalRequest');
    listed[0] = { ...listed[0]!, id: foreign };
  }
  store.activePolicies = () => Promise.resolve(listed);
  expect(await receive(store, application(), reason === 'expired' ? 150 : now)).toEqual({ status: 'refused' });
  expect(db.prepare('SELECT count(*) AS n FROM assertion_applications').get()).toEqual({ n: 0 });
});

it('receives only from the registration as currently recorded, also when sent again', async () => {
  const { db, store } = open();
  const refused = { status: 'refused' };
  expect(await receive(store, application({ applicant: cli('a', 'key-b') }), now)).toEqual(refused);
  expect(await receive(store, application({ applicant: cli('a', 'key-a', 'other') }), now)).toEqual(refused);
  expect(await receive(store, application({ applicant: { ...cli('a'), binding: { ...cli('a').binding, method: 'synthetic' } } }), now)).toEqual(refused);
  expect(await receive(store, application({ expiresAt: now }), now)).toEqual(refused);
  expect(await receive(store, application(), now)).toMatchObject({ status: 'received' });
  expect(await receive(store, application(), 199)).toMatchObject({ status: 'received' });
  expect(await receive(store, application(), 200)).toEqual(refused);
  db.exec("UPDATE human_sessions SET revoked_at = 150 WHERE id = 'cli-a'");
  expect(await receive(store, application(), 150)).toEqual(refused);
  expect(await receive(store, application({ applicant: cli('b') }), 150)).toMatchObject({ status: 'received' });
  expect(db.prepare('SELECT count(*) AS n FROM assertion_applications').get()).toEqual({ n: 2 });
});

async function awaiting(changes: Partial<Application> = {}) {
  const { db, store, policies } = open();
  const asked = await policies.create([contents], 'ApprovalRequest', 180);
  const permit = await policies.create([metadata], 'Permit');
  const received = await receive(store, application(changes), now, 'release');
  if (received.status !== 'received') throw new Error('not received');
  return { db, store, policies, id: received.id, asked, permit };
}

it('keeps recorded facts from being changed, deleted or replaced', async () => {
  const { db, store, id } = await awaiting();
  await store.decide(id, 'approved', actor, now);
  await store.withdrawApproval(id, actor, now);
  const tables = ['permission_sets', 'delegation_policies', 'assertion_applications', 'assertion_decisions', 'assertion_approval_withdrawals'];
  const facts = () => tables.map(t => db.prepare(`SELECT * FROM ${t}`).all());
  const before = facts();
  for (const table of tables) {
    const [column] = Object.keys(db.prepare(`SELECT * FROM ${table}`).get()!);
    expect(() => db.exec(`UPDATE ${table} SET ${column} = ${column}`)).toThrow('immutable');
    expect(() => db.exec(`DELETE FROM ${table}`)).toThrow('immutable');
  }
  for (const table of ['permission_sets', 'delegation_policies']) {
    expect(() => db.exec(`INSERT OR REPLACE INTO ${table} SELECT * FROM ${table}`)).toThrow('immutable');
  }
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_decisions SELECT application_id, 'rejected', human_session_id, decided_at FROM assertion_decisions")).toThrow('already decided');
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_approval_withdrawals SELECT application_id, human_session_id, 101 FROM assertion_approval_withdrawals")).toThrow('already withdrawn');
  db.exec(`INSERT OR REPLACE INTO assertion_applications SELECT 'new', method, principal, application_key, human_id, binding_id,
    key_thumbprint, 'replaced', requests, policies, intent, received_at, expires_at FROM assertion_applications`);
  expect(facts()).toEqual(before);
});

it('records one decision by the delegator and, separately, the end of an approval', async () => {
  const { db, store, id, asked, permit } = await awaiting();
  const undecided = { id, application: application(), policyIds: [asked, permit], intent: 'release', receivedAt: now, decision: null };
  expect(await store.pending('owner', now)).toEqual([undecided]);
  expect(await store.pending('owner', 200)).toEqual([]);
  expect(await store.pending('other', now)).toEqual([]);
  expect(await store.review(id, 'other')).toBeNull();
  await expect(store.withdrawApproval(id, actor, now)).rejects.toThrow('not approved');
  const strangers = ['other-console', 'cli-a', 'expired-console', 'revoked-console'].map(sessionId => ({ humanId: 'owner', sessionId }));
  for (const bad of strangers) for (const outcome of ['approved', 'rejected'] as const) {
    await expect(store.decide(id, outcome, bad, now)).rejects.toThrow('forbidden actor');
  }
  await store.decide(id, 'approved', actor, 110);
  const approved = { outcome: 'approved', sessionId: 'console', at: 110, withdrawn: null };
  expect(await store.review(id, 'owner')).toEqual({ ...undecided, decision: approved });
  expect(await store.pending('owner', now)).toEqual([]);
  for (const outcome of ['approved', 'rejected'] as const) await expect(store.decide(id, outcome, actor, 110)).rejects.toThrow('already decided');
  for (const bad of strangers) await expect(store.withdrawApproval(id, bad, now)).rejects.toThrow('forbidden actor');
  await store.withdrawApproval(id, actor, 120);
  await expect(store.withdrawApproval(id, actor, 120)).rejects.toThrow('already withdrawn');
  await expect(store.decide(id, 'approved', actor, 120)).rejects.toThrow('already decided');
  expect(await store.review(id, 'owner')).toEqual({ ...undecided, decision: { ...approved, withdrawn: { sessionId: 'console', at: 120 } } });
  expect(await receive(store, application({ id: 'same content' }), 120)).toMatchObject({ policyIds: [asked, permit] });
  expect(await store.pending('owner', 120)).toMatchObject([{ application: { id: 'same content' }, decision: null }]);
  expect(db.prepare('SELECT event FROM audit_events WHERE entity_id = ? ORDER BY id').all(id).map(r => r['event']))
    .toEqual(['assertion_application_received', 'assertion_application_approved', 'assertion_approval_withdrawn']);
});

it('keeps a rejection final', async () => {
  const { store, id } = await awaiting();
  await store.decide(id, 'rejected', actor, now);
  await expect(store.decide(id, 'approved', actor, now)).rejects.toThrow('already decided');
  await expect(store.withdrawApproval(id, actor, now)).rejects.toThrow('not approved');
  expect(await store.pending('owner', now)).toEqual([]);
  expect(await receive(store, application(), now, 'release')).toMatchObject({ status: 'received', id });
});

it('approves only while everything the application rests on is still current', async () => {
  const changes: [string, number, (f: Awaited<ReturnType<typeof awaiting>>) => unknown][] = [
    ['not awaiting', 200, () => undefined],
    ['basis changed', 180, () => undefined],
    ['basis changed', now, f => f.policies.revoke(f.asked)],
    ['basis changed', now, f => f.policies.revoke(f.permit)],
    ['basis changed', now, f => f.db.exec("UPDATE workload_sessions SET revoked_at = 100 WHERE id = 'a'")],
    ['basis changed', now, f => f.db.exec("UPDATE human_sessions SET revoked_at = 100 WHERE id = 'cli-a'")],
    ['basis changed', now, f => f.db.exec("UPDATE workload_sessions SET expires_at = 100 WHERE id = 'a'")],
  ];
  for (const [refusal, at, change] of changes) {
    const facts = await awaiting();
    await change(facts);
    await expect(facts.store.decide(facts.id, 'approved', actor, at)).rejects.toThrow(refusal);
    if (at < 200) await facts.store.decide(facts.id, 'rejected', actor, at);
    else await expect(facts.store.decide(facts.id, 'rejected', actor, at)).rejects.toThrow(refusal);
  }
  for (const requests of [[{ permission: metadata, conditions: [] }],
    [{ permission: contents, conditions: [] }, { permission: { ...contents, operation: 'github:contents:write' }, conditions: [] }]]) {
    const { store, id } = await awaiting({ requests });
    expect(await store.pending('owner', now)).toEqual([]);
    for (const outcome of ['approved', 'rejected'] as const) await expect(store.decide(id, outcome, actor, now)).rejects.toThrow('not awaiting');
  }
});

it('lists policy references with who withdrew them and when', async () => {
  const { store, policies, asked, permit } = await awaiting();
  await policies.revoke(permit, 130);
  expect(await store.policies('owner')).toEqual(expect.arrayContaining([
    { policy: { id: asked, rule: 'ApprovalRequest', validUntil: 180 }, withdrawn: null },
    { policy: { id: permit, rule: 'Permit', validUntil: null }, withdrawn: { sessionId: 'console', at: 130 } }]));
  expect(await store.policies('other')).toEqual([]);
});

function runtime(): Miniflare {
  return new Miniflare({
    workers: [{ config: { name: 'assertion-basis', compatibilityDate: '2026-10-01',
      manifest: { mainModule: 'migrations.js', modules: { 'migrations.js': { type: 'esm', contents: migrationWorker() } } },
      env: { DB: { type: 'd1', id: 'isolated-assertion-basis' } },
    }, dev: { outboundService: { type: 'fetcher', handler() { throw new Error('Outbound forbidden'); } } } }],
    host: '127.0.0.1', port: 0,
  });
}

it('settles concurrent submissions under one identifier on a single content in D1', async () => {
  const mf = runtime();
  try {
    await applyMigrationsInWorkerd(mf);
    const d1 = await mf.getD1Database('DB');
    for (const sql of seed) await d1.prepare(sql).run();
    const store = new AssertionBasisStore(d1 as unknown as D1Database);
    for (let round = 0; round < 4; round++) {
      const results = await Promise.all(Array.from({ length: 8 }, (_, i) =>
        receive(store, application({ id: `round-${round}`, expiresAt: 200 + i % 2 }), now)));
      const received = results.filter(r => r.status === 'received');
      expect(received).toHaveLength(4);
      expect(new Set(received.map(r => `${r.id} ${r.application.expiresAt}`)).size).toBe(1);
      expect(results.filter(r => r.status === 'conflict')).toHaveLength(4);
    }
  } finally { await mf.dispose(); }
}, 30_000);

it('orders a policy withdrawal and an approval, and keeps one of two decisions, in D1', async () => {
  const mf = runtime();
  try {
    await applyMigrationsInWorkerd(mf);
    const d1 = await mf.getD1Database('DB');
    for (const sql of seed) await d1.prepare(sql).run();
    const database = d1 as unknown as D1Database;
    const store = new AssertionBasisStore(database);
    const policies = managedPolicies(database, now);
    for (let round = 0; round < 4; round++) {
      const policy = await policies.create([contents, metadata], 'ApprovalRequest');
      const received = await receive(store, application({ id: `round-${round}` }), now);
      if (received.status !== 'received') throw new Error('not received');
      const decide = (outcome: 'approved' | 'rejected') => store.decide(received.id, outcome, actor, now).then(() => outcome, () => null);
      const withdraw = async () => { await policies.revoke(policy); };
      const outcomes = round % 2 ? [decide('approved'), withdraw(), decide('rejected')] : [withdraw(), decide('approved'), decide('rejected')];
      const recorded = (await Promise.all(outcomes)).filter(o => typeof o === 'string');
      expect(recorded).toHaveLength(1);
      expect((await store.review(received.id, 'owner'))?.decision?.outcome).toBe(recorded[0]);
      const events = (await d1.prepare('SELECT event FROM audit_events WHERE entity_id IN (?, ?) ORDER BY id').bind(received.id, policy).all<{ event: string }>()).results.map(r => r.event);
      const approved = events.indexOf('assertion_application_approved');
      if (approved >= 0) expect(approved).toBeLessThan(events.indexOf('policy_revoked'));
    }
  } finally { await mf.dispose(); }
}, 30_000);
