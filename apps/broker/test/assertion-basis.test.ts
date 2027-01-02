import type { DatabaseSync } from 'node:sqlite';
import * as fc from 'fast-check';
import { Miniflare } from 'miniflare';
import { afterEach, expect, it } from 'vitest';
import type { AuthenticatedSubject } from '../src/domain/authenticated-subject.js';
import type { Application } from '../src/domain/delegation-candidate.js';
import { AssertionBasisStore, type PolicyDraft } from '../src/store/assertion-basis.js';
import { seedDelegation } from './support/delegation.js';
import { applyMigrationsInWorkerd, migrationWorker, schemaQuery } from './support/migrations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const now = 100;
const actor = { humanId: 'owner', sessionId: 'console' };
const noApprovalRequired = () => false;
const read = { rprv: 'rprv', resource: 'repository', operation: 'read' };
const write = { ...read, operation: 'write' };
const draft: PolicyDraft = { condition: { kind: 'cli' }, audiences: ['verifier'], permissions: [read, write], conditions: [],
  rule: 'ApprovalRequest', validUntil: null };
const cli = (session: string, key = `key-${session}`, delegator = 'owner'): AuthenticatedSubject =>
  ({ principal: session, delegator, binding: { method: 'cli', id: session, keyThumbprint: key, validUntil: 1000 } });
const application = (changes: Partial<Application> = {}): Application => ({ id: 'application', applicant: cli('a'), audience: 'verifier',
  expiresAt: 200, requests: [{ permission: read, conditions: [] }, { permission: write, conditions: [] }], ...changes });

const seed = [
  "INSERT INTO humans VALUES ('owner', 'https://op.test', 'owner'), ('other', 'https://op.test', 'other')",
  `INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('console', 'owner', 'console', 1000), ('other-console', 'other', 'console', 1000),
    ('expired-console', 'owner', 'console', 100), ('cli-a', 'owner', 'cli', 1000), ('cli-b', 'owner', 'cli', 1000), ('cli-other', 'other', 'cli', 1000)`,
  "INSERT INTO human_sessions (id, human_id, kind, expires_at, revoked_at) VALUES ('revoked-console', 'owner', 'console', 1000, 50)",
  `INSERT INTO workload_sessions VALUES ('a', 'cli-a', 'public-a', 'key-a', 'ml-dsa-65', 1000, NULL),
    ('b', 'cli-b', 'public-b', 'key-b', 'ml-dsa-65', 1000, NULL), ('c', 'cli-other', 'public-c', 'key-c', 'ml-dsa-65', 1000, NULL)`,
];
const receive = (store: AssertionBasisStore, a: Application, at: number, intent: string | null = null) => store.receive(a, intent, at, noApprovalRequired);
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
function open() {
  const db = migratedSqlite();
  databases.push(db);
  for (const sql of seed) db.exec(sql);
  return { db, store: new AssertionBasisStore(sqliteAdapter(db)) };
}

it('only adds to the schema, and never offers MVP policies as a basis', async () => {
  const mf = runtime();
  try {
    await applyMigrationsInWorkerd(mf, 0, 16);
    const d1 = await mf.getD1Database('DB');
    const before = (await d1.prepare(schemaQuery).all()).results;
    await applyMigrationsInWorkerd(mf, 16, 17);
    const after = (await d1.prepare(schemaQuery).all<{ name: string }>()).results;
    expect(after.filter(({ name }) => !/^(assertion_|current_registrations$)/.test(name))).toEqual(before);
  } finally { await mf.dispose(); }
  const { db, store } = open();
  seedDelegation(db, { humanId: 'owner', policyId: 'mvp', permissions: [{ resource: 'repository', operation: 'read' }] });
  expect(await store.activePolicies('owner', now)).toEqual([]);
  await expect(store.withdrawPolicy('mvp', actor, now)).rejects.toThrow('forbidden actor');
}, 30_000);

it('confirms and withdraws a policy only by its owner in a live Console session', async () => {
  const { db, store } = open();
  for (const bad of [{ humanId: 'owner', sessionId: 'other-console' }, { humanId: 'owner', sessionId: 'cli-a' }, { humanId: 'owner', sessionId: 'expired-console' },
    { humanId: 'owner', sessionId: 'revoked-console' }]) {
    await expect(store.confirmPolicy(draft, bad, now, noApprovalRequired)).rejects.toThrow('forbidden actor');
  }
  await expect(store.confirmPolicy({ ...draft, condition: { kind: 'cli-session', sessionId: 'c' } }, actor, now, noApprovalRequired)).rejects.toThrow('inactive registration');
  const id = await store.confirmPolicy({ ...draft, validUntil: 300 }, actor, now, noApprovalRequired);
  expect(id).toMatch(/^[A-Za-z0-9_-]{43}$/);
  const stored = { ...draft, id, delegator: 'owner', validFrom: now, validUntil: 300, active: true };
  expect(await store.activePolicies('owner', 299)).toEqual([stored]);
  expect(await store.activePolicies('owner', 300)).toEqual([]);
  expect(await store.activePolicies('other', now)).toEqual([]);
  await expect(store.withdrawPolicy(id, { humanId: 'other', sessionId: 'other-console' }, now)).rejects.toThrow('forbidden actor');
  for (const sessionId of ['cli-a', 'expired-console', 'revoked-console']) {
    await expect(store.withdrawPolicy(id, { humanId: 'owner', sessionId }, now)).rejects.toThrow('forbidden actor');
  }
  await store.withdrawPolicy(id, actor, now);
  expect(await store.activePolicies('owner', now)).toEqual([]);
  await expect(store.withdrawPolicy(id, actor, now)).rejects.toThrow('already withdrawn');
  expect(db.prepare("SELECT event FROM audit_events WHERE entity_id = ? ORDER BY id").all(id).map(r => r['event']))
    .toEqual(['assertion_policy_confirmed', 'assertion_policy_withdrawn']);
});

it('refuses a Permit unless approval is known not to be required', async () => {
  const { store } = open();
  for (const answer of [true, undefined]) {
    await expect(store.confirmPolicy({ ...draft, rule: 'Permit' }, actor, now, p => p.operation === 'write' ? answer : false)).rejects.toThrow('Permit is not allowed');
  }
  await store.confirmPolicy({ ...draft, rule: 'Permit' }, actor, now, noApprovalRequired);
});

it('binds an application identifier of a delegatee to what was received first', async () => {
  const text = fc.constantFrom('x', 'y');
  const entry = fc.record({ permission: fc.record({ rprv: text, resource: text, operation: text }),
    conditions: fc.array(fc.record({ type: text, value: text }), { maxLength: 1 }) });
  const submitted = fc.record({ id: text, applicant: fc.constantFrom(cli('a'), cli('b')), audience: text,
    expiresAt: fc.constantFrom(200, 201), requests: fc.array(entry, { minLength: 1, maxLength: 2 }) });
  await fc.assert(fc.asyncProperty(fc.array(submitted, { maxLength: 12 }), async submissions => {
    const { db, store } = open();
    const first = new Map<string, { id: string; content: string }>();
    for (const s of submissions) {
      const key = JSON.stringify([s.applicant.principal, s.id]);
      const content = JSON.stringify([s.audience, s.expiresAt, s.requests.map(r => [Object.entries(r.permission).sort(), r.conditions.map(c => [c.type, c.value])])]);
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

it.each<[string, Partial<Application>]>([
  ['audience', { audience: 'another' }],
  ['deadline', { expiresAt: 201 }],
  ['permissions', { requests: [{ permission: read, conditions: [] }] }],
  ['conditions', { requests: [{ permission: read, conditions: [] }, { permission: write, conditions: [{ type: 'x', value: 'y' }] }] }],
])('reports a conflict when only the %s differs', async (_, changes) => {
  const { store } = open();
  expect(await receive(store, application(), now)).toMatchObject({ status: 'received' });
  expect(await receive(store, application(changes), now)).toEqual({ status: 'conflict' });
});

it('keeps the intent as declared, and the policy adopted at first receipt', async () => {
  const { store } = open();
  const [first, second] = [await store.confirmPolicy({ ...draft, permissions: [read] }, actor, now, noApprovalRequired),
    await store.confirmPolicy({ ...draft, permissions: [read], audiences: ['another'] }, actor, now, noApprovalRequired)];
  expect(await receive(store, application(), now, 'release')).toMatchObject({ policyIds: [first, null] });
  expect(await receive(store, application(), now, 'cleanup')).toEqual({ status: 'conflict' });
  expect(await receive(store, application({ audience: 'another', id: 'second' }), now)).toMatchObject({ policyIds: [second, null] });
  // Neither a later policy nor a withdrawal changes what an earlier application rests on.
  await store.confirmPolicy(draft, actor, now, noApprovalRequired);
  await store.withdrawPolicy(first, actor, now);
  expect(await receive(store, application(), now, 'release')).toMatchObject({ policyIds: [first, null] });
});

it.each(['withdrawn', 'expired', 'foreign'])('records nothing on a policy that is %s by the time of the insert', async reason => {
  const { db, store } = open();
  const stale = await store.confirmPolicy({ ...draft, validUntil: 150 }, actor, now, noApprovalRequired);
  const listed = (await store.activePolicies('owner', now)).map(p => ({ ...p, validUntil: null }));
  if (reason === 'withdrawn') await store.withdrawPolicy(stale, actor, now);
  if (reason === 'foreign') {
    const foreign = await store.confirmPolicy(draft, { humanId: 'other', sessionId: 'other-console' }, now, noApprovalRequired);
    listed[0] = { ...listed[0]!, id: foreign };
  }
  // The read happened before the change that the insert has to notice.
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
  // The same name from another registration is a different applicant.
  expect(await receive(store, application({ applicant: cli('b') }), 150)).toMatchObject({ status: 'received' });
  expect(db.prepare('SELECT count(*) AS n FROM assertion_applications').get()).toEqual({ n: 2 });
});

it('keeps recorded facts from being changed, deleted or replaced', async () => {
  const { db, store } = open();
  const policy = await store.confirmPolicy(draft, actor, now, noApprovalRequired);
  const received = await receive(store, application(), now);
  if (received.status !== 'received') throw new Error('not received');
  await store.decide(received.id, 'approved', actor, now);
  await store.withdrawApproval(received.id, actor, now);
  await store.withdrawPolicy(policy, actor, now);
  const tables = ['assertion_policies', 'assertion_policy_withdrawals', 'assertion_applications', 'assertion_decisions', 'assertion_approval_withdrawals'];
  const facts = () => tables.map(t => db.prepare(`SELECT * FROM ${t}`).all());
  const before = facts();
  for (const table of tables) {
    const [column] = Object.keys(db.prepare(`SELECT * FROM ${table}`).get()!);
    expect(() => db.exec(`UPDATE ${table} SET ${column} = ${column}`)).toThrow('immutable');
    expect(() => db.exec(`DELETE FROM ${table}`)).toThrow('immutable');
  }
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_policies SELECT * FROM assertion_policies")).toThrow('existing policy');
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_policy_withdrawals SELECT policy_id, human_session_id, 101 FROM assertion_policy_withdrawals")).toThrow('already withdrawn');
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_decisions SELECT application_id, 'rejected', human_session_id, decided_at FROM assertion_decisions")).toThrow('already decided');
  expect(() => db.exec("INSERT OR REPLACE INTO assertion_approval_withdrawals SELECT application_id, human_session_id, 101 FROM assertion_approval_withdrawals")).toThrow('already withdrawn');
  db.exec(`INSERT OR REPLACE INTO assertion_applications SELECT 'new', method, principal, application_key, human_id, binding_id,
    key_thumbprint, 'replaced', requests, policies, intent, received_at, expires_at FROM assertion_applications`);
  expect(facts()).toEqual(before);
});

/** An application resting on one ApprovalRequest and one Permit. */
async function awaiting(changes: Partial<Application> = {}) {
  const { db, store } = open();
  const asked = await store.confirmPolicy({ ...draft, permissions: [read], validUntil: 180 }, actor, now, noApprovalRequired);
  const permit = await store.confirmPolicy({ ...draft, permissions: [write], rule: 'Permit' }, actor, now, noApprovalRequired);
  const received = await receive(store, application(changes), now, 'release');
  if (received.status !== 'received') throw new Error('not received');
  return { db, store, id: received.id, asked, permit };
}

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
  // The approval covered this application only, and its policies remain.
  expect((await store.activePolicies('owner', 120)).map(p => p.id).sort()).toEqual([asked, permit].sort());
  expect(await receive(store, application({ id: 'same content' }), 120)).toMatchObject({ status: 'received' });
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
    ['basis changed', now, f => f.store.withdrawPolicy(f.asked, actor, now)],
    ['basis changed', now, f => f.store.withdrawPolicy(f.permit, actor, now)],
    ['basis changed', now, f => f.db.exec("UPDATE workload_sessions SET revoked_at = 100 WHERE id = 'a'")],
    ['basis changed', now, f => f.db.exec("UPDATE human_sessions SET revoked_at = 100 WHERE id = 'cli-a'")],
    ['basis changed', now, f => f.db.exec("UPDATE workload_sessions SET expires_at = 100 WHERE id = 'a'")],
  ];
  for (const [refusal, at, change] of changes) {
    const facts = await awaiting();
    await change(facts);
    await expect(facts.store.decide(facts.id, 'approved', actor, at)).rejects.toThrow(refusal);
    // A rejection takes nothing for granted, so it needs only an open application.
    if (at < 200) await facts.store.decide(facts.id, 'rejected', actor, at);
    else await expect(facts.store.decide(facts.id, 'rejected', actor, at)).rejects.toThrow(refusal);
  }
  const unsupported = await awaiting({ requests: [{ permission: read, conditions: [] }, { permission: { ...read, operation: 'x' }, conditions: [] }] });
  await expect(unsupported.store.decide(unsupported.id, 'approved', actor, now)).rejects.toThrow('basis changed');
  // Resting on a Permit alone, or on nothing, asks for no decision.
  for (const operation of ['write', 'x']) {
    const { store, id } = await awaiting({ requests: [{ permission: { ...read, operation }, conditions: [] }] });
    expect(await store.pending('owner', now)).toEqual([]);
    for (const outcome of ['approved', 'rejected'] as const) await expect(store.decide(id, outcome, actor, now)).rejects.toThrow('not awaiting');
  }
});

it('lists withdrawn and expired policies with who acted and when', async () => {
  const { store, asked, permit } = await awaiting();
  await store.withdrawPolicy(permit, actor, 130);
  const confirmed = { sessionId: 'console', at: now };
  const listed = await store.policies('owner');
  expect(listed).toHaveLength(2);
  expect(listed).toEqual(expect.arrayContaining([
    { policy: expect.objectContaining({ id: asked, validUntil: 180, active: true }), confirmed, withdrawn: null },
    { policy: expect.objectContaining({ id: permit, active: false }), confirmed, withdrawn: { sessionId: 'console', at: 130 } }]));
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
        receive(store, application({ id: `round-${round}`, audience: `verifier-${i % 2}` }), now)));
      const received = results.filter(r => r.status === 'received');
      expect(received).toHaveLength(4);
      expect(new Set(received.map(r => `${r.id} ${r.application.audience}`)).size).toBe(1);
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
    const store = new AssertionBasisStore(d1 as unknown as D1Database);
    for (let round = 0; round < 4; round++) {
      const audiences = [`verifier-${round}`];
      const policy = await store.confirmPolicy({ ...draft, audiences }, actor, now, noApprovalRequired);
      const received = await receive(store, application({ id: `round-${round}`, audience: audiences[0]! }), now);
      if (received.status !== 'received') throw new Error('not received');
      const decide = (outcome: 'approved' | 'rejected') => store.decide(received.id, outcome, actor, now).then(() => outcome, () => null);
      const withdraw = () => store.withdrawPolicy(policy, actor, now);
      const outcomes = round % 2 ? [decide('approved'), withdraw(), decide('rejected')] : [withdraw(), decide('approved'), decide('rejected')];
      const recorded = (await Promise.all(outcomes)).filter(o => typeof o === 'string');
      expect(recorded).toHaveLength(1);
      expect((await store.review(received.id, 'owner'))?.decision?.outcome).toBe(recorded[0]);
      const events = (await d1.prepare("SELECT event FROM audit_events WHERE entity_id IN (?, ?) ORDER BY id").bind(received.id, policy).all<{ event: string }>()).results.map(r => r.event);
      const approved = events.indexOf('assertion_application_approved');
      if (approved >= 0) expect(approved).toBeLessThan(events.indexOf('assertion_policy_withdrawn'));
    }
  } finally { await mf.dispose(); }
}, 30_000);
