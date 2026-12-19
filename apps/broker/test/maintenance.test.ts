import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import worker from '../src/index.js';
import { createBroker } from '../src/app.js';
import { BrokerStore } from '../src/store/index.js';
import { maintainStore, MAINTENANCE_BATCH_SIZE } from '../src/store/maintenance.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { createSigner, signRequest } from './support/signer.js';
import { applyD1Migrations } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 10000);
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 10000, NULL);
    INSERT INTO delegation_permissions VALUES ('dp', 'human', 1, 'scope', 'authority', 10000, NULL);
    INSERT INTO policy_versions VALUES ('pv', 'policy', 1, '{}', 10000, NULL);
    INSERT INTO policy_approvals VALUES ('pa', 'pv', 'human', 'authority', 0, 10000, NULL);`);
  const database = sqliteAdapter(db);
  return { db, database, store: new BrokerStore(database) };
}
function request(db: DatabaseSync, id: string, outcome: string | null = 'require_approval', deadline = 20) {
  db.prepare(`INSERT INTO permission_requests VALUES (?, 'ws', 'hash', '{}', 0, ?, 9000, 1, 'pending', NULL, NULL)`)
    .run(id, deadline);
  if (outcome === 'undecided') return;
  db.prepare(`INSERT INTO decisions VALUES (?, ?, 'dp', ?, 'evaluation', ?, ?, 1)`)
    .run(`decision-${id}`, id, JSON.stringify([{ policyVersionId: 'pv', policyApprovalId: 'pa' }]),
      outcome === null ? 'failed' : 'evaluated', outcome);
}
function count(db: DatabaseSync, table: string) {
  return db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'];
}
const controller = (seconds: number) => ({ scheduledTime: seconds * 1000, cron: '*/5 * * * *', noRetry() {} });

describe('bounded scheduled maintenance', () => {
  it('deletes only nonces strictly before trusted time and drains a bounded backlog', async () => {
    const { db, database } = fixture();
    const insert = db.prepare("INSERT INTO used_nonces VALUES ('ws', ?, ?)");
    for (let i = 0; i < MAINTENANCE_BATCH_SIZE + 1; i++) insert.run(`old-${i}`, 19);
    insert.run('boundary', 20);
    insert.run('future', 21);
    await maintainStore(database, 20);
    expect(count(db, 'used_nonces')).toBe(3);
    await maintainStore(database, 20);
    expect(db.prepare('SELECT nonce FROM used_nonces ORDER BY nonce').all())
      .toEqual([{ nonce: 'boundary' }, { nonce: 'future' }]);
  });

  it('expires only due pending individual approvals, once per request on overlapping runs', async () => {
    const { db, database, store } = fixture();
    for (const outcome of ['require_approval', 'permit', 'deny', null, 'undecided']) {
      request(db, String(outcome), outcome);
    }
    request(db, 'future', 'require_approval', 21);
    request(db, 'cancelled');
    await store.cancel('cancelled', 'ws', 19);
    request(db, 'approved', 'permit');
    await store.grantPermit('approved', 'hash', 19);
    await Promise.all(Array.from({ length: 8 }, () => maintainStore(database, 20)));
    expect(db.prepare("SELECT id FROM permission_requests WHERE state = 'expired'").all())
      .toEqual([{ id: 'require_approval' }]);
    expect(db.prepare("SELECT entity_id, occurred_at FROM audit_events WHERE event = 'expired'").all())
      .toEqual([{ entity_id: 'require_approval', occurred_at: 20 }]);
    await maintainStore(database, 21);
    expect(db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'expired'").get()!['n']).toBe(2);
  });

  it('bounds expiry writes and keeps old audit, issuance and revocation state intact', async () => {
    const { db, database, store } = fixture();
    request(db, 'issued', 'permit');
    await store.grantPermit('issued', 'hash', 10);
    await store.claim('issuance', 'issued', 'acquisition', 'ws', 11);
    await store.recordProviderResult('issuance', 'issued', 8000, 12);
    await store.recordRevocation('issuance', 'requested', 'broker', 13, null);
    await store.recordRevocation('issuance', 'confirmed', 'broker', 14, null);
    expect(await store.revoke('grant', 'issued', 15, {
      humanId: 'human', authorityReference: 'test-grant-authority', humanSessionId: 'cli',
    })).toBe(true);
    const priorRevocations = db.prepare('SELECT * FROM revocations ORDER BY target_kind, target_id').all();
    expect(priorRevocations).toHaveLength(1);
    db.exec("INSERT INTO used_nonces VALUES ('ws', 'old', 19)");
    const priorGrant = db.prepare('SELECT * FROM grants').all();
    const priorAudit = db.prepare('SELECT * FROM audit_events ORDER BY id').all();
    const priorIssuances = db.prepare('SELECT * FROM issuances').all();
    for (let i = 0; i < MAINTENANCE_BATCH_SIZE + 1; i++) request(db, `pending-${i}`);
    await maintainStore(database, 20);
    expect(db.prepare("SELECT count(*) AS n FROM permission_requests WHERE state = 'expired'").get()!['n'])
      .toBe(MAINTENANCE_BATCH_SIZE);
    expect(count(db, 'used_nonces')).toBe(0);
    expect(db.prepare('SELECT * FROM issuances').all()).toEqual(priorIssuances);
    expect(db.prepare('SELECT * FROM grants').all()).toEqual(priorGrant);
    expect(db.prepare('SELECT * FROM revocations ORDER BY target_kind, target_id').all()).toEqual(priorRevocations);
    expect(db.prepare('SELECT * FROM audit_events ORDER BY id').all().slice(0, priorAudit.length)).toEqual(priorAudit);
    expect(count(db, 'audit_events')).toBe(priorAudit.length + MAINTENANCE_BATCH_SIZE);
    await maintainStore(database, 20);
    expect(count(db, 'audit_events')).toBe(priorAudit.length + MAINTENANCE_BATCH_SIZE + 1);
    expect(db.prepare('SELECT * FROM revocations ORDER BY target_kind, target_id').all()).toEqual(priorRevocations);
  });

  it('rolls expiry back if its audit insert fails and allows a later retry', async () => {
    const { db, database } = fixture();
    request(db, 'pending');
    db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END");
    await expect(maintainStore(database, 20)).rejects.toThrow('audit unavailable');
    expect(db.prepare('SELECT state FROM permission_requests').get()!['state']).toBe('pending');
    expect(count(db, 'audit_events')).toBe(0);
    db.exec('DROP TRIGGER fail_audit');
    await maintainStore(database, 20);
    expect(count(db, 'audit_events')).toBe(1);
  });

  it('fails closed with no DB or invalid time, and propagates storage failure', async () => {
    await expect(worker.scheduled(controller(20))).rejects.toThrow('database is unavailable');
    const { db, database } = fixture();
    request(db, 'pending');
    for (const now of [-1, NaN, Infinity, 1.5]) await expect(maintainStore(database, now)).rejects.toThrow('Invalid maintenance time');
    expect(count(db, 'audit_events')).toBe(0);
    await expect(worker.scheduled(controller(20), { DB: { prepare() { throw new Error('DB unavailable'); } } }))
      .rejects.toThrow('DB unavailable');
  });

  it('uses the scheduled timestamp rather than wall-clock time', async () => {
    const { db, database } = fixture();
    request(db, 'pending');
    await worker.scheduled(controller(19), { DB: database });
    expect(count(db, 'audit_events')).toBe(0);
    await worker.scheduled(controller(20), { DB: database });
    expect(db.prepare('SELECT resolved_at FROM permission_requests').get()!['resolved_at']).toBe(20);
  });

  it('rejects an expired signed replay with 401 even after its consumed nonce is deleted', async () => {
    const { db, database } = fixture();
    const { keys, publicJwk, keyId } = await createSigner();
    db.exec('DELETE FROM workload_sessions');
    db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', 10000, NULL)")
      .run(JSON.stringify(publicJwk), keyId);
    let now = 100;
    const broker = createBroker({ database, now: () => now,
      signature: { publicOrigin: 'https://broker.example', clockSkewSeconds: 5, maxValiditySeconds: 60 } });
    const signed = await signRequest(keys.privateKey, keyId, now);
    expect((await broker.fetch(signed)).status).toBe(200);
    now = 166;
    await maintainStore(database, now);
    expect(count(db, 'used_nonces')).toBe(0);
    expect((await broker.fetch(signed)).status).toBe(401);
    expect(count(db, 'used_nonces')).toBe(0);
  });
});

it('invokes production scheduled cleanup without outbound requests when App configuration is absent', async () => {
  const outboundUrls: string[] = [];
  const runtime = await startWorkerd(new URL('../src/index.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'maintenance-test' } },
    outboundService: { type: 'fetcher', handler(request) {
      outboundUrls.push(request.url);
      throw new Error('Unexpected outbound request from test Worker');
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await db.prepare("INSERT INTO humans VALUES ('human', 'issuer', 'subject')").run();
    await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000)").run();
    await db.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 1000, NULL)").run();
    await db.prepare("INSERT INTO used_nonces VALUES ('ws', 'old', 19), ('ws', 'boundary', 20), ('ws', 'future', 21)").run();
    await db.prepare("INSERT INTO permission_requests VALUES ('pending', 'ws', 'hash', '{}', 0, 20, 900, 1, 'pending', NULL, NULL)").run();
    await db.prepare("INSERT INTO delegation_permissions VALUES ('dp', 'human', 1, 'scope', 'authority', 1000, NULL)").run();
    await db.prepare("INSERT INTO policy_versions VALUES ('pv', 'policy', 1, '{}', 1000, NULL)").run();
    await db.prepare("INSERT INTO policy_approvals VALUES ('pa', 'pv', 'human', 'authority', 0, 1000, NULL)").run();
    await db.prepare(`INSERT INTO decisions VALUES ('decision', 'pending', 'dp', ?, 'evaluation', 'evaluated', 'require_approval', 1)`)
      .bind(JSON.stringify([{ policyVersionId: 'pv', policyApprovalId: 'pa' }])).run();
    const service = await runtime.getWorker();
    expect((await service.scheduled({ scheduledTime: new Date(20000), cron: '*/5 * * * *' })).outcome).toBe('ok');
    expect((await service.scheduled({ scheduledTime: new Date(20000), cron: '*/5 * * * *' })).outcome).toBe('ok');
    expect(outboundUrls).toEqual([]);
    expect((await db.prepare('SELECT nonce FROM used_nonces ORDER BY nonce').all()).results)
      .toEqual([{ nonce: 'boundary' }, { nonce: 'future' }]);
    expect(await db.prepare('SELECT state, resolved_at FROM permission_requests').first())
      .toEqual({ state: 'expired', resolved_at: 20 });
    expect(await db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'expired'").first()).toEqual({ n: 1 });
  } finally {
    await runtime.dispose();
  }
}, 30000);
