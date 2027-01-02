import { afterEach, expect, it } from 'vitest';
import { BrokerStore } from '../src/store/index.js';
import { ConsoleLoginStore } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

function fixture() {
  const db = migratedSqlite();
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject'), ('other', 'issuer', 'other');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 100),
      ('console', 'human', 'console', 100), ('other-console', 'other', 'console', 100), ('cli2', 'human', 'cli', 100);
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', 100, NULL),
      ('ws2', 'cli2', 'public2', 'thumb2', 'ml-dsa-65', 100, NULL);`);
  return { db, store: new BrokerStore(sqliteAdapter(db)) };
}
const revoker = { humanId: 'human', authorityReference: 'console-session:console', humanSessionId: 'console' };
const { db, store } = fixture();
afterEach(() => db.exec('ROLLBACK'));

it('accepts a live nonce once per session, even with competing callers', async () => {
  db.exec('BEGIN');
  const results = await Promise.all(Array.from({ length: 3 }, () => store.consumeNonce('ws', 'nonce', 30, 10)));
  expect(results.filter(Boolean)).toHaveLength(1);
  expect(await store.consumeNonce('ws2', 'nonce', 30, 10)).toBe(true);
  expect(await store.consumeNonce('ws', 'expired', 10, 10)).toBe(false);
  expect(await store.consumeNonce('ws', 'late', 120, 100)).toBe(false);
});

it('rejects inconsistent actors and commits session revocation and audit together', async () => {
  db.exec('BEGIN');
  for (const actor of [{ ...revoker, authorityReference: '' }, { ...revoker, humanId: 'other' }, { ...revoker, humanSessionId: 'missing' }]) {
    await expect(store.revoke('workload_session', 'ws', 11, actor)).rejects.toThrow();
  }
  db.exec(`CREATE TRIGGER fail_revocation AFTER INSERT ON audit_events
    WHEN NEW.event = 'workload_session_revoked' BEGIN SELECT RAISE(ABORT, 'injected failure'); END`);
  await expect(store.revoke('workload_session', 'ws', 11, revoker)).rejects.toThrow('injected failure');
  expect(db.prepare('SELECT * FROM revocations').all()).toEqual([]);
  expect(db.prepare('SELECT * FROM audit_events').all()).toEqual([]);
  expect(await store.consumeNonce('ws', 'before', 30, 12)).toBe(true);
  db.exec('DROP TRIGGER fail_revocation');
  expect(await store.revoke('workload_session', 'ws', 13, revoker)).toBe(true);
  expect(await store.consumeNonce('ws', 'after', 30, 14)).toBe(false);
});

it('attributes logout only to the Human acting on their own Console session', async () => {
  db.exec('BEGIN');
  const login = new ConsoleLoginStore(sqliteAdapter(db));
  const session = { id: 'console', humanId: 'human', expiresAt: 100 };
  await login.revokeSession(session, 11);
  for (const id of ['console', 'cli', 'other-console']) await login.revokeSession({ ...session, id }, 12);
  expect(db.prepare('SELECT * FROM revocations').all()).toEqual([{
    target_kind: 'human_session', target_id: 'console', human_id: 'human',
    authority_reference: 'human-session:console', human_session_id: 'console', revoked_at: 11,
  }]);
  expect(db.prepare('SELECT entity_id, event, occurred_at FROM audit_events').all())
    .toEqual([{ entity_id: 'console', event: 'human_session_revoked', occurred_at: 11 }]);
});
