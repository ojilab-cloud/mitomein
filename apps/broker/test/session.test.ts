import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { createBroker } from '../src/app.js';
import { createSessionHandlers } from '../src/http/session.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { createSigner } from './support/signer.js';

const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
const origin = 'https://broker.test';
const now = 100;
const caller = { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1100, nonce: 'nonce' };
async function fixture() {
  const db = migratedSqlite();
  databases.push(db);
  const signer = await createSigner(), other = await createSigner();
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES
      ('cli', 'human', 'cli', 1000), ('cli2', 'human', 'cli', 1000), ('console', 'human', 'console', 1000);`);
  for (const [id, humanSession, key] of [['ws', 'cli', signer], ['ws2', 'cli2', other]] as const) {
    db.prepare("INSERT INTO workload_sessions VALUES (?, ?, ?, ?, 'ml-dsa-65', 1000, NULL)")
      .run(id, humanSession, JSON.stringify(key.publicJwk), key.keyId);
  }
  const database = sqliteAdapter(db);
  const broker = createBroker({ database, now: () => now,
    signature: { publicOrigin: origin, clockSkewSeconds: 0, maxValiditySeconds: 60 } });
  let nonce = 0;
  const signedRequest = (path: string, method = 'GET', body?: string, key = signer) => key.sign(now, {
    url: origin + path, method, nonce: String(nonce++), ...(body === undefined ? {} : { body }),
  });
  const send = async (path: string, method = 'GET', body?: string, key = signer) => broker.fetch(await signedRequest(path, method, body, key));
  return { db, database, broker, send, signedRequest, other };
}

describe('signed CLI logout', () => {
  it('revokes only the caller’s CLI Human Session, records its owner, and rejects subsequent operations', async () => {
    const { db, send, other } = await fixture();
    const response = await send('/v1/session/logout', 'POST', '{}');
    expect(response.status).toBe(200);
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(await response.json()).toEqual({ humanSessionId: 'cli' });
    expect(db.prepare('SELECT target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at FROM revocations').all())
      .toEqual([expect.objectContaining({ target_kind: 'human_session', target_id: 'cli', human_id: 'human',
        authority_reference: 'human-session:cli', human_session_id: 'cli', revoked_at: now })]);
    expect((await send('/v1/session')).status).toBe(401);
    expect((await send('/v1/session/logout', 'POST', '{}')).status).toBe(401);
    expect((await send('/v1/session', 'GET', undefined, other)).status).toBe(200);
    expect(db.prepare("SELECT id FROM human_sessions WHERE revoked_at IS NULL ORDER BY id").all())
      .toEqual([{ id: 'cli2' }, { id: 'console' }]);
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(1);
  });

  it.each(['null', '[]', '{"humanSessionId":"console"}', '{', '""'])('rejects invalid logout body %s without revoking', async body => {
    const { db, send } = await fixture();
    expect((await send('/v1/session/logout', 'POST', body)).status).toBe(400);
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(0);
  });

  it('does not authorize a Console Human Session or mismatched caller even at the internal handler boundary', async () => {
    const { db, database } = await fixture();
    const handlers = createSessionHandlers({ database, now: () => now });
    for (const invalid of [{ ...caller, humanSessionId: 'console' }, { ...caller, humanId: 'other' },
      { ...caller, humanSessionId: 'cli2' }]) {
      expect((await handlers.logout(new Request(origin + '/v1/session/logout', { method: 'POST', body: '{}' }), invalid)).status).toBe(401);
    }
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(0);
  });

  it('rejects invalid signatures and body tampering without revoking', async () => {
    const { db, broker, signedRequest } = await fixture();
    const signed = await signedRequest('/v1/session/logout', 'POST', '{}');
    expect((await broker.fetch(new Request(signed.url, { method: 'POST', headers: signed.headers, body: '{ }' }))).status).toBe(401);
    expect((await broker.fetch(new Request(signed.url, { method: 'POST', body: '{}' }))).status).toBe(401);
    expect(db.prepare('SELECT count(*) AS n FROM revocations').get()!['n']).toBe(0);
  });
});
