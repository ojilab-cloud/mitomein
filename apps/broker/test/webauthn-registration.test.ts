import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { afterAll, beforeAll, beforeEach, expect, it } from 'vitest';
import { base64urlEncode } from '@mitomein/base64url';
import { splitSql, readMigrations } from './support/migrations.js';
import { startWorkerd } from './support/workerd.js';
import type { TrialCommand } from './webauthn-registration-worker.js';

const now = 1_800_000_000;
type Runtime = Awaited<ReturnType<typeof startWorkerd>>;
let runtime: Runtime, db: Awaited<ReturnType<Runtime['getD1Database']>>;
let serial = 0, session = '';

beforeAll(async () => {
  runtime = await startWorkerd(new URL('./webauthn-registration-worker.ts', import.meta.url),
    { env: { DB: { type: 'd1', id: 'isolated-webauthn-registration' } } });
  db = await runtime.getD1Database('DB');
  const schema = await readFile(new URL('./support/webauthn-registration-schema.sql', import.meta.url), 'utf8');
  for (const source of [...readMigrations(), schema]) await db.batch(splitSql(source).map(sql => db.prepare(sql)));
  await db.prepare("INSERT INTO humans VALUES ('owner', 'https://op.test', 'subject')").run();
}, 60_000);
afterAll(async () => { await runtime?.dispose(); });

const newSession = async (kind = 'console', expiresAt = now + 3600) => {
  const id = `session-${++serial}`;
  await db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES (?, 'owner', ?, ?)").bind(id, kind, expiresAt).run();
  return id;
};
beforeEach(async () => { session = await newSession(); });

type Timing = { readonly at?: number; readonly during?: string };
async function run<T>(operation: TrialCommand['operation'], value: TrialCommand['value'], timing: Timing = {}) {
  const response = await runtime.dispatchFetch('https://broker.test/', { method: 'POST',
    body: JSON.stringify({ operation, value, at: now, ...timing } satisfies TrialCommand) });
  return await response.json() as T | null | 'unconfirmed';
}
const challenge = async (sessionId = session, timing?: Timing) =>
  await run('challenge', { humanId: 'owner', sessionId }, timing) as { challenge: string; expiresAt: number } | null;
const credential = async () => {
  const key = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  return { credentialId: base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),
    publicKey: base64urlEncode(new Uint8Array(await crypto.subtle.exportKey('raw', key.publicKey))) };
};
const sha256 = (value: string) => createHash('sha256').update(value).digest('hex');
type Registration = Readonly<Record<'humanId' | 'sessionId' | 'challenge' | 'credentialId' | 'publicKey', string>>;
const prepared = async (changes: Partial<Registration> = {}): Promise<Registration> => ({ humanId: 'owner', sessionId: session,
  challenge: (await challenge(changes.sessionId))!.challenge, ...await credential(), ...changes });
const register = (value: Registration | null, timing?: Timing) => run<string>('register', value, timing);
const remove = (registrationId: string, timing?: Timing, actor: Partial<Registration> = {}) =>
  run<boolean>('remove', { humanId: 'owner', sessionId: session, registrationId, ...actor }, timing);
const resolve = (registrationId: string, humanId = 'owner') => run<object>('resolve', { humanId, registrationId });
const registered = async () => {
  const value = await prepared(), id = await register(value);
  expect(id).toMatch(/^[0-9a-f-]{36}$/);
  return { id: id!, value };
};
/** Everything these operations may change, for before/after comparison. */
const state = async () => (await db.batch(['webauthn_registrations', 'webauthn_registration_challenges', 'audit_events']
  .map(table => db.prepare(`SELECT * FROM ${table}`)))).map(({ results }) => results);
const unchanged = async (action: () => Promise<unknown>) => {
  const before = await state();
  await action();
  expect(await state()).toEqual(before);
};
const pending = (sessionId = session) =>
  db.prepare('SELECT count(*) AS n FROM webauthn_registration_challenges WHERE human_session_id = ?').bind(sessionId).first('n');
const audits = async (id: string) =>
  (await db.prepare('SELECT event, occurred_at FROM audit_events WHERE entity_id = ? ORDER BY id').bind(id).all()).results;

it('consumes one challenge for exactly one of concurrent registrations and keeps neither the challenge nor its hash', async () => {
  const value = await prepared();
  expect(JSON.stringify(await state())).not.toContain(value.challenge);
  const hash = await db.prepare('SELECT challenge_hash FROM webauthn_registration_challenges WHERE human_session_id = ?')
    .bind(session).first('challenge_hash') as string;
  // Distinct credentials: only the shared challenge can make the others fail.
  const attempts = await Promise.all(Array.from({ length: 8 }, async () => ({ ...value, ...await credential() })));
  const ids = await Promise.all(attempts.map(attempt => register(attempt)));
  expect(ids.filter(id => id !== null)).toEqual([expect.stringMatching(/^[0-9a-f-]{36}$/)]);
  const winner = ids.findIndex(id => id !== null);
  const id = ids[winner]!, { credentialId, publicKey } = attempts[winner]!;
  expect(await resolve(id)).toEqual({ registrationId: id, humanId: 'owner', credentialId, publicKey });
  expect(await db.prepare('SELECT * FROM webauthn_registrations WHERE id = ?').bind(id).first()).toEqual({ id, human_id: 'owner',
    credential_hash: sha256(credentialId), credential_id: credentialId, public_key: publicKey, created_at: now, created_session_id: session, revoked_at: null, revoked_session_id: null });
  expect(await audits(id)).toEqual([{ event: 'webauthn_registered', occurred_at: now }]);
  for (const consumed of [value.challenge, hash]) expect(JSON.stringify(await state())).not.toContain(consumed);
  await unchanged(async () => expect(await register({ ...value, ...await credential() })).toBeNull());
});

it('refuses every operation the authority did not verify, and unusable keys or credential IDs', async () => {
  const { id } = await registered(), value = await prepared();
  const offCurve = new Uint8Array(65).fill(1);
  offCurve[0] = 4;
  await unchanged(async () => {
    expect(await run('challenge', null)).toBeNull();
    expect(await register(null)).toBeNull();
    expect(await run('remove', null)).toBe(false);
    for (const bad of [{ publicKey: base64urlEncode(offCurve) }, { publicKey: base64urlEncode(new Uint8Array(33).fill(2)) },
      { credentialId: '' }, { credentialId: base64urlEncode(new Uint8Array(1024)) }]) {
      expect(await register({ ...value, ...bad })).toBeNull();
    }
  });
  expect(await resolve(id)).not.toBeNull();
  // Refusals left the challenge usable; the longest permitted credential ID is stored.
  expect(await register({ ...value, credentialId: base64urlEncode(new Uint8Array(1023)) })).toMatch(/-/);
});

it('requires the same live Console session from challenge to commit', async () => {
  const other = await newSession(), cli = await newSession('cli'), value = await prepared();
  await unchanged(async () => {
    expect(await register({ ...value, sessionId: other })).toBeNull();
    expect(await register({ ...value, humanId: 'someone' })).toBeNull();
    expect(await challenge(cli)).toBeNull();
    expect(await run('challenge', { humanId: 'someone', sessionId: session })).toBeNull();
  });
  // Another session's own outstanding challenge does not substitute either.
  await challenge(other);
  expect(await register({ ...value, sessionId: other })).toBeNull();
  // Logout lands while the response is still being verified.
  expect(await register(value, { during: `UPDATE human_sessions SET revoked_at = ${now} WHERE id = '${session}'` })).toBeNull();
  expect(await challenge()).toBeNull();
  expect(await db.prepare('SELECT count(*) AS n FROM webauthn_registrations WHERE created_session_id IN (?, ?)').bind(session, other).first('n')).toBe(0);
});

it('bounds the challenge by 300 seconds and the session, measured after verification', async () => {
  const value = await prepared();
  await unchanged(async () => {
    expect(await register(value, { at: now + 300 })).toBeNull();
    expect(await register(value, { at: now - 1 })).toBeNull();
  });
  expect(await register(value, { at: now + 299 })).toMatch(/-/);
  const short = await newSession('console', now + 10), issued = await challenge(short);
  expect(issued?.expiresAt).toBe(now + 10);
  expect(await register({ ...await credential(), humanId: 'owner', sessionId: short, challenge: issued!.challenge }, { at: now + 10 })).toBeNull();
  expect(await challenge(short, { at: now + 10 })).toBeNull();
  // A newer challenge replaces the older one, and expired rows are removed on issue.
  const old = await prepared(), latest = await prepared();
  expect(await register(old)).toBeNull();
  expect(await register(latest)).toMatch(/-/);
  await challenge();
  const later = await newSession();
  await challenge(later, { at: now + 300 });
  expect([await pending(), await pending(later)]).toEqual([0, 1]);
});

it('never lets a removed registration return, even when the same key is registered again', async () => {
  const { id, value } = await registered(), bystander = await registered(), other = await newSession(), cli = await newSession('cli');
  // While current, neither the credential ID nor the key can be registered twice.
  const duplicate = await prepared(), waiting = await prepared({ sessionId: other });
  await unchanged(async () => {
    expect(await register({ ...duplicate, credentialId: value.credentialId })).toBeNull();
    expect(await register({ ...duplicate, publicKey: value.publicKey })).toBeNull();
    expect(await remove(id, {}, { humanId: 'someone' })).toBe(false);
    expect(await remove(id, {}, { sessionId: cli })).toBe(false);
    expect(await remove(id, { at: now + 3600 })).toBe(false);
  });
  const removals = await Promise.all(Array.from({ length: 4 }, () => remove(id, { at: now + 5 })));
  expect(removals.sort()).toEqual([false, false, false, true]);
  expect(await audits(id)).toEqual([{ event: 'webauthn_registered', occurred_at: now }, { event: 'webauthn_removed', occurred_at: now + 5 }]);
  // Only the hash survives, and it alone must refuse the removed credential below.
  expect(await db.prepare('SELECT * FROM webauthn_registrations WHERE id = ?').bind(id).first()).toEqual({ id, human_id: 'owner',
    credential_hash: sha256(value.credentialId), credential_id: null, public_key: null, created_at: now, created_session_id: session,
    revoked_at: now + 5, revoked_session_id: session });
  for (const erased of [value.credentialId, value.publicKey]) expect(JSON.stringify(await state())).not.toContain(erased);
  // Confirmations prepared before the removal, in any of the Human's sessions, are void.
  expect(await register(waiting, { at: now + 5 })).toBeNull();
  expect(await register({ ...duplicate, publicKey: value.publicKey }, { at: now + 5 })).toBeNull();

  const again = await prepared({ publicKey: value.publicKey });
  expect(await register({ ...again, credentialId: value.credentialId })).toBeNull();
  const next = await register(again);
  expect(next).toMatch(/-/);
  expect(next).not.toBe(id);
  // The key is current again, but only under the new ID. A proof bound to the old ID stays refused.
  expect(await resolve(id)).toBeNull();
  expect(await resolve(next!)).toMatchObject({ registrationId: next, publicKey: value.publicKey });
  expect(await resolve(next!, 'someone')).toBeNull();
  expect(await remove(id)).toBe(false);
  expect(await resolve(next!)).not.toBeNull();
  expect(await resolve(bystander.id)).not.toBeNull();
});

it('orders removal against registration', async () => {
  const { id } = await registered(), value = await prepared();
  // Removal lands while the new registration is still being verified.
  expect(await register(value, { during: `UPDATE webauthn_registrations SET revoked_at = ${now}, revoked_session_id = '${session}',
    credential_id = NULL, public_key = NULL
    WHERE id = '${id}'` })).toBeNull();
  // Either order is valid, but the reported result must match what is stored.
  for (let round = 0; round < 5; round++) {
    const current = await registered(), racing = await prepared();
    const [removed, added] = await Promise.all([remove(current.id), register(racing)]);
    expect(removed).toBe(true);
    expect(await resolve(current.id)).toBeNull();
    expect(await db.prepare('SELECT id FROM webauthn_registrations WHERE credential_hash = ?').bind(sha256(racing.credentialId)).first('id')).toBe(added);
    expect(await pending()).toBe(0);
  }
});

it('rolls back concurrent registration and removal completely when their audit fails', async () => {
  const { id } = await registered(), value = await prepared();
  await db.prepare(`CREATE TRIGGER reject_webauthn_audit BEFORE INSERT ON audit_events WHEN NEW.event LIKE 'webauthn_%'
    BEGIN SELECT RAISE(ABORT, 'injected audit failure'); END`).run();
  try {
    await unchanged(async () => {
      const results = await Promise.all(Array.from({ length: 8 }, (_, i) => i % 2 ? register(value) : remove(id)));
      expect(new Set<unknown>(results)).toEqual(new Set(['unconfirmed']));
    });
    expect(await resolve(id)).not.toBeNull();
  } finally { await db.prepare('DROP TRIGGER reject_webauthn_audit').run(); }
  // The same challenge survived the failures and still works only once.
  const retried = await Promise.all(Array.from({ length: 4 }, () => register(value)));
  expect(retried.filter(result => result !== null)).toEqual([expect.stringMatching(/-/)]);
  expect(await remove(id)).toBe(true);
});

it('protects recorded registrations from replacement, reactivation, partial erasure and deletion', async () => {
  const { id, value } = await registered(), current = await registered();
  expect(await remove(id)).toBe(true);
  const restored = `revoked_at = NULL, revoked_session_id = NULL, credential_id = '${value.credentialId}', public_key = '${value.publicKey}'`;
  const replacement = (newId: string, hash: string) => `INSERT OR REPLACE INTO webauthn_registrations
    (id, human_id, credential_hash, credential_id, public_key, created_at, created_session_id)
    VALUES ('${newId}', 'owner', '${hash}', '${value.credentialId}', '${value.publicKey}', ${now}, '${session}')`;
  const removal = `revoked_at = ${now}, revoked_session_id = '${session}'`;
  await unchanged(async () => {
    for (const sql of ['INSERT OR REPLACE INTO webauthn_registrations SELECT * FROM webauthn_registrations',
      replacement(id, sha256('unrelated')), replacement('new-id', sha256(value.credentialId)),
      `UPDATE OR REPLACE webauthn_registrations SET ${restored} WHERE id = '${id}'`,
      `UPDATE webauthn_registrations SET credential_id = '${value.credentialId}', public_key = '${value.publicKey}' WHERE id = '${id}'`,
      `UPDATE OR REPLACE webauthn_registrations SET ${removal}, credential_id = NULL, public_key = NULL,
        credential_hash = '${sha256(value.credentialId)}' WHERE id = '${current.id}'`,
      `UPDATE webauthn_registrations SET ${removal} WHERE id = '${current.id}'`,
      `UPDATE webauthn_registrations SET ${removal}, public_key = NULL WHERE id = '${current.id}'`,
      `UPDATE webauthn_registrations SET ${removal}, credential_id = NULL WHERE id = '${current.id}'`,
      `UPDATE webauthn_registrations SET credential_id = NULL, public_key = NULL WHERE id = '${current.id}'`,
      `UPDATE webauthn_registrations SET revoked_at = revoked_at + 1 WHERE id = '${id}'`,
      `UPDATE webauthn_registrations SET credential_id = 'changed' WHERE id = '${current.id}'`,
      `DELETE FROM webauthn_registrations WHERE id = '${id}'`]) {
      await expect(db.prepare(sql).run()).rejects.toThrow(/webauthn:/);
    }
    // A current registration cannot lack either original.
    const { credentialId, publicKey } = await credential();
    for (const originals of [`NULL, '${publicKey}'`, `'${credentialId}', NULL`]) {
      await expect(db.prepare(`INSERT INTO webauthn_registrations
        (id, human_id, credential_hash, credential_id, public_key, created_at, created_session_id)
        VALUES ('incomplete', 'owner', '${sha256(credentialId)}', ${originals}, ${now}, '${session}')`).run()).rejects.toThrow(/CHECK/);
    }
  });
});

it('fails closed when a second Human exists, and registration alone grants nothing', async () => {
  const { id } = await registered(), value = await prepared();
  for (const table of ['workload_sessions', 'delegation_policies', 'grants', 'issuances']) {
    expect(await db.prepare(`SELECT count(*) AS n FROM ${table}`).first('n')).toBe(0);
  }
  await db.prepare("INSERT INTO humans VALUES ('second', 'https://op.test', 'other')").run();
  try {
    await unchanged(async () => {
      expect(await challenge()).toBeNull();
      expect(await register(value)).toBeNull();
      expect(await remove(id)).toBe(false);
      expect(await resolve(id)).toBeNull();
    });
  } finally { await db.prepare("DELETE FROM humans WHERE id = 'second'").run(); }
  expect(await resolve(id)).not.toBeNull();
});
