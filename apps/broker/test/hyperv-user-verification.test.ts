import { createHash, randomBytes } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { afterEach, expect, it } from 'vitest';
import { createConsoleHypervUvHandlers } from '../src/http/console-hyperv-uv.js';
import { HypervDirectPermitStore } from '../src/store/hyperv-direct-permits.js';
import { HypervGuestLedger } from '../src/store/hyperv-guest-ledger.js';
import { HypervUserVerificationStore } from '../src/store/hyperv-user-verification.js';
import type { StoreDatabase } from '../src/store/index.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import { maintainStore } from '../src/store/maintenance.js';
import { WebauthnRegistrationStore } from '../src/store/webauthn-registration.js';
import { consoleConfig } from './e2e/worker.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { BE, softwareKey } from './support/webauthn-key.js';

// Product migrations, handlers and stores with a software key. The host evidence that
// supplies the login generation is verified elsewhere and is not part of this test.
const origin = consoleConfig.consoleOrigin, now = 1_800_000_000, base = '/v1/console/hyperv/verifications';
const random = () => randomBytes(32).toString('base64url');
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

async function fixture() {
  const db = migratedSqlite(); databases.push(db);
  const clock = { now }, adapter = sqliteAdapter(db);
  // Permits are confirmed and withdrawn in one transaction, as D1's batch does.
  const database: StoreDatabase = { ...adapter, async batch(statements) {
    db.exec('BEGIN');
    try { for (const statement of statements) await statement.all(); db.exec('COMMIT'); } catch (error) { db.exec('ROLLBACK'); throw error; }
  } };
  const sessions = new ConsoleLoginStore(database);
  db.prepare("INSERT INTO humans VALUES ('owner', ?, 'subject')").run(consoleConfig.issuer);
  const session = async (name: string) => {
    await sessions.createSession({ id: name, humanId: 'owner', expiresAt: now + 200_000 }, await hashCredential(name.padEnd(43, 's')));
    return `__Host-mitomein-session=${name.padEnd(43, 's')}`;
  };
  const own = await session('own'), actor = { sessionId: 'own', humanId: 'owner' };
  const host = db.prepare("INSERT INTO hyperv_hosts VALUES (?, 'owner', ?, ?, NULL)");
  host.run('host', 'A'.repeat(87), now - 60); host.run('other-host', 'B'.repeat(87), now - 60);
  const guest = db.prepare("INSERT INTO hyperv_guests VALUES (?, 'host', ?, '1000', ?, '{}', ?, ?, NULL)");
  for (const id of ['guest', 'neighbor']) guest.run(id, `vm-${id}`, `workload-${id}`, random(), now - 60);
  db.prepare("INSERT INTO github_accounts VALUES ('owner', 7, 7, 'synthetic-user', ?)").run(now - 60);
  db.exec(`INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
    VALUES ('binding', 17, 29, 'owner', 'fixture', 1)`);

  const store = new HypervUserVerificationStore(database), ledger = new HypervGuestLedger(database, () => clock.now);
  const permits = new HypervDirectPermitStore(database), webauthn = new WebauthnRegistrationStore(database);
  /** The Console's own confirmation, including the consent to issue. */
  const permit = async (guest = 'guest', lifetime = 3600) => {
    const permitId = random();
    expect(await permits.confirm(actor, { confirmation: 'explicit-direct-iat-issuance-v2', maxIssuances: 1 }, { permitId, host: 'host', guest,
      organizationId: 29, installationId: 17, repositoryId: 31, bindingId: 'binding', githubUserId: 7, validUntil: clock.now + lifetime, maxTtl: 300 },
    clock.now, 10)).toBe('done');
    return permitId;
  };
  const challenge = async (permitId: string, guest = 'guest') => (await ledger.challenge({ permitId, humanId: 'owner', host: 'host', guest,
    nonceHash: random(), signatureUntil: clock.now + 60, nonceUntil: clock.now + 90 }, clock.now))!.challenge;
  const scope = (permitId: string, loginGeneration: string, guest = 'guest') =>
    ({ permitId, humanId: 'owner', host: 'host', guest, loginGeneration });
  const wait = async (permitId: string, loginGeneration: string, guest = 'guest') =>
    store.requestConfirmation({ ...scope(permitId, loginGeneration, guest), challenge: await challenge(permitId, guest), now: clock.now });
  const enroll = (key = softwareKey(origin)) => {
    const id = crypto.randomUUID(), sha256 = (value: string | Buffer) => createHash('sha256').update(value).digest('hex');
    db.prepare(`INSERT INTO webauthn_registrations (id, human_id, credential_hash, public_key_hash, credential_id, public_key, created_at, created_session_id)
      VALUES (?, 'owner', ?, ?, ?, ?, ?, 'own')`).run(id, sha256(key.id), sha256(key.publicKey), key.id, key.publicKey.toString('base64url'), clock.now);
    return { id, key };
  };
  const verified = (loginGeneration: string, challengeIssuedAt = clock.now, at = clock.now, host = 'host') =>
    store.verified({ humanId: 'owner', host, loginGeneration, challengeIssuedAt, now: at });

  const handlers = createConsoleHypervUvHandlers({ database, config: consoleConfig, now: () => clock.now });
  const post = async (handler: 'challenge' | 'confirm', body: unknown, cookie = own, from = origin) => {
    const path = handler === 'challenge' ? '/challenges' : '/confirmations';
    const response = await handlers[handler](new Request(origin + base + path, { method: 'POST',
      headers: { Cookie: cookie, Origin: from, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }));
    return { status: response.status, body: await response.json() as { id: string; options: { challenge: string; timeout: number }; expiresAt: number } };
  };
  const list = async () => (await (await handlers.verifications(new Request(origin + base, { headers: { Cookie: own } }))).json() as
    { verifications: { id: string }[] }).verifications;
  const select = async (id: string) => {
    const selected = await post('challenge', { id });
    expect(selected.status).toBe(200);
    return selected.body.options.challenge;
  };
  const rows = (table: string) => db.prepare(`SELECT * FROM ${table}`).all();
  return { db, database, clock, own, actor, session, store, ledger, permits, webauthn, permit, challenge, scope, wait, enroll, verified, post, list, select, rows };
}

it('turns a request without UV into one attempt and consumes its challenge but no issuance', async () => {
  const f = await fixture(), permitId = await f.permit(), g = random(), challenge = await f.challenge(permitId);
  const { basis } = (await f.ledger.challenged(challenge, now))!, uv = f.enroll().id;
  const request = { ...f.scope(permitId, g), challenge, now };
  for (const wrong of [{ guest: 'neighbor' }, { host: 'other-host' }, { humanId: 'other' }, { permitId: random() }, { challenge: random() }, { now: now + 60 }]) {
    expect(await f.store.requestConfirmation({ ...request, ...wrong })).toBe(false);
  }
  await expect(f.store.requestConfirmation({ ...request, loginGeneration: 'x'.repeat(43) })).rejects.toThrow('Invalid');
  expect(await f.ledger.challenged(challenge, now)).not.toBeNull();

  const results = await Promise.all(Array.from({ length: 4 }, () => f.store.requestConfirmation(request)));
  expect(results.filter(Boolean)).toHaveLength(1);
  // The request that asked for UV can never be issued, even once UV exists.
  expect(await f.ledger.claim(random(), basis, uv, { id: 'request', digest: 'digest', challenge }, now + 20, now)).toBe(false);
  expect(f.rows('hyperv_direct_challenges')).toEqual([]);
  expect(f.rows('hyperv_direct_challenge_nonces')).toHaveLength(1);
  expect(f.rows('hyperv_direct_issuances')).toEqual([]);
  expect(await f.list()).toEqual([{ id: expect.any(String), host: 'host', guest: 'guest', vm: 'vm-guest', osUser: '1000', workload: 'workload-guest',
    organizationId: 29, repositoryId: 31, createdAt: now, expiresAt: now + 600 }]);

  // Conversely, a claimed challenge cannot become an attempt, and a used permit needs no UV.
  const claimed = await f.challenge(permitId), spare = await f.challenge(permitId);
  expect(await f.ledger.claim(random(), basis, uv, { id: 'request', digest: 'digest', challenge: claimed }, now + 20, now)).toBe(true);
  for (const late of [claimed, spare]) expect(await f.store.requestConfirmation({ ...request, challenge: late })).toBe(false);
});

it('accepts only the registered key over the latest challenge of the selecting session, once', async () => {
  const f = await fixture(), g = random();
  const { key, id: registration } = f.enroll(), other = await f.session('other');
  await f.wait(await f.permit(), g);
  const [{ id }] = await f.list() as [{ id: string }];
  expect((await f.post('confirm', { id, credential: key.get(random()) })).status).toBe(409);
  const stale = await f.select(id), current = await f.select(id), signed = key.get(current);
  for (const credential of [key.get(stale), key.get(current, 0x01), key.get(current, 0x05 | BE),
    { ...softwareKey(origin).get(current), id: key.id }, null]) {
    expect((await f.post('confirm', { id, credential })).status).toBe(409);
  }
  expect((await f.post('confirm', { id, credential: signed }, other)).status).toBe(409);
  expect((await f.post('confirm', { id, credential: signed }, '')).status).toBe(401);
  expect((await f.post('confirm', { id, credential: signed }, f.own, 'https://attacker.example')).status).toBe(403);
  expect((await f.post('confirm', { id, credential: signed, extra: true })).status).toBe(400);
  expect(f.rows('hyperv_user_verifications')).toEqual([]);

  f.clock.now = now + 30;
  const results = await Promise.all(Array.from({ length: 4 }, () => f.post('confirm', { id, credential: signed })));
  expect(results.map(r => r.status).sort()).toEqual([200, 409, 409, 409]);
  // Counted from the guest's challenge, not from the Human's confirmation.
  expect(results.find(r => r.status === 200)!.body).toEqual({ id, acceptedAt: now + 30, validUntil: now + 86400 });
  expect(await f.verified(g, now + 31, now + 31)).toEqual({ registrationId: registration, startedAt: now, acceptedAt: now + 30, validUntil: now + 86400 });
  expect(f.rows('audit_events').filter(row => row['entity_id'] === id).map(row => row['event'])).toEqual(['hyperv_uv_requested', 'hyperv_uv_accepted']);
  expect(f.rows('hyperv_direct_issuances')).toEqual([]);
});

it('limits UV to a later challenge of the same login, for every guest of the host, for one day', async () => {
  const f = await fixture(), g = random(), again = random(), { key } = f.enroll();
  const first = await f.permit(), second = await f.permit('neighbor');
  for (const made of [f.wait(first, g), f.wait(second, g, 'neighbor'), f.wait(first, again)]) expect(await made).toBe(true);
  const early = await f.challenge(first);
  const mine = f.rows('hyperv_uv_attempts').find(row => row['permit_id'] === second)!['id'] as string;
  f.clock.now = now + 10;
  expect((await f.post('confirm', { id: mine, credential: key.get(await f.select(mine)) })).status).toBe(200);
  // One confirmation answers the login's other attempts, but not another login's.
  expect(f.rows('hyperv_uv_attempts')).toMatchObject([{ login_generation: again }]);

  // Challenges from before or the same second as the UV get neither it nor another attempt,
  // so nothing can renew the UV of this login.
  for (const challenge of [early, await f.challenge(first)]) {
    expect(await f.store.requestConfirmation({ ...f.scope(first, g), challenge, now: now + 10 })).toBe(false);
    expect(await f.ledger.challenged(challenge, now + 10)).not.toBeNull();
  }
  expect(await f.verified(g, now + 10, now + 11)).toBeNull();
  expect(await f.verified(g, now + 11, now + 11)).not.toBeNull();
  expect(await f.verified(again, now + 11, now + 11)).toBeNull();
  expect(await f.verified(g, now + 11, now + 11, 'other-host')).toBeNull();
  expect(await f.verified(g, now + 11, now + 86399)).not.toBeNull();
  expect(await f.verified(g, now + 11, now + 86400)).toBeNull();
  // A failed read is not the absence of UV.
  const broken = new HypervUserVerificationStore({ prepare() { throw new Error('DB unavailable'); } });
  await expect(broken.verified({ humanId: 'owner', host: 'host', loginGeneration: g, challengeIssuedAt: now + 11, now: now + 11 })).rejects.toThrow();
});

it('keeps one attempt per permit, login and registration, and never moves it to another key', async () => {
  const f = await fixture(), g = random(), permitId = await f.permit(), unused = await f.challenge(permitId);
  // Without a registered key there is nothing to wait for.
  expect(await f.store.requestConfirmation({ ...f.scope(permitId, g), challenge: unused, now })).toBe(false);
  expect(await f.ledger.challenged(unused, now)).not.toBeNull();

  const old = f.enroll();
  expect(await f.wait(permitId, g)).toBe(true);
  const before = f.rows('hyperv_uv_attempts');
  f.clock.now = now + 5;
  expect(await Promise.all([f.wait(permitId, g), f.wait(permitId, g), f.wait(permitId, g)])).toEqual([true, true, true]);
  // The later requests ended too, but the attempt and its deadline did not change.
  expect(f.rows('hyperv_uv_attempts')).toEqual(before);
  expect(f.rows('hyperv_direct_challenges')).toMatchObject([{ challenge: unused }]);
  expect(f.rows('hyperv_direct_issuances')).toEqual([]);

  const [{ id }] = await f.list() as [{ id: string }];
  await f.webauthn.remove(old.id, f.actor, now + 5);
  const next = f.enroll();
  expect(await f.list()).toEqual([]);
  expect((await f.post('challenge', { id })).status).toBe(409);
  expect(() => f.db.prepare('UPDATE hyperv_uv_attempts SET uv_registration_id = ?').run(next.id)).toThrow('cannot be rebound');
  // The new key needs an attempt from a new guest request.
  expect(await f.wait(permitId, g)).toBe(true);
  expect(await f.list()).toMatchObject([{ createdAt: now + 5, expiresAt: now + 605 }]);
  expect((await f.list())[0]!.id).not.toBe(id);
  // An expired attempt no longer blocks the next one, even before maintenance.
  f.clock.now = now + 605;
  expect(await f.wait(permitId, g)).toBe(true);
  expect(await f.list()).toMatchObject([{ createdAt: now + 605 }]);
});

it.each(['registration', 'host'] as const)('ends UV with its WebAuthn %s, even if the key or host is replaced', async removed => {
  const f = await fixture(), g = random(), { key, id: registration } = f.enroll();
  await f.wait(await f.permit(), g);
  const [{ id }] = await f.list() as [{ id: string }];
  await f.post('confirm', { id, credential: key.get(await f.select(id)) });
  expect(await f.verified(g, now + 1, now + 1)).not.toBeNull();
  if (removed === 'host') f.db.prepare("UPDATE hyperv_hosts SET revoked_at = ? WHERE id = 'host'").run(now + 1);
  else {
    expect(await f.webauthn.remove(registration, f.actor, now + 1)).toBe(true);
    f.enroll();
  }
  expect(await f.verified(g, now + 1, now + 1)).toBeNull();
});

it('refuses a selected attempt after its deadline, key, permit or session ended', async () => {
  for (const [name, end] of [
    ['deadline', async f => { f.clock.now = now + 600; }],
    ['key', async f => { await f.webauthn.remove(f.rows('webauthn_registrations')[0]!['id'] as string, f.actor, now); f.enroll(); }],
    ['permit', async f => { await f.permits.withdraw(f.actor, f.rows('hyperv_direct_permits')[0]!['id'] as string, now); }],
    ['session', async f => { f.db.prepare("UPDATE human_sessions SET revoked_at = ? WHERE id = 'own'").run(now); }],
  ] as [string, (f: Awaited<ReturnType<typeof fixture>>) => Promise<void>][]) {
    const f = await fixture(), { key } = f.enroll();
    await f.wait(await f.permit(), random());
    const [{ id }] = await f.list() as [{ id: string }];
    const credential = key.get(await f.select(id)), selected = (await f.store.selected(id, f.actor, now))!;
    await end(f);
    // The deciding statement refuses by itself, whatever was read before it.
    expect(await f.store.accept(selected, f.actor, f.clock.now), name).toBeNull();
    expect((await f.post('confirm', { id, credential })).status, name).toBe(name === 'session' ? 401 : 409);
    expect(f.rows('hyperv_user_verifications'), name).toEqual([]);
  }
  // Selecting again does not extend the deadline, which a shorter permit also limits.
  const f = await fixture(); f.enroll();
  await f.wait(await f.permit('guest', 120), random());
  const [{ id }] = await f.list() as [{ id: string }];
  f.clock.now = now + 100;
  expect((await f.post('challenge', { id })).body).toMatchObject({ expiresAt: now + 120, options: { timeout: 20_000 } });
  f.clock.now = now + 120;
  expect(await f.list()).toEqual([]);
  expect((await f.post('challenge', { id })).status).toBe(409);
});

it('keeps rows fixed against direct writes, rolls back without audit, and removes only expired ones', async () => {
  const f = await fixture(), g = random(), { key } = f.enroll(), permitId = await f.permit();
  await f.wait(permitId, g);
  const [{ id }] = await f.list() as [{ id: string }], credential = key.get(await f.select(id));
  for (const change of [`login_generation = '${random()}'`, 'expires_at = expires_at - 1', 'origin_issued_at = origin_issued_at + 1',
    'human_session_id = NULL, assertion_challenge = NULL']) {
    expect(() => f.db.exec(`UPDATE hyperv_uv_attempts SET ${change}`), change).toThrow('cannot be rebound');
  }
  expect(() => f.db.exec('INSERT OR REPLACE INTO hyperv_uv_attempts SELECT * FROM hyperv_uv_attempts')).toThrow('existing attempt');
  const forge = (attempt: string, generation: string) => () => f.db.prepare(`INSERT INTO hyperv_user_verifications
    SELECT ?, 'owner', 'host', ?, uv_registration_id, human_session_id, origin_issued_at, ?, origin_issued_at + 86400 FROM hyperv_uv_attempts`)
    .run(attempt, generation, now);
  expect(forge(random(), g)).toThrow('missing attempt');
  expect(forge(id, random())).toThrow('missing attempt');

  f.db.exec("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END");
  expect((await f.post('confirm', { id, credential })).status).toBe(503);
  const challenge = await f.challenge(permitId);
  await expect(f.store.requestConfirmation({ ...f.scope(permitId, random()), challenge, now })).rejects.toThrow('audit unavailable');
  expect(await f.ledger.challenged(challenge, now)).not.toBeNull();
  expect(f.rows('hyperv_user_verifications')).toEqual([]);
  f.db.exec('DROP TRIGGER fail_audit');
  expect((await f.post('confirm', { id, credential })).status).toBe(200);
  expect(() => f.db.exec('UPDATE hyperv_user_verifications SET valid_until = valid_until + 1')).toThrow('immutable');
  expect(() => f.db.exec('INSERT OR REPLACE INTO hyperv_user_verifications SELECT * FROM hyperv_user_verifications')).toThrow('existing verification');

  await f.wait(permitId, random());
  await maintainStore(f.database, now + 599);
  expect(f.rows('hyperv_uv_attempts')).toHaveLength(1);
  await maintainStore(f.database, now + 600);
  expect(f.rows('hyperv_uv_attempts')).toEqual([]);
  await maintainStore(f.database, now + 86399);
  expect(f.rows('hyperv_user_verifications')).toHaveLength(1);
  await maintainStore(f.database, now + 86400);
  expect(f.rows('hyperv_user_verifications')).toEqual([]);
});
