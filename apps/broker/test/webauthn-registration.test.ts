import { createHash, createSign, generateKeyPairSync } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeAll, expect, it } from 'vitest';
import { createBroker } from '../src/app.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import { maintainStore } from '../src/store/maintenance.js';
import { consoleConfig } from './e2e/worker.js';
import { createFakeOp, createOpKey } from './support/fake-op.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

// The product router with a synthetic OP and a software key. No browser and no Windows Hello.
const origin = consoleConfig.consoleOrigin, now = 1_800_000_000, base = '/v1/console/webauthn/registrations';
const sha256 = (value: string | Buffer) => createHash('sha256').update(value).digest();
let opKey: Awaited<ReturnType<typeof createOpKey>>;
beforeAll(async () => { opKey = await createOpKey('op-key'); });
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

const UP_UV = 0x05, AT = 0x40, BE = 0x08;
function softwareKey(credentialId = crypto.getRandomValues(Buffer.alloc(32)), pair = generateKeyPairSync('ec', { namedCurve: 'P-256' })) {
  const jwk = pair.publicKey.export({ format: 'jwk' }), id = credentialId.toString('base64url');
  const x = Buffer.from(jwk.x!, 'base64url'), y = Buffer.from(jwk.y!, 'base64url');
  const authData = (flags: number, rest = Buffer.alloc(0)) =>
    Buffer.concat([sha256(new URL(origin).hostname), Buffer.of(flags, 0, 0, 0, 0), rest]);
  const client = (type: string, challenge: string) => Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  return {
    id, pair, publicKey: Buffer.concat([Buffer.of(4), x, y]),
    create(challenge: string, extra = 0) {
      const attested = Buffer.concat([Buffer.alloc(16), Buffer.of(0, credentialId.length), credentialId,
        Buffer.from('a5010203262001215820', 'hex'), x, Buffer.from('225820', 'hex'), y]);
      return { id, response: { clientDataJSON: client('webauthn.create', challenge).toString('base64url'),
        authenticatorData: authData(UP_UV | AT | extra, attested).toString('base64url') } };
    },
    get(challenge: string, flags = UP_UV) {
      const data = authData(flags), clientData = client('webauthn.get', challenge);
      const signature = createSign('sha256').update(Buffer.concat([data, sha256(clientData)])).sign(pair.privateKey);
      return { id, response: { clientDataJSON: clientData.toString('base64url'), authenticatorData: data.toString('base64url'),
        signature: signature.toString('base64url') } };
    },
  };
}

async function fixture() {
  const db = migratedSqlite(); databases.push(db);
  const database = sqliteAdapter(db), humans = new ConsoleLoginStore(database), op = createFakeOp(consoleConfig, now, opKey, [`${origin}/v1/console/callback`]);
  op.controls.metadata = { token_endpoint_auth_methods_supported: ['client_secret_post'] };
  db.prepare("INSERT INTO humans VALUES ('human', ?, 'stable-subject')").run(consoleConfig.issuer);
  const session = async (name: string) => {
    await humans.createSession({ id: name, humanId: 'human', expiresAt: now + 3600 }, await hashCredential(name.padEnd(43, 's')));
    return `__Host-mitomein-session=${name.padEnd(43, 's')}`;
  };
  const broker = createBroker({ database, consoleLogin: consoleConfig, now: () => op.controls.time, fetch: op.fetch });
  const cookieOf = (response: Response) => response.headers.getSetCookie().find(c => c.startsWith('__Host-mitomein-webauthn='))!.split(';')[0]!;
  const send = (path: string, cookie: string, body?: unknown) => broker.fetch(new Request(origin + path, body === undefined ? { headers: { Cookie: cookie } }
    : { method: 'POST', headers: { Cookie: cookie, Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }));
  const post = async <T>(path: string, cookie: string, body: unknown) => {
    const response = await send(base + path, cookie, body);
    return { status: response.status, response, body: await response.json() as T };
  };
  const own = await session('own');
  const start = async (cookie = own) => {
    const { status, body, response } = await post<{ id: string; options: { challenge: string; user: { name: string; displayName: string } } }>('/attempts', cookie, {});
    expect(status).toBe(201);
    // Distinguishes keys left on the device by their start time, without naming the Human.
    expect(body.options.user).toMatchObject({ name: 'Mitomein 2027-01-15T08:00:00Z', displayName: 'Mitomein 2027-01-15T08:00:00Z' });
    return { id: body.id, challenge: body.options.challenge, binding: cookieOf(response), response };
  };
  /** Up to the OP's redirect back; the callback itself is left to the caller. */
  const authorize = async (key = softwareKey(), cookie = own) => {
    const attempt = await start(cookie);
    const { status, body } = await post<{ authorizeUrl: string; fingerprint: string }>('/authorizations', `${cookie}; ${attempt.binding}`,
      { id: attempt.id, credential: key.create(attempt.challenge) });
    expect(status).toBe(200);
    const redirect = await op.fetch(body.authorizeUrl);
    return { ...attempt, key, authorizeUrl: new URL(body.authorizeUrl), fingerprint: body.fingerprint,
      callback: new URL(redirect.headers.get('Location')!) };
  };
  /** The Strict session cookie may be absent on return from the OP, so only the Lax one is sent. */
  const callback = (url: URL, cookie: string) => send(url.pathname + url.search, cookie);
  const confirmable = async (key = softwareKey(), cookie = own) => {
    const attempt = await authorize(key, cookie);
    expect((await callback(attempt.callback, attempt.binding)).status).toBe(302);
    const both = `${cookie}; ${attempt.binding}`, issued = await post<{ options: { challenge: string } }>('/challenges', both, {});
    expect(issued.status).toBe(200);
    return { ...attempt, both, challenge: issued.body.options.challenge };
  };
  const register = (id: string, cookie: string, credential: unknown) => post<{ id: string }>('', cookie, { id, confirmed: true, credential });
  const rows = (table: string) => db.prepare(`SELECT * FROM ${table}`).all();
  return { db, database, humans, op, own, session, send, post, start, authorize, callback, confirmable, register, rows };
}

it('registers only the key fixed before authorization, after the original browser and session confirm with UV', async () => {
  const f = await fixture(), key = softwareKey(), a = await f.authorize(key);
  expect(a.response.headers.getSetCookie()).toEqual([expect.stringMatching(/; Path=\/; Secure; HttpOnly; SameSite=Lax; Max-Age=600$/)]);
  expect(a.fingerprint).toBe(sha256(key.publicKey).toString('hex'));
  expect(a.authorizeUrl.searchParams.get('state')).toMatch(/^webauthn-registration\.[A-Za-z0-9_-]{43}$/);
  const both = `${f.own}; ${a.binding}`;
  // Neither the fixed key nor an unfinished authorization can be used early.
  expect((await f.post('/challenges', both, {})).status).toBe(409);
  expect((await f.post('/authorizations', both, { id: a.id, credential: softwareKey().create(a.challenge) })).status).toBe(409);

  const sessions = f.rows('human_sessions');
  const returned = await f.callback(a.callback, a.binding);
  expect([returned.status, returned.headers.get('Location'), returned.headers.getSetCookie()]).toEqual([302, '/webauthn', []]);
  expect(f.rows('human_sessions')).toEqual(sessions);
  expect(f.rows('webauthn_registrations')).toEqual([]);
  expect(f.rows('webauthn_registration_attempts')).toMatchObject([{ nonce: null, code_verifier: null }]);

  const other = await f.session('other'), foreign = await f.start(other);
  const issued = await f.post<{ options: { challenge: string }; fingerprint: string }>('/challenges', both, {});
  expect(issued.body.fingerprint).toBe(a.fingerprint);
  const signed = key.get(issued.body.options.challenge);
  // Without the original session, or without the original browser binding, the signature is worthless.
  for (const cookie of [`${other}; ${a.binding}`, f.own, `${f.own}; ${foreign.binding}`]) {
    expect((await f.register(a.id, cookie, signed)).status).toBe(409);
  }
  expect((await f.register(a.id, a.binding, signed)).status).toBe(401);
  expect((await f.post('', both, { id: a.id, confirmed: false, credential: signed })).status).toBe(400);
  // Another key, no UV, a syncable key, or an earlier challenge.
  for (const bad of [{ ...softwareKey().get(issued.body.options.challenge), id: key.id }, key.get(issued.body.options.challenge, 0x01),
    key.get(issued.body.options.challenge, UP_UV | BE), key.get(a.challenge)]) {
    expect((await f.register(a.id, both, bad)).status).toBe(409);
  }
  const results = await Promise.all(Array.from({ length: 8 }, () => f.register(a.id, both, signed)));
  expect(results.map(r => r.status).sort()).toEqual([201, ...Array(7).fill(409)]);
  const id = results.find(r => r.status === 201)!.body.id;
  // Success ends every attempt, including the other session's, and grants nothing.
  expect(f.rows('webauthn_registration_attempts')).toEqual([]);
  expect(await (await f.send(base, f.own)).json()).toEqual({ registrations: [{ id, fingerprint: a.fingerprint, createdAt: now, revokedAt: null }] });
  expect(f.rows('audit_events').filter(row => row['entity_id'] === id)).toMatchObject([{ event: 'webauthn_registered', occurred_at: now }]);
  for (const table of ['delegation_policies', 'grants', 'issuances']) expect(f.rows(table)).toEqual([]);
  expect((await f.post('/attempts', f.own, {})).status).toBe(409);
});

it('keeps the callback bound to its purpose, browser, identity, session and single use', async () => {
  const f = await fixture();
  const refused = async (change: (a: Awaited<ReturnType<typeof f.authorize>>) => Promise<string | void> | string | void, spent = true) => {
    const a = await f.authorize(), before = f.rows('human_sessions').length, cookie = await change(a) ?? a.binding;
    const response = await f.callback(a.callback, cookie);
    // Only a spent attempt returns to the page, with nothing from the OP in the URL.
    expect([response.status, response.headers.get('Location'), response.headers.get('Cache-Control')])
      .toEqual(spent ? [302, '/webauthn?authorization=failed', 'no-store'] : [401, null, 'no-store']);
    // The cookie may already belong to a newer attempt.
    expect(response.headers.getSetCookie()).toEqual([]);
    expect(f.rows('human_sessions')).toHaveLength(before);
    expect(f.db.prepare('SELECT count(*) AS n FROM webauthn_registration_attempts WHERE id = ?').get(a.id)!['n']).toBe(spent ? 0 : 1);
    f.op.controls.claims = {}; f.op.controls.failToken = false; f.op.controls.time = now;
    return a;
  };
  await refused(a => { a.callback.searchParams.delete('code'); a.callback.searchParams.set('error', 'access_denied');
    a.callback.searchParams.set('error_uri', 'https://evil.test/'); });
  await refused(() => { f.op.controls.claims = { sub: 'someone-else' }; });
  await refused(() => { f.op.controls.claims = { nonce: 'other' }; });
  await refused(() => { f.op.controls.failToken = true; });
  await refused(async () => (await f.start()).binding, false);
  await refused(a => { a.callback.searchParams.append('state', a.callback.searchParams.get('state')!); }, false);
  await refused(() => { f.op.controls.time = now + 600; }, false);

  // Both purposes at once: neither handler may accept the other's state, even with every cookie present.
  const login = await f.send('/v1/console/login', ''), loginCookie = login.headers.getSetCookie()[0]!.split(';')[0]!;
  const loginCallback = new URL((await f.op.fetch(login.headers.get('Location')!)).headers.get('Location')!);
  const loginState = loginCallback.searchParams.get('state')!;
  await refused(a => { a.callback.searchParams.append('state', loginState); return `${a.binding}; ${loginCookie}`; }, false);
  await refused(a => { a.callback.searchParams.set('state', `webauthn-registration.${loginState}`); return `${a.binding}; ${loginCookie}`; }, false);
  const crossed = await f.authorize(), suffix = new URL(crossed.callback);
  suffix.searchParams.set('state', suffix.searchParams.get('state')!.slice('webauthn-registration.'.length));
  expect((await f.callback(suffix, `${crossed.binding}; ${loginCookie}`)).status).toBe(401);
  // Those attempts spent neither one.
  expect((await f.callback(loginCallback, loginCookie)).headers.get('Location')).toBe('/');
  const results = await Promise.all(Array.from({ length: 4 }, () => f.callback(crossed.callback, crossed.binding)));
  expect(results.map(r => r.status).sort()).toEqual([302, 401, 401, 401]);

  // A failed deletion leaves the outcome unconfirmed, so it is not reported as a failed authorization.
  const stuck = await f.authorize();
  stuck.callback.searchParams.set('error', 'access_denied');
  f.db.exec("CREATE TRIGGER reject_discard BEFORE DELETE ON webauthn_registration_attempts BEGIN SELECT RAISE(ABORT, 'injected'); END");
  expect((await f.callback(stuck.callback, stuck.binding)).status).toBe(503);
  f.db.exec('DROP TRIGGER reject_discard');

  // Logout during the round trip, although the callback request itself never carries the session.
  await refused(() => f.humans.revokeSession({ id: 'own', humanId: 'human', expiresAt: 0 }, now), false);
});

it('refuses a syncable or invalid key and an expired or logged-out confirmation', async () => {
  const f = await fixture(), a = await f.start(), key = softwareKey(), both = `${f.own}; ${a.binding}`;
  const offCurve = key.create(a.challenge), data = Buffer.from(offCurve.response.authenticatorData, 'base64url');
  data[data.length - 1]! ^= 1;
  for (const credential of [key.create(a.challenge, BE), key.create(a.challenge, BE | 0x10), key.create('x'.repeat(43)),
    { ...offCurve, response: { ...offCurve.response, authenticatorData: data.toString('base64url') } }, null]) {
    expect((await f.post('/authorizations', both, { id: a.id, credential })).status).toBe(409);
  }
  expect((await f.post('/authorizations', f.own, { id: a.id, credential: key.create(a.challenge) })).status).toBe(409);
  const c = await f.confirmable(key);
  f.op.controls.time = now + 600;
  expect((await f.register(c.id, c.both, key.get(c.challenge))).status).toBe(409);
  f.op.controls.time = now;
  await f.humans.revokeSession({ id: 'own', humanId: 'human', expiresAt: 0 }, now);
  expect((await f.register(c.id, c.both, key.get(c.challenge))).status).toBe(401);
  expect(f.rows('webauthn_registrations')).toEqual([]);
  // Expired attempts leave no key, nonce or verifier behind.
  await maintainStore(f.database, now + 599);
  expect(f.rows('webauthn_registration_attempts')).toHaveLength(2);
  await maintainStore(f.database, now + 600);
  expect(f.rows('webauthn_registration_attempts')).toEqual([]);
});

it('never registers a removed credential ID or key again, and keeps only hashes and who acted', async () => {
  const f = await fixture(), key = softwareKey(), c = await f.confirmable(key);
  const { body: { id } } = await f.register(c.id, c.both, key.get(c.challenge));
  expect((await f.post('/removals', f.own, { id, confirmed: false })).status).toBe(400);
  const removals = await Promise.all(Array.from({ length: 4 }, () => f.post('/removals', f.own, { id, confirmed: true })));
  expect(removals.map(r => r.status).sort()).toEqual([200, 409, 409, 409]);
  expect(f.rows('webauthn_registrations')).toEqual([{ id, human_id: 'human', credential_hash: sha256(key.id).toString('hex'),
    public_key_hash: c.fingerprint, credential_id: null, public_key: null, created_at: now, created_session_id: 'own',
    revoked_at: now, revoked_session_id: 'own' }]);
  expect(await (await f.send(base, f.own)).json()).toEqual({ registrations: [{ id, fingerprint: null, createdAt: now, revokedAt: now }] });
  for (const again of [softwareKey(Buffer.from(key.id, 'base64url')), softwareKey(undefined, key.pair)]) {
    const a = await f.start();
    expect((await f.post('/authorizations', `${f.own}; ${a.binding}`, { id: a.id, credential: again.create(a.challenge) })).status).toBe(409);
  }
  const record = `id, human_id, credential_hash, public_key_hash, credential_id, public_key, created_at, created_session_id`;
  for (const sql of [`DELETE FROM webauthn_registrations`, `UPDATE webauthn_registrations SET revoked_at = revoked_at + 1`,
    `INSERT OR REPLACE INTO webauthn_registrations (${record}) SELECT id, human_id, credential_hash, public_key_hash,
      '${key.id}', '${key.publicKey.toString('base64url')}', created_at, created_session_id FROM webauthn_registrations`]) {
    expect(() => f.db.exec(sql)).toThrow(/webauthn:/);
  }
  const next = await f.confirmable();
  // A failed audit leaves neither a registration nor a spent attempt.
  f.db.exec(`CREATE TRIGGER reject_audit BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'injected'); END`);
  expect((await f.register(next.id, next.both, next.key.get(next.challenge))).status).toBe(503);
  f.db.exec('DROP TRIGGER reject_audit');
  expect((await f.register(next.id, next.both, next.key.get(next.challenge))).status).toBe(201);
});
