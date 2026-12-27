import type { DatabaseSync } from 'node:sqlite';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { signatureBase } from '@mitomein/http-message-signatures';
import { parseDictionary } from '@mitomein/structured-fields';
import type { CliLoginDependencies } from '../src/http/cli-login.js';
import { CliLoginStore } from '../src/store/cli-login.js';
import { ConsoleLoginStore } from '../src/store/login.js';
import { createBroker } from '../src/app.js';

const origin = 'https://broker.example', initialTime = 2_000_000_000;
// Session lifetimes are explicit synthetic values, not production decisions.
const lifetimes = { loginLifetimeSeconds: 600, cliSessionLifetimeSeconds: 450, workloadSessionLifetimeSeconds: 300 };
const signature = { publicOrigin: origin, clockSkewSeconds: 0, maxValiditySeconds: 60 };
let keys: { pair: CryptoKeyPair; jwk: JsonWebKey; thumbprint: string }[];
const databases: DatabaseSync[] = [];
beforeAll(async () => {
  keys = await Promise.all([0, 1, 2].map(async () => {
    const pair = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair;
    const exported = await crypto.subtle.exportKey('jwk', pair.publicKey) as Record<string, unknown>;
    const jwk = { kty: exported['kty'], alg: exported['alg'], pub: exported['pub'] } as JsonWebKey;
    return { pair, jwk, thumbprint: await jwkThumbprint(jwk) };
  }));
});
afterEach(() => { for (const db of databases.splice(0)) db.close(); });
async function signed(path: string, body: unknown, key = 0, time = initialTime, nonce: string = crypto.randomUUID()) {
  const method = body === undefined ? 'GET' : 'POST';
  const text = JSON.stringify(body), headers = new Headers(body === undefined ? {} : { 'Content-Type': 'application/json' });
  if (text !== undefined) headers.set('Content-Digest', `sha-256=:${Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))).toString('base64')}:`);
  const components = ['@method', '@target-uri', ...(text === undefined ? [] : ['content-digest'])];
  const input = `sig1=(${components.map(component => `"${component}"`).join(' ')});created=${time};expires=${time + 60};nonce="${nonce}";keyid="${keys[key]!.thumbprint}";alg="ml-dsa-65";tag="mitomein-v1"`;
  const selected = parseDictionary(input)[0]![1];
  if (selected.kind !== 'inner-list') throw new Error('invalid test signature');
  const base = signatureBase({ method, url: origin + path, headers }, components, selected)!;
  const sig = await crypto.subtle.sign('ML-DSA-65', keys[key]!.pair.privateKey, new TextEncoder().encode(base));
  headers.set('Signature-Input', input); headers.set('Signature', `sig1=:${Buffer.from(sig).toString('base64')}:`);
  return new Request(origin + path, { method, ...(text === undefined ? {} : { body: text }), headers });
}
interface Started { loginId: string; verificationUrl: string; confirmationCode: string; expiresAt: number; pollIntervalSeconds: number }
async function fixture(patch: Partial<CliLoginDependencies> = {}) {
  const db = migratedSqlite(); databases.push(db);
  const database = sqliteAdapter(db), humans = new ConsoleLoginStore(database), store = new CliLoginStore(database);
  const controls = { time: initialTime };
  const tokens = ['a'.repeat(43), 'b'.repeat(43)];
  const { hashCredential } = await import('../src/store/login.js');
  for (const [i, human] of ['human'].entries()) {
    db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run(human, 'https://op.test', human);
    await humans.createSession({ id: human + '-console', humanId: human, expiresAt: initialTime + 1200 }, await hashCredential(tokens[i]!));
  }
  const deps = { config: { consoleOrigin: origin }, signature, lifetimes, store, now: () => controls.time, ...patch };
  const broker = createBroker({ database, signature: deps.signature, now: deps.now,
    ...(deps.config ? { consoleLogin: { issuer: 'https://op.test', clientId: 'test-client', clientSecret: 'synthetic-secret',
      hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: deps.config.consoleOrigin,
      sessionLifetimeSeconds: 1200, loginLifetimeSeconds: 120 } } : {}),
    ...(deps.lifetimes ? { cliLogin: deps.lifetimes } : {}),
  });
  const handlers = { create: (request: Request) => broker.fetch(request), session: (request: Request, _id: string) => broker.fetch(request) };
  const console = { detail: (request: Request, _id: string) => broker.fetch(request), decision: (request: Request, _id: string) => broker.fetch(request) };
  async function begin(key = 0) {
    const response = await handlers.create(await signed('/v1/cli-logins', { publicKey: keys[key]!.jwk, label: 'ssh host' }, key, controls.time));
    expect(response.status).toBe(201);
    return await response.json() as Started;
  }
  function browser(id: string, body?: unknown, human = 0, csrf = true) {
    return new Request(`${origin}/v1/console/cli-logins/${id}${body === undefined ? '' : '/decision'}`, {
      method: body === undefined ? 'GET' : 'POST', headers: { Cookie: `__Host-mitomein-session=${tokens[human]}`,
        ...(body === undefined ? {} : { 'Content-Type': 'application/json', ...(csrf ? { Origin: origin } : {}) }) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
  }
  const decision = (login: Started, code = login.confirmationCode, human = 0) =>
    console.decision(browser(login.loginId, { decision: 'approve', confirmationCode: code }, human), login.loginId);
  const poll = async (login: Started, key = 0) => handlers.session(await signed(`/v1/cli-logins/${login.loginId}/session`, {}, key, controls.time), login.loginId);
  return { db, store, broker, controls, handlers, console, begin, browser, decision, poll };
}
function count(db: DatabaseSync, table: string) { return db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n']; }
function noCliSessions(db: DatabaseSync) {
  expect(db.prepare("SELECT count(*) AS n FROM human_sessions WHERE kind = 'cli'").get()!['n']).toBe(0);
  expect(count(db, 'workload_sessions')).toBe(0);
}

describe('production-routed remote CLI pairing', () => {
  it('creates an unguessable URL and code, shows only initiation facts, and atomically starts both sessions', async () => {
    const f = await fixture(), a = await f.begin();
    expect(a.loginId).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(a.verificationUrl).toBe(`${origin}/#cli-login=${a.loginId}`);
    expect(a.confirmationCode).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    expect(a.expiresAt).toBe(initialTime + 600); expect(a.pollIntervalSeconds).toBe(5);
    const detail = await f.console.detail(f.browser(a.loginId), a.loginId);
    expect(detail.status).toBe(200);
    expect(await detail.json()).toEqual({ label: 'ssh host', initiatorIp: null, initiatorCountry: null,
      createdAt: initialTime, expiresAt: initialTime + 600, sessionLifetimeSeconds: 300, maxSessionHours: 0 });
    expect((await f.decision(a, a.confirmationCode.toLowerCase().replaceAll('-', ''))).status).toBe(200);
    noCliSessions(f.db);
    expect((await f.console.detail(f.browser(a.loginId), a.loginId)).status).toBe(404);
    const response = await f.poll(a);
    expect(response.status).toBe(201);
    const session = await response.json() as { humanSessionId: string; workloadSessionId: string; expiresAt: number };
    expect(session.expiresAt).toBe(initialTime + 300);
    expect(f.db.prepare('SELECT human_session_id FROM workload_sessions').get()).toEqual({ human_session_id: session.humanSessionId });
    expect(f.db.prepare("SELECT human_id, kind, expires_at FROM human_sessions WHERE kind = 'cli'").get())
      .toEqual({ human_id: 'human', kind: 'cli', expires_at: initialTime + 450 });
    expect(f.db.prepare('SELECT event, entity_id FROM audit_events ORDER BY rowid').all()).toEqual([
      { event: 'cli_login_approved', entity_id: a.loginId }, { event: 'cli_session_started', entity_id: session.workloadSessionId }]);
    expect((await f.poll(a)).status).toBe(409);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    for (const table of ['grants', 'issuances', 'permission_requests', 'decisions']) expect(count(f.db, table)).toBe(0);
    for (const row of f.db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all()) {
      const dump = JSON.stringify(f.db.prepare(`SELECT * FROM "${row['name']}"`).all());
      expect(dump).not.toContain(a.confirmationCode);
      expect(dump).not.toContain(a.confirmationCode.replaceAll('-', ''));
    }
    expect((await f.handlers.create(await signed('/v1/cli-logins', { publicKey: keys[0]!.jwk, label: 'again' }))).status).toBe(409);
    const current = await f.broker.fetch(await signed('/v1/session', undefined));
    expect(current.status).toBe(200);
    expect(await current.json()).toEqual({ workloadSessionId: session.workloadSessionId, humanSessionId: session.humanSessionId,
      humanId: 'human', keyThumbprint: keys[0]!.thumbprint, expiresAt: session.expiresAt });
  });

  it.each([1, 6, 24])('fixes an explicit %i-hour choice to both session expiries', async hours => {
    const settings = { ...lifetimes, cliSessionLifetimeSeconds: 21600, workloadSessionLifetimeSeconds: 21600, maxSessionHours: 24 };
    const f = await fixture({ lifetimes: settings }), a = await f.begin();
    const detail = await f.console.detail(f.browser(a.loginId), a.loginId);
    expect(await detail.json()).toMatchObject({ sessionLifetimeSeconds: 21600, maxSessionHours: 24 });
    expect((await f.console.decision(f.browser(a.loginId, { decision: 'approve', confirmationCode: a.confirmationCode, sessionHours: hours }), a.loginId)).status).toBe(200);
    expect((await f.store.find(a.loginId))?.approvedWorkloadLifetimeSeconds).toBe(hours * 3600);
    // Changing defaults or the explicit-selection ceiling must not reinterpret an approval.
    settings.cliSessionLifetimeSeconds = 3600; settings.workloadSessionLifetimeSeconds = 3600; settings.maxSessionHours = 1;
    f.controls.time += 10;
    const response = await f.poll(a);
    expect(response.status).toBe(201);
    expect(await response.json()).toMatchObject({ expiresAt: initialTime + 10 + hours * 3600 });
    expect(f.db.prepare("SELECT expires_at FROM human_sessions WHERE kind = 'cli'").get()).toEqual({ expires_at: initialTime + 10 + hours * 3600 });
    expect(f.db.prepare('SELECT expires_at FROM workload_sessions').get()).toEqual({ expires_at: initialTime + 10 + hours * 3600 });
    expect(count(f.db, 'grants')).toBe(0); expect(count(f.db, 'issuances')).toBe(0);
    expect(() => f.db.exec('UPDATE cli_logins SET approved_workload_lifetime_seconds = 3601')).toThrow();
  });

  it('keeps omitted durations at the legacy defaults even when 24 hours are enabled', async () => {
    const f = await fixture({ lifetimes: { ...lifetimes, maxSessionHours: 24 } }), a = await f.begin();
    expect((await f.decision(a)).status).toBe(200);
    expect((await f.poll(a)).status).toBe(201);
    expect(f.db.prepare("SELECT expires_at FROM human_sessions WHERE kind = 'cli'").get()).toEqual({ expires_at: initialTime + 450 });
    expect(f.db.prepare('SELECT expires_at FROM workload_sessions').get()).toEqual({ expires_at: initialTime + 300 });
  });

  it.each([0, 25, -1, 1.5, '6', null, true, {}, []])('rejects invalid explicit duration %j without recording approval or a wrong code', async sessionHours => {
    const f = await fixture({ lifetimes: { ...lifetimes, maxSessionHours: 24 } }), a = await f.begin();
    expect((await f.console.decision(f.browser(a.loginId, { decision: 'approve', confirmationCode: 'wrong', sessionHours }), a.loginId)).status).toBe(400);
    expect(await f.store.find(a.loginId)).toMatchObject({ approvedAt: null, failedAttempts: 0, approvedCliLifetimeSeconds: null });
    noCliSessions(f.db);
  });

  it('does not open longer selections without the operator opting in', async () => {
    const f = await fixture({ lifetimes: { ...lifetimes, cliSessionLifetimeSeconds: 21600, workloadSessionLifetimeSeconds: 21600 } }), a = await f.begin();
    expect(await (await f.console.detail(f.browser(a.loginId), a.loginId)).json()).toMatchObject({ maxSessionHours: 6 });
    expect((await f.console.decision(f.browser(a.loginId, { decision: 'approve', confirmationCode: a.confirmationCode, sessionHours: 7 }), a.loginId)).status).toBe(400);
    expect((await f.console.decision(f.browser(a.loginId, { decision: 'deny', sessionHours: 24 }), a.loginId)).status).toBe(400);
    expect((await f.decision(a)).status).toBe(200);
  });

  it('resolves conflicting duration approvals once without replacing the winning duration', async () => {
    const f = await fixture({ lifetimes: { ...lifetimes, maxSessionHours: 24 } }), a = await f.begin();
    const responses = await Promise.all([1, 24].map(sessionHours => f.console.decision(f.browser(a.loginId,
      { decision: 'approve', confirmationCode: a.confirmationCode, sessionHours }), a.loginId)));
    expect(responses.map(r => r.status).sort()).toEqual([200, 409]);
    const winning = responses[0]!.status === 200 ? 3600 : 86400;
    expect((await f.store.find(a.loginId))?.approvedCliLifetimeSeconds).toBe(winning);
    expect((await f.poll(a)).status).toBe(201);
    expect(f.db.prepare('SELECT expires_at FROM workload_sessions').get()).toEqual({ expires_at: initialTime + winning });
  });

  it('rejects substituted keys, missing signatures and tampered bodies', async () => {
    const f = await fixture(), body = { publicKey: keys[1]!.jwk, label: 'host' };
    expect((await f.handlers.create(await signed('/v1/cli-logins', body))).status).toBe(401);
    const req = await signed('/v1/cli-logins', { ...body, publicKey: keys[0]!.jwk });
    expect((await f.handlers.create(new Request(req.url, { method: 'POST', headers: req.headers, body: JSON.stringify(body) }))).status).toBe(401);
    expect((await f.handlers.create(new Request(origin + '/v1/cli-logins', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }))).status).toBe(401);
    expect(count(f.db, 'cli_logins')).toBe(0);
  });

  it.each(['', 'a'.repeat(65), 'host\n', '\t', '日本語'])('rejects invalid label %j', async label => {
    const f = await fixture();
    expect((await f.handlers.create(await signed('/v1/cli-logins', { publicKey: keys[0]!.jwk, label }))).status).toBe(400);
  });
  it('rejects unknown members and initiation replay races', async () => {
    const f = await fixture(), body = { publicKey: keys[0]!.jwk, label: 'host' };
    expect((await f.handlers.create(await signed('/v1/cli-logins', { ...body, extra: 1 }))).status).toBe(400);
    expect((await f.handlers.create(await signed('/v1/cli-logins', { ...body, publicKey: { ...body.publicKey, extra: 1 } }))).status).toBe(400);
    const requests = await Promise.all([0, 1].map(() => signed('/v1/cli-logins', body, 0, initialTime, 'fixed-nonce')));
    expect((await Promise.all(requests.map(r => f.handlers.create(r)))).map(r => r.status).sort()).toEqual([201, 409]);
  });

  it('enforces polling interval and key authentication before revealing state', async () => {
    const f = await fixture(), a = await f.begin();
    expect((await f.poll(a, 1)).status).toBe(401);
    const pending = await f.poll(a); expect(pending.status).toBe(202);
    expect(await pending.json()).toEqual({ status: 'pending', retryAfterSeconds: 5 });
    const fast = await f.poll(a); expect(fast.status).toBe(429); expect(fast.headers.get('Retry-After')).toBe('5');
    f.controls.time += 4;
    expect((await f.poll(a)).headers.get('Retry-After')).toBe('1');
    f.controls.time += 1;
    expect((await f.poll(a)).status).toBe(202); noCliSessions(f.db);
    expect((await f.decision(a)).status).toBe(200);
    expect((await f.poll(a)).status).toBe(429);
    f.controls.time += 5; expect((await f.poll(a)).status).toBe(201);
    expect((await f.poll(a, 1)).status).toBe(401);
  });

  it('locks at the fifth wrong code with one atomic audit and cannot be repaired', async () => {
    const f = await fixture(), a = await f.begin();
    for (let i = 0; i < 5; i++) expect((await f.decision(a, 'INVALID!')).status).toBe(422);
    expect((await f.decision(a)).status).toBe(404);
    expect((await f.console.detail(f.browser(a.loginId), a.loginId)).status).toBe(404);
    expect((await f.poll(a)).status).toBe(401); noCliSessions(f.db);
    expect(f.db.prepare('SELECT failed_attempts, locked_at FROM cli_logins').get()).toEqual({ failed_attempts: 5, locked_at: initialTime });
    expect(f.db.prepare('SELECT event FROM audit_events').all()).toEqual([{ event: 'cli_login_locked' }]);
  });

  it.each(['approve', 'deny', 'lock'])('rolls back %s if its audit insert fails', async transition => {
    const f = await fixture(), a = await f.begin();
    if (transition === 'lock') for (let i = 0; i < 4; i++) await f.decision(a, 'wrong');
    f.db.exec("CREATE TRIGGER simulated_failure BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT, 'storage failure'); END;");
    const response = transition === 'deny'
      ? await f.console.decision(f.browser(a.loginId, { decision: 'deny' }), a.loginId)
      : await f.decision(a, transition === 'lock' ? 'wrong' : a.confirmationCode);
    expect(response.status).toBe(503);
    const row = await f.store.find(a.loginId);
    expect(row?.approvedAt).toBeNull(); expect(row?.deniedAt).toBeNull(); expect(row?.lockedAt).toBeNull();
    expect(row?.failedAttempts).toBe(transition === 'lock' ? 4 : 0);
    expect(count(f.db, 'audit_events')).toBe(0); noCliSessions(f.db);
  });

  it('allows only one session to win simultaneous approval', async () => {
    const f = await fixture(), a = await f.begin();
    expect((await Promise.all([f.decision(a), f.decision(a)])).map(r => r.status).sort()).toEqual([200, 409]);
    expect(count(f.db, 'audit_events')).toBe(1);
    expect((await f.poll(a)).status).toBe(201);
    expect(count(f.db, 'workload_sessions')).toBe(1);
  });

  it.each(['deny', 'expire', 'consume'])('refuses approval and detail after %s', async mode => {
    const f = await fixture(), a = await f.begin();
    if (mode === 'deny') {
      expect((await f.console.decision(f.browser(a.loginId, { decision: 'deny' }), a.loginId)).status).toBe(200);
      expect(f.db.prepare('SELECT event FROM audit_events').all()).toEqual([{ event: 'cli_login_denied' }]);
    }
    if (mode === 'expire') f.controls.time += 600;
    if (mode === 'consume') { await f.decision(a); expect((await f.poll(a)).status).toBe(201); }
    expect((await f.decision(a)).status).toBe(mode === 'deny' ? 409 : 404);
    expect((await f.console.detail(f.browser(a.loginId), a.loginId)).status).toBe(404);
    expect((await f.poll(a)).status).toBe(mode === 'consume' ? 409 : 401);
    if (mode !== 'consume') noCliSessions(f.db);
  });

  it('requires a Console session and CSRF guard for decisions', async () => {
    const f = await fixture(), a = await f.begin();
    expect((await f.console.decision(f.browser(a.loginId, { decision: 'deny' }, 0, false), a.loginId)).status).toBe(403);
    const req = f.browser(a.loginId, { decision: 'deny' }); req.headers.delete('Cookie');
    expect((await f.console.decision(req, a.loginId)).status).toBe(401);
    expect((await f.console.detail(new Request(origin + '/v1/console/cli-logins/' + a.loginId), a.loginId)).status).toBe(401);
    noCliSessions(f.db); expect(count(f.db, 'audit_events')).toBe(0);
  });

  it.each(['zero', 'multiple', 'different'])('fails closed for %s registered Humans at approval and establishment', async scenario => {
    for (const stage of ['approval', 'establishment']) {
      const f = await fixture(), a = await f.begin();
      if (stage === 'establishment') expect((await f.decision(a)).status).toBe(200);
      if (scenario !== 'multiple') f.db.exec("PRAGMA foreign_keys = OFF; DELETE FROM humans; PRAGMA foreign_keys = ON;");
      if (scenario !== 'zero') f.db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('other', 'https://op.test', 'other');
      expect((stage === 'approval' ? await f.decision(a) : await f.poll(a)).status).toBe(401);
      expect(await f.store.approve(a.loginId, (await f.store.find(a.loginId))!.confirmationHash,
        'human', 'human-console', initialTime, 450, 300)).toBe(false);
      noCliSessions(f.db);
      const row = await f.store.find(a.loginId);
      expect(row?.consumedAt).toBeNull();
      if (stage === 'approval') expect(row?.approvedAt).toBeNull();
    }
  });

  it.each(['zero', 'multiple', 'different'])('rejects existing CLI sessions after registration becomes %s', async scenario => {
    const f = await fixture(), a = await f.begin();
    expect((await f.decision(a)).status).toBe(200);
    expect((await f.poll(a)).status).toBe(201);
    if (scenario !== 'multiple') f.db.exec('PRAGMA foreign_keys = OFF; DELETE FROM humans; PRAGMA foreign_keys = ON;');
    if (scenario !== 'zero') f.db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('other', 'https://op.test', 'other');
    expect((await f.broker.fetch(await signed('/v1/session', undefined))).status).toBe(401);
  });

  it('does not bind the same key twice when approved procedures race', async () => {
    const f = await fixture(), a = await f.begin(), b = await f.begin();
    await f.decision(a); await f.decision(b);
    expect((await Promise.all([f.poll(a), f.poll(b)])).map(r => r.status).sort()).toEqual([201, 401]);
    expect(count(f.db, 'workload_sessions')).toBe(1);
  });

  it.each(['human_sessions', 'workload_sessions', 'audit_events'])('rolls back establishment if %s fails', async table => {
    const f = await fixture(), a = await f.begin(); await f.decision(a);
    f.db.exec(`CREATE TRIGGER simulated_failure BEFORE INSERT ON ${table} BEGIN SELECT RAISE(ABORT, 'storage failure'); END;`);
    expect((await f.poll(a)).status).toBe(503); noCliSessions(f.db);
    expect((await f.store.find(a.loginId))?.consumedAt).toBeNull();
    expect(count(f.db, 'audit_events')).toBe(1);
    f.db.exec('DROP TRIGGER simulated_failure'); f.controls.time += 5;
    expect((await f.poll(a)).status).toBe(201);
  });

  it('retains only trusted-edge initiation metadata, never a body-supplied origin', async () => {
    const f = await fixture();
    const request = await signed('/v1/cli-logins', { publicKey: keys[0]!.jwk, label: 'unverified host' });
    request.headers.set('CF-Connecting-IP', '192.0.2.1'); request.headers.set('CF-IPCountry', 'JP');
    const response = await f.handlers.create(request);
    expect(response.status).toBe(201);
    const a = await response.json() as Started;
    const detail = await f.console.detail(f.browser(a.loginId), a.loginId);
    expect(await detail.json()).toMatchObject({ label: 'unverified host', initiatorIp: '192.0.2.1', initiatorCountry: 'JP' });
  });

  it('makes initiation and final transition bindings immutable', async () => {
    const f = await fixture(), a = await f.begin();
    for (const sql of ["public_key = '{}'", "key_thumbprint = 'other'", "label = 'other'", "initiator_ip = 'other'",
      "initiator_country = 'other'", 'created_at = 0', 'expires_at = expires_at + 1', "confirmation_hash = 'other'"]) {
      expect(() => f.db.exec(`UPDATE cli_logins SET ${sql}`)).toThrow();
    }
    await f.decision(a);
    for (const sql of ["human_id = 'other'", "approver_session_id = 'other-console'", 'approved_at = NULL']) {
      expect(() => f.db.exec(`UPDATE cli_logins SET ${sql}`)).toThrow();
    }
    await f.poll(a);
    for (const sql of ['consumed_at = NULL', "human_session_id = 'other'", "workload_session_id = 'other'",
      'session_expires_at = 0', 'workload_expires_at = 0']) expect(() => f.db.exec(`UPDATE cli_logins SET ${sql}`)).toThrow();
    const b = await f.begin(1); await f.console.decision(f.browser(b.loginId, { decision: 'deny' }), b.loginId);
    expect(() => f.db.prepare('UPDATE cli_logins SET denied_at = NULL WHERE id = ?').run(b.loginId)).toThrow();
    const c = await f.begin(2); for (let i = 0; i < 5; i++) await f.decision(c, 'bad');
    expect(() => f.db.prepare('UPDATE cli_logins SET locked_at = NULL WHERE id = ?').run(c.loginId)).toThrow();
  });

  it.each([{ config: undefined }, { lifetimes: undefined }, { signature: undefined },
    ...Object.keys(lifetimes).flatMap(key => [undefined, 0, -1, 1.5, Number.MAX_SAFE_INTEGER].map(value => ({ lifetimes: { ...lifetimes, [key]: value } }))),
    { lifetimes: { ...lifetimes, workloadSessionLifetimeSeconds: 451 } },
  ])('fails closed for missing or invalid configuration %j', async patch => {
    const f = await fixture(patch as Partial<CliLoginDependencies>), id = 'a'.repeat(43);
    const responses = [await f.handlers.create(await signed('/v1/cli-logins', {})),
      await f.handlers.session(await signed(`/v1/cli-logins/${id}/session`, {}), id),
      await f.console.detail(f.browser(id), id), await f.console.decision(f.browser(id, { decision: 'deny' }), id)];
    expect(responses.map(r => r.status)).toEqual([503, 503, 503, 503]); noCliSessions(f.db);
  });

  it('keeps pairing unavailable without injected dependencies and removed prototype paths unreachable', async () => {
    const broker = createBroker(), id = 'a'.repeat(43);
    for (const [method, path] of [['POST', '/v1/cli-logins'], ['GET', `/v1/console/cli-logins/${id}`],
      ['POST', `/v1/console/cli-logins/${id}/decision`], ['POST', `/v1/cli-logins/${id}/session`]] as const) {
      expect((await broker.fetch(new Request(origin + path, { method }))).status).toBe(503);
    }
    for (const [method, path] of [['GET', `/v1/cli-logins/${id}/start`], ['GET', '/v1/cli-logins/callback'], ['POST', '/v1/sessions']] as const) {
      expect((await broker.fetch(new Request(origin + path, { method }))).status).toBe(404);
    }
  });
});
