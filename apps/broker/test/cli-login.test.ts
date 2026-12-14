import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { afterEach, beforeAll, describe, expect, it } from 'vitest';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { signatureBase } from '@mitomein/http-message-signatures';
import { parseDictionary } from '@mitomein/structured-fields';
import { s256CodeChallenge } from '@mitomein/pkce';
import { signJwt, type JwsSigningKey } from '@mitomein/jws';
import { createCliLoginPrototypeHandlers, type CliLoginPrototypeDependencies } from '../src/http/cli-login.js';
import { CliLoginStore } from '../src/store/cli-login.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import type { StoreDatabase } from '../src/store/index.js';
import { createBroker } from '../src/app.js';

const origin = 'https://broker.example', issuer = 'https://op.test', initialTime = 2_000_000_000;
// Explicit synthetic policy. These values are not production H2/H4/H5 decisions.
const config = { issuer, clientId: 'offline-client', clientSecret: 'synthetic-secret', hostedDomain: 'example.test',
  algorithms: ['RS256'] as const, consoleOrigin: origin, sessionLifetimeSeconds: 600, loginLifetimeSeconds: 120 };
const signature = { publicOrigin: origin, clockSkewSeconds: 0, maxValiditySeconds: 60 };
const verifier = 'a'.repeat(43);
let keys: { pair: CryptoKeyPair; jwk: JsonWebKey; thumbprint: string }[];
let opKey: JwsSigningKey, opJwk: JsonWebKey;
const databases: DatabaseSync[] = [];
beforeAll(async () => {
  keys = await Promise.all([0, 1, 2].map(async () => {
    const pair = await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair;
    const exported = await crypto.subtle.exportKey('jwk', pair.publicKey) as Record<string, unknown>;
    const jwk = { kty: exported['kty'], alg: exported['alg'], pub: exported['pub'] } as JsonWebKey;
    return { pair, jwk, thumbprint: await jwkThumbprint(jwk) };
  }));
  const pair = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256',
    modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['sign', 'verify']);
  opKey = { kid: 'offline-op', alg: 'RS256', privateKey: pair.privateKey };
  opJwk = { ...await crypto.subtle.exportKey('jwk', pair.publicKey), alg: 'RS256', kid: 'offline-op' } as JsonWebKey;
});
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

async function signed(path: string, body: unknown, key = 0, time = initialTime, nonce: string = crypto.randomUUID()) {
  const text = JSON.stringify(body), headers = new Headers({ 'Content-Type': 'application/json' });
  headers.set('Content-Digest', `sha-256=:${Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))).toString('base64')}:`);
  const components = ['@method', '@target-uri', 'content-digest'];
  const input = `sig1=("@method" "@target-uri" "content-digest");created=${time};expires=${time + 60};nonce="${nonce}";keyid="${keys[key]!.thumbprint}";alg="ml-dsa-65";tag="mitomein-v1"`;
  const selected = parseDictionary(input)[0]![1];
  if (selected.kind !== 'inner-list') throw new Error('invalid test signature');
  const base = signatureBase({ method: 'POST', url: origin + path, headers }, components, selected)!;
  const sig = await crypto.subtle.sign('ML-DSA-65', keys[key]!.pair.privateKey, new TextEncoder().encode(base));
  headers.set('Signature-Input', input); headers.set('Signature', `sig1=:${Buffer.from(sig).toString('base64')}:`);
  return new Request(origin + path, { method: 'POST', body: text, headers });
}

function fixture(patch: Partial<CliLoginPrototypeDependencies> = {}) {
  const db = new DatabaseSync(':memory:'); databases.push(db);
  const directory = new URL('../src/store/migrations/', import.meta.url);
  for (const name of readdirSync(directory).filter(n => n.endsWith('.sql')).sort()) db.exec(readFileSync(new URL(name, directory), 'utf8'));
  db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('human', issuer, 'registered');
  const database: StoreDatabase = { prepare(sql) {
    let values: (string | number | null)[] = [];
    return { bind(...v) { values = v; return this; }, async all<T>() { return { results: db.prepare(sql).all(...values) as T[] }; } };
  } };
  const controls = { time: initialTime, allowed: true, claims: {} as Record<string, unknown>, slow: false, fail: false, slowPolicy: false };
  const codes = new Map<string, URL>();
  const calls: string[] = [];
  const fetcher = async (url: string, init?: RequestInit) => {
    calls.push(url);
    expect(init?.redirect).toBe('manual'); expect(init?.cache).toBe('no-store');
    if (url === issuer + '/.well-known/openid-configuration') return Response.json({ issuer,
      authorization_endpoint: issuer + '/authorize', token_endpoint: issuer + '/token', jwks_uri: issuer + '/jwks',
      response_types_supported: ['code'], subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'], code_challenge_methods_supported: ['S256'] });
    if (url === issuer + '/jwks') return Response.json({ keys: [opJwk] });
    if (url === issuer + '/token') {
      if (controls.fail) throw new Error('synthetic-secret must not be returned');
      const body = new URLSearchParams(init?.body as string);
      const issued = codes.get(body.get('code')!); codes.delete(body.get('code')!);
      if (!issued || body.get('redirect_uri') !== issued.searchParams.get('redirect_uri')
        || await s256CodeChallenge(body.get('code_verifier')!) !== issued.searchParams.get('code_challenge')) return new Response(null, { status: 400 });
      if (controls.slow) controls.time += config.loginLifetimeSeconds;
      return Response.json({ id_token: await signJwt(opKey, 'JWT', { iss: issuer, sub: 'registered', aud: config.clientId,
        hd: config.hostedDomain, nonce: issued.searchParams.get('nonce'), iat: initialTime, exp: initialTime + 300,
        ...controls.claims }), access_token: 'ignored-op-access' });
    }
    throw new Error('Offline test forbids every other outbound URL');
  };
  const deps: CliLoginPrototypeDependencies = { testOnly: true, config, signature, workloadLifetimeSeconds: 300,
    codeLifetimeSeconds: 30, store: new CliLoginStore(database), humans: new ConsoleLoginStore(database),
    fetch: fetcher, now: () => controls.time, mayStartSession: async human => {
      if (controls.slowPolicy) controls.time += config.loginLifetimeSeconds;
      return human === 'human' && controls.allowed;
    }, ...patch };
  const handlers = createCliLoginPrototypeHandlers(deps);
  const request = (path: string, cookie?: string) => new Request(origin + path, { headers: cookie ? { Cookie: cookie } : {} });
  async function begin(key = 0, nonce?: string, redirectUri = 'http://127.0.0.1:43210/callback') {
    const body = { publicKey: keys[key]!.jwk, redirectUri, codeChallenge: await s256CodeChallenge(verifier) };
    const req = await signed('/v1/cli-logins', body, key, controls.time, nonce);
    const response = await handlers.create(req);
    expect(response.status).toBe(201);
    const { loginId, authorizationUrl } = await response.json() as { loginId: string; authorizationUrl: string };
    return { loginId, authorizationUrl, req };
  }
  async function start(id: string) {
    const response = await handlers.start(request(`/v1/cli-logins/${id}/start`), id);
    expect(response.status).toBe(302);
    const url = new URL(response.headers.get('Location')!);
    const cookie = response.headers.get('Set-Cookie')!.split(';')[0]!;
    const code = crypto.randomUUID(); codes.set(code, url);
    const callback = `/v1/cli-logins/callback?state=${url.searchParams.get('state')}&code=${code}`;
    return { callback, cookie, url, response };
  }
  async function authorize(key = 0) {
    const login = await begin(key), browser = await start(login.loginId);
    const response = await handlers.callback(request(browser.callback, browser.cookie));
    expect(response.status).toBe(302);
    const url = new URL(response.headers.get('Location')!);
    return { ...login, ...browser, code: url.searchParams.get('code')!, response };
  }
  async function redeem(loginId: string, code: string, key = 0, proof = verifier) {
    return handlers.session(await signed('/v1/sessions', { loginId, code, verifier: proof }, key, controls.time));
  }
  return { db, database, handlers, controls, calls, request, begin, start, authorize, redeem };
}
function count(db: DatabaseSync, table: string) { return db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n']; }
function noSessions(db: DatabaseSync) { expect(count(db, 'human_sessions')).toBe(0); expect(count(db, 'workload_sessions')).toBe(0); }

describe('unregistered offline CLI login/key-binding prototype (H3 not authorized)', () => {
  it('binds two independent keys and Principals to the same Human without creating a Grant', async () => {
    const f = fixture();
    const first = await f.authorize();
    noSessions(f.db);
    expect(first.response.headers.get('Location')).toMatch(/^http:\/\/127\.0\.0\.1:43210\/callback\?/);
    expect(first.response.headers.get('Cache-Control')).toBe('no-store');
    expect(first.response.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(first.cookie).toMatch(/^__Host-/);
    expect(first.url.searchParams.get('redirect_uri')).toBe(origin + '/v1/cli-logins/callback');
    expect(first.url.searchParams.get('code_challenge_method')).toBe('S256');
    const dump = JSON.stringify(f.db.prepare('SELECT * FROM cli_logins').all());
    for (const secret of [first.code, first.cookie.split('=')[1]!, first.url.searchParams.get('state')!,
      first.url.searchParams.get('nonce')!, verifier, config.clientSecret, 'ignored-op-access']) expect(dump).not.toContain(secret);
    expect(f.db.prepare('SELECT code_hash FROM cli_logins').get()!['code_hash']).toBe(await hashCredential(first.code));
    const accepted = await f.redeem(first.loginId, first.code);
    expect(accepted.status).toBe(201);
    const second = await f.authorize(1);
    expect((await f.redeem(second.loginId, second.code, 1)).status).toBe(201);
    const sessions = f.db.prepare('SELECT * FROM workload_sessions ORDER BY key_thumbprint').all();
    expect(sessions).toHaveLength(2);
    expect(sessions[0]!['id']).not.toBe(sessions[1]!['id']);
    expect(sessions[0]!['human_session_id']).not.toBe(sessions[1]!['human_session_id']);
    expect(sessions.map(s => s['key_thumbprint']).sort()).toEqual(keys.slice(0, 2).map(k => k.thumbprint).sort());
    expect(f.db.prepare('SELECT DISTINCT human_id, kind, expires_at FROM human_sessions').all()).toEqual([
      { human_id: 'human', kind: 'cli', expires_at: initialTime + 600 }]);
    expect(sessions.every(s => s['expires_at'] === initialTime + 300)).toBe(true);
    for (const table of ['grants', 'issuances', 'permission_requests', 'decisions']) expect(count(f.db, table)).toBe(0);
    expect(f.calls.every(url => new URL(url).origin === issuer)).toBe(true);
  });

  it('rejects key substitution, unsigned initiation and altered signed bodies', async () => {
    const f = fixture();
    const body = { publicKey: keys[1]!.jwk, redirectUri: 'http://127.0.0.1:12345/cb', codeChallenge: await s256CodeChallenge(verifier) };
    expect((await f.handlers.create(await signed('/v1/cli-logins', body))).status).toBe(401);
    expect((await f.handlers.create(new Request(origin + '/v1/cli-logins', { method: 'POST', body: JSON.stringify(body), headers: { 'Content-Type': 'application/json' } }))).status).toBe(401);
    const req = await signed('/v1/cli-logins', { ...body, publicKey: keys[0]!.jwk });
    expect((await f.handlers.create(new Request(req.url, { method: 'POST', headers: req.headers, body: JSON.stringify(body) }))).status).toBe(401);
    expect(count(f.db, 'cli_logins')).toBe(0); noSessions(f.db);
  });

  it('rejects simultaneous initiation replay before a session exists', async () => {
    const f = fixture();
    const body = { publicKey: keys[0]!.jwk, redirectUri: 'http://127.0.0.1:12345/cb', codeChallenge: await s256CodeChallenge(verifier) };
    const requests = await Promise.all([signed('/v1/cli-logins', body, 0, initialTime, 'fixed-nonce'),
      signed('/v1/cli-logins', body, 0, initialTime, 'fixed-nonce')]);
    const responses = await Promise.all(requests.map(request => f.handlers.create(request)));
    expect(responses.map(r => r.status).sort()).toEqual([201, 409]);
    expect(count(f.db, 'cli_logins')).toBe(1);
  });

  it('rejects swapped login IDs, codes, and keys including an already established session key', async () => {
    const f = fixture(), a = await f.authorize(), b = await f.authorize(1);
    expect((await f.redeem(a.loginId, b.code)).status).toBe(401);
    expect((await f.redeem(b.loginId, a.code, 1)).status).toBe(401);
    expect((await f.redeem(a.loginId, a.code, 1)).status).toBe(401);
    expect((await f.redeem(b.loginId, b.code, 2)).status).toBe(401);
    noSessions(f.db);
    expect((await f.redeem(a.loginId, a.code)).status).toBe(201);
    expect((await f.redeem(b.loginId, b.code, 0)).status).toBe(401);
    expect((await f.redeem(b.loginId, b.code, 1)).status).toBe(201);
  });

  it('does not bind the same key to two sessions when independent pending logins race', async () => {
    const f = fixture(), a = await f.authorize(), b = await f.authorize();
    const responses = await Promise.all([f.redeem(a.loginId, a.code), f.redeem(b.loginId, b.code)]);
    expect(responses.map(r => r.status).sort()).toEqual([201, 401]);
    expect(count(f.db, 'human_sessions')).toBe(1); expect(count(f.db, 'workload_sessions')).toBe(1);
    expect(f.db.prepare('SELECT count(*) AS n FROM cli_logins WHERE consumed_at IS NOT NULL').get()!['n']).toBe(1);
  });

  it('rejects wrong PKCE verifier, code expiry, and repeated or simultaneous redemption', async () => {
    const f = fixture(), a = await f.authorize();
    expect((await f.redeem(a.loginId, a.code, 0, 'b'.repeat(43))).status).toBe(401);
    noSessions(f.db);
    const responses = await Promise.all([f.redeem(a.loginId, a.code), f.redeem(a.loginId, a.code)]);
    expect(responses.map(r => r.status).sort()).toEqual([201, 401]);
    expect((await f.redeem(a.loginId, a.code)).status).toBe(401);
    expect(count(f.db, 'human_sessions')).toBe(1); expect(count(f.db, 'workload_sessions')).toBe(1);
    const b = await f.authorize(1); f.controls.time += 30;
    expect((await f.redeem(b.loginId, b.code, 1)).status).toBe(401);
    expect(count(f.db, 'human_sessions')).toBe(1);
    expect(() => f.db.exec('UPDATE cli_logins SET consumed_at = NULL')).toThrow();
  });

  it('binds OP state and browser to the exact login, consumes callback only once, and rejects expiry', async () => {
    const f = fixture(), a = await f.begin(), b = await f.begin(1);
    const aa = await f.start(a.loginId), bb = await f.start(b.loginId);
    expect((await f.handlers.callback(f.request(aa.callback, bb.cookie))).status).toBe(401);
    expect((await f.handlers.callback(f.request(bb.callback, aa.cookie))).status).toBe(401);
    expect(f.calls.filter(url => url.endsWith('/token'))).toHaveLength(0);
    const responses = await Promise.all([f.handlers.callback(f.request(aa.callback, aa.cookie)), f.handlers.callback(f.request(aa.callback, aa.cookie))]);
    expect(responses.map(r => r.status).sort()).toEqual([302, 401]);
    expect((await f.handlers.callback(f.request(aa.callback, aa.cookie))).status).toBe(401);
    f.controls.time += 120;
    expect((await f.handlers.callback(f.request(bb.callback, bb.cookie))).status).toBe(401);
    noSessions(f.db);
  });

  it.each(['nonce', 'subject', 'permission', 'slow', 'slow-policy', 'op-failure', 'audience', 'domain', 'issuer'])('fails closed for %s and never issues a code or session', async scenario => {
    const f = fixture(), login = await f.begin(), browser = await f.start(login.loginId);
    if (scenario === 'nonce') f.controls.claims = { nonce: 'different-login' };
    if (scenario === 'subject') f.controls.claims = { sub: 'unregistered' };
    if (scenario === 'permission') f.controls.allowed = false;
    if (scenario === 'slow') f.controls.slow = true;
    if (scenario === 'slow-policy') f.controls.slowPolicy = true;
    if (scenario === 'audience') f.controls.claims = { aud: 'another-client' };
    if (scenario === 'domain') f.controls.claims = { hd: 'other.test' };
    if (scenario === 'issuer') f.controls.claims = { iss: 'https://other.test' };
    if (scenario === 'op-failure') f.controls.fail = true;
    const response = await f.handlers.callback(f.request(browser.callback, browser.cookie));
    expect(response.status).toBe(401); expect(response.headers.has('Location')).toBe(false);
    expect(await response.text()).not.toContain('synthetic-secret');
    expect((await f.handlers.callback(f.request(browser.callback, browser.cookie))).status).toBe(401);
    noSessions(f.db);
    expect(f.db.prepare('SELECT code_hash FROM cli_logins').get()!['code_hash']).toBeNull();
  });

  it('rechecks explicit test policy when redeeming and refuses to reuse an existing session key', async () => {
    const f = fixture(), a = await f.authorize(); f.controls.allowed = false;
    expect((await f.redeem(a.loginId, a.code)).status).toBe(401); noSessions(f.db);
    f.controls.allowed = true; expect((await f.redeem(a.loginId, a.code)).status).toBe(201);
    const body = { publicKey: keys[0]!.jwk, redirectUri: 'http://127.0.0.1:12345/cb', codeChallenge: await s256CodeChallenge(verifier) };
    expect((await f.handlers.create(await signed('/v1/cli-logins', body))).status).toBe(409);
  });

  it.each(['https://evil.test/cb', 'http://localhost:12345/cb', 'http://127.0.0.2:12345/cb',
    'http://127.0.0.1/cb', 'http://127.0.0.1:12345/cb?next=evil', 'http://127.0.0.1:12345/cb#x'])('rejects unsafe redirect %s', async redirectUri => {
    const f = fixture(); const body = { publicKey: keys[0]!.jwk, redirectUri, codeChallenge: await s256CodeChallenge(verifier) };
    expect((await f.handlers.create(await signed('/v1/cli-logins', body))).status).toBe(400);
    expect(count(f.db, 'cli_logins')).toBe(0);
  });

  it('supports an explicitly addressed IPv6 loopback and binds its exact path', async () => {
    const f = fixture(), login = await f.begin(0, undefined, 'http://[::1]:43210/cli/callback');
    const browser = await f.start(login.loginId);
    const response = await f.handlers.callback(f.request(browser.callback, browser.cookie));
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('Location')!);
    expect(location.origin + location.pathname).toBe('http://[::1]:43210/cli/callback');
  });

  it('rejects duplicate browser cookies and state or code parameters before OP exchange', async () => {
    const f = fixture(), login = await f.begin(), browser = await f.start(login.loginId);
    expect((await f.handlers.callback(f.request(browser.callback, `${browser.cookie}; ${browser.cookie}`))).status).toBe(401);
    expect((await f.handlers.callback(f.request(browser.callback + '&state=extra', browser.cookie))).status).toBe(401);
    expect((await f.handlers.callback(f.request(browser.callback + '&code=extra', browser.cookie))).status).toBe(401);
    expect(f.calls.filter(url => url.endsWith('/token'))).toHaveLength(0);
    // The ambiguous code response consumed the valid state, so it cannot be repaired and retried.
    expect((await f.handlers.callback(f.request(browser.callback, browser.cookie))).status).toBe(401);
    noSessions(f.db);
  });

  it('cannot rewrite the key, redirect, PKCE challenge, or authorized Human in storage', async () => {
    const f = fixture(), a = await f.authorize();
    for (const sql of ["UPDATE cli_logins SET public_key = '{}'", "UPDATE cli_logins SET key_thumbprint = 'other'",
      "UPDATE cli_logins SET redirect_uri = 'https://evil.test'", "UPDATE cli_logins SET cli_challenge = 'other'",
      "UPDATE cli_logins SET human_id = 'other'", "UPDATE cli_logins SET expires_at = expires_at + 1"]) {
      expect(() => f.db.exec(sql)).toThrow();
    }
    expect((await f.redeem(a.loginId, a.code)).status).toBe(201);
  });

  it('rolls back code consumption and both sessions if either insert fails', async () => {
    const f = fixture(), a = await f.authorize();
    f.db.exec(`CREATE TRIGGER simulated_failure BEFORE INSERT ON workload_sessions BEGIN SELECT RAISE(ABORT, 'synthetic storage failure'); END;`);
    expect((await f.redeem(a.loginId, a.code)).status).toBe(503); noSessions(f.db);
    expect(f.db.prepare('SELECT consumed_at FROM cli_logins').get()!['consumed_at']).toBeNull();
    f.db.exec('DROP TRIGGER simulated_failure');
    expect((await f.redeem(a.loginId, a.code)).status).toBe(201);
  });

  it.each([{ config: undefined }, { workloadLifetimeSeconds: undefined }, { codeLifetimeSeconds: undefined },
    { signature: undefined }, { workloadLifetimeSeconds: 601 }, { testOnly: false }])('has no implicit production policy for %j', async patch => {
    const f = fixture(patch as Partial<CliLoginPrototypeDependencies>);
    expect((await f.handlers.create(await signed('/v1/cli-logins', {}))).status).toBe(503);
    expect(f.calls).toHaveLength(0); noSessions(f.db);
  });

  it('leaves every experimental path unreachable from the production Broker', async () => {
    const broker = createBroker();
    for (const [method, path] of [['POST', '/v1/cli-logins'], ['GET', `/v1/cli-logins/${'a'.repeat(43)}/start`],
      ['GET', '/v1/cli-logins/callback'], ['POST', '/v1/sessions']] as const) {
      expect((await broker.fetch(new Request(origin + path, { method }))).status).toBe(404);
    }
  });
});
