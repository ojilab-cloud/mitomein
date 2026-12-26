import type { DatabaseSync } from 'node:sqlite';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import type { JwsSigningKey } from '@mitomein/jws';
import { createFakeOp, createOpKey } from './support/fake-op.js';
import { s256CodeChallenge } from '@mitomein/pkce';
import { createConsoleLoginHandlers } from '../src/http/console-login.js';
import { OidcClient } from '../src/oidc/client.js';
import { checkConsoleMutation, CONSOLE_LOGIN_COOKIE, CONSOLE_SESSION_COOKIE, readConsoleSession } from '../src/http/console-guard.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import type { ConsoleLoginConfig } from '../src/config/oidc.js';

const origin = 'https://console.example';
const issuer = 'https://fake-op.example';
const now = 2_000_000_000;
const config: ConsoleLoginConfig = {
  issuer, clientId: 'broker-client', clientSecret: 'synthetic-client-secret', hostedDomain: 'workspace.example',
  algorithms: ['RS256'], consoleOrigin: origin, sessionLifetimeSeconds: 600, loginLifetimeSeconds: 120,
};
let signingKey: JwsSigningKey;
let publicJwk: JsonWebKey;
const databases: DatabaseSync[] = [];
beforeAll(async () => {
  ({ signingKey, publicJwk } = await createOpKey('ephemeral-op-key'));
});
afterEach(() => {
  vi.restoreAllMocks();
  for (const db of databases.splice(0)) db.close();
});

function fixture(settings: ConsoleLoginConfig | undefined = config) {
  const db = migratedSqlite();
  databases.push(db);
  db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('human', settings?.issuer ?? issuer, 'stable-subject');
  const adapter = sqliteAdapter(db);
  const store = new ConsoleLoginStore(adapter);
  const op = createFakeOp({ ...config, issuer: settings?.issuer ?? issuer, syntheticCode: 'synthetic-code' }, now, { signingKey, publicJwk });
  const { controls, calls, fetch: fetcher } = op;
  const handlers = createConsoleLoginHandlers({ ...(settings ? { config: settings } : {}),
    store, fetch: fetcher, now: () => controls.time });
  async function start() {
    const response = await handlers.login(new Request(`${origin}/v1/console/login`));
    expect(response.status).toBe(302);
    const location = new URL(response.headers.get('Location')!);
    controls.nonce = location.searchParams.get('nonce')!;
    const binding = response.headers.get('Set-Cookie')!.split(';', 1)[0]!;
    const state = location.searchParams.get('state')!;
    return { response, location, binding, state };
  }
  function callback(state: string, binding?: string, extra = '') {
    return handlers.callback(new Request(`${origin}/v1/console/callback?state=${state}&code=synthetic-code${extra}`,
      { headers: binding ? { Cookie: binding } : {} }));
  }
  return { db, store, controls, calls, fetcher, handlers, start, callback, token: op.token };
}
function count(db: DatabaseSync, table: string) {
  return db.prepare(`SELECT count(*) AS n FROM ${table}`).get()!['n'];
}
function sessionCookie(response: Response): string {
  return response.headers.getSetCookie().find(v => v.startsWith(`${CONSOLE_SESSION_COOKIE}=`))!.split(';', 1)[0]!;
}
function sessionRequest(cookie: string, method = 'GET', headers: Record<string, string> = {}) {
  return new Request(`${origin}/v1/console/${method === 'GET' ? 'session' : 'logout'}`,
    { method, headers: { Cookie: cookie, ...headers } });
}

describe('Console login with an offline fake OP and real SQL', () => {
  it('calls a receiver-sensitive fetch with the global receiver', async () => {
    const f = fixture();
    const client = new OidcClient(config, function (this: unknown, url, init) {
      expect(this).toBe(globalThis);
      return f.fetcher(url, init);
    });
    expect((await client.discover()).issuer).toBe(issuer);
  });

  it.each(['discovery', 'token', 'keys'] as const)('rejects every 3xx response from %s without following it', async stage => {
    const f = fixture();
    const metadata = await new OidcClient(config, f.fetcher).discover();
    const endpoint = stage === 'discovery' ? `${issuer}/.well-known/openid-configuration`
      : stage === 'token' ? metadata.token_endpoint! : metadata.jwks_uri;
    for (let status = 300; status < 400; status++) {
      const calls: string[] = [];
      const client = new OidcClient(config, async (url, init) => {
        calls.push(url);
        expect(url).toBe(endpoint);
        expect(init?.redirect).toBe('manual');
        return new Response(null, { status, headers: { Location: 'https://untrusted.example/redirect' } });
      });
      const operation = stage === 'discovery' ? client.discover() : stage === 'keys' ? client.keys(metadata)
        : client.exchange(metadata, 'synthetic-code', 'synthetic-verifier', `${origin}/v1/console/callback`);
      await expect(operation).rejects.toThrow('OP redirect rejected');
      expect(calls).toEqual([endpoint]);
    }
  });
  it.each(['/v1/console/callback', '/v1/cli-logins/callback'])(
    'exchanges codes using the caller-supplied trusted callback %s', async path => {
      const f = fixture();
      const client = new OidcClient(config, f.fetcher);
      const redirectUri = `${config.consoleOrigin}${path}`;
      const metadata = await client.discover();
      expect(await client.exchange(metadata, 'synthetic-code', 'synthetic-verifier', redirectUri)).toBe(f.token());
      const exchange = f.calls.find(call => call.url.endsWith('/token'))!;
      const body = new URLSearchParams(exchange.init?.body as string);
      expect(body.getAll('redirect_uri')).toEqual([redirectUri]);
    });

  it('does not take the Console callback destination from request parameters', async () => {
    const f = fixture();
    const { state, binding } = await f.start();
    const response = await f.callback(state, binding, '&redirect_uri=https%3A%2F%2Fattacker.example%2Fcallback');
    expect(response.status).toBe(302);
    const exchange = f.calls.find(call => call.url.endsWith('/token'))!;
    expect(new URLSearchParams(exchange.init?.body as string).getAll('redirect_uri'))
      .toEqual([`${config.consoleOrigin}/v1/console/callback`]);
  });

  it('uses only openid for other issuers, S256 and a domain hint; hashes state and browser binding', async () => {
    const f = fixture();
    const { response, location, binding, state } = await f.start();
    expect(location.origin).toBe(issuer);
    expect(location.searchParams.get('scope')).toBe('openid');
    expect(location.searchParams.get('hd')).toBe(config.hostedDomain);
    expect(location.searchParams.get('response_type')).toBe('code');
    expect(location.searchParams.get('redirect_uri')).toBe(`${origin}/v1/console/callback`);
    expect(location.searchParams.get('code_challenge_method')).toBe('S256');
    const row = f.db.prepare('SELECT * FROM oidc_logins').get()!;
    expect(row['state_hash']).toBe(await hashCredential(state));
    expect(row['browser_binding_hash']).toBe(await hashCredential(binding.split('=')[1]!));
    expect(location.searchParams.get('code_challenge')).toBe(await s256CodeChallenge(row['code_verifier'] as string));
    expect(response.headers.get('Set-Cookie')).toContain('Secure; HttpOnly; SameSite=Lax');
    expect(response.headers.get('Set-Cookie')).toContain('Path=/');
    expect(count(f.db, 'human_sessions')).toBe(0);
  });

  it.each([
    ['https://accounts.google.com', 'openid email', []],
    ['https://accounts.google.com/', 'openid', []],
    ['https://accounts.google.com.evil.example', 'openid', []],
    [issuer, 'openid', []],
  ])('requests the exact scope and account prompt for issuer %s', async (opIssuer, scope, prompt) => {
    const base = fixture();
    const metadata = await new OidcClient(config, base.fetcher).discover();
    vi.spyOn(OidcClient.prototype, 'discover').mockResolvedValue({ ...metadata, issuer: opIssuer });
    const f = fixture({ ...config, issuer: opIssuer });
    const { location } = await f.start();
    expect(location.searchParams.getAll('scope')).toEqual([scope]);
    expect(location.searchParams.getAll('prompt')).toEqual(prompt);
    expect(location.searchParams.getAll('hd')).toEqual([config.hostedDomain]);
  });

  it.each([
    [{ hd: undefined }, 401],
    [{ hd: 'other.example' }, 401],
    [{ hd: 'WORKSPACE.EXAMPLE' }, 401],
    [{ hd: config.hostedDomain }, 302],
  ] as const)('requires exact signed Google hd regardless of verified email: %j', async (claims, status) => {
    const f = fixture({ ...config, issuer: 'https://accounts.google.com' });
    f.controls.claims = { ...claims, email: 'not-stored@workspace.example', email_verified: true };
    const { state, binding } = await f.start();
    const response = await f.callback(state, binding);
    expect(response.status).toBe(status);
    expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    if (status === 401) {
      expect(await response.clone().json()).toEqual({ type: 'about:blank', status: 401, title: 'Authentication failed' });
    }
    expect(count(f.db, 'human_sessions')).toBe(status === 302 ? 1 : 0);
    const dump = JSON.stringify(['humans', 'oidc_logins', 'human_sessions']
      .flatMap(table => f.db.prepare(`SELECT * FROM ${table}`).all()));
    expect(dump).not.toContain('not-stored@workspace.example');
    expect(await response.text()).not.toContain('not-stored@workspace.example');
  });

  it.each(['zero', 'multiple'])('refuses OIDC login when registered Human count is %s', async scenario => {
    const f = fixture();
    if (scenario === 'zero') f.db.exec('DELETE FROM humans');
    else f.db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('other', issuer, 'other-subject');
    const { state, binding } = await f.start();
    expect((await f.callback(state, binding)).status).toBe(403);
    expect(count(f.db, 'human_sessions')).toBe(0);
    expect(count(f.db, 'humans')).toBe(scenario === 'zero' ? 0 : 2);
  });

  it.each(['zero', 'multiple', 'different'])('refuses existing Console sessions and new session inserts when registration becomes %s', async scenario => {
    const f = fixture();
    const { state, binding } = await f.start();
    const cookie = sessionCookie(await f.callback(state, binding));
    if (scenario !== 'multiple') f.db.exec('PRAGMA foreign_keys = OFF; DELETE FROM humans; PRAGMA foreign_keys = ON;');
    if (scenario !== 'zero') f.db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('other', issuer, 'other-subject');
    expect((await f.handlers.session(sessionRequest(cookie))).status).toBe(401);
    await expect(f.store.createSession({ id: 'new', humanId: 'human', expiresAt: now + 600 },
      await hashCredential('new-token'))).rejects.toThrow();
    expect(count(f.db, 'human_sessions')).toBe(1);
  });

  it('accepts Google identity without email claims when the signed hd matches', async () => {
    const f = fixture({ ...config, issuer: 'https://accounts.google.com' });
    const { state, binding } = await f.start();
    expect((await f.callback(state, binding)).status).toBe(302);
  });

  it.each([issuer, 'https://accounts.google.com'])(
    'creates only a Console session for %s, returns no OP tokens and leaves other authority untouched', async opIssuer => {
    const f = fixture({ ...config, issuer: opIssuer });
    f.controls.claims = { email: 'not-stored@workspace.example', email_verified: false };
    const { state, binding } = await f.start();
    const response = await f.callback(state, binding);
    expect(response.status).toBe(302);
    expect(response.headers.get('Location')).toBe('/');
    expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
    expect(await response.text()).toBe('');
    expect(response.headers.getSetCookie()).toContainEqual(expect.stringContaining('SameSite=Strict'));
    expect(response.headers.getSetCookie()).toContainEqual(expect.stringContaining(`${CONSOLE_LOGIN_COOKIE}=;`));
    const cookie = sessionCookie(response);
    const token = cookie.split('=')[1]!;
    const session = f.db.prepare('SELECT * FROM human_sessions').get()!;
    expect(session['kind']).toBe('console');
    expect(session['human_id']).toBe('human');
    expect(session['token_hash']).toBe(await hashCredential(token));
    expect(session['id']).not.toBe(token);
    expect(session['expires_at']).toBe(now + config.sessionLifetimeSeconds);
    expect(await (await f.handlers.session(sessionRequest(cookie))).json()).toEqual({ authenticated: true });
    for (const table of ['workload_sessions', 'grants', 'permission_requests', 'cli_logins', 'decisions']) {
      expect(count(f.db, table)).toBe(0);
    }
    expect(count(f.db, 'humans')).toBe(1);
    const dump = JSON.stringify(['oidc_logins', 'human_sessions'].flatMap(table => f.db.prepare(`SELECT * FROM ${table}`).all()));
    for (const secret of [token, binding.split('=')[1]!, state, 'synthetic-code', f.token(),
      config.clientSecret, 'ignored-access-token', 'ignored-refresh-token', 'not-stored@workspace.example']) {
      expect(dump).not.toContain(secret);
      expect(response.headers.get('Location')).not.toContain(secret);
    }
    const exchange = f.calls.find(call => call.url.endsWith('/token'))!;
    expect(exchange.init?.method).toBe('POST');
    const body = new URLSearchParams(exchange.init?.body as string);
    expect(body.get('code')).toBe('synthetic-code');
    expect(body.get('code_verifier')).toBe(f.db.prepare('SELECT code_verifier FROM oidc_logins').get()!['code_verifier']);
    expect(body.get('redirect_uri')).toBe(`${origin}/v1/console/callback`);
    expect(new Headers(exchange.init?.headers).get('Authorization')).toMatch(/^Basic /);
    for (const call of f.calls) {
      expect(call.init?.redirect).toBe('manual');
      expect(call.init?.cache).toBe('no-store');
      expect(new Headers(call.init?.headers).has('Cookie')).toBe(false);
    }
  });

  it.each([
    ['unregistered subject', 'unknown'],
    ['same email, different subject', 'different-subject'],
    ['HTML-sensitive subject', '<img src="https://untrusted.example/" onerror=\'alert(1)\'>&'],
  ])('shows only the verified identity for %s without registering or granting authority', async (_label, subject) => {
    const f = fixture();
    f.controls.claims = { sub: subject, email: 'same@workspace.example', name: 'not-for-display' };
    const { state, binding } = await f.start();
    const tables = f.db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'")
      .all().map(row => row['name'] as string);
    const counts = tables.map(table => count(f.db, table));
    const changes = () => f.db.prepare('SELECT total_changes() AS n').get()!['n'] as number;
    const before = changes();
    const logs = ['log', 'info', 'warn', 'error', 'debug'] as const;
    const spies = logs.map(method => vi.spyOn(console, method).mockImplementation(() => {}));
    try {
      const response = await f.callback(state, binding);
      expect(response.status).toBe(403);
      expect(response.headers.get('Content-Type')).toBe('text/html; charset=utf-8');
      expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
      expect(response.headers.get('Cache-Control')).toBe('no-store');
      expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
      const csp = response.headers.get('Content-Security-Policy')!.split(';').map(value => value.trim());
      expect(csp).toEqual(["default-src 'none'", "base-uri 'none'", "form-action 'none'", "frame-ancestors 'none'", 'sandbox']);
      expect(response.headers.get('X-Content-Type-Options')).toBe('nosniff');
      expect(response.headers.get('X-Frame-Options')).toBe('DENY');
      expect(response.headers.get('Location')).toBeNull();
      expect(response.headers.getSetCookie()).toEqual([
        `${CONSOLE_LOGIN_COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0`,
      ]);
      const body = await response.text();
      expect(body).toContain('<h1>未登録</h1>');
      expect(body).toContain(`<dt>iss</dt><dd>${issuer}</dd>`);
      const escaped = subject === 'unknown' || subject === 'different-subject' ? subject
        : '&lt;img src=&quot;https://untrusted.example/&quot; onerror=&#39;alert(1)&#39;&gt;&amp;';
      expect(body).toContain(`<dt>sub</dt><dd>${escaped}</dd>`);
      expect(body).not.toContain('<img');
      const output = JSON.stringify({ body, headers: [...response.headers] });
      for (const secret of [state, binding.split('=')[1]!, 'synthetic-code', f.token(), config.clientSecret,
        'ignored-access-token', 'ignored-refresh-token', 'same@workspace.example', 'not-for-display']) {
        expect(output).not.toContain(secret);
      }
      expect(tables.map(table => count(f.db, table))).toEqual(counts);
      // The only DB write is the mandatory one-time consumption of the existing login.
      expect(changes()).toBe(before + 1);
      expect(f.db.prepare('SELECT consumed_at FROM oidc_logins').get()!['consumed_at']).toBe(now);
      expect(count(f.db, 'human_sessions')).toBe(0);
      const replay = await f.callback(state, binding);
      expect(replay.status).toBe(401);
      expect(replay.headers.has('X-Mitomein-Login-Stage')).toBe(false);
      expect(await replay.json()).toEqual({ type: 'about:blank', status: 401, title: 'Authentication failed' });
      expect(spies.flatMap(spy => spy.mock.calls)).toEqual([]);
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  it.each(['state', 'missing-binding', 'wrong-binding', 'expired', 'duplicate-binding', 'duplicate-state'])(
    'rejects %s without exchanging any code', async scenario => {
      const f = fixture();
      const login = await f.start();
      if (scenario === 'expired') f.controls.time += config.loginLifetimeSeconds;
      const state = scenario === 'state' ? 'x'.repeat(43) : login.state;
      const binding = scenario === 'missing-binding' ? undefined : scenario === 'wrong-binding'
        ? `${CONSOLE_LOGIN_COOKIE}=${'x'.repeat(43)}` : scenario === 'duplicate-binding'
          ? `${login.binding}; ${login.binding}` : login.binding;
      const response = await f.callback(state, binding, scenario === 'duplicate-state' ? `&state=${login.state}` : '');
      expect(response.status).toBe(401);
      expect(f.calls.some(call => call.url.endsWith('/token'))).toBe(false);
      expect(count(f.db, 'human_sessions')).toBe(0);
    });

  it('consumes state exactly once under simultaneous callbacks', async () => {
    const f = fixture();
    const { state, binding } = await f.start();
    const responses = await Promise.all([f.callback(state, binding), f.callback(state, binding)]);
    expect(responses.map(r => r.status).sort()).toEqual([302, 401]);
    expect((await f.callback(state, binding)).status).toBe(401);
    expect(count(f.db, 'human_sessions')).toBe(1);
    expect(f.calls.filter(call => call.url.endsWith('/token'))).toHaveLength(1);
    expect(() => f.db.exec('UPDATE oidc_logins SET consumed_at = NULL')).toThrow();
    expect(() => f.db.exec('UPDATE oidc_logins SET expires_at = expires_at + 1')).toThrow();
  });

  it.each([
    ['audience', { aud: 'other-client' }], ['domain', { hd: 'other.example' }],
    ['missing domain', { hd: null }], ['nonce', { nonce: 'another-login' }],
    ['issuer', { iss: 'https://another-op.example' }],
    ['expiry', { exp: now }], ['future issuance', { iat: now + 1 }],
  ])('rejects token with %s and permanently consumes login', async (_label, claims) => {
    const f = fixture();
    f.controls.claims = { sub: 'unregistered', ...claims } as Record<string, unknown>;
    const { state, binding } = await f.start();
    const response = await f.callback(state, binding);
    expect(response.status).toBe(401);
    expect(count(f.db, 'human_sessions')).toBe(0);
    expect((await f.callback(state, binding)).status).toBe(401);
    expect(f.db.prepare('SELECT consumed_at FROM oidc_logins').get()!['consumed_at']).toBe(now);
    expect(response.headers.get('Content-Type')).toBe('application/problem+json');
    expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(await response.json()).toEqual({ type: 'about:blank', status: 401, title: 'Authentication failed' });
  });

  it('rejects an actually absent hd claim', async () => {
    const f = fixture();
    f.controls.claims = { hd: undefined };
    const { state, binding } = await f.start();
    expect((await f.callback(state, binding)).status).toBe(401);
  });

  it.each(['token-error', 'invalid-json', 'no-keys', 'wrong-key', 'slow-op', 'duplicate-code', 'op-error', 'wrong-response-issuer'])(
    'fails closed for %s and never retries a consumed login', async scenario => {
      const f = fixture();
      f.controls.claims = { sub: 'unregistered' };
      const spies = (['log', 'info', 'warn', 'error', 'debug'] as const)
        .map(method => vi.spyOn(console, method).mockImplementation(() => {}));
      if (scenario === 'token-error') f.controls.failToken = true;
      if (scenario === 'invalid-json') f.controls.invalidJson = true;
      if (scenario === 'no-keys') f.controls.keys = [];
      if (scenario === 'wrong-key') f.controls.keys = [{ ...publicJwk, kid: 'other-key' }];
      if (scenario === 'slow-op') f.controls.slow = true;
      const { state, binding } = await f.start();
      const extra = scenario === 'duplicate-code' ? '&code=another-code' : scenario === 'op-error' ? '&error=access_denied'
        : scenario === 'wrong-response-issuer' ? '&iss=https://other.example' : '';
      const response = await f.callback(state, binding, extra);
      expect(response.status).toBe(401);
      expect(response.headers.get('Content-Type')).toBe('application/problem+json');
      expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
      expect(await response.json()).toEqual({ type: 'about:blank', status: 401, title: 'Authentication failed' });
      expect((await f.callback(state, binding)).status).toBe(401);
      expect(count(f.db, 'human_sessions')).toBe(0);
      expect(spies.flatMap(spy => spy.mock.calls)).toEqual([]);
    });

  it.each([
    ['discovery', 401], ['exchange', 401], ['keys', 401],
    ['human-lookup', 503], ['session', 503],
  ] as const)('returns a generic problem for a %s exception without diagnostics or secrets', async (stage, status) => {
    const f = fixture();
    const { state, binding } = await f.start();
    const sensitive = `https://private.example/${state}?secret=${config.clientSecret}`;
    const fail = async () => { throw new Error(sensitive); };
    if (stage === 'discovery') vi.spyOn(OidcClient.prototype, 'discover').mockImplementation(fail);
    if (stage === 'exchange') vi.spyOn(OidcClient.prototype, 'exchange').mockImplementation(fail);
    if (stage === 'keys') vi.spyOn(OidcClient.prototype, 'keys').mockImplementation(fail);
    if (stage === 'human-lookup') vi.spyOn(f.store, 'findHuman').mockImplementation(fail);
    if (stage === 'session') vi.spyOn(f.store, 'createSession').mockImplementation(fail);
    const spies = (['log', 'info', 'warn', 'error', 'debug'] as const)
      .map(method => vi.spyOn(console, method).mockImplementation(() => {}));
    const response = await f.callback(state, binding);
    expect(response.status).toBe(status);
    expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(response.headers.get('Set-Cookie')).toContain('Max-Age=0');
    expect(await response.json()).toEqual({ type: 'about:blank', status,
      title: status === 401 ? 'Authentication failed' : 'Service unavailable' });
    const headers = JSON.stringify([...response.headers]);
    for (const secret of [sensitive, state, binding.split('=')[1]!, config.clientSecret, f.token()].filter(Boolean)) {
      expect(headers).not.toContain(secret);
    }
    expect(spies.flatMap(spy => spy.mock.calls)).toEqual([]);
    expect(count(f.db, 'human_sessions')).toBe(0);
    expect(f.db.prepare('SELECT consumed_at FROM oidc_logins').get()!['consumed_at']).toBe(now);
    const replay = await f.callback(state, binding);
    expect(replay.status).toBe(401);
    expect(replay.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(await replay.json()).toEqual({ type: 'about:blank', status: 401, title: 'Authentication failed' });
  });

  it.each([
    ['verification-iss', { iss: 'https://wrong-issuer.example' }],
    ['verification-iss-google-bare', { iss: 'accounts.google.com' }],
    ['verification-iss-google-https', { iss: 'https://accounts.google.com' }],
    ['verification-sub', { sub: '' }],
    ['verification-aud', { aud: 'wrong-client' }],
    ['verification-azp', { azp: 'wrong-client' }],
    ['verification-hd-missing', { hd: undefined }],
    ['verification-hd-mismatch', { hd: 'other.example' }],
    ['verification-hd-mismatch', { hd: null }],
    ['verification-nonce', { nonce: 'incorrect' }],
    ['verification-time', { exp: now }],
    ['verification-signature', null],
    ['deadline', null],
    ['response', null],
    ['request', null],
  ] as const)('returns the same generic problem for %s without diagnostics, claims or token contents', async (stage, claims) => {
    const f = fixture();
    const { state, binding } = await f.start();
    if (claims) f.controls.claims = claims;
    if (stage === 'verification-signature') f.controls.keys = [{ ...publicJwk, kid: 'other-key' }];
    if (stage === 'deadline') f.controls.slow = true;
    const response = await f.callback(state, stage === 'request' ? undefined : binding,
      stage === 'response' ? '&error=private-provider-error' : '');
    expect(response.status).toBe(401);
    expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(await response.json()).toEqual({ type: 'about:blank', status: 401, title: 'Authentication failed' });
    expect(count(f.db, 'human_sessions')).toBe(0);
  });

  it('returns 503 with no I/O if configuration is absent', async () => {
    const f = fixture();
    const handlers = createConsoleLoginHandlers({ store: f.store, now: () => now, fetch: async () => { throw new Error('must not fetch'); } });
    expect((await handlers.login(new Request(`${origin}/v1/console/login`))).status).toBe(503);
    expect((await handlers.callback(new Request(`${origin}/v1/console/callback`))).status).toBe(503);
  });

  it.each(Object.keys(config))('returns 503 when %s is unconfigured', async field => {
    const incomplete = { ...config, [field]: undefined } as unknown as ConsoleLoginConfig;
    const f = fixture(incomplete);
    expect((await f.handlers.login(new Request(`${origin}/v1/console/login`))).status).toBe(503);
    expect((await f.handlers.callback(new Request(`${origin}/v1/console/callback`))).status).toBe(503);
    expect(f.calls).toHaveLength(0);
  });

  it.each([
    { consoleOrigin: 'http://console.example' }, { consoleOrigin: `${origin}/` },
    { algorithms: [] }, { algorithms: ['none'] }, { sessionLifetimeSeconds: 0 },
    { loginLifetimeSeconds: -1 }, { issuer: 'http://fake-op.example' },
  ])('rejects invalid trust and lifetime configuration %j', async patch => {
    const f = fixture({ ...config, ...patch } as ConsoleLoginConfig);
    expect((await f.handlers.login(new Request(`${origin}/v1/console/login`))).status).toBe(503);
    expect(f.calls).toHaveLength(0);
  });

  it.each([
    { issuer: 'https://other.example' }, { token_endpoint: undefined },
    { jwks_uri: 'http://fake-op.example/jwks' }, { code_challenge_methods_supported: ['plain'] },
  ])('rejects untrusted or incompatible discovery %j', async metadata => {
    const f = fixture();
    f.controls.metadata = metadata;
    expect((await f.handlers.login(new Request(`${origin}/v1/console/login`))).status).toBe(503);
    expect(count(f.db, 'oidc_logins')).toBe(0);
  });

  it('rejects missing, session-ID-only, expired, revoked and malformed session credentials', async () => {
    const f = fixture();
    expect((await f.handlers.session(sessionRequest(''))).status).toBe(401);
    const { state, binding } = await f.start();
    const cookie = sessionCookie(await f.callback(state, binding));
    const row = f.db.prepare('SELECT id FROM human_sessions').get()!;
    expect((await f.handlers.session(sessionRequest(`${CONSOLE_SESSION_COOKIE}=${row['id']}`))).status).toBe(401);
    expect((await f.handlers.session(sessionRequest(`${cookie}; ${cookie}`))).status).toBe(401);
    f.controls.time = now + config.sessionLifetimeSeconds;
    expect((await f.handlers.session(sessionRequest(cookie))).status).toBe(401);
    f.controls.time = now;
    f.db.exec(`UPDATE human_sessions SET revoked_at = ${now}`);
    expect(await readConsoleSession(sessionRequest(cookie), f.store, now)).toBeUndefined();
  });

  it.each([
    {}, { Origin: 'https://attacker.example', 'Content-Type': 'application/json' },
    { Origin: origin }, { Origin: origin, 'Content-Type': 'text/plain' },
    { Origin: 'null', 'Content-Type': 'application/json' },
  ])('rejects logout without exact Origin and JSON: %j', async headers => {
    const f = fixture();
    const { state, binding } = await f.start();
    const cookie = sessionCookie(await f.callback(state, binding));
    const request = sessionRequest(cookie, 'POST', headers as Record<string, string>);
    expect(checkConsoleMutation(request, origin)).toBe(false);
    expect((await f.handlers.logout(request)).status).toBe(403);
    expect((await f.handlers.session(sessionRequest(cookie))).status).toBe(200);
  });

  it('logout revokes only the authenticated Console session and clears its cookie', async () => {
    const f = fixture();
    const first = await f.start();
    const cookie = sessionCookie(await f.callback(first.state, first.binding));
    const second = await f.start();
    const other = sessionCookie(await f.callback(second.state, second.binding));
    const response = await f.handlers.logout(sessionRequest(cookie, 'POST', { Origin: origin, 'Content-Type': 'application/json' }));
    expect(response.status).toBe(200);
    expect(response.headers.get('Set-Cookie')).toContain('Max-Age=0');
    expect((await f.handlers.session(sessionRequest(cookie))).status).toBe(401);
    expect((await f.handlers.session(sessionRequest(other))).status).toBe(200);
  });

  it('does not allow the database to attach a Console credential to a CLI session or duplicate it', async () => {
    const f = fixture();
    const hash = await hashCredential('test-session-token');
    expect(() => f.db.prepare(`INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash)
      VALUES ('cli', 'human', 'cli', ?, ?)`).run(now + 600, hash)).toThrow();
    await f.store.createSession({ id: 'one', humanId: 'human', expiresAt: now + 600 }, hash);
    await expect(f.store.createSession({ id: 'two', humanId: 'human', expiresAt: now + 600 }, hash)).rejects.toThrow();
    expect(() => f.db.exec('UPDATE human_sessions SET token_hash = NULL')).toThrow();
  });

  it('fails closed on database errors without returning exception text', async () => {
    const f = fixture();
    const { state, binding } = await f.start();
    f.db.exec('DROP TABLE oidc_logins');
    const response = await f.callback(state, binding);
    expect(response.status).toBe(503);
    expect(await response.text()).not.toContain('oidc_logins');
    expect(count(f.db, 'human_sessions')).toBe(0);
  });
});
