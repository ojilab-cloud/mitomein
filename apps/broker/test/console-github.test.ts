import { afterEach, expect, it, vi } from 'vitest';
import { createGithubApi } from '../../console/src/github/api.js';
import type { DatabaseSync } from 'node:sqlite';
import { createBroker } from '../src/app.js';
import { BrokerStore } from '../src/store/index.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { GithubUserOAuth } from '../src/github/user-oauth.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import { maintainStore } from '../src/store/maintenance.js';
import { productionDependencies } from '../src/config/env.js';
import { withSecretValues } from '../src/config/secrets.js';
import entry from '../src/index.js';
import { consoleConfig } from './e2e/worker.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const origin = consoleConfig.consoleOrigin, now = 1800000000;
const githubUser = { clientId: 'synthetic-app', clientSecret: 'synthetic-github-secret' };
const token = 'ghu_synthetictoken', code = 'synthetic-github-code';
const databases: DatabaseSync[] = [];
afterEach(() => { vi.restoreAllMocks(); for (const db of databases.splice(0)) db.close(); });
async function fixture(expected: number | null = 42, configured = true) {
  const db = migratedSqlite(); databases.push(db);
  const database = sqliteAdapter(db), humans = new ConsoleLoginStore(database);
  db.prepare('INSERT INTO humans VALUES (?, ?, ?)').run('human', consoleConfig.issuer, 'subject');
  await humans.createSession({ id: 'session', humanId: 'human', expiresAt: now + 600 }, await hashCredential('s'.repeat(43)));
  if (expected !== null) db.prepare('INSERT INTO github_accounts (human_id, expected_github_user_id) VALUES (?, ?)').run('human', expected);
  const controls = { time: now, id: 42, login: 'person', exchange: 200, user: 200, revoke: 204,
    token, error: false, revokeThrow: false, userThrow: false };
  const calls: { url: string; method: string; body: string }[] = [];
  const broker = createBroker({ database, consoleLogin: consoleConfig, ...(configured ? { githubUser } : {}), now: () => controls.time,
    fetch: async (url, init) => {
      expect(init?.redirect).toBe('manual'); expect(init?.signal).toBeInstanceOf(AbortSignal);
      calls.push({ url, method: init?.method ?? 'GET', body: String(init?.body ?? '') });
      if (url === 'https://github.com/login/oauth/access_token') return Response.json(controls.error ? { error: 'denied' } : { access_token: controls.token }, { status: controls.exchange });
      if (url === 'https://api.github.com/user') {
        if (controls.userThrow) throw new Error(token + code + githubUser.clientSecret);
        return Response.json({ id: controls.id, login: controls.login }, { status: controls.user });
      }
      if (url === `https://api.github.com/applications/${githubUser.clientId}/token`) {
        if (controls.revokeThrow) throw new Error(token);
        return new Response(null, { status: controls.revoke });
      }
      throw new Error('Unexpected destination');
    } });
  const sessionCookie = '__Host-mitomein-session=' + 's'.repeat(43);
  const dispatch = (path: string, init?: RequestInit) => broker.fetch(new Request(origin + path, init));
  const start = async () => {
    const response = await dispatch('/v1/console/github/link', { method: 'POST', headers: {
      Cookie: sessionCookie, Origin: origin, 'Content-Type': 'application/json' } });
    expect(response.status).toBe(200);
    const url = new URL((await response.json() as { authorizeUrl: string }).authorizeUrl);
    return { response, url, state: url.searchParams.get('state')!, binding: response.headers.get('set-cookie')!.split(';')[0]! };
  };
  const callback = (state: string, binding?: string, extra = '') => dispatch(`/v1/console/github/callback?state=${state}&code=${code}${extra}`,
    { headers: binding ? { Cookie: binding } : {} });
  const row = () => db.prepare('SELECT * FROM github_link_attempts ORDER BY rowid DESC LIMIT 1').get()!;
  const unlink = (body = '{}', headers: Record<string, string> = {}) => dispatch('/v1/console/github/unlink', {
    method: 'POST', headers: { Cookie: sessionCookie, Origin: origin, 'Content-Type': 'application/json', ...headers }, body,
  });
  return { db, database, humans, controls, calls, dispatch, start, callback, row, sessionCookie, unlink };
}

it('starts only authenticated same-origin JSON mutations and generates scoped-free PKCE authorization', async () => {
  const f = await fixture();
  for (const [headers, status] of [[{ Origin: origin, 'Content-Type': 'application/json' }, 401],
    [{ Cookie: f.sessionCookie, 'Content-Type': 'application/json' }, 403],
    [{ Cookie: f.sessionCookie, Origin: origin, 'Content-Type': 'text/plain' }, 403]] as const) {
    expect((await f.dispatch('/v1/console/github/link', { method: 'POST', headers })).status).toBe(status);
  }
  expect(f.db.prepare('SELECT count(*) AS n FROM github_link_attempts').get()!['n']).toBe(0);
  const { url, response } = await f.start();
  expect(url.origin + url.pathname).toBe('https://github.com/login/oauth/authorize');
  expect(Object.fromEntries(url.searchParams)).toMatchObject({ client_id: githubUser.clientId,
    redirect_uri: origin + '/v1/console/github/callback', allow_signup: 'false', code_challenge_method: 'S256' });
  expect(url.searchParams.has('scope')).toBe(false);
  expect(url.searchParams.get('code_challenge')).toMatch(/^[A-Za-z0-9_-]{43}$/);
  expect(response.headers.get('set-cookie')).toContain('Secure; HttpOnly; SameSite=Lax; Max-Age=120');
  const unavailable = await fixture(42, false);
  for (const [path, method] of [['', 'GET'], ['/link', 'POST'], ['/callback', 'GET']] as const) {
    expect((await unavailable.dispatch('/v1/console/github' + path, { method })).status).toBe(503);
  }
});

it('claims one of eight parallel callbacks, links only the expected identity, revokes once and erases secrets', async () => {
  const logs = ['log', 'info', 'warn', 'error', 'debug'].map(method => vi.spyOn(console, method as 'log').mockImplementation(() => {}));
  const f = await fixture();
  const { state, binding } = await f.start();
  const verifier = f.row()['code_verifier'] as string;
  const responses = await Promise.all(Array.from({ length: 8 }, () => f.callback(state, binding)));
  expect(responses.map(r => r.status).sort()).toEqual([302, 401, 401, 401, 401, 401, 401, 401]);
  expect(f.calls.map(c => c.method)).toEqual(['POST', 'GET', 'DELETE']);
  expect(new URLSearchParams(f.calls[0]!.body).get('code_verifier')).toBe(verifier);
  expect(JSON.parse(f.calls[2]!.body)).toEqual({ access_token: token });
  expect(f.row()).toMatchObject({ outcome: 'linked', token_revocation: 'revoked', code_verifier: null });
  const status = await f.dispatch('/v1/console/github', { headers: { Cookie: f.sessionCookie } });
  expect(await status.json()).toEqual({ expectedUserId: 42, linked: { userId: 42, login: 'person', linkedAt: now } });
  expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'github_identity_linked'").get()!['n']).toBe(1);
  const snapshot = JSON.stringify(f.db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row =>
    f.db.prepare(`SELECT * FROM "${row['name']}"`).all()));
  const bodies = (await Promise.all(responses.map(r => r.text()))).join('');
  for (const secret of [token, code, githubUser.clientSecret, verifier]) {
    expect(snapshot).not.toContain(secret); expect(bodies).not.toContain(secret);
    expect(JSON.stringify(logs.map(log => log.mock.calls))).not.toContain(secret);
  }
  expect(f.db.prepare('SELECT count(*) AS n FROM grants').get()!['n']).toBe(0);
});

it.each(['missing', 'wrong', 'duplicate', 'expired', 'revoked', 'error', 'duplicate-state'])(
  'rejects %s callback without exchanging a code', async kind => {
    const f = await fixture(); const { state, binding } = await f.start();
    if (kind === 'expired') f.controls.time += 120;
    if (kind === 'revoked') await f.humans.revokeSession({ id: 'session', humanId: 'human', expiresAt: now + 600 }, now);
    const cookie = kind === 'missing' ? undefined : kind === 'wrong' ? binding.slice(0, binding.indexOf('=') + 1) + 'x'.repeat(43)
      : kind === 'duplicate' ? binding + '; ' + binding : binding;
    expect((await f.callback(state, cookie, kind === 'error' ? '&error=access_denied' : kind === 'duplicate-state' ? '&state=' + state : '')).status).toBe(401);
    expect(f.calls).toHaveLength(0);
    if (kind === 'error' || kind === 'revoked') expect(f.row()).toMatchObject({ outcome: 'failed', code_verifier: null });
  });

it.each([null, 7])('rejects unregistered or mismatched expected ID %s without granting authority', async expected => {
  const f = await fixture(expected); f.controls.login = '<script>bad</script>';
  const { state, binding } = await f.start(); const response = await f.callback(state, binding);
  expect(response.status).toBe(403); const body = await response.text();
  expect(body).toContain('42'); expect(body).toContain('&lt;script&gt;'); expect(body).not.toContain('<script>');
  expect(f.row()).toMatchObject({ outcome: expected === null ? 'unregistered' : 'mismatch', token_revocation: 'revoked' });
  expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event = 'github_identity_rejected'").get()!['n']).toBe(1);
  expect(f.calls.filter(c => c.method === 'DELETE')).toHaveLength(1);
});

it.each(['user-error', 'user-throw', 'invalid-id', 'exchange-error', 'exchange-redirect', 'wrong-token', 'oauth-error', 'revoke-error', 'revoke-throw'])(
  'handles %s without leaking errors and records revocation honestly', async kind => {
    const f = await fixture();
    if (kind === 'user-error') f.controls.user = 500;
    if (kind === 'user-throw') f.controls.userThrow = true;
    if (kind === 'invalid-id') f.controls.id = 0;
    if (kind === 'exchange-error') f.controls.exchange = 500;
    if (kind === 'exchange-redirect') f.controls.exchange = 302;
    if (kind === 'wrong-token') f.controls.token = 'ghs_wrong';
    if (kind === 'oauth-error') f.controls.error = true;
    if (kind === 'revoke-error') f.controls.revoke = 500;
    if (kind === 'revoke-throw') f.controls.revokeThrow = true;
    const { state, binding } = await f.start(); const response = await f.callback(state, binding);
    const revokeFailure = kind.startsWith('revoke-');
    expect(response.status).toBe(revokeFailure ? 302 : 503);
    expect(f.row()['outcome']).toBe(revokeFailure ? 'linked' : 'failed');
    expect(f.row()['token_revocation']).toBe(revokeFailure ? 'unknown' : kind.startsWith('user-') || kind === 'invalid-id' ? 'revoked' : null);
    expect(f.calls.filter(c => c.method === 'DELETE')).toHaveLength(kind.startsWith('exchange-') || kind === 'wrong-token' || kind === 'oauth-error' ? 0 : 1);
    expect(await response.text()).not.toContain(token);
  });

it('serves identity and link responses accepted by the actual Console API consumer', async () => {
  const f = await fixture();
  let binding: string | undefined;
  const api = createGithubApi(async (input, init) => {
    const headers = new Headers(init?.headers);
    headers.set('Cookie', f.sessionCookie);
    if (init?.method === 'POST') headers.set('Origin', origin);
    const response = await f.dispatch(String(input), { ...init, headers });
    if (response.headers.has('set-cookie')) binding = response.headers.get('set-cookie')!.split(';')[0]!;
    return response;
  });
  expect(await api.identity()).toEqual({ expectedUserId: 42, linked: null });
  const authorizeUrl = new URL(await api.link());
  expect((await f.callback(authorizeUrl.searchParams.get('state')!, binding)).status).toBe(302);
  expect(await api.identity()).toEqual({ expectedUserId: 42,
    linked: { userId: 42, login: 'person', linkedAt: now } });
  expect(await api.unlink()).toEqual({ expectedUserId: 42, linked: null });
  expect(await api.identity()).toEqual({ expectedUserId: 42, linked: null });
  // The public webhook remains a separate recognized route, unavailable without its own configuration.
  expect((await f.dispatch('/v1/github/webhook', { method: 'POST' })).status).toBe(503);
});

it('enforces account and attempt immutability in SQL and cleans expired transient state', async () => {
  const f = await fixture(); const { state, binding } = await f.start();
  expect(() => f.db.prepare("UPDATE github_link_attempts SET human_session_id='other'").run()).toThrow();
  await f.callback(state, binding);
  expect(() => f.db.prepare('UPDATE github_accounts SET expected_github_user_id=5').run()).toThrow();
  expect(() => f.db.prepare('UPDATE github_accounts SET linked_github_user_id=5').run()).toThrow();
  expect(() => f.db.prepare('UPDATE github_accounts SET linked_github_user_id=NULL').run()).toThrow();
  expect(() => f.db.prepare('UPDATE github_link_attempts SET consumed_at=NULL').run()).toThrow();
  await maintainStore(f.database, now + 120);
  expect(f.db.prepare('SELECT count(*) AS n FROM github_link_attempts').get()!['n']).toBe(0);
});

it('resolves client secrets only from Store and skips installation sync with client ID alone', async () => {
  const f = await fixture();
  const resolved = await withSecretValues({ GITHUB_APP_CLIENT_ID: githubUser.clientId,
    GITHUB_APP_CLIENT_SECRET: 'untrusted', GITHUB_APP_CLIENT_SECRET_STORE: { get: async () => githubUser.clientSecret } });
  expect(productionDependencies(resolved).githubUser).toEqual(githubUser);
  expect(productionDependencies(await withSecretValues({ GITHUB_APP_CLIENT_ID: githubUser.clientId, GITHUB_APP_CLIENT_SECRET: 'untrusted' })).githubUser).toBeUndefined();
  await entry.scheduled({ scheduledTime: now * 1000 } as ScheduledController, { DB: f.database, GITHUB_APP_CLIENT_ID: githubUser.clientId });
});

it('atomically unlinks once under concurrent requests, audits the actor and requires fresh matching OAuth to relink', async () => {
  const f = await fixture();
  const first = await f.start(); await f.callback(first.state, first.binding);
  f.calls.length = 0;
  const responses = await Promise.all(Array.from({ length: 8 }, () => f.unlink()));
  expect(responses.map(r => r.status).sort()).toEqual([200, 409, 409, 409, 409, 409, 409, 409]);
  const success = responses.find(r => r.status === 200)!;
  expect(success.headers.get('cache-control')).toBe('no-store');
  expect(await success.json()).toEqual({ expectedUserId: 42, linked: null });
  expect(f.calls).toEqual([]);
  expect(f.db.prepare('SELECT * FROM github_identity_unlinks').all()).toEqual([
    expect.objectContaining({ human_id: 'human', github_user_id: 42, human_session_id: 'session', unlinked_at: now }),
  ]);
  expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_identity_unlinked'").get()!['n']).toBe(1);
  expect(() => f.db.exec('UPDATE github_identity_unlinks SET unlinked_at=1')).toThrow();
  expect(() => f.db.exec('DELETE FROM github_identity_unlinks')).toThrow();
  f.controls.id = 7;
  const mismatch = await f.start(); expect((await f.callback(mismatch.state, mismatch.binding)).status).toBe(403);
  expect((await new GithubIdentityStore(f.database).status('human')).linked).toBeNull();
  f.controls.id = 42; f.controls.time++;
  const second = await f.start(); expect((await f.callback(second.state, second.binding)).status).toBe(302);
  expect((await new GithubIdentityStore(f.database).status('human')).linked?.linkedAt).toBe(now + 1);
  expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_identity_linked'").get()!['n']).toBe(2);
  expect(() => f.db.prepare(`INSERT OR REPLACE INTO github_identity_unlinks
    (id, human_id, github_user_id, human_session_id, unlinked_at) VALUES (1, 'human', 42, 'session', ?)`).run(now + 1)).toThrow();
  expect((await f.unlink()).status).toBe(200);
  expect(f.db.prepare('SELECT count(*) AS n FROM github_identity_unlinks').get()!['n']).toBe(2);
});

it('rejects unauthenticated, cross-origin, malformed and other-Human unlink attempts without changing identity', async () => {
  const f = await fixture(); const linked = await f.start(); await f.callback(linked.state, linked.binding); f.calls.length = 0;
  for (const [headers, status] of [[{ Cookie: '' }, 401], [{ Cookie: '__Host-mitomein-session=' + 'x'.repeat(43) }, 401],
    [{ Origin: 'https://other.example' }, 403], [{ 'Content-Type': 'text/plain' }, 403]] as const) {
    expect((await f.unlink('{}', headers)).status).toBe(status);
  }
  for (const body of ['', 'null', '[]', 'true', '{"humanId":"human"}', '{"sessionId":"session"}']) {
    expect((await f.unlink(body)).status).toBe(400);
  }
  f.db.exec("INSERT INTO humans VALUES ('other', 'issuer', 'other')");
  f.db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('other-session', 'other', 'console', ?, ?)")
    .run(now + 600, await hashCredential('o'.repeat(43)));
  expect((await f.unlink('{}', { Cookie: '__Host-mitomein-session=' + 'o'.repeat(43) })).status).toBe(401);
  const store = new GithubIdentityStore(f.database);
  await expect(store.unlink('human', 'other-session', now)).rejects.toThrow();
  f.db.exec(`INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ${now + 600})`);
  await expect(store.unlink('human', 'cli', now)).rejects.toThrow();
  await expect(store.unlink('human', 'session', now + 600)).rejects.toThrow();
  expect((await store.status('human')).linked?.userId).toBe(42);
  expect(f.db.prepare('SELECT count(*) AS n FROM github_identity_unlinks').get()!['n']).toBe(0);
  expect(f.calls).toEqual([]);
  await f.humans.revokeSession({ id: 'session', humanId: 'human', expiresAt: now + 600 }, now);
  expect((await f.unlink()).status).toBe(401);
  await expect(store.unlink('human', 'session', now)).rejects.toThrow();
});

it.each([null, 42])('returns conflict for unlinked or unregistered identity %s', async expected => {
  const f = await fixture(expected);
  expect((await f.unlink()).status).toBe(409);
  expect(f.db.prepare('SELECT count(*) AS n FROM github_identity_unlinks').get()!['n']).toBe(0);
});

it('does not alter existing organization bindings, delegation or Grants when unlinking and relinking', async () => {
  const f = await fixture(); const linked = await f.start(); await f.callback(linked.state, linked.binding);
  f.db.exec(`
    INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 10, 20, 'human', 'operator-decision', ${now});
    INSERT INTO delegation_permissions VALUES ('dp', 'human', 1, 'scope', 'admin-decision', ${now + 600}, NULL);
    INSERT INTO policy_versions VALUES ('pv', 'policy', 1, 'policy-content', ${now + 600}, NULL);
    INSERT INTO policy_approvals VALUES ('pa', 'pv', 'human', 'admin-authority', ${now}, ${now + 600}, NULL);
    INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ${now + 600});
    INSERT INTO workload_sessions VALUES ('ws', 'cli', 'public', 'thumb', 'ml-dsa-65', ${now + 600}, NULL);
    INSERT INTO permission_requests VALUES ('request', 'ws', 'hash', 'canonical', ${now}, ${now + 60}, ${now + 300}, 4, 'pending', NULL, NULL);
    INSERT INTO decisions VALUES ('decision', 'request', 'dp', '[{"policyVersionId":"pv","policyApprovalId":"pa"}]', 'policy-evaluated', 'evaluated', 'permit', ${now});
  `);
  await new BrokerStore(f.database).grantPermit('request', 'hash', now);
  const snapshot = () => ['github_installation_bindings', 'delegation_permissions', 'grants', 'policy_approvals', 'revocations']
    .map(table => f.db.prepare(`SELECT * FROM ${table}`).all());
  const before = snapshot(); expect(before[2]).toHaveLength(1);
  expect((await f.unlink()).status).toBe(200); expect(snapshot()).toEqual(before);
  const relink = await f.start(); await f.callback(relink.state, relink.binding);
  expect(snapshot()).toEqual(before);
});

it('rolls back the unlink decision and identity mutation if audit recording fails', async () => {
  const f = await fixture(); const linked = await f.start(); await f.callback(linked.state, linked.binding);
  f.db.exec(`CREATE TRIGGER synthetic_audit_failure BEFORE INSERT ON audit_events
    WHEN NEW.event = 'github_identity_unlinked' BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;`);
  expect((await f.unlink()).status).toBe(503);
  expect((await new GithubIdentityStore(f.database).status('human')).linked?.userId).toBe(42);
  expect(f.db.prepare('SELECT count(*) AS n FROM github_identity_unlinks').get()!['n']).toBe(0);
  f.db.exec('DROP TRIGGER synthetic_audit_failure');
  expect((await f.unlink()).status).toBe(200);
});

it('unlinks without configured OAuth credentials or provider requests', async () => {
  const f = await fixture(42, false);
  f.db.exec(`UPDATE github_accounts SET linked_github_user_id=42, linked_login='person', linked_at=${now}`);
  expect((await f.unlink()).status).toBe(200); expect(f.calls).toEqual([]);
});

it('sets a 30 second timeout and propagates cancellation without retrying', async () => {
  const timeout = vi.spyOn(AbortSignal, 'timeout');
  const calls: string[] = [];
  const client = new GithubUserOAuth(githubUser, async (url, init) => {
    calls.push(url);
    expect(init?.signal).toBeInstanceOf(AbortSignal);
    throw new DOMException('Synthetic timeout', 'TimeoutError');
  });
  await expect(client.exchange(code, 'v'.repeat(43), origin)).rejects.toThrow();
  await expect(client.identity(token)).rejects.toThrow();
  expect(await client.revoke(token)).toBe('unknown');
  expect(timeout.mock.calls).toEqual([[30000], [30000], [30000]]);
  expect(calls).toHaveLength(3);
});

it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, '42', null])('rejects invalid GitHub user ID %s', async id => {
  const client = new GithubUserOAuth(githubUser, async () => Response.json({ id, login: 'person' }));
  await expect(client.identity(token)).rejects.toThrow();
});

it('rejects every redirect status at exchange, identity and revocation boundaries', async () => {
  for (let status = 300; status < 400; status++) {
    const client = new GithubUserOAuth(githubUser, async (_url, init) => {
      expect(init?.redirect).toBe('manual');
      return new Response(null, { status, headers: { Location: 'https://forbidden.test' } });
    });
    await expect(client.exchange(code, 'v'.repeat(43), origin)).rejects.toThrow();
    await expect(client.identity(token)).rejects.toThrow();
    expect(await client.revoke(token)).toBe('unknown');
  }
});
