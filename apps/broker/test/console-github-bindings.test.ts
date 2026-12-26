import { generateKeyPairSync } from 'node:crypto';
import type { DatabaseSync } from 'node:sqlite';
import { afterEach, expect, it, vi } from 'vitest';
import { parseGithubInstallations } from '../../console/src/github/model.js';
import { createBroker } from '../src/app.js';
import { githubAppConfig } from '../src/config/github.js';
import { productionDependencies } from '../src/config/env.js';
import { GithubUserOAuth } from '../src/github/user-oauth.js';
import { GithubBindingStore } from '../src/store/github-bindings.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import { maintainStore } from '../src/store/maintenance.js';
import { consoleConfig } from './e2e/worker.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';

const origin = consoleConfig.consoleOrigin, now = 1800000000;
const githubUser = { clientId: 'synthetic-app', clientSecret: 'synthetic-binding-secret' };
const token = 'ghu_syntheticbinding', code = 'synthetic-binding-code';
const key = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
const app = githubAppConfig({ clientId: githubUser.clientId, privateKeyPem: key });
const databases: DatabaseSync[] = [];
afterEach(() => { vi.restoreAllMocks(); for (const db of databases.splice(0)) db.close(); });
const member = (id = 20, role = 'admin', state = 'active') => ({ organization: { id, login: 'org' }, role, state });
async function fixture(configured = true) {
  const db = migratedSqlite(); databases.push(db);
  const database = sqliteAdapter(db), humans = new ConsoleLoginStore(database);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO github_accounts VALUES ('human', 42, 42, 'person', ${now});`);
  await humans.createSession({ id: 'session', humanId: 'human', expiresAt: now + 600 }, await hashCredential('s'.repeat(43)));
  await new GitHubInstallationStore(database).observe({ installationId: 10, accountId: 20, accountLogin: 'org',
    accountType: 'Organization', repositorySelection: 'all', permissions: { contents: 'write' }, suspendedAt: null, observedAt: now });
  const controls = { time: now, id: 42, login: 'person', exchange: 200, user: 200, revoke: 204,
    membership: 200, pages: [[member()]] as unknown[][], installation: 200, suspended: false, accountId: 20,
    accountType: 'Organization', token, error: false, afterMembership: () => {}, afterLive: () => {} };
  const calls: { url: string; method: string; body: string }[] = [];
  const broker = createBroker({ database, consoleLogin: consoleConfig, githubUser,
    ...(configured ? { githubApp: app } : {}), githubAppSlug: 'synthetic-app', now: () => controls.time,
    fetch: async (url, init) => {
      expect(init?.redirect).toBe('manual'); expect(init?.signal).toBeInstanceOf(AbortSignal);
      calls.push({ url, method: init?.method ?? 'GET', body: String(init?.body ?? '') });
      if (url === 'https://github.com/login/oauth/access_token') return Response.json(controls.error ? { error: 'denied' } : { access_token: controls.token }, { status: controls.exchange });
      if (url === 'https://api.github.com/user') return Response.json({ id: controls.id, login: controls.login }, { status: controls.user });
      if (url.startsWith('https://api.github.com/user/memberships/orgs?')) {
        controls.afterMembership();
        const page = Number(new URL(url).searchParams.get('page'));
        return Response.json(controls.pages[page - 1] ?? [], { status: controls.membership });
      }
      if (url === 'https://api.github.com/app/installations/10') {
        controls.afterLive();
        return Response.json({ id: 10, account: { id: controls.accountId, type: controls.accountType, login: 'org' },
          suspended_at: controls.suspended ? '2026-01-01T00:00:00Z' : null, permissions: { contents: 'write' }, repository_selection: 'all' }, { status: controls.installation });
      }
      if (url === `https://api.github.com/applications/${githubUser.clientId}/token`) return new Response(null, { status: controls.revoke });
      throw new Error('Unexpected destination ' + url);
    } });
  const sessionCookie = '__Host-mitomein-session=' + 's'.repeat(43);
  const dispatch = (path: string, init?: RequestInit) => broker.fetch(new Request(origin + path, init));
  const post = (path: string, body: unknown) => dispatch('/v1/console/github/' + path, { method: 'POST',
    headers: { Cookie: sessionCookie, Origin: origin, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const start = async () => {
    const response = await post('bindings', { installationId: 10 });
    expect(response.status).toBe(200);
    const url = new URL((await response.json() as { authorizeUrl: string }).authorizeUrl);
    return { response, url, state: url.searchParams.get('state')!, binding: response.headers.get('set-cookie')!.split(';')[0]! };
  };
  const callback = (state: string, binding?: string, extra = '') => dispatch(`/v1/console/github/bindings/callback?state=${state}&code=${code}${extra}`,
    { headers: binding ? { Cookie: binding } : {} });
  const row = () => db.prepare('SELECT * FROM github_binding_attempts ORDER BY rowid DESC LIMIT 1').get()!;
  const bound = () => db.prepare('SELECT * FROM github_installation_bindings WHERE unbound_at IS NULL').get();
  const seedBinding = (id = 'legacy-binding', installationId = 10, organizationId = 20) => db.prepare(`INSERT INTO github_installation_bindings
    (id, installation_id, organization_id, bound_by, authority_reference, bound_at) VALUES (?, ?, ?, 'human', 'operator-decision', ?)`)
    .run(id, installationId, organizationId, now - 1);
  return { db, database, humans, controls, calls, dispatch, post, start, callback, row, bound, seedBinding, sessionCookie };
}

it('authenticates same-origin JSON mutations before starting, uses scope-free PKCE and returns installation listing', async () => {
  const f = await fixture();
  for (const [headers, status] of [[{ Origin: origin, 'Content-Type': 'application/json' }, 401],
    [{ Cookie: f.sessionCookie, 'Content-Type': 'application/json' }, 403],
    [{ Cookie: f.sessionCookie, Origin: origin, 'Content-Type': 'text/plain' }, 403]] as const) {
    for (const path of ['bindings', 'bindings/unbind']) expect((await f.dispatch('/v1/console/github/' + path,
      { method: 'POST', headers, body: '{}' })).status).toBe(status);
  }
  expect(f.calls).toEqual([]);
  const { url, response } = await f.start();
  expect(Object.fromEntries(url.searchParams)).toMatchObject({ client_id: githubUser.clientId,
    redirect_uri: origin + '/v1/console/github/bindings/callback', code_challenge_method: 'S256', allow_signup: 'false' });
  expect(url.searchParams.has('scope')).toBe(false);
  expect(response.headers.get('set-cookie')).toContain('Secure; HttpOnly; SameSite=Lax; Max-Age=120');
  expect((await f.dispatch('/v1/console/github/installations')).status).toBe(401);
  expect(await (await f.dispatch('/v1/console/github/installations', { headers: { Cookie: f.sessionCookie } })).json()).toEqual({
    installUrl: 'https://github.com/apps/synthetic-app/installations/new', installations: [
      { installationId: 10, accountId: 20, accountLogin: 'org', suspended: false, removed: false, binding: null }] });
  const absent = await fixture(false);
  expect((await absent.post('bindings', { installationId: 10 })).status).toBe(503);
});

it.each(['unlinked', 'missing', 'removed', 'suspended', 'user', 'live-404', 'live-user', 'live-suspended', 'live-id', 'existing-installation', 'existing-organization', 'provider-error'])(
  'does not create an attempt when prerequisite %s fails', async kind => {
    const f = await fixture();
    if (kind === 'unlinked') f.db.exec('UPDATE github_accounts SET linked_github_user_id=NULL, linked_login=NULL, linked_at=NULL');
    if (kind === 'missing') f.db.exec('DELETE FROM github_installations');
    if (kind === 'removed') f.db.exec('UPDATE github_installations SET removed_at=1');
    if (kind === 'suspended') f.db.exec('UPDATE github_installations SET suspended_at=1');
    if (kind === 'user') f.db.exec("UPDATE github_installations SET account_type='User'");
    if (kind === 'live-404') f.controls.installation = 404;
    if (kind === 'live-user') f.controls.accountType = 'User';
    if (kind === 'live-suspended') f.controls.suspended = true;
    if (kind === 'live-id') f.controls.accountId = 21;
    if (kind === 'existing-installation') f.seedBinding();
    if (kind === 'existing-organization') f.seedBinding('other', 11);
    if (kind === 'provider-error') f.controls.installation = 500;
    expect((await f.post('bindings', { installationId: 10 })).status).toBe(kind === 'provider-error' ? 503 : 409);
    expect(f.db.prepare('SELECT count(*) AS n FROM github_binding_attempts').get()!['n']).toBe(0);
  });

it('claims one of eight callbacks, binds with an immutable authority reference, revokes once and erases secrets', async () => {
  const logs = ['log', 'info', 'warn', 'error', 'debug'].map(method => vi.spyOn(console, method as 'log').mockImplementation(() => {}));
  const f = await fixture(); const { state, binding } = await f.start();
  const verifier = f.row()['code_verifier'] as string;
  f.calls.length = 0;
  const responses = await Promise.all(Array.from({ length: 8 }, () => f.callback(state, binding)));
  expect(responses.map(r => r.status).sort()).toEqual([302, 401, 401, 401, 401, 401, 401, 401]);
  expect(f.calls.map(c => c.method)).toEqual(['POST', 'GET', 'GET', 'DELETE', 'GET']);
  expect(new URLSearchParams(f.calls[0]!.body).get('code_verifier')).toBe(verifier);
  expect(f.calls.filter(c => c.method === 'DELETE').map(c => c.url)).toEqual([`https://api.github.com/applications/${githubUser.clientId}/token`]);
  expect(f.row()).toMatchObject({ outcome: 'bound', code_verifier: null, token_revocation: 'revoked', observed_role: 'admin' });
  expect(f.bound()).toMatchObject({ bound_by: 'human', authority_reference: 'github-binding-attempt:' + String(f.row()['id']) });
  expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_installation_bound'").get()!['n']).toBe(1);
  const snapshot = JSON.stringify(f.db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(row => f.db.prepare(`SELECT * FROM "${row['name']}"`).all()));
  const bodies = (await Promise.all(responses.map(r => r.text()))).join('');
  for (const secret of [token, code, githubUser.clientSecret, verifier]) {
    expect(snapshot).not.toContain(secret); expect(bodies).not.toContain(secret);
    expect(JSON.stringify(logs.map(log => log.mock.calls))).not.toContain(secret);
  }
  expect(f.db.prepare('SELECT count(*) AS n FROM grants').get()!['n']).toBe(0);
});

it.each(['missing', 'wrong', 'duplicate', 'expired', 'revoked', 'error', 'duplicate-state'])(
  'rejects %s callback without exchanging a code', async kind => {
    const f = await fixture(); const { state, binding } = await f.start(); f.calls.length = 0;
    if (kind === 'expired') f.controls.time += 120;
    if (kind === 'revoked') await f.humans.revokeSession({ id: 'session', humanId: 'human', expiresAt: now + 600 }, now);
    const cookie = kind === 'missing' ? undefined : kind === 'wrong' ? binding.split('=')[0] + '=' + 'x'.repeat(43)
      : kind === 'duplicate' ? binding + '; ' + binding : binding;
    expect((await f.callback(state, cookie, kind === 'error' ? '&error=access_denied' : kind === 'duplicate-state' ? '&state=' + state : '')).status).toBe(401);
    expect(f.calls).toEqual([]); expect(f.bound()).toBeUndefined();
  });

it.each(['identity', 'member', 'pending', 'absent', 'ten-pages', 'suspended', 'deleted', 'conflict', 'revoke-500', 'membership-500', 'malformed-membership', 'expired-during-read', 'revoked-during-read'])(
  'handles %s with no unauthorized binding and at most one token revocation', async kind => {
    const f = await fixture(); const { state, binding } = await f.start(); f.calls.length = 0;
    if (kind === 'identity') { f.controls.id = 7; f.controls.login = '<script>bad</script>'; }
    if (kind === 'member') f.controls.pages = [[member(20, 'member')]];
    if (kind === 'pending') f.controls.pages = [[member(20, 'admin', 'pending')]];
    if (kind === 'absent') f.controls.pages = [[]];
    if (kind === 'ten-pages') f.controls.pages = Array.from({ length: 10 }, () => [member(21)]);
    if (kind === 'suspended') f.controls.suspended = true;
    if (kind === 'deleted') f.controls.installation = 404;
    if (kind === 'conflict') f.seedBinding();
    if (kind === 'revoke-500') f.controls.revoke = 500;
    if (kind === 'membership-500') f.controls.membership = 500;
    if (kind === 'malformed-membership') f.controls.pages = [[{ organization: { id: '20' }, role: 'admin' }]];
    if (kind === 'expired-during-read') f.controls.afterLive = () => { f.controls.time += 120; };
    if (kind === 'revoked-during-read') f.controls.afterLive = () => { f.db.exec(`UPDATE human_sessions SET revoked_at=${now}`); };
    const response = await f.callback(state, binding);
    const rejected = ['identity', 'member', 'pending', 'absent', 'ten-pages'].includes(kind);
    const provider = ['membership-500', 'malformed-membership'].includes(kind);
    expect(response.status).toBe(kind === 'revoke-500' ? 302 : rejected ? 403 : provider ? 503 : kind.endsWith('-during-read') ? 401 : 409);
    expect(f.calls.filter(c => c.method === 'DELETE')).toHaveLength(1);
    expect(f.row()['token_revocation']).toBe(kind === 'revoke-500' ? 'unknown' : 'revoked');
    if (kind === 'ten-pages') expect(f.calls.filter(c => c.url.includes('/memberships/'))).toHaveLength(10);
    if (rejected) {
      expect(f.row()['outcome']).toBe(kind === 'identity' ? 'identity-mismatch' : 'not-admin');
      expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_binding_rejected'").get()!['n']).toBe(1);
      const text = await response.text(); expect(text).not.toContain('<script>');
      if (kind === 'identity') expect(text).toContain('&lt;script&gt;');
    }
    if (kind !== 'conflict' && kind !== 'revoke-500') expect(f.bound()).toBeUndefined();
  });

it('refuses pending binding completion after identity unlink without altering existing bindings', async () => {
  const f = await fixture();
  const { state, binding } = await f.start();
  const before = f.db.prepare('SELECT * FROM github_installation_bindings').all();
  expect((await f.post('unlink', {})).status).toBe(200);
  expect((await f.callback(state, binding)).status).toBe(403);
  expect(f.row()['outcome']).toBe('identity-mismatch');
  expect(f.db.prepare('SELECT * FROM github_installation_bindings').all()).toEqual(before);
  expect((await f.post('bindings', { installationId: 10 })).status).toBe(409);
});

it('rechecks identity when unlink races with binding provider evidence', async () => {
  const f = await fixture();
  const { state, binding } = await f.start();
  const complete = GithubBindingStore.prototype.complete;
  vi.spyOn(GithubBindingStore.prototype, 'complete').mockImplementation(async function (this: GithubBindingStore, ...args) {
    f.db.prepare(`INSERT INTO github_identity_unlinks (human_id, github_user_id, human_session_id, unlinked_at)
      VALUES ('human', 42, 'session', ?)`).run(now);
    return complete.apply(this, args);
  });
  expect((await f.callback(state, binding)).status).toBe(401);
  expect(f.row()['outcome']).toBe('failed');
  expect(f.bound()).toBeUndefined();
});

it('finds the organization on page two, never follows Link headers, and stops at the first empty page', async () => {
  const f = await fixture(); f.controls.pages = [[member(21)], [member()]];
  const { state, binding } = await f.start(); expect((await f.callback(state, binding)).status).toBe(302);
  expect(f.calls.filter(c => c.url.includes('/memberships/')).map(c => c.url)).toEqual([1, 2].map(page =>
    `https://api.github.com/user/memberships/orgs?state=active&per_page=100&page=${page}`));
});

it.each(['own', 'unlinked', 'suspended', 'removed', 'undetected', 'other-human', 'changed-target', 'replaced-target', 'revoked', 'expired'])(
  'unbinds only the exact creator-owned binding with a current Console session: %s', async kind => {
    const f = await fixture(false); f.seedBinding();
    if (kind === 'unlinked') f.db.exec('UPDATE github_accounts SET linked_github_user_id=NULL, linked_login=NULL, linked_at=NULL');
    if (kind === 'suspended') f.db.exec('UPDATE github_installations SET suspended_at=1');
    if (kind === 'removed') f.db.exec('UPDATE github_installations SET removed_at=1');
    if (kind === 'undetected') f.db.exec('DELETE FROM github_installations');
    if (kind === 'other-human') {
      f.db.exec("INSERT INTO humans VALUES ('other', 'issuer', 'other')");
      f.db.prepare("INSERT INTO human_sessions (id, human_id, kind, expires_at, token_hash) VALUES ('other-session', 'other', 'console', ?, ?)")
        .run(now + 600, await hashCredential('o'.repeat(43)));
    }
    if (kind === 'changed-target' || kind === 'replaced-target') {
      await new GitHubInstallationStore(f.database).unbind('legacy-binding', 'human', now);
      if (kind === 'replaced-target') f.seedBinding('new-binding');
    }
    if (kind === 'revoked') await f.humans.revokeSession({ id: 'session', humanId: 'human', expiresAt: now + 600 }, now);
    if (kind === 'expired') f.controls.time += 600;
    const response = kind === 'other-human'
      ? await f.dispatch('/v1/console/github/bindings/unbind', { method: 'POST', headers: {
        Cookie: '__Host-mitomein-session=' + 'o'.repeat(43), Origin: origin, 'Content-Type': 'application/json',
      }, body: JSON.stringify({ bindingId: 'legacy-binding' }) })
      : await f.post('bindings/unbind', { bindingId: 'legacy-binding' });
    const success = ['own', 'unlinked', 'suspended', 'removed', 'undetected'].includes(kind);
    expect(response.status).toBe(success ? 204 : ['other-human', 'revoked', 'expired'].includes(kind) ? 401 : 409);
    expect(response.headers.get('location')).toBeNull();
    expect(response.headers.get('set-cookie')).toBeNull();
    expect(response.headers.get('cache-control')).toBe('no-store');
    expect(f.calls).toEqual([]);
    expect(f.db.prepare('SELECT count(*) AS n FROM github_binding_attempts').get()!['n']).toBe(0);
    if (success) {
      expect(f.bound()).toBeUndefined();
      expect(f.db.prepare('SELECT unbound_by, unbound_at FROM github_installation_bindings').get()).toEqual({ unbound_by: 'human', unbound_at: now });
    } else if (kind === 'replaced-target') expect(f.bound()!['id']).toBe('new-binding');
    else if (kind !== 'changed-target') expect(f.bound()).toBeDefined();
  });

it.each([{}, null, [], { bindingId: '' }, { bindingId: 3 }, { bindingId: 'x', extra: true }])('rejects malformed unbind body %j', async body => {
  const f = await fixture(); f.seedBinding();
  expect((await f.post('bindings/unbind', body)).status).toBe(400);
  expect(f.bound()).toBeDefined(); expect(f.calls).toEqual([]);
});

it('rejects cross-origin and malformed session unbinding without changes', async () => {
  const f = await fixture(); f.seedBinding();
  for (const [cookie, requestOrigin, status] of [
    [f.sessionCookie, 'https://other.test', 403],
    [f.sessionCookie + '; ' + f.sessionCookie, origin, 401],
    ['', origin, 401],
  ] as const) {
    expect((await f.dispatch('/v1/console/github/bindings/unbind', { method: 'POST', body: JSON.stringify({ bindingId: 'legacy-binding' }),
      headers: { Cookie: cookie, Origin: requestOrigin, 'Content-Type': 'application/json' } })).status).toBe(status);
  }
  expect(f.bound()).toBeDefined(); expect(f.calls).toEqual([]);
});

it('rechecks the session at the mutation and rolls back on audit failure', async () => {
  const f = await fixture(); f.seedBinding();
  const store = new GithubBindingStore(f.database);
  expect(await store.unbindOwn('legacy-binding', 'human', 'missing', now)).toBe(false);
  f.db.exec(`INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', ${now + 600})`);
  expect(await store.unbindOwn('legacy-binding', 'human', 'cli', now)).toBe(false);
  expect(await store.unbindOwn('legacy-binding', 'human', 'session', now + 600)).toBe(false);
  f.db.exec(`CREATE TRIGGER fail_unbind_audit BEFORE INSERT ON audit_events
    WHEN NEW.event='github_installation_unbound' BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END;`);
  expect((await f.post('bindings/unbind', { bindingId: 'legacy-binding' })).status).toBe(503);
  expect(f.bound()).toBeDefined();
  f.db.exec('DROP TRIGGER fail_unbind_audit');
  expect((await f.post('bindings/unbind', { bindingId: 'legacy-binding' })).status).toBe(204);
});

it('rejects old pending OAuth unbind callbacks without contacting GitHub or mutating bindings', async () => {
  const f = await fixture(); f.seedBinding();
  const state = 'a'.repeat(43), browser = 'b'.repeat(43);
  await new GithubBindingStore(f.database).begin({ id: 'a'.repeat(43), stateHash: await hashCredential(state), operation: 'unbind',
    humanId: 'human', humanSessionId: 'session', installationId: 10, organizationId: 20, bindingId: 'legacy-binding',
    codeVerifier: 'v'.repeat(43), browserBindingHash: await hashCredential(browser), expiresAt: now + 120 });
  expect((await f.callback(state, '__Host-mitomein-github-bind=' + browser)).status).toBe(401);
  expect(f.bound()).toBeDefined(); expect(f.calls).toEqual([]);
  expect(f.row()['outcome']).toBe('failed');
});

it('retains successful authority records, cleans transient attempts and protects bound fields and final outcomes', async () => {
  const f = await fixture(); const { state, binding } = await f.start();
  for (const assignment of ["operation='unbind'", "installation_id=11", "organization_id=21", "human_id='other'", "binding_id='other'", "state_hash='other'", "code_verifier='other'"]) {
    expect(() => f.db.exec('UPDATE github_binding_attempts SET ' + assignment)).toThrow();
  }
  await f.callback(state, binding);
  expect(() => f.db.exec('UPDATE github_binding_attempts SET consumed_at=NULL')).toThrow();
  expect(() => f.db.exec("UPDATE github_binding_attempts SET outcome='failed'")).toThrow();
  expect(() => f.db.exec("UPDATE github_binding_attempts SET observed_role='member'")).toThrow();
  expect((await f.post('bindings/unbind', { bindingId: String(f.bound()!['id']) })).status).toBe(204);
  await f.start();
  await maintainStore(f.database, now + 120);
  expect(f.db.prepare('SELECT outcome FROM github_binding_attempts ORDER BY rowid').all()).toEqual([{ outcome: 'bound' }]);
});

it('lists suspended, removed and undetected SQL bindings without treating observations as authority', async () => {
  const f = await fixture(); f.seedBinding(); f.seedBinding('undetected', 11, 21);
  f.db.exec('UPDATE github_installations SET removed_at=1, suspended_at=1');
  const response = await f.dispatch('/v1/console/github/installations', { headers: { Cookie: f.sessionCookie } });
  expect(response.status).toBe(200);
  const payload = await response.json();
  expect(payload).toMatchObject({ installations: [
    { installationId: 10, accountLogin: 'org', suspended: true, removed: true, binding: { id: 'legacy-binding' } },
    { installationId: 11, accountId: 21, accountLogin: '21', binding: { id: 'undetected' } }] });
  expect(parseGithubInstallations(payload)).toEqual(payload);
});

it.each([{}, { installationId: '10' }, { installationId: 0 }, { installationId: 10, extra: true }, { bindingId: 3 }])('rejects malformed start body %j', async body => {
  const f = await fixture(); expect((await f.post('bindings', body)).status).toBe(400);
  expect(f.calls).toEqual([]);
});

it.each(['exchange-500', 'exchange-redirect', 'oauth-error', 'wrong-token', 'user-500', 'invalid-user'])(
  'handles %s without persisting or exposing OAuth secrets', async kind => {
    const f = await fixture(); const { state, binding } = await f.start(); f.calls.length = 0;
    if (kind === 'exchange-500') f.controls.exchange = 500;
    if (kind === 'exchange-redirect') f.controls.exchange = 302;
    if (kind === 'oauth-error') f.controls.error = true;
    if (kind === 'wrong-token') f.controls.token = 'ghs_wrong';
    if (kind === 'user-500') f.controls.user = 500;
    if (kind === 'invalid-user') f.controls.id = 0;
    const response = await f.callback(state, binding);
    expect(response.status).toBe(503); expect(await response.text()).not.toContain(token);
    expect(f.row()).toMatchObject({ outcome: 'failed', code_verifier: null });
    expect(f.calls.filter(c => c.method === 'DELETE')).toHaveLength(['user-500', 'invalid-user'].includes(kind) ? 1 : 0);
    expect(f.bound()).toBeUndefined();
  });

it('unbinds once across eight simultaneous mutations and audits once', async () => {
  const f = await fixture(); f.seedBinding();
  const responses = await Promise.all(Array.from({ length: 8 }, () => f.post('bindings/unbind', { bindingId: 'legacy-binding' })));
  expect(responses.map(r => r.status).sort()).toEqual([204, 409, 409, 409, 409, 409, 409, 409]);
  expect(f.calls).toEqual([]);
  expect(f.bound()).toBeUndefined();
  expect(f.db.prepare("SELECT count(*) AS n FROM audit_events WHERE event='github_installation_unbound'").get()!['n']).toBe(1);
});

it('fails closed on membership transport cancellation without retry or a grant DELETE', async () => {
  const timeout = vi.spyOn(AbortSignal, 'timeout');
  let count = 0;
  const client = new GithubUserOAuth(githubUser, async (url, init) => {
    expect(url).toBe('https://api.github.com/user/memberships/orgs?state=active&per_page=100&page=1');
    expect(init?.signal).toBeInstanceOf(AbortSignal); count++;
    throw new DOMException('Synthetic cancellation', 'TimeoutError');
  });
  await expect(client.membership(token, 20)).rejects.toThrow();
  expect(count).toBe(1); expect(timeout.mock.calls).toEqual([[30000]]);
});

it('reads the App slug from environment only as a valid slug and exposes no arbitrary installation destination', () => {
  expect(productionDependencies({ GITHUB_APP_SLUG: 'test-app' }).githubAppSlug).toBe('test-app');
  for (const slug of ['', '../bad', 'https://other.test', 42]) expect(productionDependencies({ GITHUB_APP_SLUG: slug }).githubAppSlug).toBeUndefined();
});

it('rejects malformed membership pages and all redirects without following provider locations', async () => {
  for (const value of [{}, [null], [{ organization: { id: 0, login: 'org' }, role: 'admin', state: 'active' }], Array(101).fill(member())]) {
    const client = new GithubUserOAuth(githubUser, async () => Response.json(value));
    await expect(client.membership(token, 20)).rejects.toThrow();
  }
  for (let status = 300; status < 400; status++) {
    let calls = 0;
    const client = new GithubUserOAuth(githubUser, async (_url, init) => {
      expect(init?.redirect).toBe('manual'); calls++;
      return new Response(null, { status, headers: { Location: 'https://forbidden.test' } });
    });
    await expect(client.membership(token, 20)).rejects.toThrow(); expect(calls).toBe(1);
  }
});
