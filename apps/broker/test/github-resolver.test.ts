import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it } from 'vitest';
import { githubAppConfig } from '../src/config/github.js';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { fakeGithub } from './support/fake-github.js';

const scope = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read' as const, contents: 'read' as const } };
const installation = { id: 1, account: { type: 'Organization', id: 2 }, suspended_at: null,
  permissions: { metadata: 'read', contents: 'write', members: 'read', workflows: 'write' } };
const membership = { state: 'active', role: 'admin', user: { id: 7, login: 'current-user' },
  organization: { id: 2, login: 'current-org' } };
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); });

async function fixture(overrides: Record<string, unknown> = {}, timeoutMs = 1000) {
  const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: scope.permissions } }, 100, 'synthetic-client');
  const app = await githubAppConfig({ clientId: 'synthetic-client', privateKeyPem: fake.pem });
  if (!app) throw new Error('Invalid synthetic key');
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
      VALUES ('human', 7, 7, 'stale-login', 80);
    INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 90);`);
  const calls: { path: string; method: string }[] = [];
  const responses: Record<string, unknown> = {
    '/app/installations/1': installation,
    '/app/installations/1/access_tokens': { token: 'synthetic-probe', expires_at: '2030-01-01T00:00:00Z',
      repository_selection: 'selected', repositories: [{ id: 3, owner: { id: 2 } }],
      permissions: { metadata: 'read', members: 'read' } },
    '/user/7': { id: 7, login: 'current-user', type: 'User' },
    '/organizations/2': { id: 2, login: 'current-org' },
    '/orgs/current-org/memberships/current-user': membership,
    ...overrides,
  };
  const fetcher: typeof fetch = async (url, init) => {
    const path = new URL(String(url)).pathname;
    calls.push({ path, method: init?.method ?? 'GET' });
    expect(init?.redirect).toBe('manual');
    if (path === '/installation/token') {
      expect(new Headers(init?.headers).get('Authorization')).toBe('Bearer synthetic-probe');
      return new Response(null, { status: 204 });
    }
    if (path === '/app/installations/1/access_tokens') {
      expect(JSON.parse(String(init?.body)).permissions).toEqual({ metadata: 'read', members: 'read' });
    }
    if (!Object.hasOwn(responses, path)) throw new Error('Unexpected destination');
    const response = responses[path];
    if (response instanceof Response) return response;
    if (typeof response === 'function') return response();
    return Response.json(response);
  };
  const store = new GitHubInstallationStore(sqliteAdapter(db));
  const identityStore = new GithubIdentityStore(sqliteAdapter(db));
  const resolve = createGithubScopeResolver({ app, store, identityStore, now: () => 100, timeoutMs, fetch: fetcher });
  return { db, store, identityStore, calls, resolve };
}

describe('current personal GitHub owner upper bound', () => {
  it('resolves immutable IDs to current logins and requires live active admin evidence', async () => {
    const f = await fixture();
    expect(await f.resolve(scope, 'human')).toEqual({ status: 'verified', value: scope });
    expect(f.calls).toContainEqual({ path: '/user/7', method: 'GET' });
    expect(f.calls).toContainEqual({ path: '/organizations/2', method: 'GET' });
    expect(f.calls.at(-1)).toEqual({ path: '/installation/token', method: 'DELETE' });
  });
  it('does not attest a second repository missing from the owner evidence', async () => {
    const f = await fixture();
    expect((await f.resolve({ ...scope, repositoryIds: [3, 57] }, 'human')).status).toBe('unavailable');
    expect(f.calls.at(-1)).toEqual({ path: '/installation/token', method: 'DELETE' });
  });
  it('rechecks owner authority instead of reusing earlier approval evidence', async () => {
    const evidence = { ...membership };
    const f = await fixture({ '/orgs/current-org/memberships/current-user': evidence });
    expect((await f.resolve(scope, 'human')).status).toBe('verified');
    evidence.role = 'member';
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    expect(f.calls.filter(c => c.path === '/installation/token')).toHaveLength(2);
  });
  it.each([
    { role: 'member' }, { state: 'pending' }, { role: undefined },
    { user: { id: 8, login: 'current-user' } }, { organization: { id: 8, login: 'current-org' } },
    { user: { id: 7, login: 'other-user' } }, { organization: { id: 2, login: 'other-org' } },
  ])('rejects insufficient or inconsistent membership %j and revokes the probe', async changes => {
    const f = await fixture({ '/orgs/current-org/memberships/current-user': { ...membership, ...changes } });
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    expect(f.calls.at(-1)).toEqual({ path: '/installation/token', method: 'DELETE' });
  });
  it.each([
    ['/user/7', { id: 8, login: 'current-user', type: 'User' }],
    ['/user/7', { id: 7, login: '../escape', type: 'User' }],
    ['/organizations/2', { id: 8, login: 'current-org' }],
    ['/organizations/2', { id: 2, login: 'org/escape' }],
  ])('rejects immutable lookup mismatch at %s', async (path, value) => {
    const f = await fixture({ [String(path)]: value });
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
  });
  it.each([301, 404, 500])('fails closed on membership HTTP %s without following redirects', async status => {
    const f = await fixture({ '/orgs/current-org/memberships/current-user': new Response(null, { status,
      headers: { Location: 'https://attacker.invalid' } }) });
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    expect(f.calls.at(-1)).toEqual({ path: '/installation/token', method: 'DELETE' });
  });
  it('rejects actor mismatch, unlinked identity and inactive binding without provider calls', async () => {
    const f = await fixture();
    expect((await f.resolve(scope, 'other-human')).status).toBe('unavailable');
    f.db.exec('UPDATE github_accounts SET linked_github_user_id = NULL, linked_login = NULL, linked_at = NULL');
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    expect(f.calls).toEqual([]);
  });
  it('rejects released bindings and unsupported permission requests before provider calls', async () => {
    const f = await fixture();
    expect((await f.resolve({ ...scope, permissions: { contents: 'read' } }, 'human')).status).toBe('unavailable');
    await f.store.unbind('binding', 'human', 100);
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    expect(f.calls).toEqual([]);
  });
  it.each([{ id: 4 }, { account: { type: 'User', id: 2 } }, { account: { type: 'Organization', id: 4 } },
    { suspended_at: 'now' }, { suspended_at: undefined }, { permissions: {} }])
    ('rejects invalid live installation evidence %j before creating a probe', async changes => {
      const f = await fixture({ '/app/installations/1': { ...installation, ...changes } });
      expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
      expect(f.calls).toEqual([{ path: '/app/installations/1', method: 'GET' }]);
    });
  it.each([
    { permissions: { metadata: 'read', members: 'write' } },
    { repositories: [{ id: 4, owner: { id: 2 } }] },
    { repositories: [{ id: 3, owner: { id: 4 } }] },
    { repository_selection: 'all' },
  ])('rejects widened or mismatched probe scope %j and revokes', async changes => {
    const f = await fixture({ '/app/installations/1/access_tokens': { token: 'synthetic-probe',
      expires_at: '2030-01-01T00:00:00Z', repository_selection: 'selected',
      repositories: [{ id: 3, owner: { id: 2 } }], permissions: { metadata: 'read', members: 'read' }, ...changes } });
    expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    expect(f.calls.at(-1)).toEqual({ path: '/installation/token', method: 'DELETE' });
  });
  it('does not infer user authority from broad App permissions', async () => {
    const f = await fixture({ '/orgs/current-org/memberships/current-user': { ...membership, role: 'member' } });
    expect((await f.resolve({ ...scope, permissions: { metadata: 'read', workflows: 'write' } }, 'human')).status).toBe('unavailable');
  });
  it('fails closed on malformed evidence, exceptions and deadlines, and revokes known tokens', async () => {
    for (const response of [new Response('{'), () => { throw new Error('synthetic'); },
      () => new Promise<Response>(() => {})]) {
      const f = await fixture({ '/orgs/current-org/memberships/current-user': response }, 50);
      expect((await f.resolve(scope, 'human')).status).toBe('unavailable');
    }
  });
});
