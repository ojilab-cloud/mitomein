import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { productionDependencies } from '../src/config/env.js';
import { githubAppConfig } from '../src/config/github.js';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { createRequestHandlers } from '../src/http/requests.js';
import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { fakeGithub } from './support/fake-github.js';

const scope = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read' as const, contents: 'read' as const } };
const installation = { id: 1, account: { type: 'Organization', id: 2 }, suspended_at: null, permissions: { metadata: 'read', contents: 'write', checks: 'read', statuses: 'read' } };
const databases: DatabaseSync[] = [];
afterEach(() => { for (const db of databases.splice(0)) db.close(); vi.unstubAllGlobals(); });
function database() {
  const db = migratedSqlite();
  databases.push(db);
  db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
    INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 1, 2, 'human', 'explicit-human-decision', 90);`);
  return db;
}

describe('production resolver configuration', () => {
  it('requires App and D1 settings and uses the explicit binding without a target table', async () => {
    const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: scope.permissions } }, 100, 'synthetic-client');
    const fetch = vi.fn(async () => Response.json(installation));
    vi.stubGlobal('fetch', fetch);
    const db = database();
    const env = { DB: sqliteAdapter(db), GITHUB_APP_CLIENT_ID: 'synthetic-client', GITHUB_APP_PRIVATE_KEY: fake.pem,
      GITHUB_APP_CLIENT_SECRET: 'synthetic-user-client-secret' };
    for (const changes of [{ DB: undefined }, { GITHUB_APP_PRIVATE_KEY: 'invalid' }, { GITHUB_APP_CLIENT_ID: '' }]) {
      expect((await productionDependencies({ ...env, ...changes }).resolveGithubScope!(scope)).status).toBe('unavailable');
    }
    expect(fetch).not.toHaveBeenCalled();
    const dependencies = productionDependencies(env);
    expect(dependencies.githubUser).toEqual({ clientId: 'synthetic-client', clientSecret: 'synthetic-user-client-secret' });
    expect((await dependencies.resolveGithubScope!(scope)).status).toBe('verified');
    expect(fetch).toHaveBeenCalledExactlyOnceWith('https://api.github.com/app/installations/1', expect.objectContaining({ method: 'GET' }));
  });
});

describe('binding-backed JWT-only GitHub resolution', () => {
  async function fixture(response: () => Promise<Response> = async () => Response.json(installation), timeoutMs = 1000) {
    const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: scope.permissions } }, 100, 'synthetic-client');
    const app = await githubAppConfig({ clientId: 'synthetic-client', privateKeyPem: fake.pem });
    if (!app) throw new Error('Invalid synthetic key');
    const db = database();
    const store = new GitHubInstallationStore(sqliteAdapter(db));
    const calls: string[] = [];
    const resolve = createGithubScopeResolver({ app, store, now: () => 100, timeoutMs,
      fetch: async (url, init) => {
        calls.push(String(url));
        expect(String(url)).toBe('https://api.github.com/app/installations/1');
        expect(init?.method).toBe('GET'); expect(init?.redirect).toBe('manual');
        expect(new Headers(init?.headers).get('Authorization')).toMatch(/^Bearer ey/);
        return response();
      } });
    return { db, store, calls, resolve };
  }
  it('uses one installation GET, independent of repository count or names, and returns the original scope', async () => {
    const f = await fixture();
    const input = { ...scope, repositoryIds: [3, 4] };
    expect(await f.resolve(input)).toEqual({ status: 'verified', value: input });
    expect(f.calls).toEqual(['https://api.github.com/app/installations/1']);
  });
  it('resolves explicit metadata, checks and statuses read without exempting implicit rights', async () => {
    const f = await fixture();
    const explicit = { ...scope, permissions: { metadata: 'read' as const, checks: 'read' as const, statuses: 'read' as const } };
    expect(await f.resolve(explicit)).toEqual({ status: 'verified', value: explicit });
    for (const permissions of [{ checks: 'read' as const }, { metadata: 'write' as const },
      { metadata: 'read' as const, checks: 'write' as const }, { metadata: 'read' as const, statuses: 'write' as const }]) {
      expect((await f.resolve({ ...scope, permissions })).status).toBe('unavailable');
    }
    expect(f.calls).toHaveLength(1);
  });
  it('records unbound requests as failed without approval, Grant or provider calls', async () => {
    const f = await fixture();
    await f.store.unbind('binding', 'human', 100);
    f.db.exec(`INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000);
      INSERT INTO workload_sessions VALUES ('ws', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000, NULL);`);
    const requests = createRequestHandlers({ database: sqliteAdapter(f.db), now: () => 100,
      resolveGithubScope: f.resolve, limits: { approvalDurationSeconds: 30, maxGrantDurationSeconds: 50, permitMaxIssuances: 3 } });
    const response = await requests.create(new Request('https://broker.test', { method: 'POST', body: JSON.stringify({
      idempotencyKey: 'key', intent: 'test', environment: 'test', github: scope, grantDurationSeconds: 40,
    }) }), { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1000, nonce: 'nonce' });
    expect(response.status).toBe(201);
    expect(await response.json()).toMatchObject({ decision: 'failed', approvalPath: null, grantId: null });
    expect(f.db.prepare('SELECT COUNT(*) AS count FROM grants').get()).toMatchObject({ count: 0 });
    expect(f.calls).toEqual([]);
  });
  it('rejects missing or released bindings and mismatched IDs before any network call', async () => {
    const f = await fixture();
    for (const changes of [{ installationId: 4 }, { organizationId: 4 }, { repositoryIds: [] },
      { repositoryIds: [3, 3] }, { repositoryIds: Array.from({ length: 11 }, (_, i) => i + 1) }]) {
      expect((await f.resolve({ ...scope, ...changes })).status).toBe('unavailable');
    }
    expect(await f.store.unbind('binding', 'human', 100)).toBe(true);
    expect((await f.resolve(scope)).status).toBe('unavailable');
    expect(f.calls).toEqual([]);
  });
  it.each([301, 404, 500])('rejects HTTP %s without redirects or retry', async status => {
    const f = await fixture(async () => new Response(null, { status, headers: { Location: 'https://attacker.invalid' } }));
    expect((await f.resolve(scope)).status).toBe('unavailable'); expect(f.calls).toHaveLength(1);
  });
  it.each([{ id: 4 }, { account: { type: 'User', id: 2 } }, { account: { type: 'Organization', id: 4 } },
    { suspended_at: 'now' }, { suspended_at: undefined }, { permissions: {} }, { permissions: { contents: 'none' } }])
    ('rejects installation evidence %j', async changes => {
      const f = await fixture(async () => Response.json({ ...installation, ...changes }));
      expect((await f.resolve(scope)).status).toBe('unavailable'); expect(f.calls).toHaveLength(1);
    });
  it('fails closed on malformed JSON, exceptions and deadlines covering fetch and response body', async () => {
    for (const response of [async () => new Response('{'), async () => { throw new Error('synthetic'); },
      () => new Promise<Response>(() => {}), async () => new Response(new ReadableStream({ start() {} }))]) {
      const f = await fixture(response, 50);
      expect((await f.resolve(scope)).status).toBe('unavailable'); expect(f.calls).toHaveLength(1);
    }
  });
  it('fails closed on a binding storage outage without a GitHub call', async () => {
    const f = await fixture();
    f.db.close(); databases.splice(databases.indexOf(f.db), 1);
    expect((await f.resolve(scope)).status).toBe('unavailable');
    expect(f.calls).toEqual([]);
  });
});
