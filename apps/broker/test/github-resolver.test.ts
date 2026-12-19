import { describe, expect, it, vi } from 'vitest';
import { productionDependencies } from '../src/config/env.js';
import { githubAppConfig } from '../src/config/github.js';
import { githubTargets } from '../src/config/github-targets.js';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { createRequestHandlers } from '../src/http/requests.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { fakeGithub } from './support/fake-github.js';

const row = { organizationId: 2, organizationLogin: 'Org', installationId: 1, repositories: [{ id: 3, name: 'Repo' }] };
const scope = { installationId: 1, organizationId: 2, repositoryIds: [3], permissions: { metadata: 'read' as const, contents: 'read' as const } };
const installation = { id: 1, account: { type: 'Organization', id: 2 }, suspended_at: null, permissions: { metadata: 'read', contents: 'write', checks: 'read', statuses: 'read' } };

describe('operator target trust root', () => {
  it('looks up exact IDs without changing the input and bounds requests to ten repositories', () => {
    const targets = githubTargets(JSON.stringify([row]))!;
    expect(targets.lookup(scope)?.repositories).toEqual([{ id: 3, name: 'Repo', ownerId: 2 }]);
    for (const changes of [{ organizationId: 4 }, { installationId: 4 }, { repositoryIds: [4] }, { repositoryIds: [] },
      { repositoryIds: [3, 3] }, { repositoryIds: Array.from({ length: 11 }, (_, i) => i + 1) }]) {
      expect(targets.lookup({ ...scope, ...changes })).toBeUndefined();
    }
  });
  it.each([null, '', '{}', '[]', '{', JSON.stringify([{ ...row, extra: true }]),
    ...[0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, '2'].map(organizationId => JSON.stringify([{ ...row, organizationId }])),
    ...['a/b', '-org', 'org-', 'a--b', 'a'.repeat(40)].map(organizationLogin => JSON.stringify([{ ...row, organizationLogin }])),
    ...[[], [{ id: 3, name: 'a/b' }], [{ id: 0, name: 'a' }], [{ id: 3, name: 'a', extra: true }],
      [{ id: 3, name: 'a' }, { id: 3, name: 'b' }], [{ id: 3, name: 'Repo' }, { id: 4, name: 'repo' }]]
      .map(repositories => JSON.stringify([{ ...row, repositories }])), JSON.stringify([row, row])])
    ('disables the entire table for invalid configuration %j', raw => expect(githubTargets(raw)).toBeUndefined());
});

describe('production resolver configuration', () => {
  it('connects only valid App and target settings and never POSTs during resolution', async () => {
    const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: scope.permissions } }, 100, 'synthetic-client');
    const fetch = vi.fn(async () => Response.json(installation));
    vi.stubGlobal('fetch', fetch);
    try {
      const env = { GITHUB_APP_CLIENT_ID: 'synthetic-client', GITHUB_APP_PRIVATE_KEY: fake.pem, GITHUB_TARGETS: JSON.stringify([row]) };
      for (const changes of [{ GITHUB_TARGETS: '' }, { GITHUB_APP_PRIVATE_KEY: 'invalid' }, { GITHUB_APP_CLIENT_ID: '' }]) {
        expect((await productionDependencies({ ...env, ...changes }).resolveGithubScope!(scope)).status).toBe('unavailable');
      }
      expect(fetch).not.toHaveBeenCalled();
      const dependencies = productionDependencies(env);
      expect((await dependencies.resolveGithubScope!(scope)).status).toBe('verified');
      expect(dependencies.githubTargets?.lookup(scope)?.repositories[0]?.name).toBe('Repo');
      expect(fetch).toHaveBeenCalledExactlyOnceWith('https://api.github.com/repos/Org/Repo/installation', expect.objectContaining({ method: 'GET' }));
    } finally { vi.unstubAllGlobals(); }
  });
});

describe('JWT-only GitHub resolution', () => {
  async function fixture(response: () => Promise<Response> = async () => Response.json(installation), timeoutMs = 1000) {
    const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: scope.permissions } }, 100, 'synthetic-client');
    const app = await githubAppConfig({ clientId: 'synthetic-client', privateKeyPem: fake.pem });
    if (!app) throw new Error('Invalid synthetic key');
    const calls: string[] = [];
    const resolve = createGithubScopeResolver({ app, targets: githubTargets(JSON.stringify([row]))!, now: () => 100, timeoutMs,
      fetch: async (url, init) => {
        calls.push(String(url));
        expect(init?.method).toBe('GET'); expect(init?.redirect).toBe('manual');
        expect(new Headers(init?.headers).get('Authorization')).toMatch(/^Bearer ey/);
        return response();
      } });
    return { calls, resolve };
  }
  it('uses only a repository installation GET and returns the original scope', async () => {
    const f = await fixture();
    expect(await f.resolve(scope)).toEqual({ status: 'verified', value: scope });
    expect(f.calls).toEqual(['https://api.github.com/repos/Org/Repo/installation']);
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
  it('records unmapped requests as failed without approval, Grant or provider calls', async () => {
    const f = await fixture();
    const db = migratedSqlite();
    try {
      db.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
        INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000);
        INSERT INTO workload_sessions VALUES ('ws', 'cli', 'key', 'thumb', 'ml-dsa-65', 1000, NULL);`);
      const requests = createRequestHandlers({ database: sqliteAdapter(db), now: () => 100,
        resolveGithubScope: f.resolve, limits: { approvalDurationSeconds: 30, maxGrantDurationSeconds: 50, permitMaxIssuances: 3 } });
      for (const [index, changes] of [{ repositoryIds: [4] }, { organizationId: 4 }, { installationId: 4 },
        { repositoryIds: Array.from({ length: 11 }, (_, i) => i + 1) }].entries()) {
        const response = await requests.create(new Request('https://broker.test', { method: 'POST', body: JSON.stringify({
          idempotencyKey: `key-${index}`, intent: 'test', environment: 'test', github: { ...scope, ...changes }, grantDurationSeconds: 40,
        }) }), { workloadSessionId: 'ws', humanSessionId: 'cli', humanId: 'human', keyThumbprint: 'thumb', sessionExpiresAt: 1000, nonce: 'nonce' });
        expect(response.status).toBe(201);
        expect(await response.json()).toMatchObject({ decision: 'failed', approvalPath: null, grantId: null });
      }
      expect(db.prepare('SELECT COUNT(*) AS count FROM grants').get()).toMatchObject({ count: 0 });
      expect(f.calls).toEqual([]);
    } finally { db.close(); }
  });
  it('rejects unknown selectors before any network call', async () => {
    const f = await fixture();
    for (const changes of [{ repositoryIds: [4] }, { installationId: 4 }, { organizationId: 4 }]) {
      expect((await f.resolve({ ...scope, ...changes })).status).toBe('unavailable');
    }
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
  it('fails closed on malformed JSON, exceptions and timeouts', async () => {
    for (const response of [async () => new Response('{'), async () => { throw new Error('synthetic'); },
      () => new Promise<Response>(() => {})]) {
      const f = await fixture(response, 1000);
      expect((await f.resolve(scope)).status).toBe('unavailable'); expect(f.calls).toHaveLength(1);
    }
  });
});
