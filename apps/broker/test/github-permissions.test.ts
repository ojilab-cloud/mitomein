import { describe, expect, it } from 'vitest';
import { githubAppConfig } from '../src/config/github.js';
import { discoverGithubPermissions } from '../src/github/permissions.js';
import { fakeGithub } from './support/fake-github.js';

const binding = (installationId: number, organizationId = installationId + 10, boundBy = 'human') => ({
  id: `binding-${installationId}`, installationId, organizationId, boundBy, authorityReference: 'explicit', boundAt: 90,
});
const observation = (id: number, permissions: Record<string, string>, changes = {}) => ({
  id, account: { id: id + 10, type: 'Organization', login: 'org' }, suspended_at: null,
  repository_selection: 'selected', permissions, ...changes,
});
async function fixture(responses: Record<string, unknown | Response>, timeoutMs = 1000) {
  const fake = fakeGithub({ installationId: 1, body: { repository_ids: [3], permissions: { metadata: 'read' } } }, 100, 'synthetic-client');
  const app = await githubAppConfig({ clientId: 'synthetic-client', privateKeyPem: fake.pem });
  if (!app) throw new Error('Invalid synthetic key');
  const calls: string[] = [];
  const fetcher: typeof fetch = async (url, init) => {
    calls.push(String(url));
    expect(init?.redirect).toBe('manual');
    expect(init?.method).toBe('GET');
    expect(new Headers(init?.headers).get('Authorization')).toMatch(/^Bearer /);
    const value = responses[new URL(String(url)).pathname];
    if (value instanceof Response) return value;
    if (typeof value === 'function') return value(init);
    if (!value) throw new Error('Unexpected destination');
    return Response.json(value);
  };
  return { calls, discover: (bindings = [binding(1)]) => discoverGithubPermissions({ app, bindings, humanId: 'human', fetch: fetcher, now: 100, timeoutMs }) };
}

describe('live GitHub permission discovery', () => {
  it('unions live maxima without treating unsupported permissions as delegatable', async () => {
    const f = await fixture({ '/app/installations/1': observation(1, { contents: 'read', metadata: 'read', future: 'admin' }),
      '/app/installations/2': observation(2, { contents: 'write', workflows: 'write', members: 'read' }) });
    expect(await f.discover([binding(1), binding(2)])).toEqual([
      { name: 'contents', level: 'write', resource: 'repository', levels: ['read', 'write'], mandatory: false },
      { name: 'future', level: 'admin', resource: 'unknown', levels: [], mandatory: false },
      { name: 'members', level: 'read', resource: 'organization', levels: ['read'], mandatory: true },
      { name: 'metadata', level: 'read', resource: 'repository', levels: ['read'], mandatory: false },
      { name: 'workflows', level: 'write', resource: 'repository', levels: ['write'], mandatory: true },
    ]);
    expect(f.calls).toHaveLength(2);
  });
  it('ignores other Humans, deleted, suspended, and mismatched installations', async () => {
    const f = await fixture({ '/app/installations/1': new Response(null, { status: 404 }),
      '/app/installations/2': observation(2, { contents: 'write' }, { suspended_at: '2030-01-01T00:00:00Z' }),
      '/app/installations/3': observation(3, { contents: 'write' }, { account: { id: 99, type: 'Organization', login: 'other' } }) });
    expect(await f.discover([binding(1), binding(2), binding(3), binding(4, 14, 'other')])).toEqual([]);
    expect(f.calls).toHaveLength(3);
  });
  it.each([new Response(null, { status: 302 }), new Response(null, { status: 503 }),
    observation(1, { contents: 3 } as unknown as Record<string, string>),
    observation(2, { contents: 'write' })])('rejects unavailable or malformed evidence instead of returning a partial catalog', async response => {
    const f = await fixture({ '/app/installations/1': response });
    await expect(f.discover()).rejects.toThrow('GitHub permission discovery unavailable');
  });
  it('bounds a stalled body read', async () => {
    const response = new Response();
    response.json = () => new Promise(() => {});
    const f = await fixture({ '/app/installations/1': response }, 10);
    await expect(f.discover()).rejects.toThrow('GitHub permission discovery unavailable');
  });
});
