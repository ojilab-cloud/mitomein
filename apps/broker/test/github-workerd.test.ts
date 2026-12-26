import { Response as MiniflareResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { fakeGithub } from './support/fake-github.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { startWorkerd } from './support/workerd.js';
import { applyD1Migrations } from './support/migrations.js';

it('uses unbound native workerd fetch for issuance and revocation without following redirects', async () => {
  const request = { installationId: 17, body: { repository_ids: [31, 37], permissions: { metadata: 'read' as const, contents: 'read' as const } } };
  const fake = fakeGithub(request, 1_800_000_000, 'synthetic-client', 29);
  const calls: { url: string; method: string }[] = [];
  let redirectStatus: number | undefined;
  const runtime = await startWorkerd(new URL('./github-worker.ts', import.meta.url), {
    env: { DB: { type: 'd1', id: 'github-resolver-test' } }, outboundService: { type: 'fetcher', async handler(request) {
      calls.push({ url: request.url, method: request.method });
      if (redirectStatus !== undefined) return new MiniflareResponse(null, {
        status: redirectStatus, headers: { Location: 'https://attacker.invalid/credential-sink' },
      });
      const body = request.method === 'POST' ? await request.text() : null;
      const init = { method: request.method, headers: Object.fromEntries(request.headers), body, redirect: 'manual' as const };
      const ownerResponse = githubOwnerResponse(request.url, init, { installationId: 17, organizationId: 29, repositoryIds: [31, 37], userId: 7 });
      if (ownerResponse) return new MiniflareResponse(ownerResponse.status === 204 ? null : await ownerResponse.text(), {
        status: ownerResponse.status, headers: Object.fromEntries(ownerResponse.headers),
      });
      if (request.method === 'GET') return MiniflareResponse.json({ id: 17,
        account: { id: 29, type: 'Organization' }, suspended_at: null, permissions: { metadata: 'read', contents: 'read' } });
      // The synthetic responder also independently verifies the native request's JWT.
      const response = await fake.fetch(request.url, init);
      return new MiniflareResponse(response.status === 204 ? null : await response.text(), {
        status: response.status, headers: Object.fromEntries(response.headers),
      });
    } },
  });
  try {
    const db = await runtime.getD1Database('DB');
    await applyD1Migrations(db);
    await db.prepare("INSERT INTO humans VALUES ('human', 'issuer', 'subject')").run();
    await db.prepare(`INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
      VALUES ('human', 7, 7, 'old-user', 1)`).run();
    await db.prepare(`INSERT INTO github_installation_bindings
      (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
      VALUES ('binding', 17, 29, 'human', 'explicit-human-decision', 1)`).run();
    const dispatch = async () => {
      const response = await runtime.dispatchFetch('https://client-test.invalid/', {
        method: 'POST', body: JSON.stringify({ pem: fake.pem }),
      });
      expect(response.status).toBe(200);
      const text = await response.text();
      expect(text).not.toContain(fake.token);
      return JSON.parse(text) as { resolved: { status: string }; issued: { status: string }; revoked: string };
    };
    const expectedCalls = [
      { url: 'https://api.github.com/app/installations/17/access_tokens', method: 'POST' },
      { url: 'https://api.github.com/installation/token', method: 'DELETE' },
    ];
    const success = await dispatch();
    expect(success.issued.status).toBe('issued');
    expect(success.revoked).toBe('confirmed');
    expect(success.resolved.status).toBe('verified');
    expect(calls).toEqual([
      { url: 'https://api.github.com/app/installations/17', method: 'GET' },
      { url: 'https://api.github.com/app/installations/17/access_tokens', method: 'POST' },
      { url: 'https://api.github.com/user/7', method: 'GET' },
      { url: 'https://api.github.com/organizations/29', method: 'GET' },
      { url: 'https://api.github.com/orgs/current-org/memberships/current-user', method: 'GET' },
      { url: 'https://api.github.com/installation/token', method: 'DELETE' }, ...expectedCalls,
    ]);
    expect(fake.calls).toEqual(expectedCalls);
    for (const status of [301, 302, 303, 307, 308]) {
      redirectStatus = status;
      calls.length = 0;
      const redirected = await dispatch();
      expect(redirected.issued.status).toBe('unknown');
      expect(redirected.revoked).toBe('unknown');
      // Only the original POST and DELETE occur. No request can reach Location.
      expect(redirected.resolved.status).toBe('unavailable');
      expect(calls).toEqual([{ url: 'https://api.github.com/app/installations/17', method: 'GET' }, ...expectedCalls]);
    }
  } finally {
    await runtime.dispose();
  }
}, 30_000);
