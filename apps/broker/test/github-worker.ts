import { GitHubInstallationStore } from '../src/store/github-installations.js';
import { GithubIdentityStore } from '../src/store/github-identity.js';
import { createGithubScopeResolver } from '../src/github/resolver.js';
import { githubAppJwt, importGithubAppKey } from '../src/github/app-auth.js';
import { createInstallationToken, ProviderToken, revokeInstallationToken } from '../src/github/installation-token.js';
import { prepareInstallationTokenRequest } from '../src/github/scope.js';

/** Test-only entry point. Native fetch must be injected unbound, like production. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const { pem } = await request.json() as { pem: string };
    const now = 1_800_000_000;
    const prepared = prepareInstallationTokenRequest({ status: 'verified', value: {
      installationId: 17, organizationId: 29, repositoryIds: [31, 37], permissions: { metadata: 'read', contents: 'read' },
    } });
    if (prepared.status !== 'prepared') throw new Error('Invalid test scope');
    const key = await importGithubAppKey(pem);
    const deps = { fetch: globalThis.fetch, now: () => now,
      jwt: () => githubAppJwt(key, 'synthetic-client', now) };
    const resolved = await createGithubScopeResolver({ app: { key, clientId: 'synthetic-client' },
      store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB),
      fetch: globalThis.fetch, now: () => now,
    })({ installationId: 17, organizationId: 29, repositoryIds: [31, 37], permissions: { metadata: 'read', contents: 'read' } }, 'human');
    const issued = await createInstallationToken(prepared.request, deps);
    // Redirect scenarios have no returned token; use only a known synthetic fixture.
    const revoked = await revokeInstallationToken(issued.status === 'issued'
      ? issued.token : new ProviderToken('synthetic-installation-token-do-not-log'), deps);
    return Response.json({ resolved, issued, revoked });
  },
};
