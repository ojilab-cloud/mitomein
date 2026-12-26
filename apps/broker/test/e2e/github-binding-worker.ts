import { createBroker } from '../../src/app.js';
import { GitHubInstallationStore } from '../../src/store/github-installations.js';
import { githubAppConfig } from '../../src/config/github.js';
import { GithubIdentityStore } from '../../src/store/github-identity.js';
import { createGithubScopeResolver } from '../../src/github/resolver.js';
import type { StoreDatabase } from '../../src/store/index.js';
import { consoleConfig } from './worker.js';
import { githubUserConfig, identityTime } from '../support/github-identity-config.js';

export default {
  async fetch(request: Request, env: { DB: StoreDatabase; PEM: string }) {
    const app = await githubAppConfig({ clientId: githubUserConfig.clientId, privateKeyPem: env.PEM });
    if (!app) throw new Error('Invalid synthetic App');
    return createBroker({ database: env.DB, consoleLogin: consoleConfig, githubUser: githubUserConfig,
      ...(app ? { githubApp: app } : {}), githubAppSlug: 'offline-app',
      signature: { publicOrigin: consoleConfig.consoleOrigin, clockSkewSeconds: 0, maxValiditySeconds: 60 },
      limits: { approvalDurationSeconds: 120, maxGrantDurationSeconds: 300, permitMaxIssuances: 3 },
      resolveGithubScope: createGithubScopeResolver({ app, store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB), fetch: globalThis.fetch, now: () => identityTime }),
      now: () => identityTime, fetch: globalThis.fetch }).fetch(request);
  },
};
