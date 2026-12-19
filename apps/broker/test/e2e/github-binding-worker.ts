import { createBroker } from '../../src/app.js';
import { githubTargets } from '../../src/config/github-targets.js';
import { githubAppConfig } from '../../src/config/github.js';
import { createGithubScopeResolver } from '../../src/github/resolver.js';
import type { StoreDatabase } from '../../src/store/index.js';
import { consoleConfig } from './worker.js';
import { githubUserConfig, identityTime } from '../support/github-identity-config.js';

export default {
  async fetch(request: Request, env: { DB: StoreDatabase; PEM: string }) {
    const app = await githubAppConfig({ clientId: githubUserConfig.clientId, privateKeyPem: env.PEM });
    if (!app) throw new Error('Invalid synthetic App');
    const targets = githubTargets(JSON.stringify([{ installationId: 1, organizationId: 2, organizationLogin: 'org',
      repositories: [{ id: 3, name: 'repo-3' }] }]))!;
    return createBroker({ database: env.DB, consoleLogin: consoleConfig, githubUser: githubUserConfig,
      ...(app ? { githubApp: app } : {}), githubTargets: targets, githubAppSlug: 'offline-app',
      signature: { publicOrigin: consoleConfig.consoleOrigin, clockSkewSeconds: 0, maxValiditySeconds: 60 },
      limits: { approvalDurationSeconds: 120, maxGrantDurationSeconds: 300, permitMaxIssuances: 3 },
      resolveGithubScope: createGithubScopeResolver({ app, targets, fetch: globalThis.fetch, now: () => identityTime }),
      now: () => identityTime, fetch: globalThis.fetch }).fetch(request);
  },
};
