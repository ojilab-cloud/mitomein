import { createBroker } from '../../src/app.js';
import { productionDependencies } from '../../src/config/env.js';
import { GitHubInstallationStore } from '../../src/store/github-installations.js';
import { confirmedApprovals } from '../../src/store/confirmed-approvals.js';
import { GithubBindingStore } from '../../src/store/github-bindings.js';
import { GithubIdentityStore } from '../../src/store/github-identity.js';
import { createGithubScopeResolver } from '../../src/github/resolver.js';
import { createGithubProviderAdapter, GITHUB_RPRV, githubApplication } from '../../src/github/provider-adapter.js';
import type { StoreDatabase } from '../../src/store/index.js';
import { consoleConfig } from './worker.js';
import { githubUserConfig, identityTime } from '../support/github-identity-config.js';

export default {
  async fetch(request: Request, env: { DB: StoreDatabase; PEM: string; SIGNING_KEY: string; TRUST: string }) {
    const now = () => identityTime, origin = consoleConfig.consoleOrigin;
    const deps = productionDependencies({ DB: env.DB, PUBLIC_ORIGIN: origin, SIGNATURE_CLOCK_SKEW_SECONDS: '0', SIGNATURE_MAX_VALIDITY_SECONDS: '60',
      GITHUB_APP_CLIENT_ID: githubUserConfig.clientId, GITHUB_APP_PRIVATE_KEY: env.PEM,
      DELEGATION_ISSUER: `${origin}/da`, DELEGATION_DELEGATOR_ISSUER: `${origin}/humans`, DELEGATION_CLI_ISSUER: `${origin}/cli`,
      DELEGATION_ISSUER_PRIVATE_KEY_STORE: { get: async () => env.SIGNING_KEY }, DELEGATION_TRUSTED_ISSUER_A: env.TRUST,
      DELEGATION_AUDIENCE: `${origin}/v1/credentials`, DELEGATION_ACCEPTANCE_SECONDS: '300' });
    const app = await deps.githubApp;
    if (!app || !deps.verifier || !deps.authority) throw new Error('Invalid synthetic configuration');
    // Both the resolver and the token request must use the same clock as the synthetic GitHub.
    const resolve = createGithubScopeResolver({ app, store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB), fetch, now });
    const provider = createGithubProviderAdapter({ delegators: `${origin}/humans`, app, resolve, confirm: confirmedApprovals(env.DB), bindings: new GithubBindingStore(env.DB), fetch, now });
    return createBroker({ ...deps, consoleLogin: consoleConfig, githubUser: githubUserConfig, githubAppSlug: 'offline-app', now,
      authority: { ...deps.authority, ...githubApplication(new GithubBindingStore(env.DB), resolve) },
      verifier: { ...deps.verifier, providers: new Map([[GITHUB_RPRV, provider]]) } }).fetch(request);
  },
};
