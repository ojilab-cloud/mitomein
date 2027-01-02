import { createBroker } from '../../src/app.js';
import { productionDependencies } from '../../src/config/env.js';
import { createGithubProviderAdapter, GITHUB_RPRV } from '../../src/github/provider-adapter.js';
import type { GithubScopeResolver } from '../../src/github/resolver.js';
import { GithubBindingStore } from '../../src/store/github-bindings.js';
import { GitHubInstallationStore } from '../../src/store/github-installations.js';
import type { ConsoleLoginConfig } from '../../src/config/oidc.js';
import type { Evidence } from '../../src/domain/policy.js';
import type { ResolvedScope } from '../../src/github/scope.js';
import type { StoreDatabase } from '../../src/store/index.js';

interface Service { fetch(request: Request): Promise<Response> }
interface Env {
  DB: StoreDatabase; CLOCK: Service; GITHUB: Service;
  PUBLIC_ORIGIN?: string;
  DELEGATION_ISSUER_PRIVATE_KEY?: string;
  DELEGATION_TRUSTED_ISSUER_A?: string;
  DELEGATION_GITHUB_READ_REPOSITORY_ID?: string;
  CLI_SESSION_MAX_HOURS?: string;
  GITHUB_APP_CLIENT_ID?: string; GITHUB_APP_PRIVATE_KEY?: string;
}

// Explicit synthetic H2/H4/H5 values, never imported by the production entry.
export const consoleConfig: ConsoleLoginConfig = {
  issuer: 'https://op.test', clientId: 'e2e-client', clientSecret: 'synthetic-client-secret',
  hostedDomain: 'example.test', algorithms: ['RS256'], consoleOrigin: 'https://broker.test',
  sessionLifetimeSeconds: 600, loginLifetimeSeconds: 120,
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith('/unconfigured/')) {
      url.pathname = url.pathname.slice('/unconfigured'.length);
      return createBroker(productionDependencies({})).fetch(new Request(url, request));
    }
    if (url.pathname === '/__network-probe') {
      try {
        const response = await fetch('https://not-allowed.test/');
        return new Response(null, { status: response.ok ? 500 : 502 });
      }
      catch { return new Response(null, { status: 502 }); }
    }
    const now = await (await env.CLOCK.fetch(new Request('https://clock.test/'))).json() as number;
    // Existing offline harnesses use the synthetic origin; the HTTPS harness injects its bound port.
    const config = { ...consoleConfig, consoleOrigin: env.PUBLIC_ORIGIN ?? consoleConfig.consoleOrigin };
    const origin = config.consoleOrigin, delegators = `${origin}/humans`, cliIssuer = `${origin}/cli`;
    const { authority, verifier, githubApp: app, applicationWindowSeconds } = productionDependencies({
      DB: env.DB, PUBLIC_ORIGIN: origin, GITHUB_APP_CLIENT_ID: env.GITHUB_APP_CLIENT_ID,
      GITHUB_APP_PRIVATE_KEY: env.GITHUB_APP_PRIVATE_KEY,
      DELEGATION_ISSUER: `${origin}/da`, DELEGATION_DELEGATOR_ISSUER: delegators, DELEGATION_CLI_ISSUER: cliIssuer,
      DELEGATION_ISSUER_PRIVATE_KEY_STORE: { get: async () => env.DELEGATION_ISSUER_PRIVATE_KEY },
      DELEGATION_AUDIENCE: `${origin}/v1/credentials`, DELEGATION_ACCEPTANCE_SECONDS: '300',
      DELEGATION_TRUSTED_ISSUER_A: env.DELEGATION_TRUSTED_ISSUER_A,
      DELEGATION_GITHUB_READ_REPOSITORY_ID: env.DELEGATION_GITHUB_READ_REPOSITORY_ID,
    });
    const resolve: GithubScopeResolver = async input => {
      if (!await new GitHubInstallationStore(env.DB).findBinding(input.installationId, input.organizationId)) {
        return { status: 'unavailable', reason: 'github-binding-unavailable' };
      }
      return (await (await env.GITHUB.fetch(new Request('https://github.test/resolve', {
        method: 'POST', body: JSON.stringify(input),
      }))).json()) as Evidence<ResolvedScope>;
    };
    // Keep production trust and condition checks; only replace the upstream scope lookup and clock.
    const github = app && createGithubProviderAdapter({ repositoryId: Number(env.DELEGATION_GITHUB_READ_REPOSITORY_ID),
      delegators, app, resolve, bindings: new GithubBindingStore(env.DB), fetch: globalThis.fetch, now: () => now });
    return createBroker({ database: env.DB, now: () => now, cliIssuer,
      ...(authority && applicationWindowSeconds ? { authority, applicationWindowSeconds } : {}),
      ...(verifier && github ? { verifier: { ...verifier, providers: new Map([[GITHUB_RPRV, github]]) } } : {}),
      signature: { publicOrigin: config.consoleOrigin, clockSkewSeconds: 0, maxValiditySeconds: 60 },
      cliLogin: { loginLifetimeSeconds: 120, cliSessionLifetimeSeconds: 1000, workloadSessionLifetimeSeconds: 1000,
        ...(env.CLI_SESSION_MAX_HOURS === undefined ? {} : { maxSessionHours: Number(env.CLI_SESSION_MAX_HOURS) }) },
      consoleLogin: config, fetch: globalThis.fetch, ...(app ? { githubApp: app } : {}),
    }).fetch(request);
  },
};
