import { createBroker } from '../../src/app.js';
import { createCliLoginPrototypeHandlers } from '../../src/http/cli-login.js';
import { createConsoleCliLoginHandlers } from '../../src/http/console-cli-logins.js';
import { CliLoginStore } from '../../src/store/cli-login.js';
import { ConsoleLoginStore } from '../../src/store/login.js';
import { productionDependencies } from '../../src/config/env.js';
import { githubAppConfig } from '../../src/config/github.js';
import type { ConsoleLoginConfig } from '../../src/config/oidc.js';
import type { Evidence } from '../../src/domain/policy.js';
import type { ResolvedScope } from '../../src/github/scope.js';
import type { StoreDatabase } from '../../src/store/index.js';

interface Service { fetch(request: Request): Promise<Response> }
interface Env {
  DB: StoreDatabase; CLOCK: Service; GITHUB: Service;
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
    // Only this test Worker registers the experimental login routes.
    const store = new CliLoginStore(env.DB);
    const dependencies = { testOnly: true as const, config: consoleConfig,
      signature: { publicOrigin: consoleConfig.consoleOrigin, clockSkewSeconds: 0, maxValiditySeconds: 60 },
      lifetimes: { loginLifetimeSeconds: 120,
        cliSessionLifetimeSeconds: 1000, workloadSessionLifetimeSeconds: 1000 },
      store, now: () => now,
    };
    const login = createCliLoginPrototypeHandlers(dependencies);
    const consoleLogin = createConsoleCliLoginHandlers({ ...dependencies, humans: new ConsoleLoginStore(env.DB) });
    if (url.pathname === '/v1/cli-logins') return login.create(request);
    const cliSession = /^\/v1\/cli-logins\/([^/]+)\/session$/.exec(url.pathname);
    if (cliSession) return login.session(request, cliSession[1]!);
    const cliDetail = /^\/v1\/console\/cli-logins\/([^/]+)$/.exec(url.pathname);
    if (cliDetail) return consoleLogin.detail(request, cliDetail[1]!);
    const cliDecision = /^\/v1\/console\/cli-logins\/([^/]+)\/decision$/.exec(url.pathname);
    if (cliDecision) return consoleLogin.decision(request, cliDecision[1]!);
    return createBroker({ database: env.DB, now: () => now,
      signature: { publicOrigin: consoleConfig.consoleOrigin, clockSkewSeconds: 0, maxValiditySeconds: 60 },
      limits: { approvalDurationSeconds: 120, maxGrantDurationSeconds: 300, permitMaxIssuances: 3 },
      consoleLogin: consoleConfig, fetch: globalThis.fetch,
      githubApp: githubAppConfig({ clientId: env.GITHUB_APP_CLIENT_ID, privateKeyPem: env.GITHUB_APP_PRIVATE_KEY }),
      resolveGithubScope: async input => (await (await env.GITHUB.fetch(new Request('https://github.test/resolve', {
        method: 'POST', body: JSON.stringify(input),
      }))).json()) as Evidence<ResolvedScope>,
    }).fetch(request);
  },
};
