import { describe, expect, it, vi } from 'vitest';
import production from '../src/index.js';
import { OidcClient } from '../src/oidc/client.js';
import { createBroker } from '../src/app.js';
import { productionDependencies, type ProductionEnvironment } from '../src/config/env.js';
import type { StoreDatabase } from '../src/store/index.js';
import { ConsoleLoginStore, hashCredential } from '../src/store/login.js';
import { migratedSqlite, sqliteAdapter } from './support/sqlite.js';
import { createSigner } from './support/signer.js';

const origin = 'https://broker.test';
const id = 'a'.repeat(43);
const db: StoreDatabase = { prepare() { throw new Error('Unauthenticated requests must not access the database'); } };
const configured: ProductionEnvironment = {
  DB: db, PUBLIC_ORIGIN: origin, SIGNATURE_CLOCK_SKEW_SECONDS: '0', SIGNATURE_MAX_VALIDITY_SECONDS: '60',
  DELEGATION_ISSUER: `${origin}/da`, DELEGATION_DELEGATOR_ISSUER: `${origin}/humans`,
  DELEGATION_CLI_ISSUER: `${origin}/cli`, DELEGATION_AUDIENCE: `${origin}/v1/credentials`,
  OIDC_ISSUER: 'https://op.test', OIDC_CLIENT_ID: 'client', OIDC_CLIENT_SECRET: 'test-only',
  OIDC_HOSTED_DOMAIN: 'example.test', OIDC_ALGORITHMS: 'RS256',
  CONSOLE_SESSION_LIFETIME_SECONDS: '600', CONSOLE_LOGIN_LIFETIME_SECONDS: '300',
  CLI_LOGIN_LIFETIME_SECONDS: '600', CLI_SESSION_LIFETIME_SECONDS: '450', WORKLOAD_SESSION_LIFETIME_SECONDS: '300',
};
const signed = [['GET', '/v1/delegation'], ['POST', '/v1/delegation'], ['GET', '/v1/permissions'], ['GET', '/v1/session'], ['POST', '/v1/session/logout'], ['POST', `/v1/issuances/${id}/revocation`]] as const;
const consoleRoutes = [['GET', '/v1/console/hyperv/hosts'], ['POST', '/v1/console/hyperv/hosts/challenges'],
  ['POST', '/v1/console/hyperv/hosts'], ['POST', '/v1/console/hyperv/hosts/removals'], ['GET', '/v1/console/overview'], ['GET', '/v1/console/tokens'], ['HEAD', '/v1/console/delegation'], ['GET', '/v1/console/delegation'], ['POST', '/v1/console/delegation'], ['GET', '/v1/console/permissions'],
  ['GET', '/v1/console/login'], ['GET', '/v1/console/callback'],
  ['GET', '/v1/console/session'], ['POST', '/v1/console/logout']] as const;
const cliRoutes = [['POST', '/v1/cli-logins'], ['POST', `/v1/cli-logins/${id}/session`],
  ['GET', `/v1/console/cli-logins/${id}`], ['POST', `/v1/console/cli-logins/${id}/decision`]] as const;
const request = (method: string, path: string, headers?: HeadersInit) => new Request(origin + path, { method, ...(headers ? { headers } : {}) });

describe('Composed production boundary', () => {
  it('rejects unknown paths and wrong methods before authentication or configuration', async () => {
    for (const broker of [createBroker(), createBroker(productionDependencies(configured))]) {
      for (const path of ['/missing', '/v1/console/requests/%61'.concat('a'.repeat(42)), '/v1/console/requests/short',
        `/v1/console/requests/${id}x`, `/v1/console/requests/${id}/decision/`,
        '/v1/issuances/short/revocation']) {
        expect((await broker.fetch(request('GET', path))).status).toBe(404);
      }
      for (const [method, path] of [...signed, ...consoleRoutes, ...cliRoutes, ['GET', '/healthz']]) {
        const response = await broker.fetch(request('DELETE', path!));
        expect(response.status).toBe(405);
        expect(response.headers.get('allow')).toBe(path === '/v1/console/delegation' ? 'HEAD, GET, POST'
          : path?.endsWith('/delegation') || path === '/v1/console/hyperv/hosts' ? 'GET, POST' : method);
      }
    }
  });

  it('requires signatures only on signed routes and preserves cookie and Origin guards', async () => {
    const broker = createBroker(productionDependencies(configured));
    for (const [method, path] of [...signed, ['POST', '/v1/requests'] as const]) expect((await broker.fetch(request(method, path))).status).toBe(401);
    for (const path of ['/v1/console/overview', '/v1/console/tokens', '/v1/console/delegation', '/v1/console/permissions', '/v1/console/session', '/v1/console/requests', '/v1/console/requests/history', `/v1/console/requests/${id}`]) {
      expect((await broker.fetch(request('GET', path))).status).toBe(401);
    }
    for (const path of ['/v1/console/delegation', '/v1/console/logout', `/v1/console/requests/${id}/decision`, `/v1/console/requests/${id}/withdrawal`]) {
      expect((await broker.fetch(request('POST', path, { Origin: origin, 'Content-Type': 'application/json' }))).status).toBe(401);
      for (const headers of [undefined, { Origin: 'https://attacker.test' }]) {
        expect((await broker.fetch(request('POST', path, headers))).status).toBe(403);
      }
    }
    const callback = await broker.fetch(request('GET', '/v1/console/callback'));
    expect(callback.status).toBe(401);
    expect(callback.headers.get('set-cookie')).toContain('Max-Age=0');
    expect(callback.headers.get('referrer-policy')).toBe('no-referrer');
    expect(callback.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(await callback.json()).toEqual({ status: 401, title: 'Unauthorized' });
  });

  it.each(['request', 'state', 'response', 'discovery'] as const)(
    'returns no login diagnostics for %s failures through the production fetch entry', async stage => {
      const database = migratedSqlite();
      const secret = 'private-provider-error-token';
      const discovery = vi.spyOn(OidcClient.prototype, 'discover').mockRejectedValue(new Error(secret));
      try {
        const adapter = sqliteAdapter(database);
        const state = 's'.repeat(43), binding = 'b'.repeat(43);
        if (stage === 'response' || stage === 'discovery') {
          await new ConsoleLoginStore(adapter).begin({ stateHash: await hashCredential(state),
            browserBindingHash: await hashCredential(binding), nonce: secret, codeVerifier: secret,
            expiresAt: Math.floor(Date.now() / 1000) + 300 });
        }
        const query = new URLSearchParams({ state, code: secret,
          ...(stage === 'response' ? { error: secret } : {}) });
        const response = await production.fetch(request('GET', `/v1/console/callback?${query}`,
          stage === 'request' ? undefined : { Cookie: `__Host-mitomein-login=${binding}` }),
        { ...configured, DB: adapter, OIDC_CLIENT_SECRET_STORE: { get: async () => 'test-only' } });
        expect(response.status).toBe(401);
        expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
        expect(response.headers.get('Content-Type')).toBe('application/problem+json');
        expect(response.headers.get('Cache-Control')).toBe('no-store');
        expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
        expect(response.headers.get('Set-Cookie')).toContain('Max-Age=0');
        expect(await response.json()).toEqual({ status: 401, title: 'Unauthorized' });
        expect(database.prepare('SELECT COUNT(*) AS n FROM human_sessions').get()!['n']).toBe(0);
        expect(discovery).toHaveBeenCalledTimes(stage === 'discovery' ? 1 : 0);
      } finally { discovery.mockRestore(); database.close(); }
    });

  it('dispatches a revocation report only after authenticating and consuming the signature nonce', async () => {
    const database = migratedSqlite();
    try {
      const signer = await createSigner();
      database.exec(`INSERT INTO humans VALUES ('human', 'issuer', 'subject');
        INSERT INTO human_sessions (id, human_id, kind, expires_at) VALUES ('cli', 'human', 'cli', 1000);`);
      database.prepare("INSERT INTO workload_sessions VALUES ('ws', 'cli', ?, ?, 'ml-dsa-65', 1000, NULL)")
        .run(JSON.stringify(signer.publicJwk), signer.keyId);
      const broker = createBroker({ ...productionDependencies({ ...configured, DB: sqliteAdapter(database) }), now: () => 100 });
      const response = await broker.fetch(await signer.sign(100, { method: 'POST', url: `${origin}/v1/issuances/${id}/revocation`, nonce: '0', body: '{}' }));
      expect(response.status).toBe(404);
      expect(await response.json()).toEqual({ status: 404, title: 'Not Found' });
      expect(response.headers.get('cache-control')).toBe('no-store');
      expect(database.prepare('SELECT COUNT(*) AS n FROM used_nonces').get()!['n']).toBe(1);
    } finally { database.close(); }
  });

  it('fails closed with absent configuration but keeps health public', async () => {
    const broker = createBroker(productionDependencies({}));
    for (const [method, path] of [...signed, ...consoleRoutes, ...cliRoutes]) {
      const response = await broker.fetch(request(method, path));
      expect(response.status).toBe(503);
      expect(response.headers.get('cache-control')).toBe('no-store');
    }
    expect((await broker.fetch(request('GET', '/healthz'))).status).toBe(200);
  });

  it('derives both origins from PUBLIC_ORIGIN without production defaults', () => {
    const deps = productionDependencies(configured);
    expect(deps.signature).toEqual({ publicOrigin: origin, clockSkewSeconds: 0, maxValiditySeconds: 60 });
    expect(deps.consoleLogin?.consoleOrigin).toBe(origin);
    expect(deps.database).toBe(db);
    expect(deps.cliLogin).toEqual({ loginLifetimeSeconds: 600, cliSessionLifetimeSeconds: 450, workloadSessionLifetimeSeconds: 300 });
  });

  it.each(['1', '6', '24'])('accepts explicit selection ceiling %s without changing legacy defaults', value => {
    expect(productionDependencies({ ...configured, CLI_SESSION_MAX_HOURS: value }).cliLogin).toEqual({
      loginLifetimeSeconds: 600, cliSessionLifetimeSeconds: 450, workloadSessionLifetimeSeconds: 300,
      maxSessionHours: Number(value),
    });
  });

  it.each(['0', '25', '-1', '1.5', '', ' 6', '06', '1e1', null, 24])('fails closed for malformed explicit ceiling %j', async value => {
    const deps = productionDependencies({ ...configured, CLI_SESSION_MAX_HOURS: value });
    expect(deps.cliLogin).toBeUndefined(); expect(deps.consoleLogin).toBeDefined();
    for (const [method, path] of cliRoutes) expect((await createBroker(deps).fetch(request(method, path))).status).toBe(503);
  });

  it('rejects each missing or malformed configuration value in its dependency group', async () => {
    const groups = {
      signature: ['PUBLIC_ORIGIN', 'SIGNATURE_CLOCK_SKEW_SECONDS', 'SIGNATURE_MAX_VALIDITY_SECONDS'],
      consoleLogin: ['PUBLIC_ORIGIN', 'OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_CLIENT_SECRET', 'OIDC_HOSTED_DOMAIN',
        'OIDC_ALGORITHMS', 'CONSOLE_SESSION_LIFETIME_SECONDS', 'CONSOLE_LOGIN_LIFETIME_SECONDS'],
      database: ['DB'],
      cliLogin: ['CLI_LOGIN_LIFETIME_SECONDS', 'CLI_SESSION_LIFETIME_SECONDS', 'WORKLOAD_SESSION_LIFETIME_SECONDS'],
    } as const;
    for (const [group, keys] of Object.entries(groups)) {
      for (const key of keys) {
        const invalid = key === 'DB' ? [{}] : key.includes('SECONDS')
          ? ['-1', '1.5', ' 1', '1e3', '9007199254740992', 1]
          : key === 'PUBLIC_ORIGIN' || key === 'OIDC_ISSUER' ? ['http://broker.test', 'not-a-url'] : [''];
        for (const value of [undefined, ...invalid]) {
          const deps = productionDependencies({ ...configured, [key]: value });
          expect(deps[group as keyof typeof deps], `${group}: ${key}=${String(value)}`).toBeUndefined();
          if (['signature', 'database', 'consoleLogin', 'cliLogin'].includes(group)) {
            for (const [method, path] of cliRoutes) {
              expect((await createBroker(deps).fetch(request(method, path))).status).toBe(503);
            }
          }
          if (group === 'signature' || group === 'database') {
            expect((await createBroker(deps).fetch(request('GET', '/v1/session'))).status).toBe(503);
          }
          if (group === 'consoleLogin' || group === 'database') {
            for (const [method, path] of consoleRoutes.filter(([, path]) => !path.endsWith('/login') && !path.endsWith('/callback'))) {
              expect((await createBroker(deps).fetch(request(method, path))).status).toBe(503);
            }
          }
        }
      }
    }
  });

  it('rejects zero lifetimes and Workload lifetimes beyond the CLI session without disabling other groups', async () => {
    for (const patch of [
      ...['CLI_LOGIN_LIFETIME_SECONDS', 'CLI_SESSION_LIFETIME_SECONDS', 'WORKLOAD_SESSION_LIFETIME_SECONDS'].map(key => ({ [key]: '0' })),
      { WORKLOAD_SESSION_LIFETIME_SECONDS: '451' },
    ]) {
      const deps = productionDependencies({ ...configured, ...patch });
      expect(deps.cliLogin).toBeUndefined();
      expect(deps.consoleLogin).toBeDefined(); expect(deps.signature).toBeDefined();
      for (const [method, path] of cliRoutes) expect((await createBroker(deps).fetch(request(method, path))).status).toBe(503);
    }
    expect(productionDependencies({}).cliLogin).toBeUndefined();
  });

  it('keeps missing or invalid GitHub credentials unavailable without disabling other groups', async () => {
    for (const values of [{}, { GITHUB_APP_CLIENT_ID: 'synthetic-client' },
      { GITHUB_APP_CLIENT_ID: '', GITHUB_APP_PRIVATE_KEY: 'invalid' },
      { GITHUB_APP_CLIENT_ID: 'synthetic-client', GITHUB_APP_PRIVATE_KEY: '-----BEGIN RSA PRIVATE KEY----- invalid' }]) {
      const deps = productionDependencies({ ...configured, ...values });
      expect(await deps.githubApp).toBeUndefined();
      expect(deps.signature).toBeDefined();
      expect(deps.consoleLogin).toBeDefined();
    }
  });
});
