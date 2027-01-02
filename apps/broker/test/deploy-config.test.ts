import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { bindings, triggers } from 'cf/config';
import deploymentConfig from '../cloudflare.config.js';
import { createBroker } from '../src/app.js';
import { productionDependencies, type ProductionEnvironment } from '../src/config/env.js';

const consoleVariables = [
  'PUBLIC_ORIGIN', 'OIDC_ISSUER', 'OIDC_CLIENT_ID', 'OIDC_HOSTED_DOMAIN',
  'OIDC_ALGORITHMS', 'CONSOLE_SESSION_LIFETIME_SECONDS', 'CONSOLE_LOGIN_LIFETIME_SECONDS',
];
const cliVariables = [
  'SIGNATURE_CLOCK_SKEW_SECONDS', 'SIGNATURE_MAX_VALIDITY_SECONDS',
  'CLI_LOGIN_LIFETIME_SECONDS', 'CLI_SESSION_LIFETIME_SECONDS', 'WORKLOAD_SESSION_LIFETIME_SECONDS',
];
const issuanceVariables = [
  'APPROVAL_DURATION_SECONDS', 'MAX_GRANT_DURATION_SECONDS', 'PERMIT_MAX_ISSUANCES', 'GITHUB_APP_SLUG',
];
const githubLinkVariables = ['GITHUB_APP_CLIENT_ID'];
const requiredVariables = [...githubLinkVariables, 'MITOMEIN_GITHUB_EVENTS_QUEUE', 'CLOUDFLARE_ACCOUNT_ID', 'MITOMEIN_D1_ID', 'MITOMEIN_SECRETS_STORE_ID', ...consoleVariables, ...cliVariables, ...issuanceVariables];
const config = (mode: string) => deploymentConfig({ mode, isPreview: false });

beforeEach(() => {
  for (const name of requiredVariables) vi.stubEnv(name, `synthetic-${name}`);
  vi.stubEnv('OIDC_CLIENT_SECRET', 'must-not-be-copied');
  vi.stubEnv('GITHUB_APP_PRIVATE_KEY', 'must-not-be-copied');
  vi.stubEnv('GITHUB_APP_CLIENT_SECRET', 'must-not-be-copied');
  vi.stubEnv('GITHUB_WEBHOOK_SECRET', 'must-not-be-copied');
  vi.stubEnv('GITHUB_TARGETS', 'retired-target-table-must-not-be-copied');
});
afterEach(() => vi.unstubAllEnvs());

describe('deployment modes', () => {
  it('declares the DA key only for the issuer and never infers trust from it', () => {
    vi.stubEnv('DELEGATION_ISSUER_PRIVATE_KEY', 'never-copy-a-key');
    vi.stubEnv('DELEGATION_ISSUER', 'urn:da');
    expect(() => config('github-issuance')).toThrow('DELEGATION_DELEGATOR_ISSUER');
    vi.stubEnv('DELEGATION_DELEGATOR_ISSUER', 'urn:humans');
    vi.stubEnv('DELEGATION_CLI_ISSUER', 'urn:cli');
    const env = config('github-issuance').worker.env!;
    expect(env).toMatchObject({ DELEGATION_ISSUER_PRIVATE_KEY_STORE: bindings.secretsStoreSecret({
      storeId: 'synthetic-MITOMEIN_SECRETS_STORE_ID', secretName: 'MITOMEIN_DELEGATION_ISSUER_PRIVATE_KEY' }) });
    expect(env).not.toHaveProperty('DELEGATION_ACCEPTANCE_SECONDS');
    expect(env).not.toHaveProperty('DELEGATION_TRUSTED_ISSUER_A');
    expect(JSON.stringify(env)).not.toContain('never-copy-a-key');
    vi.stubEnv('DELEGATION_ACCEPTANCE_SECONDS', '300');
    expect(config('github-issuance').worker.env).toMatchObject({ DELEGATION_ACCEPTANCE_SECONDS: bindings.text('300') });
  });

  it('allows a verifier without the issuer key and requires an audience for either public key', () => {
    vi.stubEnv('DELEGATION_TRUSTED_ISSUER_B', 'public-slot');
    expect(() => config('github-issuance')).toThrow('DELEGATION_AUDIENCE');
    vi.stubEnv('DELEGATION_AUDIENCE', 'urn:verifier');
    const env = config('github-issuance').worker.env!;
    expect(env).not.toHaveProperty('DELEGATION_ISSUER_PRIVATE_KEY_STORE');
    expect(env).not.toHaveProperty('DELEGATION_TRUSTED_ISSUER_A');
    expect(env).toMatchObject({ DELEGATION_TRUSTED_ISSUER_B: bindings.text('public-slot') });
  });

  it.each(['console-login', 'cli-pairing', 'github-link', 'github-org', 'github-issuance'])(
    '%s exposes the Cookie-only delegation routes using its existing Console bindings', async mode => {
      const environment = config(mode).worker.env!;
      for (const name of ['DB', ...consoleVariables, 'OIDC_CLIENT_SECRET_STORE']) expect(environment).toHaveProperty(name);
      // The shared entry point registers these routes in every Console-enabled mode;
      // no CLI, GitHub, bootstrap Human or administrator environment value is needed.
      const env: ProductionEnvironment = { DB: { prepare() { throw new Error('No Cookie must not read storage'); } },
        PUBLIC_ORIGIN: 'https://broker.test', OIDC_ISSUER: 'https://issuer.test', OIDC_CLIENT_ID: 'client',
        OIDC_CLIENT_SECRET: 'synthetic', OIDC_HOSTED_DOMAIN: 'example.test', OIDC_ALGORITHMS: 'RS256',
        CONSOLE_SESSION_LIFETIME_SECONDS: '600', CONSOLE_LOGIN_LIFETIME_SECONDS: '300' };
      const broker = createBroker(productionDependencies(env));
      expect((await broker.fetch(new Request('https://broker.test/v1/console/delegation'))).status).toBe(401);
      expect((await broker.fetch(new Request('https://broker.test/v1/console/delegation', { method: 'POST',
        headers: { Origin: 'https://broker.test', 'Content-Type': 'application/json' }, body: '{}' }))).status).toBe(401);
    });

  it.each([
    ['console-login', consoleVariables, ['OIDC_CLIENT_SECRET']],
    ['cli-pairing', [...consoleVariables, ...cliVariables], ['OIDC_CLIENT_SECRET']],
    ['github-link', [...consoleVariables, ...githubLinkVariables], ['OIDC_CLIENT_SECRET', 'GITHUB_APP_CLIENT_SECRET']],
    ['github-org', [...consoleVariables, ...githubLinkVariables, 'GITHUB_APP_SLUG'], ['OIDC_CLIENT_SECRET', 'GITHUB_APP_CLIENT_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'GITHUB_WEBHOOK_SECRET']],
    ['github-issuance', [...consoleVariables, ...cliVariables, ...githubLinkVariables, ...issuanceVariables], ['OIDC_CLIENT_SECRET', 'GITHUB_APP_CLIENT_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'GITHUB_WEBHOOK_SECRET']],
  ] as const)('%s declares only its explicit bindings', (mode, variables, secrets) => {
    const result = config(mode);
    expect(result.accountId).toBe('synthetic-CLOUDFLARE_ACCOUNT_ID');
    expect(result.worker.env).toEqual({
      DB: bindings.d1({ id: 'synthetic-MITOMEIN_D1_ID' }),
      ...(mode === 'github-org' || mode === 'github-issuance' ? { GITHUB_EVENTS: bindings.queue({ name: 'synthetic-MITOMEIN_GITHUB_EVENTS_QUEUE' }) } : {}),
      ...Object.fromEntries(variables.map((name) => [name, bindings.text(`synthetic-${name}`)])),
      ...Object.fromEntries(secrets.map((name) => [`${name}_STORE`, bindings.secretsStoreSecret({
        storeId: 'synthetic-MITOMEIN_SECRETS_STORE_ID', secretName: `MITOMEIN_${name}`,
      })])),
    });
    const serialized = JSON.stringify(result.worker.env);
    expect(serialized).not.toContain('must-not-be-copied');
    expect(result.worker.env).not.toHaveProperty('GITHUB_TARGETS');
    expect(serialized).not.toContain('"type":"secret"');
    expect(serialized.match(/"type":"secrets-store-secret"/g)).toHaveLength(secrets.length);
    expect(result.worker.triggers).toEqual([triggers.scheduled({ schedule: '*/5 * * * *' }),
      ...(mode === 'github-org' || mode === 'github-issuance' ? [triggers.queue({ name: 'synthetic-MITOMEIN_GITHUB_EVENTS_QUEUE', maxBatchSize: 10, maxRetries: 5 })] : [])]);
    expect(result.worker.workersDev).toBe(false);
    expect(result.worker.previewUrls).toBe(false);
    expect(result.worker).not.toHaveProperty('domains');
  });

  it.each(['', 'other'])('keeps %s mode unbound even with environment values', (mode) => {
    expect(config(mode)).not.toHaveProperty('accountId');
    expect(config(mode).worker).not.toHaveProperty('env');
  });

  it.each(requiredVariables.flatMap((name) =>
    [undefined, '', ' ', ' leading', 'trailing ', '\tvalue\n'].map((value) => ({ name, value })),
  ))('rejects invalid github-issuance setting $name: $value', ({ name, value }) => {
    vi.stubEnv(name, value);
    expect(() => config('github-issuance')).toThrow(`Missing or invalid deployment environment variable: ${name}`);
  });

  it.each(['console-login', 'cli-pairing', 'github-link', 'github-org', 'github-issuance'])('requires a Store ID in %s', (mode) => {
    vi.stubEnv('MITOMEIN_SECRETS_STORE_ID', undefined);
    expect(() => config(mode)).toThrow('Missing or invalid deployment environment variable: MITOMEIN_SECRETS_STORE_ID');
  });

  it('does not require secrets in the build environment', () => {
    vi.stubEnv('OIDC_CLIENT_SECRET', undefined);
    vi.stubEnv('GITHUB_APP_PRIVATE_KEY', undefined);
    vi.stubEnv('GITHUB_APP_CLIENT_SECRET', undefined);
    vi.stubEnv('GITHUB_WEBHOOK_SECRET', undefined);
    expect(config('github-issuance').worker.env).toMatchObject({
      OIDC_CLIENT_SECRET_STORE: bindings.secretsStoreSecret({
        storeId: 'synthetic-MITOMEIN_SECRETS_STORE_ID', secretName: 'MITOMEIN_OIDC_CLIENT_SECRET',
      }),
      GITHUB_APP_CLIENT_SECRET_STORE: bindings.secretsStoreSecret({
        storeId: 'synthetic-MITOMEIN_SECRETS_STORE_ID', secretName: 'MITOMEIN_GITHUB_APP_CLIENT_SECRET',
      }),
      GITHUB_APP_PRIVATE_KEY_STORE: bindings.secretsStoreSecret({
        storeId: 'synthetic-MITOMEIN_SECRETS_STORE_ID', secretName: 'MITOMEIN_GITHUB_APP_PRIVATE_KEY',
      }),
    });
  });

  it.each(
    ['CLOUDFLARE_ACCOUNT_ID', 'MITOMEIN_D1_ID', 'MITOMEIN_SECRETS_STORE_ID', ...consoleVariables, ...githubLinkVariables]
      .flatMap((name) => [undefined, '', ' ', ' leading', 'trailing ', '\tvalue\n'].map((value) => ({ name, value }))),
  )('rejects invalid github-link setting $name: $value', ({ name, value }) => {
    vi.stubEnv(name, value);
    expect(() => config('github-link')).toThrow(`Missing or invalid deployment environment variable: ${name}`);
  });

  it.each(
    requiredVariables.filter((name) => ![...cliVariables, ...issuanceVariables.filter((item) => item !== 'GITHUB_APP_SLUG')].includes(name))
      .flatMap((name) => [undefined, '', ' ', ' leading', 'trailing ', '\tvalue\n'].map((value) => ({ name, value }))),
  )('rejects invalid github-org setting $name: $value', ({ name, value }) => {
    vi.stubEnv(name, value);
    expect(() => config('github-org')).toThrow(`Missing or invalid deployment environment variable: ${name}`);
  });

  it('does not require CLI or issuance settings for github-org', () => {
    for (const name of [...cliVariables, ...issuanceVariables.filter((item) => item !== 'GITHUB_APP_SLUG')]) vi.stubEnv(name, undefined);
    expect(() => config('github-org')).not.toThrow();
    const env = config('github-org').worker.env;
    for (const name of [...cliVariables, 'APPROVAL_DURATION_SECONDS', 'MAX_GRANT_DURATION_SECONDS', 'PERMIT_MAX_ISSUANCES']) {
      expect(env).not.toHaveProperty(name);
    }
  });

  it('does not require CLI, issuance, key or Queue settings for github-link', () => {
    for (const name of [...cliVariables, ...issuanceVariables, 'MITOMEIN_GITHUB_EVENTS_QUEUE']) vi.stubEnv(name, undefined);
    expect(() => config('github-link')).not.toThrow();
    expect(config('github-link').worker.env).not.toHaveProperty('GITHUB_APP_PRIVATE_KEY_STORE');
    expect(config('github-link').worker.env).not.toHaveProperty('GITHUB_EVENTS');
    expect(config('github-link').worker.env).not.toHaveProperty('GITHUB_WEBHOOK_SECRET_STORE');
  });

  it('ignores issuance settings in existing modes and CLI settings in console-login', () => {
    for (const name of [...issuanceVariables, ...githubLinkVariables]) vi.stubEnv(name, undefined);
    expect(() => config('cli-pairing')).not.toThrow();
    for (const name of cliVariables) vi.stubEnv(name, undefined);
    expect(() => config('console-login')).not.toThrow();
  });
});
