import { generateKeyPairSync } from 'node:crypto';
import { expect, it } from 'vitest';
import { startWorkerd } from './support/workerd.js';

it('loads Store values in workerd without falling back to legacy Worker secrets', async () => {
  const runtime = await startWorkerd(new URL('./secrets-worker.ts', import.meta.url), { env: {
    PUBLIC_ORIGIN: { type: 'text', value: 'https://console.invalid' },
    OIDC_ISSUER: { type: 'text', value: 'https://issuer.invalid' },
    OIDC_CLIENT_ID: { type: 'text', value: 'synthetic-client' },
    OIDC_HOSTED_DOMAIN: { type: 'text', value: 'example.invalid' },
    OIDC_ALGORITHMS: { type: 'text', value: 'RS256' },
    CONSOLE_SESSION_LIFETIME_SECONDS: { type: 'text', value: '600' },
    CONSOLE_LOGIN_LIFETIME_SECONDS: { type: 'text', value: '300' },
    GITHUB_APP_CLIENT_ID: { type: 'text', value: 'synthetic-app' },
    OIDC_CLIENT_SECRET: { type: 'text', value: 'legacy-worker-secret' },
    GITHUB_APP_PRIVATE_KEY: { type: 'text', value: 'legacy-worker-secret' },
    OIDC_CLIENT_SECRET_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'MITOMEIN_OIDC_CLIENT_SECRET' },
    GITHUB_APP_PRIVATE_KEY_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'MITOMEIN_GITHUB_APP_PRIVATE_KEY' },
  } });
  try {
    const probe = async () => (await runtime.dispatchFetch('https://test.invalid/')).json();
    expect(await probe()).toEqual({ consoleLogin: false, githubApp: false, legacyUsed: false });
    const oidc = (await runtime.getSecretsStoreSecretAPI('OIDC_CLIENT_SECRET_STORE'))();
    const github = (await runtime.getSecretsStoreSecretAPI('GITHUB_APP_PRIVATE_KEY_STORE'))();
    const oidcId = await oidc.create('synthetic-client-secret');
    expect(await probe()).toEqual({ consoleLogin: true, githubApp: false, legacyUsed: false });
    const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const githubId = await github.create(privateKey.export({ type: 'pkcs8', format: 'pem' }).toString());
    expect(await probe()).toEqual({ consoleLogin: true, githubApp: true, legacyUsed: false });
    await github.update('invalid-pem', githubId);
    expect(await probe()).toEqual({ consoleLogin: true, githubApp: false, legacyUsed: false });
    await oidc.delete(oidcId);
    expect(await probe()).toEqual({ consoleLogin: false, githubApp: false, legacyUsed: false });
  } finally {
    await runtime.dispose();
  }
}, 30_000);
