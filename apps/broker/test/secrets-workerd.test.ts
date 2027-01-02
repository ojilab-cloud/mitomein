import { generateKeyPairSync } from 'node:crypto';
import { expect, it } from 'vitest';
import { createAssertionVerifier } from '../src/domain/delegation-assertion.js';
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

it('signs in workerd only with the key that the Store holds now', async () => {
  const generate = async () => crypto.subtle.exportKey('jwk', (await crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as CryptoKeyPair).privateKey) as Promise<JsonWebKey & { pub: string }>;
  const [first, second] = await Promise.all([generate(), generate()]);
  const principal = { issuer: 'urn:principals', subject: 'subject' };
  const assertion = { issuer: 'urn:da', audience: 'urn:verifier', presenterKey: 'key', issuedAt: 1, expiresAt: 2, delegation: {
    id: 'id', delegator: principal, delegatee: principal, permission: { rprv: 'rprv', resource: 'resource', operation: 'read' }, conditions: [] } };
  const runtime = await startWorkerd(new URL('./secrets-worker.ts', import.meta.url), { env: {
    DELEGATION_AUDIENCE: { type: 'text', value: 'urn:verifier' },
    DELEGATION_ISSUER: { type: 'text', value: 'urn:da' },
    DELEGATION_DELEGATOR_ISSUER: { type: 'text', value: 'urn:humans' },
    DELEGATION_CLI_ISSUER: { type: 'text', value: 'urn:sessions' },
    DELEGATION_ISSUER_PRIVATE_KEY: { type: 'text', value: JSON.stringify(first) },
    DELEGATION_ISSUER_PRIVATE_KEY_STORE: { type: 'secrets-store-secret', storeId: 'synthetic-store', secretName: 'MITOMEIN_DELEGATION_ISSUER_PRIVATE_KEY' },
  } });
  try {
    const sign = async () => {
      const response = await runtime.dispatchFetch('https://test.invalid/sign', { method: 'POST', body: JSON.stringify(assertion) });
      return response.ok ? response.text() : response.status;
    };
    const signedBy = async ({ pub }: { pub: string }) =>
      (await createAssertionVerifier('urn:verifier', [{ issuer: 'urn:da', publicKey: pub }]))(await sign() as string);
    expect(await sign()).toBe(503);
    const store = (await runtime.getSecretsStoreSecretAPI('DELEGATION_ISSUER_PRIVATE_KEY_STORE'))();
    const id = await store.create(JSON.stringify(first));
    expect(await signedBy(first)).toEqual(assertion);
    await store.update(JSON.stringify(second), id);
    expect(await signedBy(first)).toBeNull();
    expect(await signedBy(second)).toEqual(assertion);
    await store.update(JSON.stringify({ ...second, pub: first.pub }), id);
    expect(await sign()).toBe(503);
    await store.delete(id);
    expect(await sign()).toBe(503);
  } finally {
    await runtime.dispose();
  }
}, 30_000);
