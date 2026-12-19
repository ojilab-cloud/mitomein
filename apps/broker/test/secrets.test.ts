import { expect, it, vi } from 'vitest';
import { withSecretValues } from '../src/config/secrets.js';
import worker from '../src/index.js';

it.each([undefined, null, 'text', {}, { get: 'not-callable' }, { get: () => 42 },
  { get: () => { throw new Error('synthetic failure'); } },
  { get: async () => { throw new Error('synthetic failure'); } }])('does not fall back for an invalid Store binding %j', async (binding) => {
  const env = { OIDC_CLIENT_SECRET: 'legacy', GITHUB_APP_PRIVATE_KEY: 'legacy', GITHUB_WEBHOOK_SECRET: 'legacy',
    OIDC_CLIENT_SECRET_STORE: binding, GITHUB_WEBHOOK_SECRET_STORE: binding };
  const resolved = await withSecretValues(env);
  expect(resolved).not.toHaveProperty('OIDC_CLIENT_SECRET');
  expect(resolved).not.toHaveProperty('GITHUB_APP_PRIVATE_KEY');
  expect(resolved).not.toHaveProperty('GITHUB_WEBHOOK_SECRET');
  expect(env.OIDC_CLIENT_SECRET).toBe('legacy');
});

it('reads both bindings concurrently and rereads without caching', async () => {
  let release!: (value: string) => void;
  const oidc = { get: vi.fn(() => new Promise<string>((resolve) => { release = resolve; })) };
  const github = { get: vi.fn(async () => 'synthetic-pem') };
  const env = { OIDC_CLIENT_SECRET_STORE: oidc, GITHUB_APP_PRIVATE_KEY_STORE: github };
  const pending = withSecretValues(env);
  expect(oidc.get).toHaveBeenCalledOnce();
  expect(github.get).toHaveBeenCalledOnce();
  release('synthetic-secret');
  expect(await pending).toMatchObject({ OIDC_CLIENT_SECRET: 'synthetic-secret', GITHUB_APP_PRIVATE_KEY: 'synthetic-pem' });
  oidc.get.mockResolvedValue('replacement-secret');
  expect(await withSecretValues(env)).toMatchObject({ OIDC_CLIENT_SECRET: 'replacement-secret' });
});

it('keeps health and unrelated routing available when Store reads fail', async () => {
  const env = { OIDC_CLIENT_SECRET_STORE: { get: async () => { throw new Error('synthetic failure'); } } };
  expect((await worker.fetch(new Request('https://test.invalid/healthz'), env)).status).toBe(200);
  expect((await worker.fetch(new Request('https://test.invalid/v1/console/login'), env)).status).toBe(503);
  expect((await worker.fetch(new Request('https://test.invalid/unknown'), env)).status).toBe(404);
});
