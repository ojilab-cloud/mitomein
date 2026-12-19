import type { ProductionEnvironment } from './env.js';

const secretNames = ['OIDC_CLIENT_SECRET', 'GITHUB_APP_PRIVATE_KEY', 'GITHUB_APP_CLIENT_SECRET', 'GITHUB_WEBHOOK_SECRET'] as const;

/** Only Store bindings supply secrets, including while legacy Worker secrets remain deployed. */
export async function withSecretValues(env: ProductionEnvironment): Promise<ProductionEnvironment> {
  const resolved = { ...env };
  for (const name of secretNames) delete resolved[name];
  await Promise.all(secretNames.map(async (name) => {
    const binding = env[`${name}_STORE`];
    if (typeof binding !== 'object' || binding === null || !('get' in binding)
      || typeof binding.get !== 'function') return;
    try {
      const value: unknown = await binding.get();
      if (typeof value === 'string') resolved[name] = value;
    } catch {
      // Leave this configuration group unavailable without logging secret-bearing errors.
    }
  }));
  return resolved;
}
