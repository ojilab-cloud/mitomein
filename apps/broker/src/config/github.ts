import type { JwsSigningKey } from '@mitomein/jws';
import { importGithubAppKey } from '../github/app-auth.js';

export interface GithubAppConfig {
  readonly clientId: string;
  readonly key: JwsSigningKey;
}

/** No test values or implicit credentials. Invalid configuration disables issuance. */
export async function githubAppConfig(input: { readonly clientId?: unknown; readonly privateKeyPem?: unknown }): Promise<GithubAppConfig | undefined> {
  if (typeof input.clientId !== 'string' || !input.clientId.trim()
    || typeof input.privateKeyPem !== 'string' || !input.privateKeyPem.trim()) return undefined;
  try {
    return { clientId: input.clientId, key: await importGithubAppKey(input.privateKeyPem) };
  } catch {
    return undefined;
  }
}
