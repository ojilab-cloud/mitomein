import { openIdConfigurationUrl, parseProviderMetadata, type ProviderMetadata } from '@mitomein/oidc-discovery';
import type { JwsVerificationKey } from '@mitomein/jws';
import type { ConsoleLoginConfig } from '../config/oidc.js';

export type OidcFetch = (input: string, init?: RequestInit) => Promise<Response>;

/** Only this boundary performs OP network I/O. No token-derived URLs, redirects, or token persistence. */
export class OidcClient {
  constructor(private readonly config: ConsoleLoginConfig, private readonly fetcher: OidcFetch) {}

  async discover(): Promise<ProviderMetadata> {
    const metadata = parseProviderMetadata(await this.json(openIdConfigurationUrl(this.config.issuer)), this.config.issuer);
    if (!metadata.token_endpoint || !metadata.response_types_supported.includes('code') ||
      (metadata.grant_types_supported && !metadata.grant_types_supported.includes('authorization_code')) ||
      (metadata.code_challenge_methods_supported && !metadata.code_challenge_methods_supported.includes('S256')) ||
      !this.config.algorithms.every(alg => metadata.id_token_signing_alg_values_supported.includes(alg))) {
      throw new Error('OP does not support the configured login profile');
    }
    return metadata;
  }

  /** The caller supplies the trusted callback URI used in its authorization request, never a request parameter. */
  async exchange(metadata: ProviderMetadata, code: string, verifier: string, redirectUri: string): Promise<string> {
    if (!metadata.token_endpoint) throw new Error('Missing token endpoint');
    const methods = metadata.token_endpoint_auth_methods_supported ?? ['client_secret_basic'];
    const body = new URLSearchParams({
      grant_type: 'authorization_code', code, code_verifier: verifier,
      redirect_uri: redirectUri,
    });
    const headers: Record<string, string> = { 'Content-Type': 'application/x-www-form-urlencoded' };
    if (methods.includes('client_secret_basic')) {
      const formEncode = (v: string) => new URLSearchParams({ v }).toString().slice(2);
      headers['Authorization'] = `Basic ${btoa(`${formEncode(this.config.clientId)}:${formEncode(this.config.clientSecret)}`)}`;
    } else if (methods.includes('client_secret_post')) {
      body.set('client_id', this.config.clientId);
      body.set('client_secret', this.config.clientSecret);
    } else {
      throw new Error('Unsupported token endpoint authentication');
    }
    const result = await this.json(metadata.token_endpoint, { method: 'POST', headers, body: body.toString() });
    if (!object(result) || typeof result['id_token'] !== 'string' || !result['id_token']) {
      throw new Error('Missing ID token');
    }
    // Ignore and never expose any access/refresh token accompanying the ID token.
    return result['id_token'];
  }

  async keys(metadata: ProviderMetadata): Promise<readonly JwsVerificationKey[]> {
    const jwks = await this.json(metadata.jwks_uri);
    if (!object(jwks) || !Array.isArray(jwks['keys'])) throw new Error('Invalid JWKS');
    const keys: JwsVerificationKey[] = [];
    for (const value of jwks['keys']) {
      if (!object(value)) throw new Error('Invalid JWK');
      const alg = this.config.algorithms.find(allowed => allowed === value['alg']);
      if (!alg) continue;
      if (typeof value['kid'] !== 'string' || !value['kid'].trim() ||
        (value['use'] !== undefined && value['use'] !== 'sig') ||
        (value['key_ops'] !== undefined && (!Array.isArray(value['key_ops']) ||
          value['key_ops'].length !== 1 || value['key_ops'][0] !== 'verify')) ||
        ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'].some(name => Object.hasOwn(value, name)) ||
        keys.some(key => key.kid === value['kid'])) throw new Error('Invalid verification key');
      if ((alg === 'RS256' && (value['kty'] !== 'RSA' || typeof value['n'] !== 'string' || typeof value['e'] !== 'string')) ||
        (alg === 'Ed25519' && (value['kty'] !== 'OKP' || value['crv'] !== 'Ed25519' || typeof value['x'] !== 'string'))) {
        throw new Error('Invalid key type');
      }
      const publicKey = await crypto.subtle.importKey('jwk', value as unknown as JsonWebKey,
        alg === 'RS256' ? { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } : { name: 'Ed25519' }, false, ['verify']);
      keys.push({ kid: value['kid'], alg, publicKey });
    }
    if (!keys.length) throw new Error('No trusted verification keys');
    return keys;
  }

  private async json(url: string, init?: RequestInit): Promise<unknown> {
    // Native workerd fetch requires the global receiver, not this OidcClient.
    const response = await this.fetcher.call(globalThis, url, { ...init, redirect: 'manual', cache: 'no-store',
      headers: { Accept: 'application/json', ...init?.headers } });
    // workerd supports manual, not error; never follow an OP redirect with credentials.
    if (response.status >= 300 && response.status < 400) throw new Error('OP redirect rejected');
    if (!response.ok || response.redirected) throw new Error('OP request failed');
    return response.json();
  }
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
