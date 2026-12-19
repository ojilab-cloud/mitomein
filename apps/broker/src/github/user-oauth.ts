import { s256CodeChallenge } from '@mitomein/pkce';
import type { GithubUserConfig } from '../config/github-user.js';
import type { OidcFetch } from '../oidc/client.js';

export interface GithubIdentity { userId: number; login: string }
export type TokenRevocation = 'revoked' | 'unknown';

/** Fixed destinations, no redirects, no retries, and no provider error text escapes this boundary. */
export class GithubUserOAuth {
  constructor(private readonly config: GithubUserConfig, private readonly fetcher: OidcFetch) {}

  async authorizeUrl(redirectUri: string, state: string, verifier: string): Promise<string> {
    const url = new URL('https://github.com/login/oauth/authorize');
    for (const [key, value] of Object.entries({ client_id: this.config.clientId, redirect_uri: redirectUri,
      state, code_challenge: await s256CodeChallenge(verifier), code_challenge_method: 'S256', allow_signup: 'false' })) {
      url.searchParams.set(key, value);
    }
    return url.href;
  }

  private async request(url: string, init: RequestInit): Promise<Response> {
    const response = await this.fetcher.call(globalThis, url, { ...init, redirect: 'manual', signal: AbortSignal.timeout(30_000) });
    if (!response.ok) throw new Error('GitHub identity unavailable');
    return response;
  }

  async exchange(code: string, verifier: string, redirectUri: string): Promise<string> {
    const response = await this.request('https://github.com/login/oauth/access_token', { method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ client_id: this.config.clientId, client_secret: this.config.clientSecret,
        code, redirect_uri: redirectUri, code_verifier: verifier }).toString() });
    const value: unknown = await response.json();
    if (typeof value !== 'object' || value === null || 'error' in value || !('access_token' in value) ||
      typeof value.access_token !== 'string' || !/^ghu_[A-Za-z0-9]+$/.test(value.access_token)) {
      throw new Error('Invalid GitHub identity token');
    }
    return value.access_token;
  }

  async identity(token: string): Promise<GithubIdentity> {
    const response = await this.request('https://api.github.com/user', { headers: {
      ...this.apiHeaders(), Authorization: `Bearer ${token}` } });
    const value: unknown = await response.json();
    if (typeof value !== 'object' || value === null || !('id' in value) || !('login' in value) ||
      typeof value.id !== 'number' || !Number.isSafeInteger(value.id) || value.id <= 0 ||
      typeof value.login !== 'string' || value.login.length === 0 || value.login.length > 256) {
      throw new Error('Invalid GitHub identity');
    }
    return { userId: value.id, login: value.login };
  }

  async revoke(token: string): Promise<TokenRevocation> {
    try {
      const response = await this.request(`https://api.github.com/applications/${encodeURIComponent(this.config.clientId)}/token`, {
        method: 'DELETE', headers: { ...this.apiHeaders(), 'Content-Type': 'application/json',
          Authorization: `Basic ${btoa(`${this.config.clientId}:${this.config.clientSecret}`)}` },
        body: JSON.stringify({ access_token: token }) });
      return response.status === 204 ? 'revoked' : 'unknown';
    } catch { return 'unknown'; }
  }

  private apiHeaders(): Record<string, string> {
    return { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'mitomein' };
  }
}
