import type { Evidence } from '../domain/policy.js';
import { isSupportedPermissionLevel, type InstallationTokenRequest } from './scope.js';

/** Explicit reveal is reserved for delivery serialization and the revocation request. */
export class ProviderToken {
  readonly #value: string;
  constructor(value: string) { this.#value = value; }
  reveal(): string { return this.#value; }
  toJSON(): string { return '[REDACTED]'; }
  toString(): string { return '[REDACTED]'; }
  [Symbol.for('nodejs.util.inspect.custom')](): string { return '[REDACTED]'; }
}

// Bound an attempt to 10 seconds rather than tying up a Worker indefinitely.
// A deadline never implies issuance or revocation did not occur; do not retry.
export const githubTimeoutMs = 10_000;
interface NetworkDependencies {
  readonly fetch: typeof fetch;
  readonly timeoutMs?: number;
}
export interface IssuanceDependencies extends NetworkDependencies {
  readonly jwt: () => Promise<string>;
  readonly now: () => number;
}
export type InstallationTokenResult =
  | { readonly status: 'issued'; readonly token: ProviderToken; readonly expiresAt: number; readonly response: Evidence<unknown> }
  | { readonly status: 'failed' | 'unknown'; readonly reason: string };

const record = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Retain only validated scope data, never arbitrary provider fields (even nested ones). */
function scopeEvidence(value: Record<string, unknown>): Evidence<unknown> {
  const unavailable = { status: 'unavailable', reason: 'invalid-provider-scope' } as const;
  if (value.repository_selection !== 'selected' || !Array.isArray(value.repositories) || !record(value.permissions)) return unavailable;
  const repositories: { id: number; name?: string; ownerId?: number; private?: true }[] = [];
  for (const repository of value.repositories) {
    if (!record(repository) || typeof repository.id !== 'number' || !Number.isSafeInteger(repository.id) || repository.id <= 0) return unavailable;
    repositories.push({ id: repository.id,
      ...(typeof repository.name === 'string' ? { name: repository.name } : {}),
      ...(record(repository.owner) && typeof repository.owner.id === 'number' && Number.isSafeInteger(repository.owner.id)
        && repository.owner.id > 0 ? { ownerId: repository.owner.id } : {}),
      // Both must agree: `private` alone is also true for internal repositories, which the enterprise can read.
      ...(repository.private === true && repository.visibility === 'private' ? { private: true } : {}),
    });
  }
  const permissions: Record<string, 'read' | 'write'> = {};
  for (const [name, level] of Object.entries(value.permissions)) {
    if (!isSupportedPermissionLevel(name, level)) return unavailable;
    permissions[name] = level;
  }
  return { status: 'verified', value: { repository_selection: 'selected', repositories, permissions } };
}

async function deadline<T>(deps: NetworkDependencies, action: (signal: AbortSignal) => Promise<T>): Promise<T> {
  const ms = deps.timeoutMs ?? githubTimeoutMs;
  if (!Number.isSafeInteger(ms) || ms <= 0) throw new Error('Invalid deadline');
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      action(controller.signal),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => { controller.abort(); reject(new Error('GitHub deadline exceeded')); }, ms);
      }),
    ]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

const headers = (authorization: string) => ({
  Accept: 'application/vnd.github+json',
  'X-GitHub-Api-Version': '2022-11-28',
  'User-Agent': 'mitomein-broker',
  Authorization: `Bearer ${authorization}`,
});

export async function createInstallationToken(request: InstallationTokenRequest, deps: IssuanceDependencies): Promise<InstallationTokenResult> {
  if (!Number.isSafeInteger(request.installationId) || request.installationId <= 0) return { status: 'failed', reason: 'invalid-installation' };
  let jwt: string;
  try { jwt = await deps.jwt(); } catch { return { status: 'failed', reason: 'app-authentication-unavailable' }; }
  try {
    return await deadline(deps, async signal => {
      // Native workerd fetch rejects a dependency object as its receiver.
      const fetch = deps.fetch;
      const response = await fetch(`https://api.github.com/app/installations/${request.installationId}/access_tokens`, {
        method: 'POST', redirect: 'manual', signal,
        headers: { ...headers(jwt), 'Content-Type': 'application/json' }, body: JSON.stringify(request.body),
      });
      if (response.status >= 400 && response.status < 500) return { status: 'failed', reason: 'provider-rejected' };
      if (response.status < 200 || response.status >= 300) return { status: 'unknown', reason: 'provider-response-unknown' };
      const value: unknown = await response.json();
      if (!record(value) || typeof value.token !== 'string' || !value.token.trim()
        || typeof value.expires_at !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value.expires_at)) {
        return { status: 'unknown', reason: 'invalid-provider-response' };
      }
      const expiresAt = Date.parse(value.expires_at) / 1000;
      if (!Number.isSafeInteger(expiresAt) || new Date(expiresAt * 1000).toISOString() !== value.expires_at.replace('Z', '.000Z')) {
        return { status: 'unknown', reason: 'invalid-provider-response' };
      }
      return { status: 'issued', token: new ProviderToken(value.token), expiresAt, response: scopeEvidence(value) };
    });
  } catch {
    return { status: 'unknown', reason: 'provider-request-unknown' };
  }
}

export async function revokeInstallationToken(token: ProviderToken, deps: NetworkDependencies): Promise<'confirmed' | 'failed' | 'unknown'> {
  try {
    return await deadline(deps, async signal => {
      const fetch = deps.fetch;
      const response = await fetch('https://api.github.com/installation/token', {
        method: 'DELETE', redirect: 'manual', signal, headers: headers(token.reveal()),
      });
      if (response.status === 204) return 'confirmed';
      return response.status >= 400 && response.status < 500 ? 'failed' : 'unknown';
    });
  } catch { return 'unknown'; }
}
