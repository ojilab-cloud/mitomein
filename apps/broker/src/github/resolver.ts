import type { GithubAppConfig } from '../config/github.js';
import type { GitHubInstallationStore } from '../store/github-installations.js';
import type { Evidence } from '../domain/policy.js';
import { githubAppJwt } from './app-auth.js';
import { githubTimeoutMs } from './installation-token.js';
import { prepareInstallationTokenRequest, type ResolvedScope } from './scope.js';

export type GithubScopeResolver = (input: ResolvedScope) => Promise<Evidence<ResolvedScope>>;
export const unavailableGithubScopeResolver: GithubScopeResolver = async () =>
  ({ status: 'unavailable', reason: 'github-resolver-unconfigured' });
const record = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Explicit Human bindings establish trust; a JWT GET confirms live installation scope.
 * Repository membership is enforced by GitHub at issuance, then checked in the response.
 * No installation token is created during resolution, including before approval.
 */
export function createGithubScopeResolver(deps: {
  readonly app: GithubAppConfig | Promise<GithubAppConfig | undefined>;
  readonly store: Pick<GitHubInstallationStore, 'findBinding'>;
  readonly fetch: typeof fetch;
  readonly now: () => number;
  readonly timeoutMs?: number;
}): GithubScopeResolver {
  return async input => {
    const unavailable = { status: 'unavailable', reason: 'github-target-unavailable' } as const;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const controller = new AbortController();
    try {
      if (prepareInstallationTokenRequest({ status: 'verified', value: input }).status !== 'prepared') return unavailable;
      const ms = deps.timeoutMs ?? githubTimeoutMs;
      if (!Number.isSafeInteger(ms) || ms <= 0) return unavailable;
      return await Promise.race([
        (async () => {
          if (!await deps.store.findBinding(input.installationId, input.organizationId)) return unavailable;
          const app = await deps.app;
          if (!app) return unavailable;
          const jwt = await githubAppJwt(app.key, app.clientId, deps.now());
          const fetch = deps.fetch;
          if (controller.signal.aborted) return unavailable;
          const response = await fetch(`https://api.github.com/app/installations/${input.installationId}`, {
            method: 'GET', redirect: 'manual', signal: controller.signal,
            headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
              'User-Agent': 'mitomein-broker', Authorization: `Bearer ${jwt}` },
          });
          if (response.status !== 200) return unavailable;
          const value: unknown = await response.json();
          if (!record(value) || value.id !== input.installationId || !record(value.account)
            || value.account.type !== 'Organization' || value.account.id !== input.organizationId
            || value.suspended_at !== null || !record(value.permissions)) return unavailable;
          const permissions = value.permissions;
          if (Object.entries(input.permissions).some(([name, level]) => permissions[name] !== level
            && !(level === 'read' && permissions[name] === 'write'))) return unavailable;
          return { status: 'verified', value: input } as const;
        })(),
        new Promise<typeof unavailable>(resolve => { timer = setTimeout(() => { controller.abort(); resolve(unavailable); }, ms); }),
      ]);
    } catch { return unavailable; }
    finally { controller.abort(); if (timer !== undefined) clearTimeout(timer); }
  };
}
