import type { GithubAppConfig } from '../config/github.js';
import { GitHubInstallationStore, type GitHubInstallationObservation } from '../store/github-installations.js';
import { githubAppJwt } from './app-auth.js';
import { githubTimeoutMs } from './installation-token.js';

const record = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const positiveId = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;
const listingUrl = (page: number) => `https://api.github.com/app/installations?per_page=100&page=${page}`;

export function installationObservation(value: unknown, observedAt: number): GitHubInstallationObservation {
  if (!record(value) || !positiveId(value.id) || !record(value.account) || !positiveId(value.account.id)
    || typeof value.account.login !== 'string' || !value.account.login.trim()
    || (value.account.type !== 'Organization' && value.account.type !== 'User')
    || (value.repository_selection !== 'all' && value.repository_selection !== 'selected')
    || !record(value.permissions) || Object.values(value.permissions).some(level => typeof level !== 'string')
    || (value.suspended_at !== null && (typeof value.suspended_at !== 'string'
      || !Number.isFinite(Date.parse(value.suspended_at))))) throw new Error('Invalid installation observation');
  return { installationId: value.id, accountId: value.account.id, accountLogin: value.account.login,
    accountType: value.account.type, repositorySelection: value.repository_selection,
    permissions: value.permissions as Record<string, string>,
    suspendedAt: value.suspended_at === null ? null : Math.floor(Date.parse(value.suspended_at as string) / 1000), observedAt };
}

/** Buffer and validate the entire listing before writing: a failed page is not an uninstall.
 * Requests use generated GitHub URLs only, never a redirect or a Link destination.
 */
export async function syncGithubInstallations(deps: {
  app: GithubAppConfig;
  store: GitHubInstallationStore;
  fetch: typeof fetch;
  now: () => number;
  timeoutMs?: number;
}): Promise<void> {
  const observedAt = deps.now();
  const timeoutMs = deps.timeoutMs ?? githubTimeoutMs;
  if (!Number.isSafeInteger(observedAt) || observedAt < 60 || !Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
    throw new Error('Invalid installation sync configuration');
  }
  const observations = new Map<number, GitHubInstallationObservation>();
  try {
    for (let page = 1; ; page++) {
      if (page > 1000) throw new Error('Installation listing limit exceeded');
      const controller = new AbortController();
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        const result = await Promise.race([
          (async () => {
            const jwt = await githubAppJwt(deps.app.key, deps.app.clientId, deps.now());
            if (controller.signal.aborted) throw new Error('Installation listing timed out');
            const fetch = deps.fetch;
            const response = await fetch(listingUrl(page), { method: 'GET', redirect: 'manual', signal: controller.signal,
              headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
                'User-Agent': 'mitomein-broker', Authorization: `Bearer ${jwt}` } });
            if (response.status !== 200) throw new Error('Installation listing unavailable');
            const body: unknown = await response.json();
            if (!Array.isArray(body) || body.length > 100) throw new Error('Invalid installation listing');
            return { body, link: response.headers.get('Link') };
          })(),
          new Promise<never>((_, reject) => { timer = setTimeout(() => {
            controller.abort(); reject(new Error('Installation listing timed out'));
          }, timeoutMs); }),
        ]);
        for (const value of result.body) {
          const item = installationObservation(value, observedAt);
          // Duplicates can indicate a shifting pagination window; retry the whole listing later.
          if (observations.has(item.installationId)) throw new Error('Duplicate installation');
          observations.set(item.installationId, item);
        }
        const next = result.link?.match(/<([^>]+)>;\s*rel="next"/);
        if (next) {
          const url = new URL(next[1]!);
          if (url.origin !== 'https://api.github.com' || url.pathname !== '/app/installations'
            || url.username || url.password || url.hash || url.searchParams.get('page') !== String(page + 1)
            || url.searchParams.get('per_page') !== '100') throw new Error('Invalid installation pagination');
        }
        // Probe after a full page even without Link, so a missing header cannot truncate it.
        if (result.body.length < 100 && !next) break;
        if (result.body.length === 0) throw new Error('Invalid installation pagination');
      } finally {
        controller.abort();
        if (timer !== undefined) clearTimeout(timer);
      }
    }
  } catch {
    // Fetch/JSON errors may contain credentials. Report only a fixed diagnostic.
    throw new Error('GitHub installation sync failed');
  }
  for (const item of observations.values()) await deps.store.observe(item);
  await deps.store.markMissingRemoved([...observations.keys()], observedAt);
}
