import type { GithubAppConfig } from '../config/github.js';
import { githubAppJwt } from './app-auth.js';
import { installationObservation } from './installation-sync.js';
import { githubTimeoutMs } from './installation-token.js';

/** App-authenticated current state, with fixed destination and a deadline covering signing and JSON. */
export async function readGithubInstallation(deps: {
  app: GithubAppConfig; fetch: (url: string, init?: RequestInit) => Promise<Response>; now: number; timeoutMs?: number;
}, installationId: number) {
  if (!Number.isSafeInteger(installationId) || installationId <= 0) throw new Error('Invalid installation ID');
  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    return await Promise.race([
      (async () => {
        const jwt = await githubAppJwt(deps.app.key, deps.app.clientId, deps.now);
        if (controller.signal.aborted) throw new Error('Installation read timed out');
        const fetcher = deps.fetch;
        const response = await fetcher(`https://api.github.com/app/installations/${installationId}`, {
          method: 'GET', redirect: 'manual', signal: controller.signal,
          headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
            'User-Agent': 'mitomein-broker', Authorization: `Bearer ${jwt}` },
        });
        if (response.status === 404) return null;
        if (response.status !== 200) throw new Error('Installation read unavailable');
        const observation = installationObservation(await response.json(), deps.now);
        if (observation.installationId !== installationId) throw new Error('Installation read mismatch');
        return observation;
      })(),
      new Promise<never>((_, reject) => { timer = setTimeout(() => {
        controller.abort(); reject(new Error('Installation read timed out'));
      }, deps.timeoutMs ?? githubTimeoutMs); }),
    ]);
  } finally {
    controller.abort();
    if (timer !== undefined) clearTimeout(timer);
  }
}
