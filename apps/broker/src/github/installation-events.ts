import type { GithubAppConfig } from '../config/github.js';
import type { GitHubInstallationStore } from '../store/github-installations.js';
import { githubAppJwt } from './app-auth.js';
import { installationObservation } from './installation-sync.js';
import { githubTimeoutMs } from './installation-token.js';

/** Each delivery reads GitHub's current state, regardless of event order or action. */
export async function consumeGithubEvents(batch: Pick<MessageBatch<unknown>, 'messages'>, deps: {
  app: GithubAppConfig | undefined;
  store: GitHubInstallationStore | undefined;
  fetch: typeof fetch;
  now: () => number;
  timeoutMs?: number;
}): Promise<void> {
  for (const message of batch.messages) {
    const body = message.body;
    if (typeof body !== 'object' || body === null || !('v' in body) || body.v !== 1
      || !('installationId' in body) || typeof body.installationId !== 'number'
      || !Number.isSafeInteger(body.installationId) || body.installationId <= 0) {
      message.ack(); continue;
    }
    const installationId = body.installationId;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const { app, store } = deps;
      if (!app || !store) throw new Error('Installation event configuration unavailable');
      const observedAt = deps.now();
      const result = await Promise.race([
        (async () => {
          const jwt = await githubAppJwt(app.key, app.clientId, observedAt);
          if (controller.signal.aborted) throw new Error('Installation read timed out');
          const fetch = deps.fetch;
          const response = await fetch(`https://api.github.com/app/installations/${installationId}`, {
            method: 'GET', redirect: 'manual', signal: controller.signal,
            headers: { Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28',
              'User-Agent': 'mitomein-broker', Authorization: `Bearer ${jwt}` },
          });
          if (response.status === 404) return null;
          if (response.status !== 200) throw new Error('Installation read unavailable');
          const observation = installationObservation(await response.json(), observedAt);
          if (observation.installationId !== installationId) throw new Error('Installation read mismatch');
          return observation;
        })(),
        new Promise<never>((_, reject) => { timer = setTimeout(() => {
          controller.abort(); reject(new Error('Installation read timed out'));
        }, deps.timeoutMs ?? githubTimeoutMs); }),
      ]);
      if (result) await store.observe(result);
      else await store.markRemoved(installationId, observedAt);
      message.ack();
    } catch {
      // Retry configuration, provider and persistence failures without logging credentials.
      message.retry({ delaySeconds: 60 });
    } finally {
      controller.abort();
      if (timer !== undefined) clearTimeout(timer);
    }
  }
}
