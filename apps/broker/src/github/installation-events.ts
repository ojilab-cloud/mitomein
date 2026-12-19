import type { GithubAppConfig } from '../config/github.js';
import type { GitHubInstallationStore } from '../store/github-installations.js';
import { readGithubInstallation } from './installation-read.js';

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
    try {
      const { app, store } = deps;
      if (!app || !store) throw new Error('Installation event configuration unavailable');
      const observedAt = deps.now();
      const result = await readGithubInstallation({ app, fetch: deps.fetch, now: observedAt,
        ...(deps.timeoutMs !== undefined ? { timeoutMs: deps.timeoutMs } : {}) }, installationId);
      if (result) await store.observe(result);
      else await store.markRemoved(installationId, observedAt);
      message.ack();
    } catch {
      // Retry configuration, provider and persistence failures without logging credentials.
      message.retry({ delaySeconds: 60 });
    }
  }
}
