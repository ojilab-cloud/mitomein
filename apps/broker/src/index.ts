import { consumeGithubEvents } from './github/installation-events.js';
import { createBroker } from './app.js';
import { productionDependencies, type ProductionEnvironment } from './config/env.js';
import { withSecretValues } from './config/secrets.js';
import { maintainStore } from './store/maintenance.js';
import { GitHubInstallationStore } from './store/github-installations.js';
import { syncGithubInstallations } from './github/installation-sync.js';

export default {
  async queue(batch: MessageBatch<unknown>, env: ProductionEnvironment = {}) {
    const dependencies = productionDependencies(await withSecretValues(env));
    await consumeGithubEvents(batch, { app: await dependencies.githubApp,
      store: dependencies.database ? new GitHubInstallationStore(dependencies.database) : undefined,
      fetch: globalThis.fetch, now: () => Math.floor(Date.now() / 1000) });
  },
  async scheduled(controller: ScheduledController, env: ProductionEnvironment = {}) {
    const database = productionDependencies(env).database;
    if (!database) throw new Error('Maintenance database is unavailable');
    await maintainStore(database, Math.floor(controller.scheduledTime / 1000));
    // Cleanup must complete even when Store secrets or GitHub are unavailable.
    if (env.GITHUB_APP_PRIVATE_KEY_STORE === undefined) return;
    const dependencies = productionDependencies(await withSecretValues(env));
    const app = await dependencies.githubApp;
    if (!app) throw new Error('GitHub installation sync configuration is unavailable');
    await syncGithubInstallations({ app, store: new GitHubInstallationStore(database),
      fetch: globalThis.fetch, now: () => Math.floor(Date.now() / 1000) });
  },
  async fetch(request: Request, env: ProductionEnvironment = {}, context?: Pick<ExecutionContext, 'waitUntil'>) {
    return createBroker({ ...productionDependencies(await withSecretValues(env)),
      ...(context ? { waitUntil: work => context.waitUntil(work) } : {}) }).fetch(request);
  },
} satisfies ExportedHandler<ProductionEnvironment>;
