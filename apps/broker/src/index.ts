import { createBroker } from './app.js';
import { productionDependencies, type ProductionEnvironment } from './config/env.js';
import { withSecretValues } from './config/secrets.js';
import { maintainStore } from './store/maintenance.js';

export default {
  async scheduled(controller: ScheduledController, env: ProductionEnvironment = {}) {
    const database = productionDependencies(env).database;
    if (!database) throw new Error('Maintenance database is unavailable');
    await maintainStore(database, Math.floor(controller.scheduledTime / 1000));
  },
  async fetch(request: Request, env: ProductionEnvironment = {}) {
    return createBroker(productionDependencies(await withSecretValues(env))).fetch(request);
  },
} satisfies ExportedHandler<ProductionEnvironment>;
