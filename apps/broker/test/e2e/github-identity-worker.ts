import { createBroker } from '../../src/app.js';
import type { StoreDatabase } from '../../src/store/index.js';
import { consoleConfig } from './worker.js';

import { githubUserConfig, identityTime } from '../support/github-identity-config.js';
export default {
  fetch(request: Request, env: { DB: StoreDatabase }) {
    return createBroker({ database: env.DB, consoleLogin: consoleConfig,
      githubUser: githubUserConfig, now: () => identityTime, fetch: globalThis.fetch }).fetch(request);
  },
};
