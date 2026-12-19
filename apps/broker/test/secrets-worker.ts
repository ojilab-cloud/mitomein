import { productionDependencies, type ProductionEnvironment } from '../src/config/env.js';
import { withSecretValues } from '../src/config/secrets.js';

export default {
  async fetch(_request: Request, env: ProductionEnvironment) {
    const resolved = await withSecretValues(env);
    const dependencies = productionDependencies(resolved);
    return Response.json({
      consoleLogin: !!dependencies.consoleLogin,
      githubApp: !!await dependencies.githubApp,
      legacyUsed: resolved.OIDC_CLIENT_SECRET === env.OIDC_CLIENT_SECRET
        || resolved.GITHUB_APP_PRIVATE_KEY === env.GITHUB_APP_PRIVATE_KEY,
    });
  },
};
