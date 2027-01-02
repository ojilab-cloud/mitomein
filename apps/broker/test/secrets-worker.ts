import { productionDependencies, type ProductionEnvironment } from '../src/config/env.js';
import { withSecretValues } from '../src/config/secrets.js';

export default {
  async fetch(request: Request, env: ProductionEnvironment) {
    const resolved = await withSecretValues(env);
    const dependencies = productionDependencies(resolved);
    if (new URL(request.url).pathname === '/sign') {
      try { return new Response(await dependencies.authority!.sign(await request.json())); } catch { return new Response(null, { status: 503 }); }
    }
    return Response.json({
      consoleLogin: !!dependencies.consoleLogin,
      githubApp: !!await dependencies.githubApp,
      legacyUsed: resolved.OIDC_CLIENT_SECRET === env.OIDC_CLIENT_SECRET
        || resolved.GITHUB_APP_PRIVATE_KEY === env.GITHUB_APP_PRIVATE_KEY,
    });
  },
};
