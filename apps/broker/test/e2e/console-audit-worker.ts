import { createBroker } from '../../src/app.js';
export default {
  fetch(request: Request, env: { DB: D1Database }) {
    return createBroker({ database: env.DB, now: () => 30, consoleLogin: {
      issuer: 'https://op.test', clientId: 'client', clientSecret: 'synthetic', hostedDomain: 'example.test',
      algorithms: ['RS256'], consoleOrigin: 'https://console.test', sessionLifetimeSeconds: 600, loginLifetimeSeconds: 300,
    } }).fetch(request);
  },
};
