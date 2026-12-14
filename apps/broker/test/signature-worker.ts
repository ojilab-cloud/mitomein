import { createBroker } from "../src/app.js";

/** Local test entry only; deliberately absent from the production build. */
export default {
  fetch(request: Request, env: { DB: D1Database }) {
    return createBroker({
      database: env.DB,
      now: () => 1800000000,
      signature: { publicOrigin: "https://broker.example", clockSkewSeconds: 5, maxValiditySeconds: 60 },
      signedRoutes: ["POST", "PUT"].map(method => ({ method, matches: path => path === "/v1/session",
        handle: () => Response.json({ verified: true }) })),
    }).fetch(request);
  },
};
