import { defineConfig } from "vitest/config";
import solid from "vite-plugin-solid";

export default defineConfig({
  test: {
    // D1 suites also spawn workerd processes. Limit contention without extending test deadlines.
    maxWorkers: 3,
    projects: [
      { test: { name: "node", include: ["apps/*/test/**/*.test.ts", "packages/*/test/**/*.test.ts"], unstubGlobals: true, env: { CLOUDFLARE_CF_FETCH_ENABLED: "false" } } },
      {
        plugins: [solid({ hot: false })],
        test: { name: "console", environment: "jsdom", include: ["apps/console/test/**/*.test.tsx"], unstubGlobals: true },
      },
    ],
  },
});
