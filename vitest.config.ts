import { defineConfig } from "vitest/config";
import solid from "vite-plugin-solid";

export default defineConfig({
  test: {
    projects: [
      { test: { name: "node", include: ["apps/*/test/**/*.test.ts", "packages/*/test/**/*.test.ts"], unstubGlobals: true } },
      {
        plugins: [solid({ hot: false })],
        test: { name: "console", environment: "jsdom", include: ["apps/console/test/**/*.test.tsx"], unstubGlobals: true },
      },
    ],
  },
});
