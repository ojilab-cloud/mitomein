import { defineConfig, triggers } from "cf/config";

export default defineConfig({
  worker: {
    name: "mitomein-broker",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-10-01",
    compatibilityFlags: ["webcrypto_modern_algorithms"],
    workersDev: false,
    previewUrls: false,
    triggers: [triggers.scheduled({ schedule: "*/5 * * * *" })],
    assets: { notFoundHandling: "none" },
  },
});
