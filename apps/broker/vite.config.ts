import { fileURLToPath } from "node:url";
import { cloudflare } from "@cloudflare/vite-plugin";
import { defineConfig } from "vite";

export default defineConfig({
  server: { host: "127.0.0.1" },
  publicDir: fileURLToPath(new URL("../console/dist/", import.meta.url)),
  plugins: [cloudflare({ inspectorPort: false, types: { generate: false } })],
});
