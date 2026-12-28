import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { build } from "vite";
import { Miniflare } from "miniflare";

// Vite bundles the same workspace implementations used in Node, with no crypto polyfill.
const bundle = await build({
  configFile: false,
  logLevel: "warn",
  build: {
    write: false,
    minify: false,
    lib: {
      entry: fileURLToPath(new URL("../packages/http-message-signatures/test/interop-worker.ts", import.meta.url)),
      formats: ["es"],
      fileName: "interop-worker",
    },
  },
});
const bundles = Array.isArray(bundle) ? bundle : [bundle];
assert.equal(bundles.length, 1, "expected one ESM bundle");
const output = bundles[0].output.filter((item) => item.type === "chunk");
assert.equal(output.length, 1, "expected a self-contained Worker");
const fixtures = readFileSync(new URL("../fixtures/httpsig/requests.json", import.meta.url), "utf8");
const runtime = new Miniflare({
  workers: [{ config: {
    name: "httpsig-interop",
    manifest: {
      mainModule: "interop-worker.js",
      modules: { "interop-worker.js": { type: "esm", contents: output[0].code } },
    },
    compatibilityDate: "2026-10-01",
    // Required by the pinned workerd release for ML-DSA; never substitute Node crypto.
    compatibilityFlags: ["webcrypto_modern_algorithms"],
  } }],
  // No public listening socket, persisted state, bindings, or remote services.
  host: "127.0.0.1",
  port: 0,
  cf: false,
});
try {
  const response = await runtime.dispatchFetch("https://local-interop.invalid/", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: fixtures,
  });
  const result = await response.json();
  console.log(JSON.stringify({ compatibilityDate: "2026-10-01", compatibilityFlags: ["webcrypto_modern_algorithms"], ...result }, null, 2));
  assert.equal(response.status, 200, "workerd interoperability failed (no unsupported-runtime skip or algorithm fallback)");
  assert.equal(result.results.length, 10);
} finally {
  await runtime.dispose();
}
