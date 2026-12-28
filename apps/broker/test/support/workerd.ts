import { fileURLToPath } from "node:url";
import { build } from "vite";
import { Miniflare, type MiniflareOptions } from "miniflare";

export async function buildWorker(entry: URL): Promise<string> {
  const result = await build({
    configFile: false, logLevel: "warn",
    build: { write: false, minify: false, lib: {
      entry: fileURLToPath(entry), formats: ["es"], fileName: "broker-test",
    } },
  });
  const bundle = (Array.isArray(result) ? result : [result])[0]!;
  if (!("output" in bundle)) throw new Error("Expected a completed build, not a watcher");
  const chunks = bundle.output.filter(item => item.type === "chunk");
  if (chunks.length !== 1) throw new Error("Expected a single Worker module");
  return chunks[0]!.code;
}

// Callers explicitly provide bindings and any fake services; there are no live defaults.
export async function startWorkerd(entry: URL, options: {
  env: NonNullable<MiniflareOptions["workers"]>[number]["config"]["env"];
  triggers?: NonNullable<MiniflareOptions["workers"]>[number]["config"]["triggers"];
  assets?: NonNullable<MiniflareOptions["workers"]>[number]["config"]["assets"];
  outboundService?: NonNullable<NonNullable<MiniflareOptions["workers"]>[number]["dev"]>["outboundService"];
}): Promise<Miniflare> {
  const code = await buildWorker(entry);
  return new Miniflare({
    workers: [{ config: {
      name: "broker-test",
      manifest: { mainModule: "broker-test.js", modules: { "broker-test.js": { type: "esm", contents: code } } },
      compatibilityDate: "2026-10-01", compatibilityFlags: ["webcrypto_modern_algorithms"],
      env: options.env,
      ...(options.assets ? { assets: options.assets } : {}),
      ...(options.triggers ? { triggers: options.triggers } : {}),
    }, dev: { outboundService: options.outboundService ?? { type: "fetcher", handler() {
      throw new Error("Unexpected outbound request from test Worker");
    } } } }],
    host: "127.0.0.1", port: 0, cf: false,
  });
}
