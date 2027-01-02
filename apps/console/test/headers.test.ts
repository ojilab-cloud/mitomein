import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { Miniflare } from "miniflare";
import { beforeAll, expect, it } from "vitest";

const root = new URL("../../../", import.meta.url);
const assets = new URL("apps/broker/.cloudflare/output/v0/workers/default/assets/", root);

beforeAll(() => {
  execFileSync("pnpm", ["run", "build"], { cwd: root, stdio: "pipe" });
}, 30_000);

it("packages the static asset security headers for every path", () => {
  const source = readFileSync(new URL("apps/console/public/_headers", root), "utf8");
  const built = readFileSync(new URL("_headers", assets), "utf8");
  expect(built).toBe(source);
  const [path, ...lines] = built.trim().split("\n");
  expect(path).toBe("/*");
  const headers = new Map(lines.map(line => {
    const colon = line.indexOf(":");
    expect(colon).toBeGreaterThan(0);
    return [line.slice(0, colon).trim().toLowerCase(), line.slice(colon + 1).trim()];
  }));
  expect(headers.size).toBe(4);
  expect(headers.get("x-content-type-options")).toBe("nosniff");
  expect(headers.get("referrer-policy")).toBe("no-referrer");
  expect(headers.get("x-frame-options")).toBe("DENY");
  const directives = headers.get("content-security-policy")!.split(";").map(directive => directive.trim().split(/\s+/));
  expect(Object.fromEntries(directives.map(([name, ...values]) => [name, values]))).toEqual({
    "default-src": ["'none'"],
    "script-src": ["'self'"],
    "style-src": ["'self'"],
    "img-src": ["'self'"],
    "connect-src": ["'self'"],
    "manifest-src": ["'self'"],
    "base-uri": ["'none'"],
    "form-action": ["'none'"],
    "frame-ancestors": ["'none'"],
  });
  expect(directives).toHaveLength(9);
});

it("serves the built HTML and manifest with security headers in local workerd", async () => {
  const runtime = new Miniflare({
    workers: [{ config: {
      name: "console-preview",
      manifest: { mainModule: "index.js", modules: { "index.js": {
        type: "esm", contents: readFileSync(new URL("../bundle/index.js", assets), "utf8"),
      } } },
      compatibilityDate: "2026-10-01",
      compatibilityFlags: ["webcrypto_modern_algorithms"],
      assets: { directory: fileURLToPath(assets), hasUserWorker: true, notFoundHandling: "none" },
    }, dev: { outboundService: { type: "fetcher", handler() {
      throw new Error("External requests are forbidden in this test");
    } } } }],
    host: "127.0.0.1", port: 0,
  });
  try {
    const health = await runtime.dispatchFetch("http://console.test/healthz");
    expect(health.status).toBe(200);
    expect(health.headers.get("content-type")).toContain("application/json");
    for (const path of ["/v1/console/login", "/v1/console/callback"]) {
      const response = await runtime.dispatchFetch(`http://console.test${path}`, { headers: { "Sec-Fetch-Mode": "navigate" } });
      expect(response.status).toBe(503);
      expect(response.headers.get("content-type")).toContain("application/problem+json");
    }
    for (const path of ["/v1/missing", "/missing", "/assets/missing.js"]) {
      const response = await runtime.dispatchFetch(`http://console.test${path}`, { headers: { "Sec-Fetch-Mode": "navigate" } });
      expect(response.status).toBe(404);
      expect(response.headers.get("content-type")).toContain("application/problem+json");
    }
    for (const path of ["/", "/requests", "/requests/history", "/integrations", "/policies", "/permission-sets", "/tokens", "/cli-sessions", "/assertion-policies", "/assertion-requests", "/assertion-requests/history", "/manifest.webmanifest"]) {
      const response = await runtime.dispatchFetch(`http://console.test${path}`, { redirect: "manual" });
      expect(response.status).toBe(200);
      expect(response.headers.get("content-security-policy")).toBe(
        "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
      );
      expect(response.headers.get("x-content-type-options")).toBe("nosniff");
      expect(response.headers.get("referrer-policy")).toBe("no-referrer");
      expect(response.headers.get("x-frame-options")).toBe("DENY");
      expect(response.headers.has("strict-transport-security")).toBe(false);
      expect(await response.text()).toBe(readFileSync(new URL(path === "/manifest.webmanifest" ? "manifest.webmanifest" : "index.html", assets), "utf8"));
    }
  } finally {
    await runtime.dispose();
  }
}, 15_000);

it("builds HTML without inline scripts, styles or event handlers", () => {
  const html = readFileSync(new URL("index.html", assets), "utf8");
  const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi)];
  expect(scripts.length).toBeGreaterThan(0);
  for (const [, attributes, body] of scripts) {
    expect(attributes).toMatch(/\bsrc="\/assets\/[^"\s]+"/);
    expect(body!.trim()).toBe("");
  }
  expect(html).not.toMatch(/<style\b/i);
  expect(html).not.toMatch(/<[a-z][^>]*\s(?:style|on[a-z]+)\s*=/i);
  expect(html).not.toMatch(/\b(?:href|src)\s*=\s*["']?javascript:/i);
});
