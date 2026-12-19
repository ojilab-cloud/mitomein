import { bindings, defineConfig, triggers } from "cf/config";

const consoleVariables = [
  "PUBLIC_ORIGIN",
  "OIDC_ISSUER",
  "OIDC_CLIENT_ID",
  "OIDC_HOSTED_DOMAIN",
  "OIDC_ALGORITHMS",
  "CONSOLE_SESSION_LIFETIME_SECONDS",
  "CONSOLE_LOGIN_LIFETIME_SECONDS",
] as const;

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() !== value) {
    throw new Error(`Missing or invalid deployment environment variable: ${name}`);
  }
  return value;
}

export default defineConfig(({ mode }) => ({
  ...(mode === "console-login"
    ? { accountId: required("CLOUDFLARE_ACCOUNT_ID") }
    : {}),
  worker: {
    name: "mitomein-broker",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-10-01",
    compatibilityFlags: ["webcrypto_modern_algorithms"],
    workersDev: false,
    previewUrls: false,
    triggers: [triggers.scheduled({ schedule: "*/5 * * * *" })],
    assets: { notFoundHandling: "none" },
    ...(mode === "console-login"
      ? {
          env: {
            DB: bindings.d1({ id: required("MITOMEIN_D1_ID") }),
            ...Object.fromEntries(
              consoleVariables.map((name) => [name, bindings.text(required(name))]),
            ),
            OIDC_CLIENT_SECRET: bindings.secret(),
          },
        }
      : {}),
  },
}));
