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

const cliPairingVariables = [
  "SIGNATURE_CLOCK_SKEW_SECONDS",
  "SIGNATURE_MAX_VALIDITY_SECONDS",
  "CLI_LOGIN_LIFETIME_SECONDS",
  "CLI_SESSION_LIFETIME_SECONDS",
  "WORKLOAD_SESSION_LIFETIME_SECONDS",
] as const;

const githubIssuanceVariables = [
  "APPROVAL_DURATION_SECONDS",
  "MAX_GRANT_DURATION_SECONDS",
  "PERMIT_MAX_ISSUANCES",
] as const;

const githubOrgVariables = ["GITHUB_APP_SLUG"] as const;
const githubLinkVariables = ["GITHUB_APP_CLIENT_ID"] as const;
const configuredModes = ["console-login", "cli-pairing", "github-link", "github-org", "github-issuance"];

function required(name: string): string {
  const value = process.env[name];
  if (!value || value.trim() !== value) {
    throw new Error(`Missing or invalid deployment environment variable: ${name}`);
  }
  return value;
}

// Provisioning one side never supplies a key or identifier to the other.
function delegationBindings() {
  const issuer = ["DELEGATION_ISSUER", "DELEGATION_DELEGATOR_ISSUER", "DELEGATION_CLI_ISSUER"];
  const slots = ["DELEGATION_TRUSTED_ISSUER_A", "DELEGATION_TRUSTED_ISSUER_B"];
  const supplied = (name: string) => process.env[name] !== undefined;
  const texts = (names: string[]) => Object.fromEntries(names.map(name => [name, bindings.text(required(name))]));
  return {
    ...([...issuer, "DELEGATION_ACCEPTANCE_SECONDS"].some(supplied) ? {
      ...texts(issuer),
      // Leave the intake window unset to stop applications while retaining management.
      ...(supplied("DELEGATION_ACCEPTANCE_SECONDS") ? texts(["DELEGATION_ACCEPTANCE_SECONDS"]) : {}),
      DELEGATION_ISSUER_PRIVATE_KEY_STORE: bindings.secretsStoreSecret({
        storeId: required("MITOMEIN_SECRETS_STORE_ID"), secretName: "MITOMEIN_DELEGATION_ISSUER_PRIVATE_KEY",
      }),
    } : {}),
    ...(supplied("DELEGATION_GITHUB_READ_REPOSITORY_ID") ? texts(["DELEGATION_GITHUB_READ_REPOSITORY_ID"]) : {}),
    ...(supplied("DELEGATION_AUDIENCE") || slots.some(supplied)
      ? texts(["DELEGATION_AUDIENCE", ...slots.filter(supplied)]) : {}),
  };
}

export default defineConfig(({ mode }) => ({
  ...(configuredModes.includes(mode ?? "")
    ? { accountId: required("CLOUDFLARE_ACCOUNT_ID") }
    : {}),
  worker: {
    name: "mitomein-broker",
    entrypoint: "./src/index.ts",
    compatibilityDate: "2026-10-01",
    compatibilityFlags: ["webcrypto_modern_algorithms"],
    workersDev: false,
    previewUrls: false,
    triggers: [triggers.scheduled({ schedule: "*/5 * * * *" }),
      ...(mode === "github-org" || mode === "github-issuance" ? [triggers.queue({ name: required("MITOMEIN_GITHUB_EVENTS_QUEUE"),
        maxBatchSize: 10, maxRetries: 5 })] : [])],
    assets: { notFoundHandling: "none" },
    ...(configuredModes.includes(mode ?? "")
      ? {
          env: {
            DB: bindings.d1({ id: required("MITOMEIN_D1_ID") }),
            ...(mode === "github-issuance" ? delegationBindings() : {}),
            ...Object.fromEntries(
              [
                ...consoleVariables,
                ...(mode === "cli-pairing" || mode === "github-issuance"
                  ? cliPairingVariables
                  : []),
                ...(mode === "github-link" || mode === "github-org" || mode === "github-issuance" ? githubLinkVariables : []),
                ...(mode === "github-issuance" ? githubIssuanceVariables : []),
                ...(mode === "github-org" || mode === "github-issuance" ? githubOrgVariables : []),
              ].map((name) => [name, bindings.text(required(name))]),
            ),
            ...((mode === "cli-pairing" || mode === "github-issuance") && process.env.CLI_SESSION_MAX_HOURS !== undefined
              ? { CLI_SESSION_MAX_HOURS: bindings.text(required("CLI_SESSION_MAX_HOURS")) } : {}),
            OIDC_CLIENT_SECRET_STORE: bindings.secretsStoreSecret({
              storeId: required("MITOMEIN_SECRETS_STORE_ID"),
              secretName: "MITOMEIN_OIDC_CLIENT_SECRET",
            }),
            ...(mode === "github-link" || mode === "github-org" || mode === "github-issuance"
              ? { GITHUB_APP_CLIENT_SECRET_STORE: bindings.secretsStoreSecret({
                  storeId: required("MITOMEIN_SECRETS_STORE_ID"),
                  secretName: "MITOMEIN_GITHUB_APP_CLIENT_SECRET",
                }) }
              : {}),
            ...(mode === "github-org" || mode === "github-issuance"
              ? { GITHUB_EVENTS: bindings.queue({ name: required("MITOMEIN_GITHUB_EVENTS_QUEUE") }),
                GITHUB_WEBHOOK_SECRET_STORE: bindings.secretsStoreSecret({
                  storeId: required("MITOMEIN_SECRETS_STORE_ID"),
                  secretName: "MITOMEIN_GITHUB_WEBHOOK_SECRET",
                }),
                GITHUB_APP_PRIVATE_KEY_STORE: bindings.secretsStoreSecret({
                  storeId: required("MITOMEIN_SECRETS_STORE_ID"),
                  secretName: "MITOMEIN_GITHUB_APP_PRIVATE_KEY",
                }) }
              : {}),
          },
        }
      : {}),
  },
}));
