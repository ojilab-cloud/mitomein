import { githubUserConfig } from './github-user.js';
import type { BrokerDependencies } from '../app.js';
import { GithubIdentityStore } from '../store/github-identity.js';
import { GithubBindingStore } from '../store/github-bindings.js';
import { createGithubProviderAdapter, GITHUB_RPRV, githubConditionHolds } from '../github/provider-adapter.js';
import { GitHubInstallationStore } from '../store/github-installations.js';
import { createGithubScopeResolver, unavailableGithubScopeResolver } from '../github/resolver.js';
import type { StoreDatabase } from '../store/index.js';
import { delegationAuthority, delegationVerifier } from './delegation.js';
import { validCliLoginLifetimes } from './cli-login.js';
import { githubAppConfig } from './github.js';
import { validRequestLimits } from './limits.js';
import { validConsoleLoginConfig, type ConsoleLoginConfig } from './oidc.js';
import { signatureConfig } from './signature.js';

export type ProductionEnvironment = Record<string, unknown>;

/** Environment variables are decimal strings, not JavaScript coercions or defaults. */
function integer(value: unknown): number {
  return typeof value === 'string' && /^(0|[1-9][0-9]*)$/.test(value) ? Number(value) : NaN;
}
function text(value: unknown): string { return typeof value === 'string' ? value : ''; }
function database(value: unknown): StoreDatabase | undefined {
  return typeof value === 'object' && value !== null && 'prepare' in value && typeof value.prepare === 'function'
    ? value as StoreDatabase : undefined;
}

/** Human-selected values only. Invalid groups remain unavailable to their routes. */
export function productionDependencies(env: ProductionEnvironment = {}): BrokerDependencies {
  const signature = signatureConfig({ publicOrigin: env.PUBLIC_ORIGIN,
    clockSkewSeconds: integer(env.SIGNATURE_CLOCK_SKEW_SECONDS),
    maxValiditySeconds: integer(env.SIGNATURE_MAX_VALIDITY_SECONDS) });
  const limits = { approvalDurationSeconds: integer(env.APPROVAL_DURATION_SECONDS),
    maxGrantDurationSeconds: integer(env.MAX_GRANT_DURATION_SECONDS),
    permitMaxIssuances: integer(env.PERMIT_MAX_ISSUANCES) };
  const algorithms = text(env.OIDC_ALGORITHMS).split(',');
  const consoleLogin = { issuer: text(env.OIDC_ISSUER), clientId: text(env.OIDC_CLIENT_ID),
    clientSecret: text(env.OIDC_CLIENT_SECRET), hostedDomain: text(env.OIDC_HOSTED_DOMAIN),
    algorithms: algorithms as ConsoleLoginConfig['algorithms'], consoleOrigin: text(env.PUBLIC_ORIGIN),
    sessionLifetimeSeconds: integer(env.CONSOLE_SESSION_LIFETIME_SECONDS),
    loginLifetimeSeconds: integer(env.CONSOLE_LOGIN_LIFETIME_SECONDS) };
  const cliLogin = { loginLifetimeSeconds: integer(env.CLI_LOGIN_LIFETIME_SECONDS),
    cliSessionLifetimeSeconds: integer(env.CLI_SESSION_LIFETIME_SECONDS),
    workloadSessionLifetimeSeconds: integer(env.WORKLOAD_SESSION_LIFETIME_SECONDS),
    ...(env.CLI_SESSION_MAX_HOURS === undefined ? {} : { maxSessionHours: integer(env.CLI_SESSION_MAX_HOURS) }) };
  const db = database(env.DB);
  const app = githubAppConfig({ clientId: env.GITHUB_APP_CLIENT_ID, privateKeyPem: env.GITHUB_APP_PRIVATE_KEY });
  const githubUser = githubUserConfig({ clientId: env.GITHUB_APP_CLIENT_ID, clientSecret: env.GITHUB_APP_CLIENT_SECRET });
  // Each side gets only its own settings: signing never implies trust, and verifying never sees the key.
  const authority = delegationAuthority({ issuer: env.DELEGATION_ISSUER, delegators: env.DELEGATION_DELEGATOR_ISSUER,
    cli: env.DELEGATION_CLI_ISSUER, privateKey: env.DELEGATION_ISSUER_PRIVATE_KEY_STORE });
  const verifier = delegationVerifier({ publicOrigin: env.PUBLIC_ORIGIN, audience: env.DELEGATION_AUDIENCE,
    trusted: [env.DELEGATION_TRUSTED_ISSUER_A, env.DELEGATION_TRUSTED_ISSUER_B] });
  const now = () => Math.floor(Date.now() / 1000);
  const resolveGithubScope = db ? createGithubScopeResolver({ app, store: new GitHubInstallationStore(db),
    identityStore: new GithubIdentityStore(db), fetch: globalThis.fetch, now }) : unavailableGithubScopeResolver;
  // This verifier accepts only local Human identities for GitHub. No issuer-side settings or DA records.
  const repositoryId = integer(env.DELEGATION_GITHUB_READ_REPOSITORY_ID);
  const github = db && verifier && Number.isSafeInteger(repositoryId) && repositoryId > 0
    ? createGithubProviderAdapter({ repositoryId, delegators: `${new URL(verifier.url).origin}/humans`,
      app, resolve: resolveGithubScope, bindings: new GithubBindingStore(db), fetch: globalThis.fetch, now }) : undefined;
  return {
    ...(db ? { database: db } : {}),
    ...(signature ? { signature, cliIssuer: `${signature.publicOrigin}/cli` } : {}),
    ...(validRequestLimits(limits) ? { limits } : {}),
    ...(validConsoleLoginConfig(consoleLogin) ? { consoleLogin } : {}),
    ...(validCliLoginLifetimes(cliLogin) ? { cliLogin } : {}),
    ...(authority ? { authority, applicationWindowSeconds: integer(env.DELEGATION_ACCEPTANCE_SECONDS) } : {}),
    ...(verifier ? { verifier: github ? { ...verifier, providers: new Map([[GITHUB_RPRV, github]]),
      holds: (condition, rprv) => rprv === GITHUB_RPRV ? githubConditionHolds(condition) : undefined } : verifier } : {}),
    githubApp: app,
    ...(githubUser ? { githubUser } : {}),
    ...(typeof env.GITHUB_APP_SLUG === 'string' && /^[A-Za-z0-9-]+$/.test(env.GITHUB_APP_SLUG)
      ? { githubAppSlug: env.GITHUB_APP_SLUG } : {}),
    githubWebhookSecret: env.GITHUB_WEBHOOK_SECRET,
    githubEvents: env.GITHUB_EVENTS,
    resolveGithubScope,
    fetch: globalThis.fetch,
    now,
  };
}
