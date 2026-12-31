import { createConsoleHypervHostHandlers } from './http/console-hyperv-hosts.js';
import { createConsoleHypervGuestHandlers } from './http/console-hyperv-guests.js';
import { createConsoleHypervPermitHandlers } from './http/console-hyperv-permits.js';
import { createConsoleHypervUvHandlers } from './http/console-hyperv-uv.js';
import { createHypervGuestAuthority } from './http/hyperv-guest-issuer.js';
import { createHypervGuestHandlers, hypervGuestUses } from './http/hyperv-guest.js';
import { githubAppJwt } from './github/app-auth.js';
import { HypervUserVerificationStore } from './store/hyperv-user-verification.js';
import { createConsoleWebauthnHandlers, isWebauthnCallback } from './http/console-webauthn.js';
import type { GithubUserConfig } from './config/github-user.js';
import { createConsoleAdminHandlers } from './http/console-admin.js';
import { createConsoleOverviewHandlers } from './http/console-overview.js';
import { createConsoleGithubBindingHandlers } from './http/console-github-bindings.js';
import { GithubBindingStore } from './store/github-bindings.js';
import { createConsoleGithubHandlers } from './http/console-github.js';
import { GithubIdentityStore } from './store/github-identity.js';
import { receiveGithubWebhook } from './github/webhook.js';
import type { CliLoginLifetimes } from './config/cli-login.js';
import { createCliLoginHandlers } from './http/cli-login.js';
import { createConsoleCliLoginHandlers } from './http/console-cli-logins.js';
import { CliLoginStore } from './store/cli-login.js';
import type { GithubAppConfig } from './config/github.js';
import { createConsoleAuditHandlers } from './http/console-audit.js';
import { createCredentialHandlers } from './http/credentials.js';
import type { RequestLimits } from './config/limits.js';
import type { ConsoleLoginConfig } from './config/oidc.js';
import type { GithubScopeResolver, GithubTargetResolver } from './github/resolver.js';
import { createConsoleLoginHandlers } from './http/console-login.js';
import { createConsoleRequestHandlers } from './http/console-requests.js';
import { normalizeProblem, problem } from './http/problem.js';
import { createRequestHandlers } from './http/requests.js';
import { createSessionHandlers } from './http/session.js';
import { verifySignedRequest, type VerifiedCaller } from './http/signature.js';
import type { OidcFetch } from './oidc/client.js';
import type { StoreDatabase } from './store/index.js';
import { ConsoleLoginStore } from './store/login.js';

export { problem } from './http/problem.js';
type Params = Readonly<Record<string, string>>;
type Route = { method: string; pattern: string } & (
  | { auth: 'signed'; handle(request: Request, caller: VerifiedCaller, params: Params): Response | Promise<Response> }
  | { auth: 'cookie' | 'public'; handle(request: Request, params: Params): Response | Promise<Response> }
);
/** Compatibility port for existing signature-only offline probes. */
export interface SignedRoute {
  method: string;
  matches(pathname: string): boolean;
  handle(request: Request, caller: VerifiedCaller): Response | Promise<Response>;
}
export interface BrokerDependencies {
  database?: StoreDatabase;
  signature?: unknown;
  limits?: RequestLimits;
  consoleLogin?: ConsoleLoginConfig;
  cliLogin?: CliLoginLifetimes;
  githubUser?: GithubUserConfig;
  githubAppSlug?: string;
  resolveGithubScope?: GithubScopeResolver;
  resolveGithubTarget?: GithubTargetResolver;
  githubWebhookSecret?: unknown;
  githubEvents?: unknown;
  githubApp?: GithubAppConfig | Promise<GithubAppConfig | undefined>;
  fetch?: OidcFetch;
  now?: () => number;
  /** Of the current invocation. Without it, work ends with the response. */
  waitUntil?: (work: Promise<unknown>) => void;
  signedRoutes?: readonly SignedRoute[];
}

function match(pattern: string, path: string): Params | undefined {
  const names: string[] = [];
  const source = pattern.split('/').map(part => {
    if (part.startsWith(':')) { names.push(part.slice(1)); return '([A-Za-z0-9_-]{43})'; }
    return part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }).join('/');
  const matched = new RegExp(`^${source}$`).exec(path);
  return matched ? Object.fromEntries(names.map((name, index) => [name, matched[index + 1]!])) : undefined;
}

export function createBroker(dependencies: BrokerDependencies = {}) {
  const now = dependencies.now ?? (() => Math.floor(Date.now() / 1000));
  const session = dependencies.database ? createSessionHandlers({ database: dependencies.database, now }) : undefined;
  const consoleAudit = dependencies.database && dependencies.consoleLogin ? createConsoleAuditHandlers({ database: dependencies.database, consoleOrigin: dependencies.consoleLogin.consoleOrigin, now }) : undefined;
  const credentials = dependencies.database ? createCredentialHandlers({ ...dependencies, database: dependencies.database, now }) : undefined;
  const requests = dependencies.database ? createRequestHandlers({ ...dependencies, database: dependencies.database, now }) : undefined;
  const console = dependencies.database ? createConsoleLoginHandlers({ ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}),
    store: new ConsoleLoginStore(dependencies.database), fetch: dependencies.fetch ?? globalThis.fetch, now }) : undefined;
  const consoleRequests = dependencies.database && dependencies.consoleLogin
    ? createConsoleRequestHandlers({ database: dependencies.database, consoleOrigin: dependencies.consoleLogin.consoleOrigin, now }) : undefined;
  const consoleOverview = dependencies.database && dependencies.consoleLogin
    ? createConsoleOverviewHandlers({ database: dependencies.database, consoleOrigin: dependencies.consoleLogin.consoleOrigin, now }) : undefined;
  const cliDependencies = dependencies.database ? { store: new CliLoginStore(dependencies.database), now,
    ...(dependencies.consoleLogin ? { config: { consoleOrigin: dependencies.consoleLogin.consoleOrigin } } : {}),
    ...(dependencies.cliLogin ? { lifetimes: dependencies.cliLogin } : {}), signature: dependencies.signature } : undefined;
  const cliLogin = cliDependencies ? createCliLoginHandlers(cliDependencies) : undefined;
  const consoleCliLogin = cliDependencies && dependencies.database
    ? createConsoleCliLoginHandlers({ ...cliDependencies, humans: new ConsoleLoginStore(dependencies.database) }) : undefined;
  const consoleGithub = dependencies.database ? createConsoleGithubHandlers({
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}),
    ...(dependencies.githubUser ? { github: dependencies.githubUser } : {}),
    store: new GithubIdentityStore(dependencies.database), humans: new ConsoleLoginStore(dependencies.database),
    fetch: dependencies.fetch ?? globalThis.fetch, now }) : undefined;
  const consoleBindings = dependencies.database ? createConsoleGithubBindingHandlers({
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}),
    ...(dependencies.githubUser ? { github: dependencies.githubUser } : {}),
    ...(dependencies.githubApp ? { app: dependencies.githubApp } : {}),
    ...(dependencies.githubAppSlug ? { slug: dependencies.githubAppSlug } : {}),
    store: new GithubBindingStore(dependencies.database), identities: new GithubIdentityStore(dependencies.database),
    humans: new ConsoleLoginStore(dependencies.database), fetch: dependencies.fetch ?? globalThis.fetch, now }) : undefined;
  const consoleAdmin = dependencies.database ? createConsoleAdminHandlers({ ...dependencies, database: dependencies.database,
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}), now }) : undefined;
  const consoleHyperv = dependencies.database ? createConsoleHypervHostHandlers({ database: dependencies.database,
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}), now }) : undefined;
  const consoleHypervGuests = dependencies.database ? createConsoleHypervGuestHandlers({ database: dependencies.database,
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}), now }) : undefined;
  const consoleHypervPermits = dependencies.database ? createConsoleHypervPermitHandlers({ database: dependencies.database,
    ...(dependencies.limits ? { limits: dependencies.limits } : {}),
    ...(dependencies.resolveGithubTarget ? { resolveGithubTarget: dependencies.resolveGithubTarget } : {}),
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}), now }) : undefined;
  const consoleHypervUv = dependencies.database ? createConsoleHypervUvHandlers({ database: dependencies.database,
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}), now }) : undefined;
  const hypervGuest = dependencies.database && dependencies.resolveGithubTarget ? createHypervGuestHandlers({
    database: dependencies.database, signature: dependencies.signature, now,
    ...(dependencies.waitUntil ? { waitUntil: dependencies.waitUntil } : {}),
    authority: createHypervGuestAuthority(dependencies.database, {
      userVerification: new HypervUserVerificationStore(dependencies.database), resolveGithubTarget: dependencies.resolveGithubTarget,
      provider: { now, fetch: (input, init) => (dependencies.fetch ?? globalThis.fetch)(String(input), init), jwt: async () => {
        const app = await dependencies.githubApp;
        if (!app) throw new Error('GitHub App unavailable');
        return githubAppJwt(app.key, app.clientId, now());
      } } }) }) : undefined;
  // Without the App an issuance could only fail after using up the permit's one attempt.
  const issuing = async (handle: (guest: NonNullable<typeof hypervGuest>) => Promise<Response>) =>
    hypervGuest && await dependencies.githubApp ? handle(hypervGuest) : problem(503);
  const consoleWebauthn = dependencies.database ? createConsoleWebauthnHandlers({ database: dependencies.database,
    ...(dependencies.consoleLogin ? { config: dependencies.consoleLogin } : {}), fetch: dependencies.fetch ?? globalThis.fetch, now }) : undefined;
  const routes: readonly Route[] = [
    { method: 'GET', pattern: '/v1/console/webauthn/registrations', auth: 'cookie', handle: request => consoleWebauthn?.registrations(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/webauthn/registrations/attempts', auth: 'cookie', handle: request => consoleWebauthn?.start(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/webauthn/registrations/authorizations', auth: 'cookie', handle: request => consoleWebauthn?.authorize(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/webauthn/registrations/challenges', auth: 'cookie', handle: request => consoleWebauthn?.challenge(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/webauthn/registrations', auth: 'cookie', handle: request => consoleWebauthn?.register(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/webauthn/registrations/removals', auth: 'cookie', handle: request => consoleWebauthn?.remove(request) ?? problem(503) },
    // The guest's own signature and the host evidence authenticate these, not a CLI Session.
    { method: 'POST', pattern: hypervGuestUses.challenge.path, auth: 'public', handle: request => issuing(guest => guest.challenge(request)) },
    { method: 'POST', pattern: hypervGuestUses.credential.path, auth: 'public', handle: request => issuing(guest => guest.credential(request)) },
    { method: 'POST', pattern: hypervGuestUses.revocation.path, auth: 'public', handle: request => hypervGuest?.revocation(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/hyperv/verifications', auth: 'cookie', handle: request => consoleHypervUv?.verifications(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/verifications/challenges', auth: 'cookie', handle: request => consoleHypervUv?.challenge(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/verifications/confirmations', auth: 'cookie', handle: request => consoleHypervUv?.confirm(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/hyperv/permits', auth: 'cookie', handle: request => consoleHypervPermits?.permits(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/permits', auth: 'cookie', handle: request => consoleHypervPermits?.confirm(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/permits/targets', auth: 'cookie', handle: request => consoleHypervPermits?.target(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/permits/withdrawals', auth: 'cookie', handle: request => consoleHypervPermits?.withdraw(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/hyperv/guests', auth: 'cookie', handle: request => consoleHypervGuests?.guests(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/guests/challenges', auth: 'cookie', handle: request => consoleHypervGuests?.challenge(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/guests', auth: 'cookie', handle: request => consoleHypervGuests?.register(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/guests/removals', auth: 'cookie', handle: request => consoleHypervGuests?.remove(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/hyperv/hosts', auth: 'cookie', handle: request => consoleHyperv?.hosts(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/hosts/challenges', auth: 'cookie', handle: request => consoleHyperv?.challenge(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/hosts', auth: 'cookie', handle: request => consoleHyperv?.register(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/hyperv/hosts/removals', auth: 'cookie', handle: request => consoleHyperv?.remove(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/overview', auth: 'cookie', handle: request => consoleOverview?.overview(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/audit', auth: 'cookie', handle: request => consoleAudit?.history(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/tokens/:id/audit', auth: 'cookie', handle: (request, params) => consoleAudit?.detail(request, params.id!, 'issuance') ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/requests/:id/audit', auth: 'cookie', handle: (request, params) => consoleAudit?.detail(request, params.id!, 'request') ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/tokens', auth: 'cookie', handle: request => consoleOverview?.tokens(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/cli-sessions', auth: 'cookie', handle: request => consoleAdmin?.sessions(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/cli-sessions', auth: 'cookie', handle: request => consoleAdmin?.sessions(request) ?? problem(503) },
    { method: 'HEAD', pattern: '/v1/console/delegation', auth: 'cookie', handle: request => consoleAdmin?.probe(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/permissions', auth: 'cookie', handle: request => consoleAdmin?.permissions(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/permissions', auth: 'signed', handle: (request, caller) => consoleAdmin?.permissions(request, caller) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/delegation', auth: 'cookie', handle: request => consoleAdmin?.delegation(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/delegation', auth: 'cookie', handle: request => consoleAdmin?.delegation(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/delegation', auth: 'signed', handle: (request, caller) => consoleAdmin?.delegation(request, caller) ?? problem(503) },
    { method: 'POST', pattern: '/v1/delegation', auth: 'signed', handle: (request, caller) => consoleAdmin?.delegation(request, caller) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/github/installations', auth: 'cookie', handle: request => consoleBindings?.installations(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/github/bindings', auth: 'cookie', handle: request => consoleBindings?.bind(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/github/bindings/unbind', auth: 'cookie', handle: request => consoleBindings?.unbind(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/github/bindings/callback', auth: 'public', handle: request => consoleBindings?.callback(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/github', auth: 'cookie', handle: request => consoleGithub?.status(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/github/unlink', auth: 'cookie', handle: request => consoleGithub?.unlink(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/github/link', auth: 'cookie', handle: request => consoleGithub?.link(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/github/callback', auth: 'public', handle: request => consoleGithub?.callback(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/github/webhook', auth: 'public', handle: request =>
      receiveGithubWebhook(request, dependencies.githubWebhookSecret, dependencies.githubEvents) },
    { method: 'GET', pattern: '/healthz', auth: 'public', handle: () =>
      Response.json({ status: 'ok' }, { headers: { 'Cache-Control': 'no-store' } }) },
    { method: 'POST', pattern: '/v1/cli-logins', auth: 'public', handle: request => cliLogin?.create(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/cli-logins/:id/session', auth: 'public', handle: (request, params) => cliLogin?.session(request, params.id!) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/cli-logins/:id', auth: 'cookie', handle: (request, params) => consoleCliLogin?.detail(request, params.id!) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/cli-logins/:id/decision', auth: 'cookie', handle: (request, params) => consoleCliLogin?.decision(request, params.id!) ?? problem(503) },
    { method: 'GET', pattern: '/v1/session', auth: 'signed', handle: (_request, caller) => Response.json({
      workloadSessionId: caller.workloadSessionId, humanSessionId: caller.humanSessionId,
      humanId: caller.humanId, keyThumbprint: caller.keyThumbprint, expiresAt: caller.sessionExpiresAt,
    }, { headers: { 'Cache-Control': 'no-store' } }) },
    { method: 'POST', pattern: '/v1/session/logout', auth: 'signed', handle: (request, caller) => session?.logout(request, caller) ?? problem(503) },
    { method: 'POST', pattern: '/v1/requests', auth: 'signed', handle: (request, caller) => requests?.create(request, caller) ?? problem(503) },
    { method: 'GET', pattern: '/v1/requests/:id', auth: 'signed', handle: (_request, caller, params) => requests?.get(params.id!, caller) ?? problem(503) },
    { method: 'POST', pattern: '/v1/requests/:id/cancel', auth: 'signed', handle: (_request, caller, params) => requests?.cancel(params.id!, caller) ?? problem(503) },
    { method: 'GET', pattern: '/v1/grants/:id', auth: 'signed', handle: (_request, caller, params) => credentials?.get(params.id!, caller) ?? problem(503) },
    { method: 'POST', pattern: '/v1/grants/:id/credentials', auth: 'signed', handle: (request, caller, params) => credentials?.acquire(request, params.id!, caller) ?? problem(503) },
    { method: 'POST', pattern: '/v1/issuances/:id/revocation', auth: 'signed', handle: (request, caller, params) => credentials?.report(request, params.id!, caller) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/login', auth: 'public', handle: request => console?.login(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/callback', auth: 'public', handle: request =>
      (isWebauthnCallback(request) ? consoleWebauthn : console)?.callback(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/session', auth: 'cookie', handle: request => console?.session(request) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/logout', auth: 'cookie', handle: request => console?.logout(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/requests', auth: 'cookie', handle: request => consoleRequests?.list(request) ?? problem(503) },
    { method: 'GET', pattern: '/v1/console/requests/:id', auth: 'cookie', handle: (request, params) => consoleRequests?.detail(request, params.id!) ?? problem(503) },
    { method: 'POST', pattern: '/v1/console/requests/:id/decision', auth: 'cookie', handle: (request, params) => consoleRequests?.decide(request, params.id!) ?? problem(503) },
  ];
  return {
    async fetch(request: Request): Promise<Response> {
      const path = new URL(request.url).pathname;
      const matching = routes.flatMap(route => {
        const params = match(route.pattern, path);
        return params ? [{ route, params }] : [];
      });
      const legacy = (dependencies.signedRoutes ?? []).filter(route => route.matches(path));
      if (!matching.length && !legacy.length) return problem(404);
      const selected = matching.find(({ route }) => route.method === request.method);
      const extra = legacy.find(route => route.method === request.method);
      if (!selected && !extra) return problem(405, undefined, {
        Allow: [...new Set([...matching.map(({ route }) => route.method), ...legacy.map(route => route.method)])].join(', '),
      });
      try {
        if (selected && selected.route.auth !== 'signed') {
          const response = normalizeProblem(await selected.route.handle(request, selected.params));
          return request.method === 'HEAD' ? new Response(null, { status: response.status, headers: response.headers }) : response;
        }
        const verification = await verifySignedRequest(request, dependencies, now());
        if (!verification.ok) return problem(verification.status);
        return normalizeProblem(selected && selected.route.auth === 'signed'
          ? await selected.route.handle(request, verification.caller, selected.params)
          : await extra!.handle(request, verification.caller));
      } catch { return problem(503); }
    },
  };
}
