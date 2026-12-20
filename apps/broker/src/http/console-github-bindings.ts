import type { GithubAppConfig } from '../config/github.js';
import { githubUserConfig, type GithubUserConfig } from '../config/github-user.js';
import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { readGithubInstallation } from '../github/installation-read.js';
import { GithubUserOAuth, type GithubIdentity, type GithubMembership, type TokenRevocation } from '../github/user-oauth.js';
import type { OidcFetch } from '../oidc/client.js';
import { GithubBindingStore, type BindingAttempt } from '../store/github-bindings.js';
import { GithubIdentityStore } from '../store/github-identity.js';
import { ConsoleLoginStore, hashCredential } from '../store/login.js';
import { checkConsoleMutation, credentialCookie, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

export const GITHUB_BIND_COOKIE = '__Host-mitomein-github-bind';
interface Dependencies {
  config?: ConsoleLoginConfig; github?: GithubUserConfig; app?: GithubAppConfig | Promise<GithubAppConfig | undefined>;
  slug?: string; store: GithubBindingStore; identities: GithubIdentityStore; humans: ConsoleLoginStore;
  fetch: OidcFetch; now(): number;
}

export function createConsoleGithubBindingHandlers(deps: Dependencies) {
  async function context(request: Request) {
    const github = githubUserConfig(deps.github ?? {}), app = await deps.app;
    if (!validConsoleLoginConfig(deps.config) || !github || !app) return reply(problem(503));
    if (new URL(request.url).origin !== deps.config.consoleOrigin) return reply(problem(403));
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 60 || !Number.isSafeInteger(now + deps.config.loginLifetimeSeconds)) return reply(problem(503));
    return { config: deps.config, app, now, client: new GithubUserOAuth(github, deps.fetch),
      redirectUri: `${deps.config.consoleOrigin}/v1/console/github/bindings/callback` };
  }
  async function available(app: GithubAppConfig, installationId: number, organizationId: number, now: number) {
    const live = await readGithubInstallation({ app, fetch: deps.fetch, now }, installationId);
    return live !== null && live.accountType === 'Organization' && live.accountId === organizationId && live.suspendedAt === null;
  }
  async function start(request: Request): Promise<Response> {
    const ctx = await context(request);
    if (ctx instanceof Response) return ctx;
    if (!checkConsoleMutation(request, ctx.config.consoleOrigin)) return reply(problem(403));
    try {
      const session = await readConsoleSession(request, deps.humans, ctx.now);
      if (!session) return reply(problem(401));
      if (!(await deps.identities.status(session.humanId)).linked) return reply(problem(409));
      let body: unknown;
      try { body = await request.json(); } catch { return reply(problem(400)); }
      const field = 'installationId';
      if (typeof body !== 'object' || body === null || Array.isArray(body) || Object.keys(body).length !== 1 || !(field in body)) return reply(problem(400));
      const value = (body as Record<string, unknown>)[field];
      if (typeof value !== 'number' || !Number.isSafeInteger(value) || value <= 0) return reply(problem(400));
      const installationId = value;
      const detected = await deps.store.detected(installationId);
      if (!detected) return reply(problem(409));
      const organizationId = detected.organizationId;
      if (!await available(ctx.app, installationId, organizationId, ctx.now)) return reply(problem(409));
      if (await deps.store.conflict(installationId, organizationId)) return reply(problem(409));
      const state = randomCredential(), binding = randomCredential(), verifier = randomCredential();
      const authorizeUrl = await ctx.client.authorizeUrl(ctx.redirectUri, state, verifier);
      await deps.store.begin({ id: randomCredential(), stateHash: await hashCredential(state), operation: 'bind',
        humanId: session.humanId, humanSessionId: session.id, installationId, organizationId, bindingId: null,
        codeVerifier: verifier, browserBindingHash: await hashCredential(binding), expiresAt: ctx.now + ctx.config.loginLifetimeSeconds });
      return reply(Response.json({ authorizeUrl }), cookie(binding, ctx.config.loginLifetimeSeconds));
    } catch { return reply(problem(503)); }
  }
  return {
    bind: (request: Request) => start(request),
    async unbind(request: Request): Promise<Response> {
      if (!validConsoleLoginConfig(deps.config)) return reply(problem(503));
      if (!checkConsoleMutation(request, deps.config.consoleOrigin)) return reply(problem(403));
      const now = deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return reply(problem(503));
      try {
        const session = await readConsoleSession(request, deps.humans, now);
        if (!session) return reply(problem(401));
        let body: unknown;
        try { body = await request.json(); } catch { return reply(problem(400)); }
        if (typeof body !== 'object' || body === null || Array.isArray(body) || Object.keys(body).length !== 1 ||
          !('bindingId' in body) || typeof body.bindingId !== 'string' || body.bindingId.length === 0 || body.bindingId.length > 8192) {
          return reply(problem(400));
        }
        if (!await deps.store.unbindOwn(body.bindingId, session.humanId, session.id, now)) return reply(problem(409));
        return reply(new Response(null, { status: 204 }));
      } catch { return reply(problem(503)); }
    },
    async installations(request: Request): Promise<Response> {
      if (!validConsoleLoginConfig(deps.config)) return reply(problem(503));
      if (new URL(request.url).origin !== deps.config.consoleOrigin) return reply(problem(403));
      try {
        const session = await readConsoleSession(request, deps.humans, deps.now());
        if (!session) return reply(problem(401));
        const slug = deps.slug;
        const installUrl = slug && /^[A-Za-z0-9-]+$/.test(slug) ? `https://github.com/apps/${slug}/installations/new` : null;
        return reply(Response.json({ installUrl, installations: await deps.store.installations() }));
      } catch { return reply(problem(503)); }
    },
    async callback(request: Request): Promise<Response> {
      const ctx = await context(request);
      if (ctx instanceof Response) return ctx;
      const clear = cookie('', 0), failed = (status = 401) => reply(problem(status), clear);
      let attempt: BindingAttempt | undefined, revocation: TokenRevocation | undefined;
      let identity: GithubIdentity | undefined, membership: GithubMembership | undefined;
      try {
        const params = new URL(request.url).searchParams;
        const state = params.get('state'), binding = credentialCookie(request, GITHUB_BIND_COOKIE);
        if (!state || !/^[A-Za-z0-9_-]{43}$/.test(state) || params.getAll('state').length !== 1 || !binding) return failed();
        attempt = await deps.store.consume(await hashCredential(state), await hashCredential(binding), ctx.now);
        if (!attempt) return failed();
        const finish = (outcome: Parameters<GithubBindingStore['finish']>[1]) => deps.store.finish(attempt!, outcome,
          identity?.userId, membership?.role ?? 'none', revocation);
        // Pending OAuth unbind attempts from older versions are no longer authority.
        if (attempt.operation !== 'bind' || !await deps.identities.sessionValid(attempt, ctx.now)) {
          await finish('failed'); return failed();
        }
        const code = params.get('code');
        if (params.has('error') || !code || code.length > 8192 || params.getAll('code').length !== 1) {
          await finish('failed'); return failed();
        }
        let token: string | undefined;
        try {
          token = await ctx.client.exchange(code, attempt.codeVerifier, ctx.redirectUri);
          identity = await ctx.client.identity(token);
          membership = await ctx.client.membership(token, attempt.organizationId);
        } finally { if (token) revocation = await ctx.client.revoke(token); }
        let completedAt = deps.now();
        if (!validCompletionTime(completedAt, ctx.now, attempt.expiresAt) || !await deps.identities.sessionValid(attempt, completedAt)) {
          await finish('failed'); return failed();
        }
        if ((await deps.identities.status(attempt.humanId)).linked?.userId !== identity.userId) {
          await finish('identity-mismatch'); return rejected('不一致', identity, membership, clear);
        }
        if (membership?.state !== 'active' || membership.role !== 'admin') {
          await finish('not-admin'); return rejected('管理権限なし', identity, membership, clear);
        }
        if (attempt.operation === 'bind' && !await available(ctx.app, attempt.installationId, attempt.organizationId, completedAt)) {
          await finish('installation-unavailable'); return failed(409);
        }
        completedAt = deps.now();
        if (!validCompletionTime(completedAt, ctx.now, attempt.expiresAt) || !await deps.identities.sessionValid(attempt, completedAt)) {
          await finish('failed'); return failed();
        }
        try {
          if (!await deps.store.complete(attempt, identity.userId, revocation!, completedAt)) { await finish('failed'); return failed(); }
        } catch { await finish('conflict'); return failed(409); }
        return reply(new Response(null, { status: 302, headers: { Location: '/' } }), clear);
      } catch {
        if (attempt) {
          try { await deps.store.finish(attempt, 'failed', identity?.userId, membership?.role, revocation); } catch { /* Do not expose provider or database errors. */ }
        }
        return failed(503);
      }
    },
  };
}
function validCompletionTime(now: number, started: number, expires: number) {
  return Number.isSafeInteger(now) && now >= started && now < expires;
}
function randomCredential(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
function cookie(value: string, maxAge: number): string {
  return `${GITHUB_BIND_COOKIE}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
}
function reply(response: Response, cookieValue?: string): Response {
  response.headers.set('Cache-Control', 'no-store'); response.headers.set('Referrer-Policy', 'no-referrer');
  if (cookieValue) response.headers.set('Set-Cookie', cookieValue);
  return response;
}
function rejected(title: string, identity: GithubIdentity, membership: GithubMembership | undefined, clear: string): Response {
  const escape = (value: string) => value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
  return reply(new Response(`<!doctype html><html lang="ja"><meta charset="utf-8"><title>${title}</title>` +
    `<h1>${title}</h1><dl><dt>login</dt><dd>${escape(identity.login)}</dd>` +
    `<dt>organization</dt><dd>${escape(membership?.login ?? 'none')}</dd><dt>role</dt><dd>${escape(membership?.role ?? 'none')}</dd></dl></html>`,
  { status: 403, headers: { 'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY' } }), clear);
}
