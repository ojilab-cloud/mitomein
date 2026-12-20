import { githubUserConfig, type GithubUserConfig } from '../config/github-user.js';
import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { GithubUserOAuth, type GithubIdentity, type TokenRevocation } from '../github/user-oauth.js';
import type { OidcFetch } from '../oidc/client.js';
import { GithubIdentityStore } from '../store/github-identity.js';
import { ConsoleLoginStore, hashCredential } from '../store/login.js';
import { checkConsoleMutation, credentialCookie, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

export const GITHUB_LINK_COOKIE = '__Host-mitomein-github-link';
interface Dependencies {
  config?: ConsoleLoginConfig; github?: GithubUserConfig; store: GithubIdentityStore;
  humans: ConsoleLoginStore; fetch: OidcFetch; now(): number;
}

export function createConsoleGithubHandlers(deps: Dependencies) {
  function context(request: Request) {
    const github = githubUserConfig(deps.github ?? {});
    if (!validConsoleLoginConfig(deps.config) || !github) return reply(problem(503));
    if (new URL(request.url).origin !== deps.config.consoleOrigin) return reply(problem(403));
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0 || !Number.isSafeInteger(now + deps.config.loginLifetimeSeconds)) return reply(problem(503));
    return { config: deps.config, now, client: new GithubUserOAuth(github, deps.fetch),
      redirectUri: `${deps.config.consoleOrigin}/v1/console/github/callback` };
  }
  return {
    async status(request: Request): Promise<Response> {
      const ctx = context(request);
      if (ctx instanceof Response) return ctx;
      try {
        const session = await readConsoleSession(request, deps.humans, ctx.now);
        return reply(session ? Response.json(await deps.store.status(session.humanId)) : problem(401));
      } catch { return reply(problem(503)); }
    },
    async link(request: Request): Promise<Response> {
      const ctx = context(request);
      if (ctx instanceof Response) return ctx;
      if (!checkConsoleMutation(request, ctx.config.consoleOrigin)) return reply(problem(403));
      try {
        const session = await readConsoleSession(request, deps.humans, ctx.now);
        if (!session) return reply(problem(401));
        const state = randomCredential(), binding = randomCredential(), verifier = randomCredential();
        const authorizeUrl = await ctx.client.authorizeUrl(ctx.redirectUri, state, verifier);
        await deps.store.begin({ stateHash: await hashCredential(state), browserBindingHash: await hashCredential(binding),
          humanId: session.humanId, humanSessionId: session.id, codeVerifier: verifier,
          expiresAt: ctx.now + ctx.config.loginLifetimeSeconds });
        return reply(Response.json({ authorizeUrl }), cookie(binding, ctx.config.loginLifetimeSeconds));
      } catch { return reply(problem(503)); }
    },
    async unlink(request: Request): Promise<Response> {
      if (!validConsoleLoginConfig(deps.config)) return reply(problem(503));
      if (new URL(request.url).origin !== deps.config.consoleOrigin ||
        !checkConsoleMutation(request, deps.config.consoleOrigin)) return reply(problem(403));
      const now = deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return reply(problem(503));
      try {
        const session = await readConsoleSession(request, deps.humans, now);
        if (!session) return reply(problem(401));
        let body: unknown;
        try { body = await request.json(); } catch { return reply(problem(400)); }
        if (typeof body !== 'object' || body === null || Array.isArray(body) || Object.keys(body).length !== 0) return reply(problem(400));
        if (!await deps.store.unlink(session.humanId, session.id, now)) return reply(problem(409));
        return reply(Response.json(await deps.store.status(session.humanId)));
      } catch { return reply(problem(503)); }
    },
    async callback(request: Request): Promise<Response> {
      const ctx = context(request);
      if (ctx instanceof Response) return ctx;
      const clear = cookie('', 0);
      const failed = (status = 401) => reply(problem(status), clear);
      let stateHash: string | undefined;
      let revocation: TokenRevocation | undefined;
      let identity: GithubIdentity | undefined;
      try {
        const params = new URL(request.url).searchParams;
        const state = params.get('state'), binding = credentialCookie(request, GITHUB_LINK_COOKIE);
        if (!state || !/^[A-Za-z0-9_-]{43}$/.test(state) || params.getAll('state').length !== 1 || !binding) return failed();
        const hash = await hashCredential(state);
        const attempt = await deps.store.consume(hash, await hashCredential(binding), ctx.now);
        if (!attempt) return failed();
        stateHash = hash;
        if (!await deps.store.sessionValid(attempt, ctx.now)) {
          await deps.store.finish(hash, 'failed');
          return failed();
        }
        const code = params.get('code');
        if (params.has('error') || !code || code.length > 8192 || params.getAll('code').length !== 1) {
          await deps.store.finish(hash, 'failed');
          return failed();
        }
        let token: string | undefined;
        try {
          token = await ctx.client.exchange(code, attempt.codeVerifier, ctx.redirectUri);
          identity = await ctx.client.identity(token);
        } finally {
          if (token) revocation = await ctx.client.revoke(token);
        }
        const completedAt = deps.now();
        if (!Number.isSafeInteger(completedAt) || completedAt < ctx.now || completedAt >= attempt.expiresAt ||
          !await deps.store.sessionValid(attempt, completedAt)) {
          await deps.store.finish(hash, 'failed', identity.userId, revocation);
          return failed();
        }
        const outcome = await deps.store.link(attempt.humanId, identity, completedAt);
        await deps.store.finish(hash, outcome, identity.userId, revocation);
        return outcome === 'linked' ? reply(new Response(null, { status: 302, headers: { Location: '/' } }), clear)
          : rejected(outcome, identity, clear);
      } catch {
        if (stateHash) {
          try { await deps.store.finish(stateHash, 'failed', identity?.userId, revocation); } catch { /* Never expose database errors. */ }
        }
        return failed(503);
      }
    },
  };
}

function cookie(value: string, maxAge: number): string {
  return `${GITHUB_LINK_COOKIE}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
}
function randomCredential(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
function reply(response: Response, cookieValue?: string): Response {
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('Referrer-Policy', 'no-referrer');
  if (cookieValue) response.headers.set('Set-Cookie', cookieValue);
  return response;
}
function rejected(outcome: string, identity: GithubIdentity, clear: string): Response {
  const title = outcome === 'unregistered' ? '未登録' : '不一致';
  const login = identity.login.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
  return reply(new Response(`<!doctype html><html lang="ja"><meta charset="utf-8"><title>${title}</title>` +
    `<h1>${title}</h1><dl><dt>id</dt><dd>${identity.userId}</dd><dt>login</dt><dd>${login}</dd></dl></html>`,
  { status: 403, headers: { 'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'DENY' } }), clear);
}
