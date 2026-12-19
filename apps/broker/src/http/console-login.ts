import { s256CodeChallenge } from '@mitomein/pkce';
import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { OidcClient, type OidcFetch } from '../oidc/client.js';
import { ConsoleLoginStore, hashCredential } from '../store/login.js';
import { InvalidIdTokenError, verifyIdToken, type HumanIdentity, type IdTokenFailureStage } from './oidc-rp.js';
import {
  CONSOLE_LOGIN_COOKIE, CONSOLE_SESSION_COOKIE, checkConsoleMutation, credentialCookie, readConsoleSession,
} from './console-guard.js';

export interface ConsoleLoginDependencies {
  readonly config?: ConsoleLoginConfig;
  readonly store: ConsoleLoginStore;
  readonly fetch: OidcFetch;
  /** Trusted Unix seconds, not supplied by requests. */
  readonly now: () => number;
}

/** Unregistered handlers: callers must explicitly wire these to the documented paths. */
export function createConsoleLoginHandlers(deps: ConsoleLoginDependencies) {
  function context(request: Request, method: string) {
    const config = deps.config;
    if (!validConsoleLoginConfig(config)) return problem(503);
    if (new URL(request.url).origin !== config.consoleOrigin) return problem(403);
    if (request.method !== method) return problem(405, { Allow: method });
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0 ||
      !Number.isSafeInteger(now + config.loginLifetimeSeconds) ||
      !Number.isSafeInteger(now + config.sessionLifetimeSeconds)) return problem(503);
    return { config, now, client: new OidcClient(config, deps.fetch) };
  }

  return {
    async login(request: Request): Promise<Response> {
      const ctx = context(request, 'GET');
      if (ctx instanceof Response) return ctx;
      try {
        const metadata = await ctx.client.discover();
        const state = randomCredential();
        const nonce = randomCredential();
        const codeVerifier = randomCredential();
        const binding = randomCredential();
        const challenge = await s256CodeChallenge(codeVerifier);
        await deps.store.begin({ stateHash: await hashCredential(state), nonce, codeVerifier,
          browserBindingHash: await hashCredential(binding), expiresAt: ctx.now + ctx.config.loginLifetimeSeconds });
        const location = new URL(metadata.authorization_endpoint);
        const google = ctx.config.issuer === 'https://accounts.google.com';
        for (const [name, value] of Object.entries({
          response_type: 'code', client_id: ctx.config.clientId, scope: google ? 'openid email' : 'openid',
          redirect_uri: `${ctx.config.consoleOrigin}/v1/console/callback`,
          state, nonce, code_challenge: challenge, code_challenge_method: 'S256', hd: ctx.config.hostedDomain,
        })) location.searchParams.set(name, value);
        // Account selection and hd are UI hints, never substitutes for signed hd verification.
        if (google) location.searchParams.set('prompt', 'select_account');
        return response(302, { Location: location.href,
          'Set-Cookie': cookie(CONSOLE_LOGIN_COOKIE, binding, ctx.config.loginLifetimeSeconds, 'Lax') });
      } catch {
        return problem(503);
      }
    },

    async callback(request: Request): Promise<Response> {
      const ctx = context(request, 'GET');
      if (ctx instanceof Response) return ctx;
      const clear = cookie(CONSOLE_LOGIN_COOKIE, '', 0, 'Lax');
      // Temporary first-login diagnosis. Remove after the real OP failure is resolved.
      // Fixed stages only: never attach request, identity, token, or exception data.
      let stage: CallbackStage = 'request';
      const failed = (status = 401) => problem(status, {
        'Set-Cookie': clear, 'X-Mitomein-Login-Stage': stage,
      }, status === 401 ? stage : undefined);
      let failureStatus = 503;
      try {
        const params = new URL(request.url).searchParams;
        const state = params.get('state');
        const binding = credentialCookie(request, CONSOLE_LOGIN_COOKIE);
        if (!state || !/^[A-Za-z0-9_-]{43}$/.test(state) || params.getAll('state').length !== 1 || !binding) return failed();
        stage = 'state';
        const login = await deps.store.consume(await hashCredential(state), await hashCredential(binding), ctx.now);
        if (!login) return failed();
        stage = 'response';
        // Consume even OP error responses; a code exchange can never be retried for this state.
        const code = params.get('code');
        if (params.has('error') || !code || code.length > 8192 || params.getAll('code').length !== 1 ||
          (params.has('iss') && (params.getAll('iss').length !== 1 || params.get('iss') !== ctx.config.issuer))) return failed();
        failureStatus = 401;
        stage = 'discovery';
        const metadata = await ctx.client.discover();
        stage = 'response';
        if (metadata.authorization_response_iss_parameter_supported && params.get('iss') !== ctx.config.issuer) return failed();
        stage = 'exchange';
        const token = await ctx.client.exchange(metadata, code, login.codeVerifier,
          `${ctx.config.consoleOrigin}/v1/console/callback`);
        stage = 'keys';
        const keys = await ctx.client.keys(metadata);
        stage = 'verification';
        const identity = await verifyIdToken(token, { ...ctx.config, keys }, login.nonce, deps.now());
        failureStatus = 503;
        stage = 'human-lookup';
        const humanId = await deps.store.findHuman(identity);
        stage = 'deadline';
        const completedAt = deps.now();
        // Recheck the original login deadline after potentially slow OP I/O.
        if (!Number.isSafeInteger(completedAt) || completedAt < ctx.now || completedAt >= login.expiresAt ||
          !Number.isSafeInteger(completedAt + ctx.config.sessionLifetimeSeconds)) return failed();
        if (!humanId) return unregistered(identity, clear);
        stage = 'session';
        const sessionToken = randomCredential();
        await deps.store.createSession({ id: crypto.randomUUID(), humanId,
          expiresAt: completedAt + ctx.config.sessionLifetimeSeconds }, await hashCredential(sessionToken));
        const headers = new Headers({ Location: '/', 'Set-Cookie': clear });
        headers.append('Set-Cookie', cookie(CONSOLE_SESSION_COOKIE, sessionToken, ctx.config.sessionLifetimeSeconds, 'Strict'));
        return response(302, headers);
      } catch (error) {
        // Provider and database exception text can contain secrets. Never return or log it.
        if (stage === 'verification' && error instanceof InvalidIdTokenError) stage = error.stage;
        return failed(failureStatus);
      }
    },

    async session(request: Request): Promise<Response> {
      const ctx = context(request, 'GET');
      if (ctx instanceof Response) return ctx;
      try {
        if (!await readConsoleSession(request, deps.store, ctx.now)) return problem(401);
        return response(200, { 'Content-Type': 'application/json' }, JSON.stringify({ authenticated: true }));
      } catch {
        return problem(503);
      }
    },

    async logout(request: Request): Promise<Response> {
      const ctx = context(request, 'POST');
      if (ctx instanceof Response) return ctx;
      if (!checkConsoleMutation(request, ctx.config.consoleOrigin)) return problem(403);
      try {
        const session = await readConsoleSession(request, deps.store, ctx.now);
        if (!session) return problem(401);
        await deps.store.revokeSession(session, ctx.now);
        return response(200, { 'Set-Cookie': cookie(CONSOLE_SESSION_COOKIE, '', 0, 'Strict') });
      } catch {
        return problem(503);
      }
    },
  };
}

type CallbackStage = IdTokenFailureStage | 'request' | 'state' | 'response' | 'discovery' | 'exchange' | 'keys' |
  'verification' | 'human-lookup' | 'deadline' | 'session';

function unregistered(identity: HumanIdentity, clear: string): Response {
  return response(403, {
    'Content-Type': 'text/html; charset=utf-8',
    'Content-Security-Policy': "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; sandbox",
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Set-Cookie': clear,
  }, '<!doctype html><html lang="ja"><meta charset="utf-8"><title>未登録</title>' +
    '<h1>未登録</h1><dl><dt>iss</dt><dd>' + escapeHtml(identity.issuer) +
    '</dd><dt>sub</dt><dd>' + escapeHtml(identity.subject) + '</dd></dl></html>');
}

function escapeHtml(value: string): string {
  return value.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#39;');
}

function randomCredential(): string {
  return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
    .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}

function cookie(name: string, value: string, maxAge: number, sameSite: 'Lax' | 'Strict'): string {
  return `${name}=${value}; Path=/; Secure; HttpOnly; SameSite=${sameSite}; Max-Age=${maxAge}`;
}

function response(status: number, headers?: HeadersInit, body: string | null = null): Response {
  const safeHeaders = new Headers(headers);
  safeHeaders.set('Cache-Control', 'no-store');
  safeHeaders.set('Referrer-Policy', 'no-referrer');
  return new Response(body, { status, headers: safeHeaders });
}

function problem(status: number, headers?: HeadersInit, code?: CallbackStage): Response {
  const safeHeaders = new Headers(headers);
  safeHeaders.set('Content-Type', 'application/problem+json');
  return response(status, safeHeaders, JSON.stringify({ type: 'about:blank', status,
    ...(code ? { code } : {}),
    title: ({ 401: 'Authentication failed', 403: 'Forbidden', 405: 'Method not allowed', 503: 'Service unavailable' })[status] }));
}
