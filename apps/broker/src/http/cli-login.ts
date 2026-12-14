import { isCodeVerifier, s256CodeChallenge } from '@mitomein/pkce';
import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { validCliLoginLifetimes, type CliLoginLifetimes } from '../config/cli-login.js';
import { signatureConfig } from '../config/signature.js';
import { OidcClient, type OidcFetch } from '../oidc/client.js';
import { CliLoginStore } from '../store/cli-login.js';
import { ConsoleLoginStore, hashCredential } from '../store/login.js';
import { verifyIdToken } from './oidc-rp.js';
import { verifyProfile, verifyWithKey } from './signature.js';

/** Injectable candidate policy; not approval to enable production login. */
export type SessionStartPolicy = (humanId: string, now: number) => Promise<boolean>;

export interface CliLoginPrototypeDependencies {
  /** Deliberately no production defaults, route registration, or environment adapter. H3 is not approved. */
  testOnly: true;
  config?: ConsoleLoginConfig;
  signature?: unknown;
  lifetimes?: CliLoginLifetimes;
  store: CliLoginStore;
  humans: ConsoleLoginStore;
  fetch: OidcFetch;
  now: () => number;
  /** Explicit test-only authorization; an OIDC identity alone is not authority to start a session. */
  mayStartSession: SessionStartPolicy;
}
const cookieName = '__Host-mitomein-cli-login';
const credential = /^[A-Za-z0-9_-]{43}$/;

/** Offline H3 experiment only. Nothing imports this factory from a production entry point. */
export function createCliLoginPrototypeHandlers(deps: CliLoginPrototypeDependencies) {
  function context(request: Request, method: string, path: string) {
    const config = deps.config;
    const lifetimes = deps.lifetimes;
    const now = deps.now();
    if (deps.testOnly !== true || !validConsoleLoginConfig(config) || !signatureConfig(deps.signature)
      || typeof deps.mayStartSession !== 'function' || !validCliLoginLifetimes(lifetimes)
      || !Number.isSafeInteger(now) || now < 0
      || !Object.values(lifetimes).every(v => Number.isSafeInteger(now + v))) {
      return reply(503);
    }
    const url = new URL(request.url);
    if (url.origin !== config.consoleOrigin) return reply(403);
    if (url.pathname !== path) return reply(404);
    if (request.method !== method) return reply(405);
    return { config, lifetimes, now, client: new OidcClient(config, deps.fetch) };
  }

  return {
    async create(request: Request): Promise<Response> {
      const ctx = context(request, 'POST', '/v1/cli-logins');
      if (ctx instanceof Response) return ctx;
      try {
        const body = await json(request);
        if (!body || !members(body, ['publicKey', 'redirectUri', 'codeChallenge']) || !object(body['publicKey'])
          || !members(body['publicKey'], ['kty', 'alg', 'pub']) || !loopback(body['redirectUri'])
          || typeof body['codeChallenge'] !== 'string' || !credential.test(body['codeChallenge'])) return reply(400);
        const profile = verifyProfile(request, deps.signature, ctx.now);
        if (!profile.ok) return reply(profile.status);
        const verified = await verifyWithKey(request, profile.selected, body['publicKey']);
        if (!verified.ok) return reply(verified.status);
        // Deterministic PK makes simultaneous replays of the initiation signature collide.
        const id = await opaqueHash(JSON.stringify([profile.selected.keyId, profile.selected.nonce]));
        if (!await deps.store.begin({ id, keyThumbprint: profile.selected.keyId, publicKey: JSON.stringify(body['publicKey']),
          redirectUri: body['redirectUri'] as string, cliChallenge: body['codeChallenge'],
          expiresAt: ctx.now + ctx.lifetimes.loginLifetimeSeconds })) return reply(409);
        return reply(201, { loginId: id, authorizationUrl: `${ctx.config.consoleOrigin}/v1/cli-logins/${id}/start`,
          expiresAt: ctx.now + ctx.lifetimes.loginLifetimeSeconds });
      } catch { return reply(503); }
    },

    async start(request: Request, id: string): Promise<Response> {
      const ctx = context(request, 'GET', `/v1/cli-logins/${id}/start`);
      if (ctx instanceof Response) return ctx;
      if (!credential.test(id)) return reply(404);
      try {
        const metadata = await ctx.client.discover();
        const state = random(), nonce = random(), verifier = random();
        // Browser retains the raw short-lived OP protocol values. Only their hashes reach storage.
        const binding = `${nonce}.${verifier}.${random()}`;
        if (!await deps.store.start(id, await hashCredential(state), await hashCredential(nonce),
          await hashCredential(verifier), await hashCredential(binding), ctx.now)) return reply(401);
        const url = new URL(metadata.authorization_endpoint);
        for (const [key, value] of Object.entries({ response_type: 'code', client_id: ctx.config.clientId, scope: 'openid',
          redirect_uri: `${ctx.config.consoleOrigin}/v1/cli-logins/callback`, state, nonce,
          code_challenge: await s256CodeChallenge(verifier), code_challenge_method: 'S256', hd: ctx.config.hostedDomain })) {
          url.searchParams.set(key, value);
        }
        return reply(302, undefined, { Location: url.href, 'Set-Cookie': cookie(binding, ctx.lifetimes.loginLifetimeSeconds) });
      } catch { return reply(503); }
    },

    async callback(request: Request): Promise<Response> {
      const ctx = context(request, 'GET', '/v1/cli-logins/callback');
      if (ctx instanceof Response) return ctx;
      const headers = { 'Set-Cookie': cookie('', 0) };
      const fail = () => reply(401, undefined, headers);
      let failure = 503;
      try {
        const params = new URL(request.url).searchParams;
        const state = params.get('state');
        const binding = readBinding(request);
        if (!state || !credential.test(state) || params.getAll('state').length !== 1 || !binding) return fail();
        const [nonce, verifier] = binding.split('.') as [string, string, string];
        const login = await deps.store.consumeCallback(await hashCredential(state), await hashCredential(nonce),
          await hashCredential(verifier), await hashCredential(binding), ctx.now);
        if (!login) return fail();
        const code = params.get('code');
        if (params.has('error') || !code || code.length > 8192 || params.getAll('code').length !== 1
          || (params.has('iss') && (params.getAll('iss').length !== 1 || params.get('iss') !== ctx.config.issuer))) return fail();
        failure = 401;
        const metadata = await ctx.client.discover();
        if (metadata.authorization_response_iss_parameter_supported && params.get('iss') !== ctx.config.issuer) return fail();
        const token = await ctx.client.exchange(metadata, code, verifier, `${ctx.config.consoleOrigin}/v1/cli-logins/callback`);
        const identity = await verifyIdToken(token, { ...ctx.config, keys: await ctx.client.keys(metadata) }, nonce, deps.now());
        failure = 503;
        const human = await deps.humans.findHuman(identity);
        const authorizedAt = deps.now();
        if (!human || !validCompletion(authorizedAt, ctx.now, login.expiresAt)
          || !await deps.mayStartSession(human, authorizedAt)) return fail();
        const now = deps.now();
        if (!validCompletion(now, authorizedAt, login.expiresAt)) return fail();
        const oneTimeCode = random();
        const expires = Math.min(login.expiresAt, now + ctx.lifetimes.codeLifetimeSeconds);
        if (!Number.isSafeInteger(expires) || !await deps.store.authorize(login.id, human, await hashCredential(oneTimeCode), expires, now)) return fail();
        const location = new URL(login.redirectUri);
        location.searchParams.set('code', oneTimeCode);
        location.searchParams.set('login_id', login.id);
        return reply(302, undefined, { ...headers, Location: location.href });
      } catch { return reply(failure, undefined, headers); }
    },

    async session(request: Request): Promise<Response> {
      const ctx = context(request, 'POST', '/v1/sessions');
      if (ctx instanceof Response) return ctx;
      try {
        const body = await json(request);
        if (!body || !members(body, ['loginId', 'code', 'verifier']) || typeof body['loginId'] !== 'string'
          || !credential.test(body['loginId']) || typeof body['code'] !== 'string' || !credential.test(body['code'])
          || typeof body['verifier'] !== 'string' || !isCodeVerifier(body['verifier'])) return reply(400);
        const login = await deps.store.find(body['loginId']);
        if (!login || !login.humanId || login.expiresAt <= ctx.now) return reply(401);
        const profile = verifyProfile(request, deps.signature, ctx.now);
        if (!profile.ok) return reply(profile.status);
        if (profile.selected.keyId !== login.keyThumbprint) return reply(401);
        const verified = await verifyWithKey(request, profile.selected, JSON.parse(login.publicKey));
        if (!verified.ok) return reply(verified.status);
        if (!await deps.mayStartSession(login.humanId, ctx.now)) return reply(401);
        const humanSessionId = crypto.randomUUID(), workloadSessionId = crypto.randomUUID();
        const now = deps.now();
        if (!validCompletion(now, ctx.now, login.expiresAt)
          || !Number.isSafeInteger(now + ctx.lifetimes.cliSessionLifetimeSeconds) || !Number.isSafeInteger(now + ctx.lifetimes.workloadSessionLifetimeSeconds)) return reply(401);
        if (!await deps.store.redeem(login.id, profile.selected.keyId, await hashCredential(body['code']),
          await s256CodeChallenge(body['verifier']), humanSessionId, workloadSessionId,
          now + ctx.lifetimes.cliSessionLifetimeSeconds, now + ctx.lifetimes.workloadSessionLifetimeSeconds, now)) return reply(401);
        return reply(201, { humanSessionId, workloadSessionId, expiresAt: now + ctx.lifetimes.workloadSessionLifetimeSeconds });
      } catch { return reply(503); }
    },
  };
}

function validCompletion(now: number, began: number, expires: number) { return Number.isSafeInteger(now) && now >= began && now < expires; }
function object(value: unknown): value is Record<string, unknown> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
function members(value: Record<string, unknown>, keys: string[]) { return Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)); }
async function json(request: Request): Promise<Record<string, unknown> | undefined> {
  if (request.headers.get('Content-Type') !== 'application/json') return undefined;
  const text = await request.clone().text();
  if (text.length > 16384) return undefined;
  try { const value: unknown = JSON.parse(text); return object(value) ? value : undefined; } catch { return undefined; }
}
function loopback(value: unknown): boolean {
  if (typeof value !== 'string') return false;
  const match = /^http:\/\/(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})\/callback$/.exec(value);
  return !!match && match[0] === value && Number(match[2]) <= 65535;
}
function random(): string { return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''); }
async function opaqueHash(value: string) { return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''); }
function cookie(value: string, maxAge: number) { return `${cookieName}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`; }
function readBinding(request: Request): string | undefined {
  const values = (request.headers.get('Cookie') ?? '').split(';').map(v => v.trim()).filter(v => v.startsWith(`${cookieName}=`));
  if (values.length !== 1) return undefined;
  const value = values[0]!.slice(cookieName.length + 1);
  return /^[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}\.[A-Za-z0-9_-]{43}$/.test(value) ? value : undefined;
}
function reply(status: number, body?: unknown, headers?: HeadersInit) {
  const safe = new Headers(headers);
  safe.set('Cache-Control', 'no-store'); safe.set('Referrer-Policy', 'no-referrer');
  if (body !== undefined || status >= 400) safe.set('Content-Type', status >= 400 ? 'application/problem+json' : 'application/json');
  return new Response(body !== undefined ? JSON.stringify(body) : status >= 400 ? JSON.stringify({ type: 'about:blank', status }) : null, { status, headers: safe });
}
