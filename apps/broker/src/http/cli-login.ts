import { validCliLoginLifetimes, type CliLoginLifetimes } from '../config/cli-login.js';
import { signatureConfig } from '../config/signature.js';
import { CliLoginStore, POLL_INTERVAL_SECONDS } from '../store/cli-login.js';
import { hashCredential } from '../store/login.js';
import { verifyProfile, verifyWithKey } from './signature.js';

export interface CliLoginDependencies {
  config?: { consoleOrigin: string };
  signature?: unknown;
  lifetimes?: CliLoginLifetimes;
  store: CliLoginStore;
  now: () => number;
}
export const credential = /^[A-Za-z0-9_-]{43}$/;
export function cliLoginContext(deps: CliLoginDependencies, request: Request, method: string, path: string) {
  const { config, lifetimes } = deps, now = deps.now();
  if (!config || !validCliLoginLifetimes(lifetimes) || !signatureConfig(deps.signature)
    || !Number.isSafeInteger(now) || now < 0 || !Object.values(lifetimes).every(v => Number.isSafeInteger(now + v))) return reply(503);
  try {
    const origin = new URL(config.consoleOrigin);
    if (origin.protocol !== 'https:' || origin.origin !== config.consoleOrigin) return reply(503);
    const url = new URL(request.url);
    if (url.origin !== config.consoleOrigin) return reply(403);
    if (url.pathname !== path) return reply(404);
    if (request.method !== method) return reply(405);
    return { config, lifetimes, now };
  } catch { return reply(503); }
}

export function createCliLoginHandlers(deps: CliLoginDependencies) {
  return {
    async create(request: Request): Promise<Response> {
      const ctx = cliLoginContext(deps, request, 'POST', '/v1/cli-logins');
      if (ctx instanceof Response) return ctx;
      try {
        const body = await json(request);
        if (!body || !members(body, ['publicKey', 'label']) || !object(body['publicKey'])
          || !members(body['publicKey'], ['kty', 'alg', 'pub']) || typeof body['label'] !== 'string'
          || !/^[\x20-\x7e]{1,64}$/.test(body['label'])) return reply(400);
        const profile = verifyProfile(request, deps.signature, ctx.now);
        if (!profile.ok) return reply(profile.status);
        const verified = await verifyWithKey(request, profile.selected, body['publicKey']);
        if (!verified.ok) return reply(verified.status);
        // Hashing keyid + nonce makes simultaneous initiation replays collide in D1.
        const id = await opaqueHash(JSON.stringify([profile.selected.keyId, profile.selected.nonce]));
        const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
        const code = Array.from(crypto.getRandomValues(new Uint8Array(8)), v => alphabet[v & 31]).join('');
        if (!await deps.store.begin({ id, keyThumbprint: profile.selected.keyId, publicKey: JSON.stringify(body['publicKey']),
          label: body['label'], initiatorIp: request.headers.get('CF-Connecting-IP'), initiatorCountry: request.headers.get('CF-IPCountry'),
          createdAt: ctx.now, expiresAt: ctx.now + ctx.lifetimes.loginLifetimeSeconds,
          confirmationHash: await confirmationHash(id, code) })) return reply(409);
        return reply(201, { loginId: id, verificationUrl: `${ctx.config.consoleOrigin}/#cli-login=${id}`,
          confirmationCode: `${code.slice(0, 4)}-${code.slice(4)}`, expiresAt: ctx.now + ctx.lifetimes.loginLifetimeSeconds,
          pollIntervalSeconds: POLL_INTERVAL_SECONDS });
      } catch { return reply(503); }
    },

    async session(request: Request, id: string): Promise<Response> {
      const ctx = cliLoginContext(deps, request, 'POST', `/v1/cli-logins/${id}/session`);
      if (ctx instanceof Response) return ctx;
      try {
        const body = await json(request);
        if (!body || !members(body, [])) return reply(400);
        if (!credential.test(id)) return reply(401);
        const login = await deps.store.find(id);
        if (!login || login.expiresAt <= ctx.now || login.deniedAt !== null || login.lockedAt !== null) return reply(401);
        const profile = verifyProfile(request, deps.signature, ctx.now);
        if (!profile.ok) return reply(profile.status);
        if (profile.selected.keyId !== login.keyThumbprint) return reply(401);
        const verified = await verifyWithKey(request, profile.selected, JSON.parse(login.publicKey));
        if (!verified.ok) return reply(verified.status);
        if (login.consumedAt !== null) return reply(409);
        if (!await deps.store.poll(id, login.keyThumbprint, ctx.now)) {
          const current = await deps.store.find(id);
          if (current?.consumedAt !== null && current?.consumedAt !== undefined) return reply(409);
          if (!current || current.deniedAt !== null || current.lockedAt !== null || current.expiresAt <= ctx.now) return reply(401);
          const retry = Math.max(1, (current.lastPolledAt ?? ctx.now) + POLL_INTERVAL_SECONDS - ctx.now);
          return reply(429, undefined, { 'Retry-After': String(retry) });
        }
        // Re-read after the poll's linearization point so concurrent approval is visible.
        const current = await deps.store.find(id);
        if (!current || current.deniedAt !== null || current.lockedAt !== null) return reply(401);
        if (current.approvedAt === null) return reply(202, { status: 'pending', retryAfterSeconds: POLL_INTERVAL_SECONDS });
        // Approvals predating the duration migration retain their legacy redemption behavior.
        const cliLifetime = current.approvedCliLifetimeSeconds ?? ctx.lifetimes.cliSessionLifetimeSeconds;
        const workloadLifetime = current.approvedWorkloadLifetimeSeconds ?? ctx.lifetimes.workloadSessionLifetimeSeconds;
        const humanSessionId = random(), workloadSessionId = random();
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < ctx.now || now >= current.expiresAt
          || !Number.isSafeInteger(now + cliLifetime)
          || !Number.isSafeInteger(now + workloadLifetime)) return reply(401);
        if (!await deps.store.redeem(id, login.keyThumbprint, humanSessionId, workloadSessionId,
          now + cliLifetime, now + workloadLifetime, now)) {
          return reply((await deps.store.find(id))?.consumedAt != null ? 409 : 401);
        }
        return reply(201, { humanSessionId, workloadSessionId, expiresAt: now + workloadLifetime });
      } catch { return reply(503); }
    },
  };
}
export function object(value: unknown): value is Record<string, unknown> { return typeof value === 'object' && value !== null && !Array.isArray(value); }
export function members(value: Record<string, unknown>, keys: string[]) { return Object.keys(value).length === keys.length && keys.every(k => Object.hasOwn(value, k)); }
export async function json(request: Request): Promise<Record<string, unknown> | undefined> {
  if (request.headers.get('Content-Type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') return undefined;
  const text = await request.clone().text();
  if (text.length > 16384) return undefined;
  try { const value: unknown = JSON.parse(text); return object(value) ? value : undefined; } catch { return undefined; }
}
function random(): string { return btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''); }
async function opaqueHash(value: string) { return btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))))).replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', ''); }
export async function confirmationHash(id: string, code: string) { return hashCredential(JSON.stringify([id, code.toUpperCase().replaceAll('-', '')])); }
export function reply(status: number, body?: unknown, headers?: HeadersInit) {
  const safe = new Headers(headers);
  safe.set('Cache-Control', 'no-store'); safe.set('Referrer-Policy', 'no-referrer');
  if (body !== undefined || status >= 400) safe.set('Content-Type', status >= 400 ? 'application/problem+json' : 'application/json');
  return new Response(body !== undefined ? JSON.stringify(body) : status >= 400 ? JSON.stringify({ type: 'about:blank', status }) : null, { status, headers: safe });
}
