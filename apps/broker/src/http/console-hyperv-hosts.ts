import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { createHypervRegistrationVerifier, hypervDigest } from '../domain/hyperv-registration.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { AuthorityStore } from '../store/authority.js';
import { HypervEnrollmentStore } from '../store/hyperv-enrollment.js';
import { HypervRegistry } from '../store/hyperv-registry.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { checkConsoleMutation, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

const reply = (response: Response): Response => {
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('Referrer-Policy', 'no-referrer');
  return response;
};
// Bound the transferred packet before parsing, including requests without Content-Length.
async function readCandidate(request: Request): Promise<unknown> {
  const maximum = 10240;
  const length = request.headers.get('Content-Length');
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > maximum)) return undefined;
  const reader = request.body?.getReader();
  if (!reader) return undefined;
  try {
    const bytes = new Uint8Array(maximum);
    let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > maximum) { void reader.cancel().catch(() => {}); return undefined; }
      bytes.set(value, size); size += value.length;
    }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, size)));
  } catch { return undefined; }
  finally { reader.releaseLock(); }
}
/** Console Cookie authentication only; no CLI or signed-request fallback. */
export function createConsoleHypervHostHandlers(deps: {
  database: StoreDatabase; config?: ConsoleLoginConfig; now(): number;
}) {
  const store = new HypervEnrollmentStore(deps.database), sessions = new ConsoleLoginStore(deps.database);
  async function context(request: Request, method: string) {
    if (request.method !== method) return problem(405);
    if (!validConsoleLoginConfig(deps.config)) return problem(503);
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0) return problem(503);
    if (new URL(request.url).search) return problem(400);
    if (method === 'POST' ? !checkConsoleMutation(request, deps.config.consoleOrigin)
      : new URL(request.url).origin !== deps.config.consoleOrigin) return problem(403);
    const session = await readConsoleSession(request, sessions, now);
    if (!session) return problem(401);
    if (!await new AuthorityStore(deps.database).isSoleHuman(session.humanId)) return problem(403);
    const verifier = createHypervRegistrationVerifier({ session, origin: deps.config.consoleOrigin, now, store });
    return { now, session, origin: deps.config.consoleOrigin, registry: new HypervRegistry(deps.database, verifier, deps.now) };
  }
  return {
    async challenge(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const value = await readCandidate(request);
        if (!isObject(value) || !exactKeys(value, [])) return reply(problem(400));
        const challenge = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
        const expiresAt = Math.min(ctx.now + 300, ctx.session.expiresAt);
        await store.challenge(await hypervDigest(new TextEncoder().encode(challenge)), ctx.session.humanId,
          ctx.session.id, ctx.now, expiresAt);
        return reply(Response.json({ challenge, brokerOrigin: ctx.origin, issuedAt: ctx.now, expiresAt }, { status: 201 }));
      } catch { return reply(problem(503)); }
    },
    async register(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const candidate = await readCandidate(request);
        if (candidate === undefined) return reply(problem(400));
        const id = await ctx.registry.registerHost(candidate, ctx.now);
        return reply(id ? Response.json({ id }, { status: 201 }) : problem(409));
      } catch { return reply(problem(503)); }
    },
    async remove(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const candidate = await readCandidate(request);
        if (candidate === undefined) return reply(problem(400));
        const removed = await ctx.registry.remove(candidate, ctx.now);
        return reply(removed && isObject(candidate) ? Response.json({ id: candidate.id, revoked: true }) : problem(409));
      } catch { return reply(problem(503)); }
    },
    async hosts(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'GET');
        if (ctx instanceof Response) return reply(ctx);
        const hosts = await Promise.all((await store.hosts(ctx.session.humanId)).map(async host => ({
          id: host.id, fingerprint: await hypervDigest(base64urlDecode(host.publicKey)),
          createdAt: host.createdAt, revokedAt: host.revokedAt,
        })));
        return reply(Response.json({ hosts }));
      } catch { return reply(problem(503)); }
    },
  };
}
