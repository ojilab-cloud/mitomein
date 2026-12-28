import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { createHypervRegistrationVerifier, hypervDigest } from '../domain/hyperv-registration.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { HypervEnrollmentStore } from '../store/hyperv-enrollment.js';
import { HypervRegistry } from '../store/hyperv-registry.js';
import { createConsoleHypervContext, hypervReply as reply, readHypervCandidate as readCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { problem } from './problem.js';

/** Console Cookie authentication only; no CLI or signed-request fallback. */
export function createConsoleHypervHostHandlers(deps: ConsoleHypervDependencies) {
  const store = new HypervEnrollmentStore(deps.database);
  const authenticate = createConsoleHypervContext(deps);
  async function context(request: Request, method: string) {
    const ctx = await authenticate(request, method);
    if (ctx instanceof Response) return ctx;
    const verifier = createHypervRegistrationVerifier({ ...ctx, store });
    return { ...ctx, registry: new HypervRegistry(deps.database, verifier, deps.now) };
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
