import { base64urlDecode } from '@mitomein/base64url';
import { createHypervGuestRegistrationVerifier } from '../domain/hyperv-guest-registration.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { HypervGuestEnrollmentStore } from '../store/hyperv-guest-enrollment.js';
import { listConsoleHypervGuests } from '../store/hyperv-guest-list.js';
import { HypervRegistry } from '../store/hyperv-registry.js';
import { createConsoleHypervContext, hypervReply as reply, readHypervCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { problem } from './problem.js';

function observation(value: unknown) {
  if (!isObject(value) || !exactKeys(value, ['payload', 'signature'])
    || typeof value.payload !== 'string' || value.payload.length > 5462
    || typeof value.signature !== 'string' || value.signature.length !== 86) return undefined;
  try {
    const payload = base64urlDecode(value.payload), signature = base64urlDecode(value.signature);
    if (!payload.length || payload.length > 4096 || signature.length !== 64) return undefined;
    return { payload, signature };
  } catch { return undefined; }
}
const noAuthority = async () => ({ status: 'unavailable', reason: 'No registration authority' } as const);

export function createConsoleHypervGuestHandlers(deps: ConsoleHypervDependencies) {
  const authenticate = createConsoleHypervContext(deps);
  const store = new HypervGuestEnrollmentStore(deps.database);
  // Guest confirmation only reads the current parent key; it must never carry host enrollment authority.
  const hosts: Pick<HypervRegistry, 'resolveHost'> = new HypervRegistry(deps.database,
    { verifyHost: noAuthority, verifyGuest: noAuthority, verifyRemoval: noAuthority });
  async function context(request: Request, method: string) {
    const ctx = await authenticate(request, method);
    if (ctx instanceof Response) return ctx;
    const verifier = createHypervGuestRegistrationVerifier({ ...ctx, now: deps.now, store, registry: hosts });
    return { ...ctx, verifier, registry: new HypervRegistry(deps.database, verifier, deps.now) };
  }
  return {
    async guests(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'GET');
        if (ctx instanceof Response) return reply(ctx);
        return reply(Response.json({ guests: await listConsoleHypervGuests(deps.database, ctx.session.humanId) }));
      } catch { return reply(problem(503)); }
    },
    async challenge(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const candidate = await readHypervCandidate(request);
        if (candidate === undefined) return reply(problem(400));
        const challenge = await ctx.verifier.challenge(candidate);
        return reply(challenge ? Response.json(challenge, { status: 201 }) : problem(409));
      } catch { return reply(problem(503)); }
    },
    async register(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const candidate = await readHypervCandidate(request, 32768);
        if (candidate === undefined) return reply(problem(400));
        if (!isObject(candidate)) return reply(problem(409));
        const decoded = observation(candidate.observation);
        if (!decoded) return reply(problem(409));
        const id = await ctx.registry.registerGuest({ ...candidate, observation: decoded }, ctx.now);
        return reply(id ? Response.json({ id }, { status: 201 }) : problem(409));
      } catch { return reply(problem(503)); }
    },
    async remove(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const candidate = await readHypervCandidate(request);
        if (candidate === undefined) return reply(problem(400));
        const removed = await ctx.registry.remove(candidate, ctx.now);
        return reply(removed && isObject(candidate) ? Response.json({ id: candidate.id, revoked: true }) : problem(409));
      } catch { return reply(problem(503)); }
    },
  };
}
