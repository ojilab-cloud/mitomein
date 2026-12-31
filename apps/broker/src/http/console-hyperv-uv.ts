import { base64urlDecode } from '@mitomein/base64url';
import { exactKeys, isObject } from '../domain/request-content.js';
import { verifyWebauthnAssertion } from '../domain/webauthn.js';
import { HypervUserVerificationStore } from '../store/hyperv-user-verification.js';
import { webauthnKeyFingerprint } from '../store/webauthn-registration.js';
import { createConsoleHypervContext, hypervReply, readHypervCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { problem } from './problem.js';

const opaque = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);

/** The Human's UV for a guest request that waits for it. The Console Session selects
 * the attempt; only the registered key's signature is UV. This issues nothing, and
 * the guest must send another request. */
export function createConsoleHypervUvHandlers(deps: ConsoleHypervDependencies) {
  const store = new HypervUserVerificationStore(deps.database), authenticate = createConsoleHypervContext(deps);
  type Context = Exclude<Awaited<ReturnType<typeof authenticate>>, Response>;
  const guarded = (method: 'GET' | 'POST', handle: (ctx: Context, request: Request) => Promise<Response>) => async (request: Request) => {
    try {
      const ctx = await authenticate(request, method);
      return hypervReply(ctx instanceof Response ? ctx : await handle(ctx, request));
    } catch { return hypervReply(problem(503)); }
  };
  const actor = ({ session }: Context) => ({ humanId: session.humanId, sessionId: session.id });

  return {
    verifications: guarded('GET', async ctx =>
      Response.json({ now: ctx.now, verifications: await store.list(ctx.session.humanId, ctx.now) })),

    challenge: guarded('POST', async (ctx, request) => {
      const body = await readHypervCandidate(request);
      if (!isObject(body) || !exactKeys(body, ['id']) || !opaque(body.id)) return problem(400);
      const selected = await store.select(body.id, actor(ctx), ctx.now);
      if (!selected) return problem(409);
      const options = { challenge: selected.challenge, rpId: new URL(ctx.origin).hostname, userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: selected.credentialId, transports: ['internal'] }],
        timeout: (selected.expiresAt - ctx.now) * 1000 };
      return Response.json({ id: selected.id, fingerprint: await webauthnKeyFingerprint(selected.publicKey), options, expiresAt: selected.expiresAt });
    }),

    confirm: guarded('POST', async (ctx, request) => {
      const body = await readHypervCandidate(request);
      if (!isObject(body) || !exactKeys(body, ['id', 'credential']) || !opaque(body.id)) return problem(400);
      const selected = await store.selected(body.id, actor(ctx), ctx.now);
      if (!selected) return problem(409);
      const verified = await verifyWebauthnAssertion(body.credential, { origin: ctx.origin, rpId: new URL(ctx.origin).hostname,
        challenge: selected.challenge, credentialId: base64urlDecode(selected.credentialId), publicKey: base64urlDecode(selected.publicKey) });
      if (verified.status !== 'verified' || verified.value.backupEligible) return problem(409);
      // Read after verification, so that a slow one cannot extend the deadline.
      const acceptedAt = deps.now();
      if (!Number.isSafeInteger(acceptedAt) || acceptedAt < ctx.now) return problem(503);
      const accepted = await store.accept(selected, actor(ctx), acceptedAt);
      return accepted ? Response.json({ id: selected.id, acceptedAt, validUntil: accepted.validUntil }) : problem(409);
    }),
  };
}
