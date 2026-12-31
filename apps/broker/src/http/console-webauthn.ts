import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { validConsoleLoginConfig } from '../config/oidc.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { verifyWebauthnAssertion, verifyWebauthnRegistrationResponse } from '../domain/webauthn.js';
import { OidcClient, type OidcFetch } from '../oidc/client.js';
import { ConsoleLoginStore, hashCredential } from '../store/login.js';
import { WebauthnRegistrationStore, webauthnKeyFingerprint } from '../store/webauthn-registration.js';
import { credentialCookie } from './console-guard.js';
import { createConsoleHypervContext, hypervReply, readHypervCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { authorizationCode, authorizationUrl, exchangeIdentity } from './oidc-authorization.js';
import { problem } from './problem.js';

export const WEBAUTHN_REGISTRATION_COOKIE = '__Host-mitomein-webauthn';
/** A login state is exactly 43 base64url characters, so "." can never occur in one. */
const statePrefix = 'webauthn-registration.';
const consolePage = '/webauthn';
/** Fixed, so nothing from the OP or the attempt reaches the URL. It is a hint to the Human, never evidence. */
const failedPage = `${consolePage}?authorization=failed`;

/** Decides the callback's purpose once. A request that names this purpose anywhere is
 * never handed to login, even when it is malformed or refused. */
export function isWebauthnCallback(request: Request): boolean {
  return new URL(request.url).searchParams.getAll('state').some(state => state.startsWith(statePrefix));
}

/** Registers one platform key for the Human who starts here, authorizes at the OP and
 * then confirms with that key. It proves possession with UV, not which device or
 * authenticator holds the key, and grants nothing. */
export function createConsoleWebauthnHandlers(deps: ConsoleHypervDependencies & { readonly fetch: OidcFetch }) {
  const store = new WebauthnRegistrationStore(deps.database), humans = new ConsoleLoginStore(deps.database);
  const authenticate = createConsoleHypervContext(deps);

  /** `binding` identifies the attempt's browser. It is absent only before an attempt. */
  async function context(request: Request, method: string) {
    const ctx = await authenticate(request, method);
    if (ctx instanceof Response) return ctx;
    const binding = credentialCookie(request, WEBAUTHN_REGISTRATION_COOKIE);
    return { ...ctx, rp: { origin: ctx.origin, rpId: new URL(ctx.origin).hostname },
      actor: { humanId: ctx.session.humanId, sessionId: ctx.session.id },
      browserBindingHash: binding ? await hashCredential(binding) : undefined };
  }
  type Context = Exclude<Awaited<ReturnType<typeof context>>, Response>;
  const mutation = (handle: (ctx: Context, body: Record<string, unknown>) => Promise<Response>) => async (request: Request) => {
    try {
      const ctx = await context(request, 'POST');
      if (ctx instanceof Response) return hypervReply(ctx);
      const body = await readHypervCandidate(request);
      return hypervReply(isObject(body) ? await handle(ctx, body) : problem(400));
    } catch { return hypervReply(problem(503)); }
  };

  return {
    async registrations(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'GET');
        if (ctx instanceof Response) return hypervReply(ctx);
        const registrations = await Promise.all((await store.list(ctx.actor.humanId)).map(async row => ({ id: row.id,
          fingerprint: row.publicKey === null ? null : await webauthnKeyFingerprint(row.publicKey),
          createdAt: row.createdAt, revokedAt: row.revokedAt })));
        return hypervReply(Response.json({ registrations }));
      } catch { return hypervReply(problem(503)); }
    },

    start: mutation(async (ctx, body) => {
      if (!exactKeys(body, [])) return problem(400);
      const id = random(), binding = random(), challenge = random();
      const expiresAt = await store.begin({ ...ctx.actor, id, challenge, browserBindingHash: await hashCredential(binding) }, ctx.now);
      if (expiresAt === undefined) return problem(409);
      // Lets the Human tell apart keys that earlier attempts left on the device.
      const name = `Mitomein ${new Date(ctx.now * 1000).toISOString().slice(0, 19)}Z`;
      const options = {
        rp: { id: ctx.rp.rpId, name: 'Mitomein' },
        // Never stored: the credential is found by its ID, not by this handle.
        user: { id: random(), name, displayName: name },
        challenge, pubKeyCredParams: [{ type: 'public-key', alg: -7 }], attestation: 'none', excludeCredentials: [],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required' },
        timeout: (expiresAt - ctx.now) * 1000,
      };
      return Response.json({ id, options, expiresAt }, { status: 201, headers: { 'Set-Cookie': cookie(binding, expiresAt - ctx.now) } });
    }),

    authorize: mutation(async (ctx, body) => {
      if (!exactKeys(body, ['id', 'credential']) || typeof body.id !== 'string') return problem(400);
      if (!ctx.browserBindingHash) return problem(409);
      const verified = await verifyWebauthnRegistrationResponse(body.credential, ctx.rp);
      // A credential that can be copied to another device is refused.
      if (verified.status !== 'verified' || verified.value.backupEligible) return problem(409);
      const credential = { credentialId: base64urlEncode(verified.value.credentialId), publicKey: base64urlEncode(verified.value.publicKey) };
      if (!await onCurve(verified.value.publicKey)) return problem(409);
      const state = statePrefix + random(), nonce = random(), codeVerifier = random();
      const authorizeUrl = await authorizationUrl(ctx.config, new OidcClient(ctx.config, deps.fetch), { state, nonce, codeVerifier });
      const expiresAt = await store.fix({ ...ctx.actor, id: body.id, browserBindingHash: ctx.browserBindingHash,
        challenge: verified.value.challenge }, credential, { stateHash: await hashCredential(state), nonce, codeVerifier }, deps.now());
      return expiresAt === undefined ? problem(409)
        : Response.json({ authorizeUrl, fingerprint: await webauthnKeyFingerprint(credential.publicKey), expiresAt });
    }),

    /** Returning from the OP, the Strict session cookie may be absent, so it is not relied on. This neither registers
     * a key nor creates or changes a session. A refusal leaves the cookie to expire:
     * by now it may belong to a newer attempt. */
    async callback(request: Request): Promise<Response> {
      const redirect = (location: string) => hypervReply(new Response(null, { status: 302, headers: { Location: location } }));
      const config = deps.config;
      if (!validConsoleLoginConfig(config)) return hypervReply(problem(503));
      if (new URL(request.url).origin !== config.consoleOrigin) return hypervReply(problem(403));
      let attemptId: string | undefined;
      try {
        const params = new URL(request.url).searchParams, states = params.getAll('state');
        const binding = credentialCookie(request, WEBAUTHN_REGISTRATION_COOKIE);
        const state = states[0];
        if (states.length !== 1 || !state?.startsWith(statePrefix)
          || !/^[A-Za-z0-9_-]{43}$/.test(state.slice(statePrefix.length)) || !binding) return hypervReply(problem(401));
        const attempt = await store.consume(await hashCredential(state), await hashCredential(binding), deps.now());
        if (!attempt) return hypervReply(problem(401));
        attemptId = attempt.id;
        const code = authorizationCode(params, config.issuer);
        const identity = code ? await exchangeIdentity(config, new OidcClient(config, deps.fetch), params, code, attempt, deps.now)
          .catch(() => undefined) : undefined;
        if (identity && await humans.findHuman(identity) === attempt.humanId
          && await store.authorize(attempt.id, attempt.humanId, deps.now())) {
          return redirect(consolePage);
        }
      } catch {
        if (!attemptId) return hypervReply(problem(503));
      }
      try {
        // Only a deleted attempt has certainly failed. The spent state prevents reuse either way.
        await store.discard(attemptId);
        return redirect(failedPage);
      } catch { return hypervReply(problem(503)); }
    },

    challenge: mutation(async (ctx, body) => {
      if (!exactKeys(body, [])) return problem(400);
      const pending = ctx.browserBindingHash
        ? await store.challenge({ ...ctx.actor, browserBindingHash: ctx.browserBindingHash }, random(), ctx.now) : undefined;
      if (!pending) return problem(409);
      const options = { challenge: pending.challenge, rpId: ctx.rp.rpId, userVerification: 'required',
        allowCredentials: [{ type: 'public-key', id: pending.credentialId, transports: ['internal'] }],
        timeout: (pending.expiresAt - ctx.now) * 1000 };
      return Response.json({ id: pending.id, fingerprint: await webauthnKeyFingerprint(pending.publicKey), options, expiresAt: pending.expiresAt });
    }),

    register: mutation(async (ctx, body) => {
      if (!exactKeys(body, ['id', 'confirmed', 'credential']) || typeof body.id !== 'string' || body.confirmed !== true) return problem(400);
      if (!ctx.browserBindingHash) return problem(409);
      const selector = { ...ctx.actor, browserBindingHash: ctx.browserBindingHash };
      const pending = await store.pending(body.id, selector, ctx.now);
      if (!pending) return problem(409);
      const verified = await verifyWebauthnAssertion(body.credential, { ...ctx.rp, challenge: pending.challenge,
        credentialId: base64urlDecode(pending.credentialId), publicKey: base64urlDecode(pending.publicKey) });
      if (verified.status !== 'verified' || verified.value.backupEligible) return problem(409);
      // Read after verification, so that a slow one cannot extend the deadline.
      const createdAt = deps.now(), id = await store.register(pending, selector, createdAt);
      return id === null ? problem(409)
        : Response.json({ id, createdAt }, { status: 201, headers: { 'Set-Cookie': cookie('', 0) } });
    }),

    remove: mutation(async (ctx, body) => {
      if (!exactKeys(body, ['id', 'confirmed']) || typeof body.id !== 'string' || body.confirmed !== true) return problem(400);
      return await store.remove(body.id, ctx.actor, ctx.now) ? Response.json({ id: body.id, revoked: true }) : problem(409);
    }),
  };
}

const random = (): string => base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
const cookie = (value: string, maxAge: number): string =>
  `${WEBAUTHN_REGISTRATION_COOKIE}=${value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${maxAge}`;
async function onCurve(publicKey: Uint8Array<ArrayBuffer>): Promise<boolean> {
  try {
    await crypto.subtle.importKey('raw', publicKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return true;
  } catch { return false; }
}
