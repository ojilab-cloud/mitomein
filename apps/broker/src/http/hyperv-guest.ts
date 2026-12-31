import { base64urlDecode } from '@mitomein/base64url';
import { signatureConfig, type SignatureConfig } from '../config/signature.js';
import type { HypervHostEvidence } from '../domain/hyperv-host-evidence.js';
import { verifyHypervChallengeRequest } from './hyperv-challenge.js';
import type { HypervDirectResult } from './hyperv-direct.js';
import type { HypervGuestAuthority } from './hyperv-guest-authority.js';
import { authenticateHypervGuest, guestDocument, guestSnapshot, maxSkew, verifyHypervRequest, type HypervCredentialUse, type HypervGuestUse } from './hyperv-request.js';
import type { StoreDatabase } from '../store/index.js';
import { problem } from './problem.js';

const use = (path: string, purpose: string): HypervGuestUse => Object.freeze({ path, purpose });
/** Neither value may ever equal a trial one: that is what keeps signatures apart. */
export const hypervGuestUses = Object.freeze({
  challenge: use('/v1/hyperv/challenges', 'mitomein-hyperv-challenge-v1'),
  credential: Object.freeze<HypervCredentialUse>({ ...use('/v1/hyperv/credentials', 'mitomein-hyperv-request-v1'), evidence: 'v2' }),
  revocation: use('/v1/hyperv/revocations', 'mitomein-hyperv-revocation-v1'),
});
export const hostEvidenceHeader = 'Mitomein-Host-Evidence';

export interface HypervGuestDependencies {
  readonly database: StoreDatabase;
  readonly signature: unknown;
  readonly authority: HypervGuestAuthority;
  readonly now: () => number;
  /** Lets an issuance end, and an undeliverable IAT be revoked, after the guest has
   * disconnected. The runtime bounds this, so it does not guarantee either. */
  readonly waitUntil?: (work: Promise<unknown>) => void;
}

// An ML-DSA-65 signature is 4412 Base64 characters. The others are short and fixed in form.
const headerLimits = { Signature: 4608, 'Signature-Input': 1024, 'Content-Digest': 128 };
const withinLimits = (headers: Headers) => Object.entries(headerLimits)
  .every(([name, limit]) => (headers.get(name)?.length ?? 0) <= limit);
const opaque = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);

/** Payload of 1 to 2048 bytes and a 64-byte signature. Repeated headers arrive joined
 * by a comma, which this form cannot contain. */
function hostEvidence(headers: Headers): HypervHostEvidence | null {
  const match = /^([A-Za-z0-9_-]{2,2731})\.([A-Za-z0-9_-]{86})$/.exec(headers.get(hostEvidenceHeader) ?? '');
  try { return match && { payload: base64urlDecode(match[1]!), signature: base64urlDecode(match[2]!) }; } catch { return null; }
}
const json = (body: unknown, status: number) => Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });

/** States that no IAT was requested. The network may deliver one request twice and
 * return only the second answer, so this is limited to refusals decided by the
 * message alone, which every copy gets. A used challenge, a lost race, an expired
 * signature or a removed registration may follow an issuance by the first copy. */
const notRequested = () => json({ issuance: 'not-requested' }, 400);
/** The challenge was used up by the wait for the Human, in place of a claim, so it can
 * never lead to an IAT. Copies of the request still get 409. The guest does not resend. */
const confirmationRequired = () => json({ issuance: 'confirmation-required' }, 403);
/** Known results after the claim are a 5xx: the attempt is used, and an IAT that was
 * withheld was still issued, and its revocation may have failed. */
const refusals: Record<Exclude<HypervDirectResult['status'], 'delivered' | 'confirmation-required'>, number> =
  { rejected: 409, cancelled: 502, withheld: 502, failed: 502, unknown: 502, unavailable: 503 };

/** The guest's requests authenticate themselves; no CLI Session is involved. Errors
 * are dropped, not logged, since they may quote proofs or tokens. */
export function createHypervGuestHandlers(deps: HypervGuestDependencies) {
  const guarded = (run: (request: Request, config: SignatureConfig, now: number) => Promise<Response>,
    malformed = () => problem(400)) =>
    async (request: Request): Promise<Response> => {
      try {
        if (request.method !== 'POST') return problem(405, undefined, { Allow: 'POST' });
        const config = signatureConfig(deps.signature), now = deps.now();
        if (!config || config.clockSkewSeconds > maxSkew || !Number.isSafeInteger(now) || now < 0) return problem(503);
        return withinLimits(request.headers) ? await run(request, config, now) : malformed();
      } catch { return problem(503); }
    };
  return {
    challenge: guarded(async (request, config, now) => {
      const verified = await verifyHypervChallengeRequest(deps.database, request, config, now, hypervGuestUses.challenge);
      if (verified.status !== 'verified') return problem(401);
      const issued = await deps.authority.challenge(verified.value, now);
      return issued ? json({ challenge: issued.challenge, expiresAt: issued.expiresAt }, 201) : problem(409);
    }),
    credential: guarded(async (request, config, now) => {
      const evidence = hostEvidence(request.headers);
      const received = evidence && await guestSnapshot(request, config.publicOrigin + hypervGuestUses.credential.path);
      if (!received) return notRequested();
      let document;
      try { document = guestDocument(received.body, hypervGuestUses.credential.purpose, ['host', 'guest', 'challenge', 'operation']); }
      catch { return notRequested(); }
      if (!document || !opaque(document.challenge)) return notRequested();
      const { challenge } = document, target = await deps.authority.challenged(challenge, now);
      if (!target) return problem(409);
      const verified = await verifyHypervRequest(deps.database, received.snapshot, evidence,
        { status: 'verified', value: { humanId: target.humanId, host: target.host, guest: target.guest, challenge } },
        config, now, hypervGuestUses.credential);
      if (verified.status !== 'verified') return problem(401);
      const work = target.issue(verified.value);
      deps.waitUntil?.(work.catch(() => {}));
      const result = await work;
      if (result.status === 'confirmation-required') return confirmationRequired();
      return result.status === 'delivered'
        ? json({ issuanceId: result.issuanceId, token: result.token.reveal(), expiresAt: result.expiresAt,
          revocation: { target: 'github-installation-access-token' } }, 201)
        : problem(refusals[result.status]);
    }, notRequested),
    revocation: guarded(async (request, config, now) => {
      const authenticated = await authenticateHypervGuest(deps.database, request, config, now, hypervGuestUses.revocation,
        ['issuanceId', 'result']).catch(() => null);
      if (!authenticated) return problem(401);
      const { document: { issuanceId, result }, guest, nonce } = authenticated;
      if (!opaque(issuanceId) || (result !== 'confirmed' && result !== 'failed' && result !== 'unknown')) return problem(400);
      const outcome = await deps.authority.claimRevocation({ guest: guest.id, issuanceId, result, ...nonce }, now);
      return outcome === 'recorded' ? json({ issuanceId, result }, 200) : problem(outcome === 'missing' ? 404 : 409);
    }),
  };
}
