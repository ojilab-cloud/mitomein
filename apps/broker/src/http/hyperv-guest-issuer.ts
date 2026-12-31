import { createDaIssuanceState, issueDaDelegation } from '../domain/da-issuance.js';
import { defaultEnvironmentFreshness } from '../domain/environment-authentication.js';
import { HypervGuestLedger } from '../store/hyperv-guest-ledger.js';
import type { StoreDatabase } from '../store/index.js';
import { issueHypervDirect, type HypervDirectAuthorizer, type HypervDirectIssuance } from './hyperv-direct.js';
import type { HypervGuestAuthority } from './hyperv-guest-authority.js';

/** Normal UV: the Human's Console WebAuthn, bound to one host logon. The Broker
 * verified it; the generation it names was observed in signed host evidence. */
export interface HypervUserVerification {
  readonly registrationId: string;
  /** When the challenge that first led to the wait was issued. The UV ages from here. */
  readonly startedAt: number;
  readonly acceptedAt: number;
  readonly validUntil: number;
}
export interface HypervLogon {
  readonly humanId: string;
  /** Host registration ID. */
  readonly host: string;
  readonly loginGeneration: string;
}
/** Any exception means the outcome is unknown. */
export interface HypervUserVerificationPort {
  /** The usable UV for exactly this logon, accepted before the challenge was issued. */
  verified(logon: HypervLogon & { readonly challengeIssuedAt: number; readonly now: number }): Promise<HypervUserVerification | null>;
  /** Atomically replaces the unused challenge with a wait for the Human, and uses no
   * issuance attempt. False only if nothing changed. */
  requestConfirmation(request: HypervLogon & { readonly challenge: string; readonly permitId: string; readonly guest: string;
    readonly now: number }): Promise<boolean>;
}

/** The product's rule. The host signs what it observed immediately before; that stands
 * for at most the challenge's lifetime of 60 seconds and one use. A logout, stop or
 * restore after the signature goes unnoticed until then, which the Human accepted:
 * the Broker has no source for the current state of the host and claims none. */
export function guestAuthorizer(uv: HypervUserVerificationPort, now: () => number): HypervDirectAuthorizer {
  return async ({ observation: { attestation, request, guest, signatureUntil }, basis: { permit: p }, challenge, policy, checks }) => {
    const { loginGeneration, observedAt, validUntil } = attestation, at = now();
    if (!Number.isSafeInteger(at) || at < challenge.issuedAt) throw new Error('Clock unavailable');
    const until = Math.min(validUntil, observedAt + defaultEnvironmentFreshness.attestationMaxAge, challenge.until, signatureUntil);
    if (!loginGeneration || observedAt > at || until <= at || attestation.host !== p.host || attestation.vm !== guest.vm) return 'rejected';
    // Everything but UV is settled first: a request that UV could not save must not ask the Human for it.
    const state = createDaIssuanceState({ human: p.humanId, maxTtl: p.maxTtl, now: at },
      { status: 'verified', value: { human: p.humanId, policies: [policy], approvals: [] } });
    const { context } = request.operation;
    const evaluated = issueDaDelegation(state, request.operation, { ...checks, authentication: { status: 'verified',
      value: { context, actor: guest.workload, sessionId: request.challenge, sessionUntil: until, environmentPolicyId: p.id } } });
    if (evaluated.status !== 'issued') return 'rejected';

    const logon = { humanId: p.humanId, host: p.host, loginGeneration };
    const read = async () => {
      const readAt = now(), found = await uv.verified({ ...logon, challengeIssuedAt: challenge.issuedAt, now: readAt });
      // The challenge must be newer than the UV by the Broker's clock, not merely as new.
      return found && found.registrationId && found.startedAt <= found.acceptedAt && found.acceptedAt < challenge.issuedAt
        && found.validUntil <= found.startedAt + defaultEnvironmentFreshness.uvMaxAge && readAt < found.validUntil ? found : null;
    };
    const found = await read();
    if (!found) {
      return await uv.requestConfirmation({ ...logon, challenge: request.challenge, permitId: p.id, guest: p.guest, now: now() })
        ? 'confirmation-required' : 'rejected';
    }
    return { uvRegistrationId: found.registrationId, until: Math.min(evaluated.delegation.expiresAt, found.validUntil),
      // The Broker's own record only. Asking the host again is not possible here.
      unchanged: async () => (await read())?.registrationId === found.registrationId };
  };
}

/** The product ledger joined to the shared issuer. */
export function createHypervGuestAuthority(database: StoreDatabase,
  deps: HypervDirectIssuance & { readonly userVerification: HypervUserVerificationPort }): HypervGuestAuthority {
  const ledger = new HypervGuestLedger(database, deps.provider.now);
  const authorize = guestAuthorizer(deps.userVerification, deps.provider.now);
  return {
    challenge: (request, verifiedAt) => ledger.challenge(request, verifiedAt),
    claimRevocation: (claim, verifiedAt) => ledger.claimRevocation(claim, verifiedAt),
    async challenged(challenge, now) {
      const found = await ledger.challenged(challenge, now);
      if (!found) return null;
      const { humanId, host, guest } = found.basis.permit;
      return { humanId, host, guest,
        issue: observation => issueHypervDirect(deps, ledger, authorize, { ...found, challenge, at: now }, observation) };
    },
  };
}
