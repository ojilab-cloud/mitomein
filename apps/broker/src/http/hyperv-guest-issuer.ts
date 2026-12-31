import { createDaIssuanceState, issueDaDelegation } from '../domain/da-issuance.js';
import { defaultEnvironmentFreshness } from '../domain/environment-authentication.js';
import { HypervGuestLedger } from '../store/hyperv-guest-ledger.js';
import type { StoreDatabase } from '../store/index.js';
import { issueHypervDirect, type HypervDirectAuthorizer, type HypervDirectIssuance } from './hyperv-direct.js';
import type { HypervGuestAuthority } from './hyperv-guest-authority.js';

/** The product's rule. The host signs what it observed immediately before; that stands
 * for at most the challenge's lifetime of 60 seconds and one use. A logout, stop or
 * restore after the signature goes unnoticed until then, which the Human accepted:
 * the Broker has no source for the current state of the host and claims none.
 * The host also signs when the registered owner's Windows verification started. That
 * must be under 24 hours ago at every step up to delivery. */
export function guestAuthorizer(now: () => number): HypervDirectAuthorizer {
  return async ({ observation: { attestation, request, guest, signatureUntil }, basis: { permit: p }, challenge, policy, checks }) => {
    const { loginGeneration, verifiedAt, observedAt, validUntil } = attestation, at = now();
    if (!Number.isSafeInteger(at) || at < challenge.issuedAt) throw new Error('Clock unavailable');
    if (!loginGeneration || verifiedAt === undefined || verifiedAt > observedAt) return 'rejected';
    // observedAt <= at < until, so the verification was also under 24 hours old when signed.
    const until = Math.min(validUntil, observedAt + defaultEnvironmentFreshness.attestationMaxAge,
      verifiedAt + defaultEnvironmentFreshness.uvMaxAge, challenge.until, signatureUntil);
    if (observedAt > at || until <= at || attestation.host !== p.host || attestation.vm !== guest.vm) return 'rejected';
    const state = createDaIssuanceState({ human: p.humanId, maxTtl: p.maxTtl, now: at },
      { status: 'verified', value: { human: p.humanId, policies: [policy], approvals: [] } });
    const { context } = request.operation;
    const evaluated = issueDaDelegation(state, request.operation, { ...checks, authentication: { status: 'verified',
      value: { context, actor: guest.workload, sessionId: request.challenge, sessionUntil: until, environmentPolicyId: p.id } } });
    // The claimed row keeps this deadline, and the ledger checks it again before GitHub is
    // asked and before delivery. The host itself cannot be asked again here.
    return evaluated.status !== 'issued' ? 'rejected'
      : { until: evaluated.delegation.expiresAt, unchanged: async () => true };
  };
}

/** The product ledger joined to the shared issuer. */
export function createHypervGuestAuthority(database: StoreDatabase,
  deps: HypervDirectIssuance): HypervGuestAuthority {
  const ledger = new HypervGuestLedger(database, deps.provider.now);
  const authorize = guestAuthorizer(deps.provider.now);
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
