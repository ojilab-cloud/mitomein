import { HypervGuestLedger } from '../store/hyperv-guest-ledger.js';
import type { StoreDatabase } from '../store/index.js';
import { issueHypervDirect, type HypervDirectIssuance } from './hyperv-direct.js';
import type { HypervGuestAuthority } from './hyperv-guest-authority.js';

/** The product ledger joined to the shared issuer. No configuration builds one yet:
 * the environment port has no product implementation, and must never be replaced by
 * a constant, by values the guest sent, or by the signed host evidence alone. */
export function createHypervGuestAuthority(database: StoreDatabase, deps: HypervDirectIssuance): HypervGuestAuthority {
  const ledger = new HypervGuestLedger(database, deps.provider.now);
  return {
    challenge: (request, verifiedAt) => ledger.challenge(request, verifiedAt),
    claimRevocation: (claim, verifiedAt) => ledger.claimRevocation(claim, verifiedAt),
    async challenged(challenge, now) {
      const found = await ledger.challenged(challenge, now);
      if (!found) return null;
      const { humanId, host, guest } = found.basis.permit;
      return { humanId, host, guest,
        issue: observation => issueHypervDirect(deps, ledger, { ...found, challenge, at: now }, observation) };
    },
  };
}
