import type { HypervDirectChallengeRequest, SignedNonce } from '../store/hyperv-direct.js';
import type { HypervDirectResult } from './hyperv-direct.js';
import type { RegisteredObservation } from './hyperv-request.js';

/** What the recipient says GitHub answered to its own revocation request. The Broker
 * did not observe it: never merge it with a revocation the Broker made or confirmed. */
export interface HypervGuestRevocationClaim extends SignedNonce {
  /** The registration whose key signed this claim, current when it was verified. */
  readonly guest: string;
  readonly issuanceId: string;
  readonly result: 'confirmed' | 'failed' | 'unknown';
}

/** The product ledger and issuer. The #128 trial must not stand in for it: that
 * reads a test-only permit view. Any thrown error
 * means the outcome is unknown and is answered with a 5xx.
 *
 * `verifiedAt` is the clock used to verify the signature. The ledger reads its own
 * clock again, and refuses when that went back or reached `signatureUntil`. */
export interface HypervGuestAuthority {
  /** Checks the current permit, consumes the nonce and creates the challenge in one
   * statement. Null only if nothing was recorded. */
  challenge(request: HypervDirectChallengeRequest, verifiedAt: number): Promise<{ readonly challenge: string; readonly expiresAt: number } | null>;

  /** Looks up an untrusted challenge without consuming it. */
  challenged(challenge: string, now: number): Promise<HypervGuestChallenged | null>;

  /** In one transaction, consumes the nonce and records the claim. It requires an IAT
   * delivered to this same guest registration, which must still be current; its
   * permit may have ended. Nonces are separate from those of `challenge`.
   * - recorded: first claim, or a new signature repeating the recorded result
   * - conflict: another result is recorded
   * - replayed: this nonce was already consumed, or the clock refuses it
   * - missing: no such delivery to this guest
   * Only `recorded` changes anything. */
  claimRevocation(claim: HypervGuestRevocationClaim, verifiedAt: number): Promise<'recorded' | 'conflict' | 'replayed' | 'missing'>;
}

export interface HypervGuestChallenged {
  readonly humanId: string;
  readonly host: string;
  readonly guest: string;
  /** Claims and issues once, on the basis of the row found by this lookup.
   * `confirmation-required` means that the wait for the Human was recorded and used the
   * challenge up, so that no call for it can issue.
   * `rejected` is allowed only if this call never asked GitHub for an IAT. Another
   * call for the same challenge may have, so the guest is not told that none exists.
   * `issuanceId` must be 32 random bytes in Base64url. */
  issue(observation: RegisteredObservation): Promise<HypervDirectResult>;
}
