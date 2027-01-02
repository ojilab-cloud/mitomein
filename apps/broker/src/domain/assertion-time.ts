/** Mitomein's initial settings in seconds. Issuer and verifier limits are independent:
 * docs/contracts/delegation/authority.html#mitomein-lifetimes */
const ASSERTION_DEFAULT_LIFETIME = 300;
const ASSERTION_MAX_LIFETIME = 600;
const ASSERTION_MAX_AGE = 300;
const POP_MAX_LIFETIME = 60;

const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/** The `exp` to sign, or null when no assertion may be issued. All times are Unix seconds.
 * `basisDeadlines` holds the deadline of every basis adopted for this Permission;
 * null is an adopted basis without a deadline, and an empty list means no basis. */
export function assertionExpiresAt(issuedAt: number, basisDeadlines: readonly (number | null)[],
  lifetime: number = ASSERTION_DEFAULT_LIFETIME): number | null {
  const deadlines = basisDeadlines.filter(deadline => deadline !== null);
  if (!time(issuedAt) || !time(lifetime) || lifetime > ASSERTION_MAX_LIFETIME
    || basisDeadlines.length === 0 || !deadlines.every(time)) return null;
  const expiresAt = Math.min(issuedAt + lifetime, ...deadlines);
  return time(expiresAt) && expiresAt > issuedAt ? expiresAt : null;
}

/** Time checks only, on values whose signatures the caller has already verified.
 * Call at presentation and again, with a fresh `now`, immediately before the payout.
 * The assertion is limited by its age, the proof of possession by its whole lifetime;
 * neither future times nor expired ones get any clock allowance. */
export function proofTimesAccepted(now: number,
  assertion: { readonly issuedAt: number; readonly expiresAt: number },
  pop: { readonly createdAt: number; readonly expiresAt: number }): boolean {
  return [now, assertion.issuedAt, assertion.expiresAt, pop.createdAt, pop.expiresAt].every(time)
    && assertion.issuedAt <= now && now < assertion.expiresAt && now - assertion.issuedAt < ASSERTION_MAX_AGE
    && pop.createdAt <= now && now < pop.expiresAt && pop.expiresAt - pop.createdAt <= POP_MAX_LIFETIME;
}
