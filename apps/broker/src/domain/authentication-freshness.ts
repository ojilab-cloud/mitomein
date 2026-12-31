import type { Evidence } from './policy.js';

export interface FreshnessLimits {
  readonly attestationMaxAge: number;
  readonly uvMaxAge: number;
}
export type FreshnessSelection = Partial<FreshnessLimits>;
export interface FreshnessObservation {
  readonly observedAt: number;
  readonly validUntil: number;
}
export interface FreshnessEvidence {
  readonly attestation: FreshnessObservation;
  readonly uv: FreshnessObservation;
}
const defaults: FreshnessLimits = { attestationMaxAge: 300, uvMaxAge: 86400 };

const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
const age = (n: unknown): n is number => typeof n === 'number' && time(n) && n > 0;
const selectionValid = (selection: FreshnessSelection): boolean =>
  (!('attestationMaxAge' in selection) || age(selection.attestationMaxAge))
  && (!('uvMaxAge' in selection) || age(selection.uvMaxAge));

/** Time arithmetic only: success is the earlier deadline of the two observations,
 * not authentication or permission. The caller must already have verified both
 * observations. Policy and user limits can only tighten the defaults. */
export function evaluateAuthenticationFreshness(now: number, evidence: Evidence<FreshnessEvidence>,
  policy: FreshnessSelection, selection: FreshnessSelection | null): Evidence<{ readonly validUntil: number }> {
  const unavailable = { status: 'unavailable', reason: 'Authentication freshness not established' } as const;
  if (!time(now) || !selectionValid(policy) || (selection !== null && !selectionValid(selection))
    || evidence.status !== 'verified') return unavailable;
  const deadline = ({ observedAt, validUntil }: FreshnessObservation, limit: keyof FreshnessLimits): number | null => {
    const maxAge = Math.min(defaults[limit], policy[limit] ?? Infinity, selection?.[limit] ?? Infinity);
    if (!time(observedAt) || !time(validUntil) || observedAt > now
      || validUntil <= observedAt || !time(observedAt + maxAge)) return null;
    return Math.min(validUntil, observedAt + maxAge);
  };
  const attestationUntil = deadline(evidence.value.attestation, 'attestationMaxAge');
  const uvUntil = deadline(evidence.value.uv, 'uvMaxAge');
  if (attestationUntil === null || uvUntil === null) return unavailable;
  const validUntil = Math.min(attestationUntil, uvUntil);
  return validUntil <= now ? unavailable : { status: 'verified', value: { validUntil } };
}
