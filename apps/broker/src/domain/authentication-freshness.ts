import type { DaIssuanceChecks } from './da-issuance.js';
import type { Evidence } from './policy.js';

type Authentication = Extract<DaIssuanceChecks['authentication'], { status: 'verified' }>['value'];
export interface FreshnessLimits {
  readonly attestationMaxAge: number;
  readonly uvMaxAge: number;
}
export type FreshnessSelection = Partial<FreshnessLimits>;
type Observation<K extends 'attestation' | 'uv'> = {
  readonly kind: K;
  readonly observedAt: number;
  readonly validUntil: number;
};
export interface AuthenticationFreshnessEvidence {
  readonly authentication: Authentication;
  readonly attestation: Observation<'attestation'>;
  readonly uv: Observation<'uv'>;
}
const time = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;
const age = (n: unknown): n is number => typeof n === 'number' && time(n) && n > 0;
const limitsValid = (limits: FreshnessLimits): boolean => age(limits.attestationMaxAge) && age(limits.uvMaxAge);
const selectionValid = (selection: FreshnessSelection): boolean =>
  (!('attestationMaxAge' in selection) || age(selection.attestationMaxAge))
  && (!('uvMaxAge' in selection) || age(selection.uvMaxAge));

/** Internal prototype only. The trusted caller must verify both observations and
 * their applicability to this exact authentication before constructing evidence.
 * This does not authenticate an environment or establish a UV reuse scope. */
export function evaluateAuthenticationFreshness(now: number,
  evidence: Evidence<AuthenticationFreshnessEvidence>, policy: FreshnessLimits,
  selection: FreshnessSelection | null): DaIssuanceChecks['authentication'] {
  const unavailable = (): DaIssuanceChecks['authentication'] => ({ status: 'unavailable', reason: 'Authentication freshness not established' });
  if (!time(now) || !limitsValid(policy) || (selection !== null && !selectionValid(selection))
    || evidence.status !== 'verified') return unavailable();
  const { authentication, attestation, uv } = evidence.value;
  if (attestation.kind !== 'attestation' || uv.kind !== 'uv' || !time(authentication.sessionUntil)) return unavailable();
  const deadline = (observation: Observation<'attestation' | 'uv'>, maxAge: number): number | null => {
    if (!time(observation.observedAt) || !time(observation.validUntil) || observation.observedAt > now
      || observation.validUntil <= observation.observedAt || !time(observation.observedAt + maxAge)) return null;
    return Math.min(observation.validUntil, observation.observedAt + maxAge);
  };
  const attestationUntil = deadline(attestation, Math.min(policy.attestationMaxAge, selection?.attestationMaxAge ?? Infinity));
  const uvUntil = deadline(uv, Math.min(policy.uvMaxAge, selection?.uvMaxAge ?? Infinity));
  if (attestationUntil === null || uvUntil === null) return unavailable();
  const sessionUntil = Math.min(authentication.sessionUntil, attestationUntil, uvUntil);
  if (sessionUntil <= now) return unavailable();
  return { status: 'verified', value: structuredClone({ ...authentication, sessionUntil }) };
}
