import { createAssertionVerifier, type Condition, type Permission, type TrustedIssuer } from '../domain/delegation-assertion.js';
import { authorizeExercise, checkPresentation, type AuthorizedExercise, type ConfirmedApproval,
  type ConsistentPresentation, type EffectiveAuthority } from '../domain/delegated-exercise.js';
import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from '../store/index.js';
import { PresentationRefusalStore, type RefusalReason } from '../store/presentation-refusals.js';
import { PresentationReplayStore } from '../store/presentation-replay.js';
import { verifyPresentation, type AuthenticatedPresentation, type PresentationMessage } from './delegation-presentation.js';

/** This verifier's own settings; nothing here may come from a request. */
export interface DelegationVerifierSettings {
  /** The exact URL that presentations are sent to. */
  readonly url: string;
  readonly audience: string;
  readonly trusted: readonly TrustedIssuer[];
  /** Shared by every verifier of `audience`. */
  readonly database: StoreDatabase;
  /** Unix seconds. */
  readonly now: () => number;
  /** Anything but true, such as for an unknown type, refuses. */
  readonly holds: (condition: Condition, rprv?: string) => boolean | undefined;
}

export interface ExerciseEvidence {
  readonly authority: Evidence<EffectiveAuthority>;
  readonly approvals: readonly ConfirmedApproval[];
}

/** Records that the claim for `integration` did not start issuing. Rejects when not recorded. */
export type RefuseClaim = (reason: Extract<RefusalReason, 'claim-refused' | 'claim-failed'>, integration: string) => Promise<void>;

/** 401: not signed as required. 403: not delegated, held or approved. 409: a replay.
 * 503: the Provider's rules could not be confirmed. */
export type ExerciseResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly status: 401 | 403 | 409 | 503 };

/** Carries one presentation through to one payout. The authorization is given only to
 * `payOut`, at most once and right after the final check, and is never returned, so it
 * cannot be kept for a request that the presenter did not sign.
 *
 * `gather` confirms the Provider's rules and required approvals for this request now. Its
 * `requested` must be what the Provider's rules were really asked, not a copy made later.
 * `stillAuthorized` repeats the final decision on the same evidence with a new `now`. Issuing
 * takes time, so `payOut` passes it to `deliverCredential`, which asks again before handing over.
 * A presentation stays used even when a later step refuses or throws. An exception after
 * that leaves the outcome unknown, so never repeat the call automatically.
 *
 * Whatever ends a used presentation before `payOut` is recorded with its basis. `payOut` records
 * the same with `refuseClaim` while it has not claimed. A refusal that cannot be recorded
 * rejects instead of answering, and never pays out. */
export async function createDelegationVerifier({ url, audience, trusted, database, now, holds }: DelegationVerifierSettings) {
  const verifyAssertion = await createAssertionVerifier(audience, trusted);
  const replays = new PresentationReplayStore(database);
  const refusals = new PresentationRefusalStore(database);

  return async <T>(message: PresentationMessage,
    gather: (presented: ConsistentPresentation, requested: readonly Permission[]) => Promise<ExerciseEvidence>,
    payOut: (exercise: AuthorizedExercise, presentation: AuthenticatedPresentation, stillAuthorized: () => boolean,
      refuseClaim: RefuseClaim) => Promise<T>): Promise<ExerciseResult<T>> => {
    const presentation = await verifyPresentation(url, message);
    if (!presentation) return { ok: false, status: 401 };
    const { request, presenterKeyThumbprint, nonce, expiresAt } = presentation;
    const assertions = await Promise.all(request.assertions.map(verifyAssertion));
    if (assertions.includes(null)) return { ok: false, status: 401 };
    const presented = checkPresentation(now(), presentation, assertions, holds);
    if (!presented) return { ok: false, status: 403 };
    if (!await replays.consume({ audience, presenterKeyThumbprint, nonce, expiresAt })) return { ok: false, status: 409 };

    const refuse = async (reason: RefusalReason, at: number, evidence: ExerciseEvidence | null, integration: string | null = null) => {
      if (!await refusals.record({ presentation: { audience, presenterKeyThumbprint, nonce, expiresAt }, presented, requested: request.permissions, reason,
        evidence: evidence?.authority.status === 'verified' ? { authority: evidence.authority.value, approvals: evidence.approvals } : null,
        integration }, at)) throw new Error('Refusal not recorded');
    };
    let evidence: ExerciseEvidence;
    let decidedAt: number;
    let exercise: AuthorizedExercise | null;
    const decide = (at: number) => authorizeExercise(at, presentation, assertions, holds, evidence.authority, evidence.approvals);
    try {
      evidence = await gather(presented, request.permissions);
      // Time has passed since the first check, so everything is decided again with a new `now`.
      decidedAt = now();
      exercise = decide(decidedAt);
    } catch (error) {
      // The first error is the one to report, and its text may carry Provider details.
      try { await refuse('evaluation-failed', now(), null); } catch { /* Refused all the same. */ }
      throw error;
    }
    if (evidence.authority.status !== 'verified') {
      await refuse('rules-unavailable', decidedAt, null);
      return { ok: false, status: 503 };
    }
    if (!exercise) {
      await refuse('not-authorized', decidedAt, evidence);
      return { ok: false, status: 403 };
    }
    return { ok: true, value: await payOut(exercise, presentation, () => decide(now()) !== null,
      (reason, integration) => refuse(reason, now(), evidence, integration)) };
  };
}
