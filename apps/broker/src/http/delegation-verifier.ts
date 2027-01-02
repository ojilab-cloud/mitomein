import { createAssertionVerifier, type Condition, type Permission, type TrustedIssuer } from '../domain/delegation-assertion.js';
import { authorizeExercise, checkPresentation, type AuthorizedExercise, type ConfirmedApproval,
  type ConsistentPresentation, type EffectiveAuthority } from '../domain/delegated-exercise.js';
import type { Evidence } from '../domain/policy.js';
import type { StoreDatabase } from '../store/index.js';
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
  readonly holds: (condition: Condition) => boolean | undefined;
}

export interface ExerciseEvidence {
  readonly authority: Evidence<EffectiveAuthority>;
  readonly approvals: readonly ConfirmedApproval[];
}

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
 * that leaves the outcome unknown, so never repeat the call automatically. */
export async function createDelegationVerifier({ url, audience, trusted, database, now, holds }: DelegationVerifierSettings) {
  const verifyAssertion = await createAssertionVerifier(audience, trusted);
  const replays = new PresentationReplayStore(database);

  return async <T>(message: PresentationMessage,
    gather: (presented: ConsistentPresentation, requested: readonly Permission[]) => Promise<ExerciseEvidence>,
    payOut: (exercise: AuthorizedExercise, presentation: AuthenticatedPresentation, stillAuthorized: () => boolean) => Promise<T>): Promise<ExerciseResult<T>> => {
    const presentation = await verifyPresentation(url, message);
    if (!presentation) return { ok: false, status: 401 };
    const { request, presenterKeyThumbprint, nonce, expiresAt } = presentation;
    const assertions = await Promise.all(request.assertions.map(verifyAssertion));
    if (assertions.includes(null)) return { ok: false, status: 401 };
    const presented = checkPresentation(now(), presentation, assertions, holds);
    if (!presented) return { ok: false, status: 403 };
    if (!await replays.consume({ audience, presenterKeyThumbprint, nonce, expiresAt })) return { ok: false, status: 409 };

    const { authority, approvals } = await gather(presented, request.permissions);
    if (authority.status !== 'verified') return { ok: false, status: 503 };
    // Time has passed since the first check, so everything is decided again with a new `now`.
    const decide = () => authorizeExercise(now(), presentation, assertions, holds, authority, approvals);
    const exercise = decide();
    if (!exercise) return { ok: false, status: 403 };
    return { ok: true, value: await payOut(exercise, presentation, () => decide() !== null) };
  };
}
