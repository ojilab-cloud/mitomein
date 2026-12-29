import { base64urlEncode } from '@mitomein/base64url';
import { computeDigest } from '@mitomein/digest-fields';
import { signatureConfig } from '../config/signature.js';
import { daString } from '../domain/da-assertion.js';
import type { Evidence } from '../domain/policy.js';
import type { HypervDirectChallengeRequest } from '../store/hyperv-direct.js';
import { HypervRegistry } from '../store/hyperv-registry.js';
import { trialDocument, trialSnapshot } from './hyperv-request.js';
import { verifyProfile, verifyWithKey } from './signature.js';

/** Internal #98 trial only; no route is registered in the deployed Broker. */
export const hypervChallengeTrial = Object.freeze({ path: '/__trial/hyperv/challenge', purpose: 'mitomein-hyperv-challenge-trial-v1' });

// Bound retention independently of the currently selected tolerance. Raising
// this ceiling requires a new replay domain, not a configuration change.
const maxTrialSkew = 30;

/** Authenticates which permission a registered guest key asks a challenge for.
 * The IDs only select the current registration until its key verifies them. This
 * proves neither the permission nor freshness: the store checks and consumes both
 * in one statement. It is not evidence of the VM, host, Human or UV. */
export async function verifyHypervChallengeRequest(db: D1Database, request: Request, configuration: unknown,
  now: number): Promise<Evidence<HypervDirectChallengeRequest>> {
  const unavailable = (): Evidence<HypervDirectChallengeRequest> => ({ status: 'unavailable', reason: 'Challenge request not authenticated' });
  try {
    const config = signatureConfig(configuration);
    if (!config || config.clockSkewSeconds > maxTrialSkew) return unavailable();
    const received = await trialSnapshot(request, config.publicOrigin + hypervChallengeTrial.path);
    if (!received) return unavailable();
    const { snapshot, body } = received, profile = verifyProfile(snapshot, config, now);
    if (!profile.ok) return unavailable();
    const decoded = trialDocument(body, hypervChallengeTrial.purpose, ['permitId', 'humanId', 'host', 'guest']);
    if (!decoded) return unavailable();
    const { permitId, humanId, host, guest } = decoded, { selected } = profile;
    if (!daString(permitId) || !daString(humanId) || !daString(host) || !daString(guest)) return unavailable();
    const pair = await HypervRegistry.resolvePair(db, humanId, host, guest);
    if (pair.status !== 'verified' || pair.value.guest.presenterKeyRef !== selected.keyId
      || !(await verifyWithKey(snapshot, selected, pair.value.guest.publicJwk)).ok) return unavailable();
    return { status: 'verified', value: { permitId, humanId, host, guest, signatureUntil: selected.retainUntil,
      nonceUntil: selected.retainUntil - config.clockSkewSeconds + maxTrialSkew,
      nonceHash: base64urlEncode(await computeDigest('sha-256', new TextEncoder().encode(selected.nonce))) } };
  } catch { return unavailable(); }
}
