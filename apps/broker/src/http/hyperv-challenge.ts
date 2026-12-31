import type { StoreDatabase } from '../store/index.js';
import { signatureConfig } from '../config/signature.js';
import { daString } from '../domain/da-assertion.js';
import type { Evidence } from '../domain/policy.js';
import type { HypervDirectChallengeRequest } from '../store/hyperv-direct.js';
import { authenticateHypervGuest, type HypervGuestUse } from './hyperv-request.js';

/** Internal #98 trial only; no route is registered in the deployed Broker. */
export const hypervChallengeTrial: HypervGuestUse = Object.freeze({ path: '/__trial/hyperv/challenge', purpose: 'mitomein-hyperv-challenge-trial-v1' });

/** Authenticates which permission a registered guest key asks a challenge for.
 * This proves neither the permission nor freshness: the store checks and consumes
 * both in one statement. It is not evidence of the VM, host, Human or UV. */
export async function verifyHypervChallengeRequest(db: StoreDatabase, request: Request, configuration: unknown,
  now: number, use: HypervGuestUse): Promise<Evidence<HypervDirectChallengeRequest>> {
  const unavailable = (): Evidence<HypervDirectChallengeRequest> => ({ status: 'unavailable', reason: 'Challenge request not authenticated' });
  try {
    const config = signatureConfig(configuration);
    if (!config) return unavailable();
    const authenticated = await authenticateHypervGuest(db, request, config, now, use, ['permitId']);
    if (!authenticated) return unavailable();
    const { document: { permitId }, guest, nonce } = authenticated;
    if (!daString(permitId)) return unavailable();
    return { status: 'verified', value: { permitId, humanId: guest.humanId, host: guest.host, guest: guest.id, ...nonce } };
  } catch { return unavailable(); }
}
