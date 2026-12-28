import { verifyGuestRegistrationPoP } from '../../apps/broker/src/domain/hyperv-guest-registration-pop.ts';
import { verifyResponse } from './verify-trial.mjs';

/** Prepare only: no transport, retries, logging, persistence, or enrollment. */
export async function prepareGuestLink(packet, context, guestThumbprint) {
  const snapshot = structuredClone(packet);
  const pop = await verifyGuestRegistrationPoP(snapshot, context);
  if (!pop || typeof guestThumbprint !== 'string' || pop.thumbprint !== guestThumbprint)
    throw new Error('Guest registration possession or independently expected key rejected');
  // Hash the exact canonical Base64url strings, not decoded bytes or packet metadata.
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify([
    'mitomein-hyperv-guest-link-trial-v1', snapshot.payload, snapshot.signature,
  ])));
  const challenge = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('');
  return { challenge, pop };
}

/** Observation and PoP jointly establish only a trial digest/VM correspondence. */
export async function verifyGuestLink(packet, context, guestThumbprint, response, fingerprint) {
  const expected = { ...context };
  const { challenge, pop } = await prepareGuestLink(packet, expected, guestThumbprint);
  const observation = await verifyResponse(response, fingerprint, challenge, expected.now);
  if (observation.vm !== pop.vm) throw new Error('Observed VM does not match the registration PoP');
  return { result: 'trial-guest-link-verified', vm: pop.vm, uidClaim: pop.uid, workload: pop.workload,
    guestThumbprint: pop.thumbprint, observedAt: observation.observedAt,
    validUntil: Math.min(expected.expiresAt, observation.observedAt + 60),
    presenterPossessionVerified: true, hostObservedUid: false, relayExcluded: false,
    humanApprovalVerified: false, productRegistration: false, tpmProvenanceVerified: false };
}
