import type { EnvironmentEvidence } from './environment-authentication.js';
import type { DaIssueRequest } from './da-issuance.js';
import type { Evidence } from './policy.js';

export interface HypervHostEvidence {
  readonly payload: Uint8Array;
  readonly signature: Uint8Array;
}
export interface RegisteredHypervHost {
  readonly host: string;
  /** Web Crypto raw P-256 public point: 0x04 || X || Y (65 bytes). */
  readonly publicKey: Uint8Array;
}
/** Supplied by the existing request/challenge and presenter possession verifier. */
export interface HypervHostRequestBinding {
  readonly requestDigest: string;
  readonly challenge: string;
  readonly workload: string;
  readonly presenterKeyRef: string;
}
/** Trusted request verifier associates the complete operation with its digest,
 * challenge and delegatee's own proven key. No CLI Session is required. */
export interface HypervDaRequestBinding extends HypervHostRequestBinding {
  readonly operation: DaIssueRequest;
}
export interface HypervHostObservation {
  readonly kind: 'attestation';
  readonly host: string;
  readonly vm: string;
  readonly runGeneration: string;
  readonly workload: string;
  readonly presenterKeyRef: string;
  readonly observedAt: number;
  readonly validUntil: number;
  readonly requestBinding: HypervHostRequestBinding;
}
const nonempty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const time = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

/** Internal synthetic prototype, not host registration or TPM verification.
 * Payload is UTF-8 JSON [domain, host, requestDigest, challenge, vm, runGeneration,
 * workload, presenterKeyRef, observedAt, validUntil]; signature is P1363 r || s.
 * Success authenticates the observation only, not a DA request. Current state and
 * freshness remain mandatory; challenge consumption belongs to its verifier. */
export async function verifyHypervHostEvidence(received: HypervHostEvidence,
  registeredHost: Evidence<RegisteredHypervHost>, request: Evidence<HypervHostRequestBinding>):
  Promise<Evidence<HypervHostObservation>> {
  const unavailable = (): Evidence<HypervHostObservation> =>
    ({ status: 'unavailable', reason: 'Host observation not authenticated' });
  try {
    // The async crypto operation and subsequent interpretation must see one snapshot.
    const payload = new Uint8Array(received.payload), signature = new Uint8Array(received.signature);
    if (registeredHost.status !== 'verified' || request.status !== 'verified') return unavailable();
    const host = registeredHost.value.host, publicKey = new Uint8Array(registeredHost.value.publicKey);
    const binding = Object.freeze({ requestDigest: request.value.requestDigest, challenge: request.value.challenge,
      workload: request.value.workload, presenterKeyRef: request.value.presenterKeyRef });
    if (!nonempty(host) || !Object.values(binding).every(nonempty)
      || publicKey.length !== 65 || publicKey[0] !== 4 || signature.length !== 64) return unavailable();
    const key = await crypto.subtle.importKey('raw', publicKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    if (!await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, payload)) return unavailable();
    const decoded: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(payload));
    if (!Array.isArray(decoded) || decoded.length !== 10) return unavailable();
    const [domain, claimedHost, requestDigest, challenge, vm, runGeneration, workload, presenterKeyRef, observedAt, validUntil]: unknown[] = decoded;
    if (domain !== 'mitomein-hyperv-host-evidence-v1' || claimedHost !== host
      || requestDigest !== binding.requestDigest || challenge !== binding.challenge
      || workload !== binding.workload || presenterKeyRef !== binding.presenterKeyRef
      || !nonempty(vm) || !nonempty(runGeneration) || !nonempty(workload) || !nonempty(presenterKeyRef)
      || !time(observedAt) || !time(validUntil)) return unavailable();
    return { status: 'verified', value: { kind: 'attestation', host, vm, runGeneration,
      workload, presenterKeyRef, observedAt, validUntil, requestBinding: binding } };
  } catch { return unavailable(); }
}

/** DA adapter over the shared raw-byte verifier. Keep a separate operation
 * snapshot so mutating the caller's packet cannot retarget an authenticated result. */
export async function verifyHypervHostRequestEvidence(received: HypervHostEvidence,
  registeredHost: Evidence<RegisteredHypervHost>, request: Evidence<HypervDaRequestBinding>):
  Promise<Evidence<EnvironmentEvidence['attestation']>> {
  if (request.status !== 'verified') return { status: 'unavailable', reason: 'Request not authenticated' };
  const binding = structuredClone(request.value);
  const result = await verifyHypervHostEvidence(received, registeredHost, { status: 'verified', value: binding });
  if (result.status !== 'verified') return result;
  // Readonly types do not prevent a JavaScript caller from mutating returned data.
  Object.freeze(binding.operation.context.delegator);
  Object.freeze(binding.operation.context);
  binding.operation.permissions.forEach(Object.freeze);
  Object.freeze(binding.operation.permissions);
  Object.freeze(binding.operation);
  Object.freeze(binding);
  return { status: 'verified', value: Object.freeze({ ...result.value, requestBinding: binding }) };
}
