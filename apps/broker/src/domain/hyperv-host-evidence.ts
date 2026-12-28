import type { EnvironmentEvidence } from './environment-authentication.js';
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
const nonempty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
const time = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

/** Internal synthetic prototype, not host registration or TPM verification.
 * Payload is UTF-8 JSON [domain, host, requestDigest, challenge, vm, runGeneration,
 * workload, presenterKeyRef, observedAt, validUntil]; signature is P1363 r || s.
 * Success authenticates the observation only. Current state and freshness remain
 * mandatory in EnvironmentDaIssuer; challenge consumption belongs to its verifier. */
export async function verifyHypervHostEvidence(received: HypervHostEvidence,
  registeredHost: Evidence<RegisteredHypervHost>, request: Evidence<HypervHostRequestBinding>):
  Promise<Evidence<EnvironmentEvidence['attestation']>> {
  const unavailable = (): Evidence<EnvironmentEvidence['attestation']> =>
    ({ status: 'unavailable', reason: 'Host observation not authenticated' });
  try {
    // The async crypto operation and subsequent interpretation must see one snapshot.
    const payload = new Uint8Array(received.payload), signature = new Uint8Array(received.signature);
    if (registeredHost.status !== 'verified' || request.status !== 'verified') return unavailable();
    const host = registeredHost.value.host, publicKey = new Uint8Array(registeredHost.value.publicKey);
    const binding = { ...request.value };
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
      workload, presenterKeyRef, observedAt, validUntil } };
  } catch { return unavailable(); }
}
