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
/** Only v3 binds Windows user verification to the signed request. */
export type HypervHostEvidenceVersion = 'v1' | 'v3';
export interface HypervHostObservation {
  readonly kind: 'attestation';
  readonly host: string;
  readonly vm: string;
  /** v3 only. An opaque name for one host logon that the host service forgets when that
   * logon ends. Not a secret, and only what held when the host signed. */
  readonly loginGeneration?: string;
  /** Start of the successful Windows verification, in Unix seconds. */
  readonly verifiedAt?: number;
  readonly workload: string;
  readonly presenterKeyRef: string;
  readonly observedAt: number;
  readonly validUntil: number;
  readonly requestBinding: HypervHostRequestBinding;
}
const nonempty = (value: unknown): value is string => typeof value === 'string' && value.length > 0;
/** Exactly 32 bytes in canonical Base64url: the last character carries only four bits. */
const generation = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(value);
const time = (value: unknown): value is number => typeof value === 'number' && Number.isSafeInteger(value) && value >= 0;

/** Payload is UTF-8 JSON [domain, host, requestDigest, challenge, vm, workload,
 * presenterKeyRef, observedAt, validUntil]; v3 adds loginGeneration and verifiedAt after vm.
 * The signature is P1363 r || s. An omitted version means the
 * trial's v1, whose result has no loginGeneration and so cannot serve the product.
 * Success authenticates the observation only, not a DA request. Current state and
 * freshness remain mandatory; challenge consumption belongs to its verifier. */
export async function verifyHypervHostEvidence(received: HypervHostEvidence,
  registeredHost: Evidence<RegisteredHypervHost>, request: Evidence<HypervHostRequestBinding>,
  version: HypervHostEvidenceVersion = 'v1'): Promise<Evidence<HypervHostObservation>> {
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
    if (!Array.isArray(decoded) || (version !== 'v1' && version !== 'v3') || decoded.length !== (version === 'v3' ? 11 : 9)) return unavailable();
    const [domain, claimedHost, requestDigest, challenge, vm]: unknown[] = decoded;
    const [workload, presenterKeyRef, observedAt, validUntil]: unknown[] = decoded.slice(-4);
    if (domain !== `mitomein-hyperv-host-evidence-${version}` || claimedHost !== host
      || requestDigest !== binding.requestDigest || challenge !== binding.challenge
      || workload !== binding.workload || presenterKeyRef !== binding.presenterKeyRef
      || !nonempty(vm) || !nonempty(workload) || !nonempty(presenterKeyRef)
      || !time(observedAt) || !time(validUntil)) return unavailable();
    const value = { kind: 'attestation' as const, host, vm, workload, presenterKeyRef, observedAt, validUntil, requestBinding: binding };
    if (version === 'v1') return { status: 'verified', value };
    const loginGeneration: unknown = decoded[5], verifiedAt: unknown = decoded[6];
    if (!generation(loginGeneration) || !time(verifiedAt) || verifiedAt > observedAt) return unavailable();
    return { status: 'verified', value: { ...value, loginGeneration, verifiedAt } };
  } catch { return unavailable(); }
}

export type HypervRequestAttestation = EnvironmentEvidence['attestation'] & Pick<HypervHostObservation, 'loginGeneration' | 'verifiedAt'>;

/** DA adapter over the shared raw-byte verifier. Keep a separate operation
 * snapshot so mutating the caller's packet cannot retarget an authenticated result. */
export async function verifyHypervHostRequestEvidence(received: HypervHostEvidence,
  registeredHost: Evidence<RegisteredHypervHost>, request: Evidence<HypervDaRequestBinding>,
  version: HypervHostEvidenceVersion = 'v1'): Promise<Evidence<HypervRequestAttestation>> {
  if (request.status !== 'verified') return { status: 'unavailable', reason: 'Request not authenticated' };
  const binding = structuredClone(request.value);
  const result = await verifyHypervHostEvidence(received, registeredHost, { status: 'verified', value: binding }, version);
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
