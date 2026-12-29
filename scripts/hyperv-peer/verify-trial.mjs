import { verifyHypervHostEvidence } from '../../apps/broker/src/domain/hyperv-host-evidence.ts';

const verified = (value) => ({ status: 'verified', value });
const bindingFor = (challenge) => ({ requestDigest: 'synthetic-request-digest', challenge,
  workload: 'synthetic-workload', presenterKeyRef: 'synthetic-presenter-key' });
const hex = (bytes) => Array.from(new Uint8Array(bytes), b => b.toString(16).padStart(2, '0')).join('');
const sha256 = async (bytes) => hex(await crypto.subtle.digest('SHA-256', bytes));

function decode(value, length) {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    throw new Error('Invalid base64 response');
  const bytes = Uint8Array.from(atob(value), c => c.charCodeAt(0));
  if ((length !== undefined && bytes.length !== length) || bytes.length === 0 || bytes.length > 2048)
    throw new Error('Invalid response length');
  return bytes;
}

/** Pure trial verification. The pin must come from an independent operator channel. */
export async function verifyResponse(response, fingerprint, challenge, now = Math.floor(Date.now() / 1000)) {
  if (!/^[0-9a-f]{64}$/.test(fingerprint) || !/^[0-9a-f]{64}$/.test(challenge)
    || !Number.isSafeInteger(now) || now < 0)
    throw new Error('Expected a lowercase SHA-256 fingerprint and a fresh challenge');
  if (typeof response !== 'string' || new TextEncoder().encode(response).length > 4096) throw new Error('Oversized response');
  const envelope = JSON.parse(response);
  const publicKey = decode(envelope.publicKey, 65);
  if (publicKey[0] !== 4 || await sha256(publicKey) !== fingerprint)
    throw new Error('Independent public-point fingerprint does not match');
  const received = { payload: decode(envelope.payload), signature: decode(envelope.signature, 64) };
  const registered = verified({ host: 'synthetic-probe-host', publicKey });
  const binding = bindingFor(challenge);
  const result = await verifyHypervHostEvidence(received, registered, verified(binding));
  if (result.status !== 'verified') throw new Error('Signed trial observation rejected');
  const value = result.value;
  if (!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(value.vm)
    || value.vm === '00000000-0000-0000-0000-000000000000'
    || value.runGeneration !== 'synthetic-run-generation'
    || value.validUntil !== value.observedAt + 60 || value.observedAt > now + 5 || value.validUntil <= now)
    throw new Error('Unexpected trial fields or expired observation; check both clocks');
  const changed = new Uint8Array(received.payload);
  changed[0] ^= 1;
  if ((await verifyHypervHostEvidence({ ...received, payload: changed }, registered, verified(binding))).status !== 'unavailable')
    throw new Error('Modified payload accepted');
  const otherChallenge = (challenge[0] === '0' ? '1' : '0') + challenge.slice(1);
  if ((await verifyHypervHostEvidence(received, registered, verified({ ...binding, challenge: otherChallenge }))).status !== 'unavailable')
    throw new Error('Wrong challenge accepted');
  return { result: 'trial-pinned-observation-verified', vm: value.vm, observedAt: value.observedAt,
    modifiedPayloadRejected: true, wrongChallengeRejected: true, syntheticIdentityAndGeneration: true,
    presenterPossessionVerified: false, productRegistration: false, tpmProvenanceVerified: false };
}
