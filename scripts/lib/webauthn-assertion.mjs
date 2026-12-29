// Experiment (#187): the checks shared by the virtual-authenticator check and the real-device trial.
// Attestation is not verified, so nothing here proves how a key is protected. Not a product verifier.
import { webcrypto } from 'node:crypto';

const { subtle } = webcrypto;
export const UP = 0x01, UV = 0x04;
export const ES256 = -7, RS256 = -257;
const sha256 = async bytes => new Uint8Array(await subtle.digest('SHA-256', bytes));

// WebAuthn §6.5.5 signs ES256 as DER Ecdsa-Sig-Value, but Web Crypto takes only fixed-width r || s.
export function ecdsaDerToRaw(der) {
  const raw = new Uint8Array(64);
  if (der[0] !== 0x30 || der[1] !== der.length - 2 || der.length > 72) return undefined;
  let at = 2;
  for (const end of [32, 64]) {
    const length = der[at + 1];
    const integer = der.subarray(at + 2, at + 2 + length);
    if (der[at] !== 0x02 || !(length > 0) || integer.length !== length || integer[0] & 0x80) return undefined;
    const padded = integer[0] === 0 && length > 1;
    if (padded && !(integer[1] & 0x80)) return undefined;
    const magnitude = padded ? integer.subarray(1) : integer;
    if (magnitude.length > 32) return undefined;
    raw.set(magnitude, end - magnitude.length);
    at += 2 + length;
  }
  return at === der.length ? raw : undefined;
}

// §6.3.3: the signature covers authenticatorData || SHA-256(clientDataJSON), over the received bytes.
export async function signatureInput({ authenticatorData, clientDataJSON }) {
  return Buffer.concat([authenticatorData, await sha256(clientDataJSON)]);
}

// The algorithm comes from the registration, never from the assertion.
export async function signatureValid(assertion, { algorithm, spki }) {
  const input = await signatureInput(assertion);
  if (algorithm === RS256) {
    const rsa = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' };
    return subtle.verify(rsa, await subtle.importKey('spki', spki, rsa, false, ['verify']), assertion.signature, input);
  }
  if (algorithm !== ES256) return false;
  const raw = ecdsaDerToRaw(assertion.signature);
  if (!raw) return false;
  const key = await subtle.importKey('spki', spki, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
  return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, input);
}

export function clientDataRefusal(bytes, type, { challenge, origin }) {
  let client;
  try { client = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes)); } catch { return 'clientData'; }
  if (client?.type !== type) return 'type';
  if (client.challenge !== challenge) return 'challenge';
  if (client.origin !== origin) return 'origin';
  if (client.crossOrigin !== false || client.topOrigin !== undefined) return 'crossOrigin';
  return undefined;
}

export async function authenticatorRefusal(data, rpId) {
  if (!Buffer.from(await sha256(Buffer.from(rpId))).equals(data.subarray(0, 32))) return 'rpId';
  const flags = data[32];
  if (!(flags & UP)) return 'UP';
  if (!(flags & UV)) return 'UV';
  return undefined;
}

// The §7.2 steps in scope; backup flags, signCount and userHandle are not. Returns the first failing step so each refusal is attributed to its own cause.
export async function refusal(assertion, expected, pending) {
  if (assertion.id !== expected.credential.id) return 'credential';
  const client = clientDataRefusal(assertion.clientDataJSON, 'webauthn.get', expected);
  if (client) return client;
  // §6.1: rpIdHash(32) flags(1) signCount(4). No extension is requested here, so nothing may follow.
  if (assertion.authenticatorData.length !== 37) return 'authenticatorData';
  const authenticator = await authenticatorRefusal(assertion.authenticatorData, expected.rpId);
  if (authenticator) return authenticator;
  if (!await signatureValid(assertion, expected.credential)) return 'signature';
  // Last and synchronous: a refused assertion spends nothing, and concurrent copies cannot both succeed.
  return pending.delete(expected.challenge) ? undefined : 'replay';
}
