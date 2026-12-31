import { base64urlDecode } from '@mitomein/base64url';
import type { Evidence } from './policy.js';

/** Fixed by the Broker's configuration, never taken from the request. */
export interface WebauthnRelyingParty {
  readonly origin: string;
  readonly rpId: string;
}
/** The verifier only reports these; the caller decides whether to accept a syncable key. */
interface BackupState {
  readonly backupEligible: boolean;
  readonly backedUp: boolean;
}
export interface WebauthnRegistrationResponse extends BackupState {
  /** Read from client data. The registration store decides whether it is the live one. */
  readonly challenge: string;
  readonly credentialId: Uint8Array<ArrayBuffer>;
  /** Uncompressed P-256 point. The store rejects a point that is not on the curve. */
  readonly publicKey: Uint8Array<ArrayBuffer>;
}
export interface WebauthnAssertionExpectation extends WebauthnRelyingParty {
  readonly challenge: string;
  readonly credentialId: Uint8Array;
  readonly publicKey: Uint8Array;
}

const flag = { UP: 0x01, UV: 0x04, BE: 0x08, BS: 0x10, AT: 0x40, ED: 0x80 } as const;
/** ES256 COSE_Key {1: 2, 3: -7, -1: 1, -2: x, -3: y}. WebAuthn §6.5.1 requires the
 * CTAP2 canonical encoding, so everything around the coordinates is constant. */
const coseBeforeX = Uint8Array.of(0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20);
const coseBeforeY = Uint8Array.of(0x22, 0x58, 0x20);

class Refusal extends Error {}
function ensure(condition: boolean, step: string): asserts condition {
  if (!condition) throw new Refusal(step);
}
const equal = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((byte, i) => byte === b[i]);
const sha256 = async (bytes: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));

/** The reason names the first failing step; it is for diagnosis, not for the client. */
async function evidence<T>(verify: () => Promise<T>): Promise<Evidence<T>> {
  try { return { status: 'verified', value: await verify() }; } catch (error) {
    return { status: 'unavailable', reason: `WebAuthn ${error instanceof Refusal ? error.message : 'response'} not verified` };
  }
}

function field(candidate: unknown, name: string): unknown {
  return typeof candidate === 'object' && candidate !== null ? (candidate as Record<string, unknown>)[name] : undefined;
}
function bytes(candidate: unknown, name: string): Uint8Array<ArrayBuffer> {
  const value = field(candidate, name);
  ensure(typeof value === 'string', name);
  return base64urlDecode(value);
}

function checkClientData(received: Uint8Array, type: string, origin: string): string {
  const client: unknown = JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: false }).decode(received));
  ensure(field(client, 'type') === type, 'type');
  ensure(field(client, 'origin') === origin, 'origin');
  ensure(field(client, 'crossOrigin') === false && field(client, 'topOrigin') === undefined, 'crossOrigin');
  const challenge = field(client, 'challenge');
  ensure(typeof challenge === 'string' && challenge.length > 0, 'challenge');
  return challenge;
}

/** §6.1: rpIdHash(32) flags(1) signCount(4), then what AT and ED announce. */
async function checkAuthenticatorData(data: Uint8Array, rpId: string): Promise<BackupState & { readonly flags: number }> {
  ensure(data.length >= 37, 'authenticatorData');
  ensure(equal(await sha256(new Uint8Array(new TextEncoder().encode(rpId))), data.subarray(0, 32)), 'rpId');
  const flags = data[32]!;
  ensure((flags & flag.UP) !== 0, 'UP');
  ensure((flags & flag.UV) !== 0, 'UV');
  const backupEligible = (flags & flag.BE) !== 0, backedUp = (flags & flag.BS) !== 0;
  ensure(backupEligible || !backedUp, 'backup state');
  return { flags, backupEligible, backedUp };
}
/** No extension is requested. An authenticator may still add output, which §7 lets the
 * RP ignore, but bytes that no flag announces are malformed. */
const checkRest = (length: number, flags: number): void =>
  ensure((flags & flag.ED) !== 0 ? length > 0 : length === 0, 'authenticatorData');

/** WebAuthn §6.5.5 signs ES256 as a DER Ecdsa-Sig-Value; Web Crypto takes r || s. */
export function ecdsaDerToRaw(der: Uint8Array): Uint8Array<ArrayBuffer> | undefined {
  const raw = new Uint8Array(64);
  if (der[0] !== 0x30 || der[1] !== der.length - 2 || der.length > 72) return undefined;
  let at = 2;
  for (const end of [32, 64]) {
    const length = der[at + 1] ?? 0;
    const integer = der.subarray(at + 2, at + 2 + length);
    const first = integer[0];
    if (der[at] !== 0x02 || first === undefined || integer.length !== length || first & 0x80) return undefined;
    const padded = first === 0 && length > 1;
    if (padded && !(integer[1]! & 0x80)) return undefined;
    const magnitude = padded ? integer.subarray(1) : integer;
    if (magnitude.length > 32) return undefined;
    raw.set(magnitude, end - magnitude.length);
    at += 2 + length;
  }
  return at === der.length ? raw : undefined;
}

/** Checks a RegistrationResponseJSON (§7.1) requested with ES256 and attestation "none".
 *
 * Such a response carries no signature. Success says that the response is well formed
 * for this RP, not that the sender holds the key, what kind of authenticator made it,
 * or that the registered Human sent it. Possession needs verifyWebauthnAssertion with
 * the same key; who may register needs its own evidence. */
export function verifyWebauthnRegistrationResponse(candidate: unknown, rp: WebauthnRelyingParty):
  Promise<Evidence<WebauthnRegistrationResponse>> {
  return evidence(async () => {
    const response = field(candidate, 'response');
    const challenge = checkClientData(bytes(response, 'clientDataJSON'), 'webauthn.create', rp.origin);
    const data = bytes(response, 'authenticatorData');
    const { flags, backupEligible, backedUp } = await checkAuthenticatorData(data, rp.rpId);
    // §6.5.1: aaguid(16) credentialIdLength(2) credentialId credentialPublicKey.
    ensure((flags & flag.AT) !== 0 && data.length >= 55, 'credential');
    const idLength = data[53]! << 8 | data[54]!, key = 55 + idLength;
    ensure(idLength >= 1 && idLength <= 1023, 'credential');
    const x = key + coseBeforeX.length, y = x + 32 + coseBeforeY.length, end = y + 32;
    ensure(data.length >= end && equal(data.subarray(key, x), coseBeforeX)
      && equal(data.subarray(x + 32, y), coseBeforeY), 'public key');
    checkRest(data.length - end, flags);
    const publicKey = new Uint8Array(65);
    publicKey[0] = 4;
    publicKey.set(data.subarray(x, x + 32), 1);
    publicKey.set(data.subarray(y, end), 33);
    return { challenge, credentialId: data.slice(55, key), publicKey, backupEligible, backedUp };
  });
}

/** Checks an AuthenticationResponseJSON (§7.2), including its signature, against one
 * registered key and one challenge that the Broker issued.
 *
 * Success is possession and UV for that challenge only. The caller must spend the
 * challenge and recheck the current registration in its deciding statement. signCount
 * and userHandle are not checked. */
export function verifyWebauthnAssertion(candidate: unknown, expected: WebauthnAssertionExpectation):
  Promise<Evidence<BackupState>> {
  return evidence(async () => {
    const response = field(candidate, 'response');
    const clientData = bytes(response, 'clientDataJSON'), data = bytes(response, 'authenticatorData');
    const signature = ecdsaDerToRaw(bytes(response, 'signature')), publicKey = new Uint8Array(expected.publicKey);
    ensure(equal(bytes(candidate, 'id'), expected.credentialId), 'credential');
    ensure(checkClientData(clientData, 'webauthn.get', expected.origin) === expected.challenge, 'challenge');
    const { flags, backupEligible, backedUp } = await checkAuthenticatorData(data, expected.rpId);
    ensure((flags & flag.AT) === 0, 'authenticatorData');
    checkRest(data.length - 37, flags);
    // §6.3.3: the signature covers authenticatorData || SHA-256(clientDataJSON), over the received bytes.
    const signed = new Uint8Array(data.length + 32);
    signed.set(data);
    signed.set(await sha256(clientData), data.length);
    ensure(signature !== undefined, 'signature');
    const key = await crypto.subtle.importKey('raw', publicKey, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    ensure(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, signature, signed), 'signature');
    return { backupEligible, backedUp };
  });
}
