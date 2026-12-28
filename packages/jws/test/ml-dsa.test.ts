import { beforeAll, describe, expect, it } from 'vitest';
import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { createJwsSignature, InvalidJwsError, signJwt, verifyJws, type JwsVerificationOptions } from '../src/index.js';

const encode = (s: string) => base64urlEncode(new TextEncoder().encode(s));
let pair: CryptoKeyPair;
let options: JwsVerificationOptions;
beforeAll(async () => {
  pair = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
  options = { algorithms: ['ML-DSA-65'], typ: 'test+jws', keys: [{ alg: 'ML-DSA-65', kid: 'da', publicKey: pair.publicKey }] };
});
const header = '{"alg":"ML-DSA-65","kid":"da","typ":"test+jws"}';
async function raw(payload: string, protectedHeader = header) {
  const input = `${encode(protectedHeader)}.${encode(payload)}`;
  return `${input}.${base64urlEncode(new Uint8Array(await crypto.subtle.sign('ML-DSA-65', pair.privateKey, new TextEncoder().encode(input))))}`;
}

describe('RFC 9964 ML-DSA-65 compact JWS', () => {
  it('signs the compact input using pure ML-DSA-65 with empty context and a 3309-byte signature', async () => {
    const token = await signJwt({ alg: 'ML-DSA-65', kid: 'da', privateKey: pair.privateKey }, 'test+jws', { sub: 'w1' });
    const [h, p, s] = token.split('.');
    const signature = base64urlDecode(s!);
    expect(signature.byteLength).toBe(3309);
    const parameters = { name: 'ML-DSA-65', context: new Uint8Array() };
    expect(await crypto.subtle.verify(parameters, pair.publicKey, signature, new TextEncoder().encode(`${h}.${p}`))).toBe(true);
    expect(await verifyJws(token, options)).toMatchObject({ payload: { sub: 'w1' } });
  });

  it('verifies original bytes, not reserialized parsed JSON', async () => {
    const token = await raw(' { "z": 1e0, "subject" : "\\u0077" } \n', ' { "typ":"test+jws", "kid":"da", "alg":"ML-DSA-65" }');
    expect(await verifyJws(token, options)).toMatchObject({ payload: { z: 1, subject: 'w' } });
    const [h, , s] = token.split('.');
    await expect(verifyJws(`${h}.${encode('{"z":1,"subject":"w"}')}.${s}`, options)).rejects.toThrow(InvalidJwsError);
  });

  it('requires an explicit allowlist and the configured matching public key', async () => {
    const token = await raw('{}');
    await expect(verifyJws(token, { ...options, algorithms: ['Ed25519', 'RS256'] })).rejects.toThrow(InvalidJwsError);
    const ed = await crypto.subtle.generateKey('Ed25519', false, ['sign', 'verify']) as CryptoKeyPair;
    for (const publicKey of [ed.publicKey, pair.privateKey]) {
      await expect(verifyJws(token, { ...options, keys: [{ alg: 'ML-DSA-65', kid: 'da', publicKey }] })).rejects.toThrow(InvalidJwsError);
    }
    await expect(createJwsSignature({ alg: 'ML-DSA-65', kid: 'da', privateKey: ed.privateKey }, 'a.b')).rejects.toThrow(InvalidJwsError);
  });

  it.each([
    '{"alg":"ML-DSA-65","kid":"da","typ":"test+jws","jwk":{}}',
    '{"alg":"ML-DSA-65","kid":"other","typ":"test+jws"}',
    '{"alg":"ML-DSA-65","kid":"da","typ":"JWT"}',
    '{"alg":"ML-DSA-44","kid":"da","typ":"test+jws"}',
    '{"alg":"none","kid":"da","typ":"test+jws"}',
    '{"alg":"ML-DSA-65","kid":"da","typ":"test+jws","crit":["b64"],"b64":false}',
    '{"alg":"none","alg":"ML-DSA-65","kid":"da","typ":"test+jws"}',
  ])('rejects unsupported, unknown or ambiguous protected headers: %s', async h => {
    await expect(verifyJws(await raw('{}', h), options)).rejects.toThrow(InvalidJwsError);
  });

  it.each(['{"issuer":"a","issuer":"b"}', '{"nested":{"id":"a","\\u0069d":"b"}}', '{"items":[{"x":1,"x":2}]}'])
  ('rejects duplicate JSON members even with a valid signature: %s', async text => {
    await expect(verifyJws(await raw(text), options)).rejects.toThrow(InvalidJwsError);
  });

  it('rejects noncanonical encoding, invalid UTF-8, truncation and signature changes', async () => {
    const token = await raw('{}');
    const [h, p, s] = token.split('.');
    for (const bad of [`${h}=.${p}.${s}`, `${h}.${p}.${s}=`, `${h}.${p}.AA`, `${h}.${p}.`, `${token}.extra`]) {
      await expect(verifyJws(bad, options)).rejects.toThrow(InvalidJwsError);
    }
    const signature = base64urlDecode(s!);
    signature[0] = signature[0]! ^ 1;
    await expect(verifyJws(`${h}.${p}.${base64urlEncode(signature)}`, options)).rejects.toThrow(InvalidJwsError);
    const invalidInput = `${h}.${base64urlEncode(new Uint8Array([0xff]))}`;
    const invalidToken = `${invalidInput}.${await createJwsSignature({ alg: 'ML-DSA-65', kid: 'da', privateKey: pair.privateKey }, invalidInput)}`;
    await expect(verifyJws(invalidToken, options)).rejects.toThrow(InvalidJwsError);
  });
});
