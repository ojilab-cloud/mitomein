import { MAX_TOKEN_LENGTH, signJwt } from '@mitomein/jws';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { assertionType, isAssertion, type Assertion } from './claims.js';

/** Signs fixture input that already represents a trusted DA decision. Not an issuance API. */
export async function signAssertion(claims: Assertion, da: CryptoKeyPair): Promise<string> {
  if (!isAssertion(claims)) throw new Error('Invalid trial claims');
  const kid = await jwkThumbprint(await crypto.subtle.exportKey('jwk', da.publicKey));
  const signed = await signJwt({ alg: 'ML-DSA-65', kid, privateKey: da.privateKey }, assertionType, claims);
  if (signed.length > MAX_TOKEN_LENGTH) throw new Error('Trial assertion exceeds the JWS size limit');
  return signed;
}
