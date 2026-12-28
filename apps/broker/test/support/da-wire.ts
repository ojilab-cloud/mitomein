import { base64urlDecode, base64urlEncode } from '@mitomein/base64url';
import { createJwsSignature } from '@mitomein/jws';
import { DA_ASSERTION_TYP, type Assertion } from '../../src/domain/da-assertion.js';

/** Test inspection only: never authenticates an assertion. */
export function inspectAssertion(token: string): Assertion {
  return JSON.parse(new TextDecoder().decode(base64urlDecode(token.split('.')[1]!))) as Assertion;
}

/** Synthetic trusted-key signatures for adversarial verifier inputs. */
export async function signAssertion(value: unknown, privateKey: CryptoKey): Promise<string> {
  return signAssertionText(JSON.stringify(value), privateKey);
}
export async function signAssertionText(text: string, privateKey: CryptoKey): Promise<string> {
  const encode = (text: string) => base64urlEncode(new TextEncoder().encode(text));
  const input = `${encode(JSON.stringify({ alg: 'ML-DSA-65', kid: 'configured-da-key', typ: DA_ASSERTION_TYP }))}.${encode(text)}`;
  return `${input}.${await createJwsSignature({ alg: 'ML-DSA-65', kid: 'configured-da-key', privateKey }, input)}`;
}
