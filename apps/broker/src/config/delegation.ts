import type { BrokerDependencies } from '../app.js';
import { createAssertionSigner, type TrustedIssuer } from '../domain/delegation-assertion.js';
import { principalNames } from '../domain/principal-names.js';
import { exactKeys, isObject } from '../domain/request-content.js';

type Authority = NonNullable<BrokerDependencies['authority']>;
type Verifier = NonNullable<BrokerDependencies['verifier']>;

const text = (v: unknown): v is string => typeof v === 'string' && v !== '' && v.trim() === v && v.isWellFormed();

/** Reads the private JWK from its Secrets Store binding. Import fails unless `pub` belongs to `priv`. */
async function issuerKeys(binding: unknown): Promise<CryptoKeyPair> {
  try {
    const { kty, alg, pub, priv } = JSON.parse(await (binding as { get(): Promise<string> }).get()) as Record<'kty' | 'alg' | 'pub' | 'priv', string>;
    const publicJwk = { kty, alg, pub };
    return {
      privateKey: await crypto.subtle.importKey('jwk', { ...publicJwk, priv }, 'ML-DSA-65', false, ['sign']),
      publicKey: await crypto.subtle.importKey('jwk', publicJwk, 'ML-DSA-65', true, ['verify']),
    };
  } catch {
    // The cause is dropped: a parser quotes its input, which is the key.
    throw new Error('Delegation issuer key is unavailable');
  }
}

/** The DA's settings. The key is read only to sign, so no other request touches it, and without
 * a usable one signing throws while the delegator can still withdraw policies and approvals. */
export function delegationAuthority(input: { readonly issuer: unknown; readonly delegators: unknown; readonly cli: unknown;
  readonly audience: unknown; readonly accepts: Authority['accepts']; readonly approvalRequired: Authority['approvalRequired'];
  readonly resolvePolicies: NonNullable<Authority['resolvePolicies']>;
  /** The binding itself, never the key. */
  readonly privateKey: unknown }): Authority | undefined {
  const { issuer, delegators, cli, privateKey, audience, accepts, approvalRequired } = input;
  if (!text(audience) || !text(issuer) || !text(delegators) || !text(cli) || delegators === cli) return undefined;
  let signer: ReturnType<typeof createAssertionSigner> | undefined;
  return {
    issuer,
    // One read per instance, so that an application is never signed with two keys.
    sign: async assertion => (await (signer ??= issuerKeys(privateKey).then(keys => createAssertionSigner(issuer, keys))))(assertion),
    identify: principalNames({ delegators, delegatees: new Map([['cli', cli]]) }),
    audience, accepts, approvalRequired, resolvePolicies: input.resolvePolicies,
  };
}

function trustedIssuer(value: unknown): TrustedIssuer | undefined {
  try {
    const parsed: unknown = JSON.parse(value as string);
    return isObject(parsed) && exactKeys(parsed, ['issuer', 'publicKey']) && text(parsed.issuer) && text(parsed.publicKey)
      ? { issuer: parsed.issuer, publicKey: parsed.publicKey } : undefined;
  } catch { return undefined; }
}

/** The verifier's settings, which take nothing from the DA's. `trusted` has one entry per
 * variable, because two public keys exceed the size limit of one. An absent entry is skipped,
 * and with none every assertion is refused; an invalid one disables the whole verifier. */
export function delegationVerifier(input: { readonly publicOrigin: unknown; readonly audience: unknown;
  readonly trusted: readonly unknown[] }): Verifier | undefined {
  const { publicOrigin, audience } = input;
  const trusted = input.trusted.filter(value => value !== undefined).map(trustedIssuer);
  if (!text(publicOrigin) || !URL.canParse(publicOrigin) || new URL(publicOrigin).origin !== publicOrigin
    || !publicOrigin.startsWith('https:') || !text(audience) || trusted.includes(undefined)) return undefined;
  return {
    url: `${publicOrigin}/v1/credentials`, audience, trusted: trusted.filter(entry => entry !== undefined),
    // Trust in a signer does not enable any Provider.
    providers: new Map(), holds: () => undefined,
  };
}
