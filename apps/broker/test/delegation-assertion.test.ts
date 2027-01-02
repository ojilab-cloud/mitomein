import { signJwt } from '@mitomein/jws';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import * as fc from 'fast-check';
import { beforeAll, expect, it } from 'vitest';
import trial from '../../../fixtures/da-conformance/presentations.json';
import { createAssertionSigner, createAssertionVerifier, delegationAllows, type DelegationAssertion } from '../src/domain/delegation-assertion.js';

const issuer = 'urn:da';
const audience = 'urn:verifier';
const typ = 'mitomein-da-assertion-v1+jws';
const id = fc.string({ unit: 'binary', minLength: 1, maxLength: 20 });
const principal = fc.record({ issuer: id, subject: id }, { noNullPrototype: true });
const assertions: fc.Arbitrary<DelegationAssertion> = fc.record({
  issuer: fc.constant(issuer), audience: fc.constant(audience), presenterKey: id,
  issuedAt: fc.nat(), expiresAt: fc.integer({ min: 2 ** 31, max: Number.MAX_SAFE_INTEGER }),
  delegation: fc.record({
    id, delegator: principal, delegatee: principal,
    permission: fc.record({ rprv: id, resource: id, operation: id }, { noNullPrototype: true }),
    conditions: fc.array(fc.record({ type: id, value: fc.string({ unit: 'binary', maxLength: 20 }) }, { noNullPrototype: true }), { maxLength: 3 }),
  }, { noNullPrototype: true }),
}, { noNullPrototype: true });

let da: CryptoKeyPair;
let other: CryptoKeyPair;
let pub: string;
let otherPub: string;
const jwk = async (pair: CryptoKeyPair) => await crypto.subtle.exportKey('jwk', pair.publicKey) as JsonWebKey & { pub: string };
// Signs with the trusted key itself, so a rejection cannot come from the signature.
const signAs = async (type: string, payload: object, pair = da) =>
  signJwt({ alg: 'ML-DSA-65', kid: await jwkThumbprint(await jwk(pair)), privateKey: pair.privateKey }, type, payload);

beforeAll(async () => {
  const generate = () => crypto.subtle.generateKey('ML-DSA-65', true, ['sign', 'verify']) as Promise<CryptoKeyPair>;
  [da, other] = await Promise.all([generate(), generate()]);
  [pub, otherPub] = [(await jwk(da)).pub, (await jwk(other)).pub];
});

it('returns exactly what was signed, only to its audience and only from its trusted issuer', async () => {
  const sign = await createAssertionSigner(issuer, da);
  const verifier = (to: string, ...trusted: [string, string][]) =>
    createAssertionVerifier(to, trusted.map(([name, publicKey]) => ({ issuer: name, publicKey })));
  const accepting = await Promise.all([verifier(audience, [issuer, pub]), verifier(audience, [issuer, otherPub], [issuer, pub])]);
  const rejecting = await Promise.all([verifier(audience), verifier(audience, [issuer, otherPub]), verifier(`${audience}/`, [issuer, pub]),
    verifier(audience, ['urn:other', pub], [issuer, otherPub])]);
  await fc.assert(fc.asyncProperty(assertions, async assertion => {
    const signed = await sign(assertion);
    await expect(sign({ ...assertion, issuer: 'urn:other' })).rejects.toThrow();
    for (const verify of accepting) expect(await verify(signed)).toEqual(assertion);
    for (const verify of rejecting) expect(await verify(signed)).toBeNull();
  }), { numRuns: 50 });
});

it('never trusts one key as two issuers', async () => {
  await expect(createAssertionVerifier(audience, [{ issuer, publicKey: pub }, { issuer: 'urn:other', publicKey: pub }])).rejects.toThrow();
});

it('neither signs nor accepts claims outside the exact shape, such as a self-declared approval', async () => {
  const sign = await createAssertionSigner(issuer, da);
  const verify = await createAssertionVerifier(audience, [{ issuer, publicKey: pub }]);
  const at = fc.constantFrom([], ['delegation'], ['delegation', 'delegator'], ['delegation', 'delegatee'], ['delegation', 'permission'], ['delegation', 'conditions', '0']);
  const change = fc.constantFrom('add', 'remove', 'replace');
  await fc.assert(fc.asyncProperty(assertions, at, change, fc.nat(), fc.constantFrom(null, 0.5, -1, [], {}, '\ud800'),
    async (assertion, path, kind, pick, bad) => {
      const broken = structuredClone({ ...assertion, delegation: { ...assertion.delegation, conditions: [{ type: 't', value: 'v' }] } });
      expect(await verify(await signAs(typ, broken))).toEqual(broken);
      const target = path.reduce<Record<string, unknown>>((o, k) => o[k] as Record<string, unknown>, broken as never);
      const names = Object.keys(target);
      const name = names[pick % names.length]!;
      if (kind === 'add') target.approval = 'request';
      else if (kind === 'remove') delete target[name];
      // An empty list is a valid value of conditions.
      else target[name] = name === 'conditions' ? null : bad;
      await expect(sign(broken)).rejects.toThrow();
      expect(await verify(await signAs(typ, broken))).toBeNull();
    }));
});

it('rejects the prototypes even when their key is trusted', async () => {
  const verify = await createAssertionVerifier(audience, [{ issuer, publicKey: pub }]);
  await fc.assert(fc.asyncProperty(assertions, fc.constantFrom('mitomein-delegation-assertion+jws', 'da-trial-assertion+jws', 'JWT'),
    async (assertion, type) => { expect(await verify(await signAs(type, assertion))).toBeNull(); }), { numRuns: 20 });
  const trustingTrial = await createAssertionVerifier(trial.audience, [{ issuer: trial.trust.iss, publicKey: trial.trust.pub }]);
  expect(await trustingTrial(trial.assertion)).toBeNull();
});

it('allows only the identical Permission with every condition known to hold', async () => {
  const sign = await createAssertionSigner(issuer, da);
  const verify = await createAssertionVerifier(audience, [{ issuer, publicKey: pub }]);
  // One element changed at a time, including pairs that differ only by containment or normalization.
  const near = fc.constantFrom('a', 'A', 'a/', 'a/b', '*', '\u00e9', 'e\u0301');
  const permissions = fc.record({ rprv: near, resource: near, operation: near });
  const element = fc.constantFrom('rprv', 'resource', 'operation');
  const results = fc.array(fc.constantFrom(true, true, true, false, undefined), { maxLength: 3 });
  await fc.assert(fc.asyncProperty(assertions, permissions, element, near, results, async (base, permission, changed, value, held) => {
    const conditions = held.map((_, i) => ({ type: 'index', value: String(i) }));
    const verified = await verify(await sign({ ...base, delegation: { ...base.delegation, permission, conditions } }));
    const allows = (requested: typeof permission) => delegationAllows(verified!, requested, c => held[Number(c.value)]);
    const allHold = held.every(result => result === true);
    expect(allows(permission)).toBe(allHold);
    expect(allows({ ...permission, [changed]: value })).toBe(allHold && value === permission[changed]);
  }));
});
