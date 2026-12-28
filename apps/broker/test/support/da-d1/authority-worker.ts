import { signAssertionText } from '../da-wire.js';
import { DaD1Store } from '../../../src/store/da.js';
import { createDaAssertionSigner } from '../../../src/domain/da-assertion.js';
import type { DaIssueRequest, DaIssuanceChecks } from '../../../src/domain/da-issuance.js';

let signing: { readonly pair: CryptoKeyPair; readonly kid: string } | undefined;
async function rotateKey(kid: string): Promise<Response> {
  if (typeof kid !== 'string' || !kid.trim()) throw new Error('Missing synthetic kid');
  const pair = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
  signing = { pair, kid };
  return Response.json({ kid, jwk: await crypto.subtle.exportKey('jwk', pair.publicKey) });
}

/** Isolated synthetic test entry, never included in the product manifest. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const store = new DaD1Store(env.DB);
    const input = await request.json() as {
      config: Parameters<DaD1Store['initialize']>[0]; confirmed: Parameters<DaD1Store['initialize']>[1];
      request: DaIssueRequest; checks: DaIssuanceChecks; now: number; id: string; text: string; kid: string;
      confirmation: Parameters<DaD1Store['withdraw']>[0];
    };
    switch (new URL(request.url).pathname) {
      case '/initialize':
        await store.initialize(input.config, input.confirmed);
        return rotateKey(input.kid);
      case '/rotate-key': return rotateKey(input.kid);
      // Adversarial trusted-key fixtures bypass the real ID-only signer solely
      // to exercise the independent verifier with unusual or invalid payloads.
      case '/synthetic-sign-text': {
        if (!signing) throw new Error('Uninitialized synthetic signing key');
        return Response.json(await signAssertionText(input.text, signing.pair.privateKey, signing.kid));
      }
      case '/issue': return Response.json(await store.issue(input.request, input.checks, input.now));
      case '/withdraw': await store.withdraw(input.confirmation); return Response.json({ status: 'withdrawn' });
      case '/sign': {
        if (!signing) throw new Error('Uninitialized synthetic signing key');
        const sign = createDaAssertionSigner({ issuer: 'synthetic-da', kid: signing.kid, privateKey: signing.pair.privateKey,
          readDelegation: id => store.readDelegation(id) });
        const signed = await sign(input.id);
        return Response.json(signed);
      }
      default: return new Response(null, { status: 404 });
    }
  },
};
