import { DaD1Store } from '../../../src/store/da.js';
import { createDaAssertionSigner } from '../../../src/domain/da-assertion.js';
import type { DaIssueRequest, DaIssuanceChecks } from '../../../src/domain/da-issuance.js';

let pair: CryptoKeyPair | undefined;

/** Isolated synthetic test entry, never included in the product manifest. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const store = new DaD1Store(env.DB);
    const input = await request.json() as {
      config: Parameters<DaD1Store['initialize']>[0]; confirmed: Parameters<DaD1Store['initialize']>[1];
      request: DaIssueRequest; checks: DaIssuanceChecks; now: number; id: string;
      confirmation: Parameters<DaD1Store['withdraw']>[0];
    };
    switch (new URL(request.url).pathname) {
      case '/initialize':
        await store.initialize(input.config, input.confirmed);
        pair = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
        return Response.json(await crypto.subtle.exportKey('jwk', pair.publicKey));
      case '/issue': return Response.json(await store.issue(input.request, input.checks, input.now));
      case '/withdraw': await store.withdraw(input.confirmation); return Response.json({ status: 'withdrawn' });
      case '/sign': {
        if (!pair) throw new Error('Uninitialized synthetic signing key');
        const sign = createDaAssertionSigner({ issuer: 'synthetic-da', privateKey: pair.privateKey, readDelegation: id => store.readDelegation(id) });
        const signed = await sign(input.id);
        return Response.json(signed ? { ...signed, signature: [...new Uint8Array(signed.signature)] } : null);
      }
      default: return new Response(null, { status: 404 });
    }
  },
};
