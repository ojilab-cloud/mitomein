import { DaD1ExchangeLedger } from '../../../src/store/da-exchange.js';
import { createDaExchangeVerifier, type DaPresentation } from '../../../src/domain/da-exchange.js';

let publicKey: CryptoKey | undefined;

/** No DA binding, record reader, signing key, or outbound network access. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const input = await request.json() as {
      jwk: JsonWebKey; now: number; presentation: Omit<DaPresentation, 'proof' | 'signed'> & {
        proof: number[]; signed: { assertion: DaPresentation['signed']['assertion']; signature: number[] };
      };
    };
    if (new URL(request.url).pathname === '/trust') {
      publicKey = await crypto.subtle.importKey('jwk', input.jwk, 'ML-DSA-65', false, ['verify']);
      return Response.json({ status: 'configured' });
    }
    if (!publicKey) throw new Error('Missing independently configured trust');
    const verifier = createDaExchangeVerifier({
      trusted: { issuer: 'synthetic-da', publicKey }, audience: 'synthetic-verifier', recipient: 'w1', useMode: 'direct',
      ceiling: [{ resource: 'synthetic:1', operation: 'read' }], expiresAt: 100, nonceTtl: 20,
      now: () => input.now, ledger: new DaD1ExchangeLedger(env.DB),
      prepare: async r => ({ status: 'verified', value: { permissions: r.permissions, expiresAt: r.expiresAt,
        issue: async () => {
          // Only metadata representing a short-lived synthetic right, not a token.
          await env.DB.prepare('INSERT INTO synthetic_issues (expires_at) VALUES (?)').bind(r.expiresAt).run();
          return { permissions: r.permissions, expiresAt: r.expiresAt };
        },
      } }),
    });
    switch (new URL(request.url).pathname) {
      case '/challenge': return Response.json(await verifier.challenge());
      case '/exchange': {
        const p = input.presentation;
        return Response.json(await verifier.exchange({ ...p, proof: new Uint8Array(p.proof).buffer,
          signed: { ...p.signed, signature: new Uint8Array(p.signed.signature).buffer } }));
      }
      default: return new Response(null, { status: 404 });
    }
  },
};
