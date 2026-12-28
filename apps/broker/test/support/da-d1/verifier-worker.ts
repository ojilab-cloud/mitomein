import { DaD1ExchangeLedger } from '../../../src/store/da-exchange.js';
import { createDaExchangeVerifier, type DaPresentation } from '../../../src/domain/da-exchange.js';
import { daCapabilities, daTime, type DaVerificationTrust } from '../../../src/domain/da-assertion.js';

let trusted: DaVerificationTrust | undefined;

/** No DA binding, record reader, signing key, or outbound network access. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const input = await request.json() as {
      issuer: string; keys: { kid: string; jwk: JsonWebKey }[]; now: number;
      providerCase?: string; afterClaimNow?: number; afterIssueNow?: number; presentation: Omit<DaPresentation, 'proof' | 'signed'> & {
        proof: number[]; signed: string;
      };
    };
    if (new URL(request.url).pathname === '/trust') {
      trusted = { issuer: input.issuer, keys: await Promise.all(input.keys.map(async key => ({ kid: key.kid,
        publicKey: await crypto.subtle.importKey('jwk', key.jwk, 'ML-DSA-65', false, ['verify']) }))) };
      return Response.json({ status: 'configured' });
    }
    if (!trusted) throw new Error('Missing independently configured trust');
    let now = input.now;
    const ledger = new DaD1ExchangeLedger(env.DB);
    const verifier = createDaExchangeVerifier<string>({
      trusted, audience: 'synthetic-verifier', recipient: 'w1', useMode: 'direct',
      ceiling: [{ resource: 'synthetic:1', operation: 'read' }], expiresAt: 100, nonceTtl: 20,
      now: () => now, ledger: {
        create: (...args) => ledger.create(...args),
        claim: async claim => {
          const claimed = await ledger.claim(claim);
          now = input.afterClaimNow ?? now;
          return claimed;
        },
      },
      prepare: async r => {
        // A fixed one-hour Provider deadline cannot be shortened by inspecting or
        // revoking its response later. Refuse before calling the synthetic Provider.
        const providerDeadline = input.providerCase === 'github-fixed-hour' ? now + 3600 : r.expiresAt;
        if (providerDeadline > r.expiresAt) return { status: 'unavailable', reason: 'fixed-deadline' };
        return { status: 'verified', value: { permissions: r.permissions, expiresAt: r.expiresAt,
          issue: async () => {
            const raw: { permissions: readonly { resource: string; operation: string }[] | undefined; expiresAt: number | undefined } = {
              permissions: input.providerCase === 'wrong-target' ? [{ resource: 'synthetic:2', operation: 'read' }]
                : input.providerCase === 'extra-rights' ? [...r.permissions, { resource: 'synthetic:1', operation: 'write' }]
                : input.providerCase === 'missing-scope' ? undefined : structuredClone(r.permissions),
              expiresAt: input.providerCase === 'extended-deadline' ? r.expiresAt + 1
                : input.providerCase === 'missing-deadline' ? undefined : r.expiresAt,
            };
            await env.DB.prepare('INSERT INTO synthetic_issues (expires_at) VALUES (?)').bind(r.expiresAt).run();
            if (input.providerCase === 'lost-response') throw new Error('synthetic-private-value');
            now = input.afterIssueNow ?? now;
            return { value: 'synthetic-private-value',
              observed: raw.permissions !== undefined && daCapabilities(raw.permissions)
                && typeof raw.expiresAt === 'number' && daTime(raw.expiresAt)
                ? { status: 'verified', value: { permissions: raw.permissions, expiresAt: raw.expiresAt } }
                : { status: 'unavailable', reason: 'synthetic-private-value' },
              ...(input.providerCase === 'no-revocation' ? {} : { revoke: async () => {
                await env.DB.prepare('INSERT INTO synthetic_revocations (result) VALUES (?)')
                  .bind(input.providerCase === 'revocation-throws' ? 'unknown' : 'confirmed').run();
                if (input.providerCase === 'revocation-throws') throw new Error('synthetic-private-value');
                return 'confirmed' as const;
              } }),
            };
          },
        } };
      },
    });
    switch (new URL(request.url).pathname) {
      case '/challenge': return Response.json(await verifier.challenge());
      case '/exchange': {
        const p = input.presentation;
        return Response.json(await verifier.exchange({ ...p, proof: new Uint8Array(p.proof).buffer }));
      }
      default: return new Response(null, { status: 404 });
    }
  },
};
