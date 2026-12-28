import { createGithubScopeResolver } from '../../../src/github/resolver.js';
import { importGithubAppKey } from '../../../src/github/app-auth.js';
import { GitHubInstallationStore } from '../../../src/store/github-installations.js';
import { GithubIdentityStore } from '../../../src/store/github-identity.js';
import { prepareGithubDaScope, prepareGithubDaDirectExchange } from '../../../src/github/da-scope.js';
import type { ResolvedScope } from '../../../src/github/scope.js';
import { DaD1Store } from '../../../src/store/da.js';
import { DaD1ExchangeLedger } from '../../../src/store/da-exchange.js';
import { createDaAssertionSigner } from '../../../src/domain/da-assertion.js';
import { createDaExchangeVerifier, type DaPresentation } from '../../../src/domain/da-exchange.js';
import type { DaIssueRequest, DaIssuanceChecks } from '../../../src/domain/da-issuance.js';

let signing: CryptoKeyPair;
const verified = <T>(value: T) => ({ status: 'verified' as const, value });

/** Isolated integration entry. Only GitHub reads/probe cleanup use synthetic
 * outbound responses. Authentication and confirmed decisions are test inputs. */
export default {
  async fetch(request: Request, env: { DB: D1Database }): Promise<Response> {
    const input = await request.json() as {
      pem: string; scope: ResolvedScope; now: number;
      config: Parameters<DaD1Store['initialize']>[0]; confirmed: Parameters<DaD1Store['initialize']>[1];
      issue: DaIssueRequest; checks: DaIssuanceChecks; id: string;
      confirmation: Parameters<DaD1Store['withdraw']>[0];
      presentation: Omit<DaPresentation, 'proof'> & { proof: number[] };
    };
    const store = new DaD1Store(env.DB);
    const path = new URL(request.url).pathname;
    const resolve = async () => createGithubScopeResolver({
      app: { key: await importGithubAppKey(input.pem), clientId: 'synthetic-client' },
      store: new GitHubInstallationStore(env.DB), identityStore: new GithubIdentityStore(env.DB),
      now: () => input.now, fetch: globalThis.fetch,
    })(input.scope, 'human');
    switch (path) {
      case '/initialize': {
        if (input.confirmed.status !== 'verified') throw new Error('Missing confirmed synthetic decisions');
        const prepared = prepareGithubDaScope(await resolve(), input.confirmed.value.policies);
        if (prepared.status !== 'verified') return Response.json(prepared);
        await store.initialize(input.config, verified({ ...input.confirmed.value, policies: prepared.value.policies }));
        signing = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
        return Response.json({ jwk: await crypto.subtle.exportKey('jwk', signing.publicKey) });
      }
      case '/issue': {
        const prepared = prepareGithubDaScope(await resolve(), []);
        if (prepared.status !== 'verified') return Response.json(prepared);
        const { capabilities, mandatoryApproval } = prepared.value.prepared;
        const checks: DaIssuanceChecks = { ...input.checks, authority: verified(capabilities), mandatoryApproval,
          verifier: input.checks.verifier.status === 'verified'
            ? verified({ ...input.checks.verifier.value, permissions: capabilities }) : input.checks.verifier };
        return Response.json(await store.issue({ ...input.issue, permissions: capabilities }, checks, input.now));
      }
      case '/withdraw': await store.withdraw(input.confirmation); return Response.json({ status: 'withdrawn' });
      case '/sign': return Response.json(await createDaAssertionSigner({ issuer: 'synthetic-da', kid: 'test-key',
        privateKey: signing.privateKey, readDelegation: id => store.readDelegation(id) })(input.id));
      case '/challenge':
      case '/exchange': {
        const prepared = prepareGithubDaScope(verified(input.scope), []);
        if (prepared.status !== 'verified') return Response.json(prepared);
        const verifier = createDaExchangeVerifier<never>({
          trusted: { issuer: 'synthetic-da', keys: [{ kid: 'test-key', publicKey: signing.publicKey }] },
          audience: 'github-test-verifier', recipient: 'w1', useMode: 'direct',
          ceiling: prepared.value.prepared.capabilities, expiresAt: input.now + 3600, nonceTtl: 20,
          now: () => input.now, ledger: new DaD1ExchangeLedger(env.DB),
          // The fixture already resolved this installation/org scope. No new owner
          // check here: exchange must not silently mint another probe credential.
          prepare: async r => prepareGithubDaDirectExchange(verified(input.scope), r),
        });
        return Response.json(path === '/challenge' ? await verifier.challenge()
          : await verifier.exchange({ ...input.presentation, proof: new Uint8Array(input.presentation.proof).buffer }));
      }
      default: return new Response(null, { status: 404 });
    }
  },
};
