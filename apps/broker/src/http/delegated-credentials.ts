import { base64urlEncode } from '@mitomein/base64url';
import { deliverCredential, issueCredential, type ClaimedIssuance, type IssuedCredential } from '../domain/credential-delivery.js';
import { carriesExactly, type AuthorizedExercise, type ConsistentPresentation } from '../domain/delegated-exercise.js';
import type { Permission } from '../domain/delegation-assertion.js';
import type { Evidence } from '../domain/policy.js';
import { VerifiedIssuanceStore, type IntegrationCondition } from '../store/verified-issuance.js';
import { readBody } from './body.js';
import { createDelegationVerifier, type DelegationVerifierSettings, type ExerciseEvidence } from './delegation-verifier.js';
import { problem } from './problem.js';

/** What the Provider issued. This handler, not the adapter, compares it with the authorization. */
export interface ProviderCredential extends Omit<IssuedCredential<{ reveal(): string }>, 'scopeMatches'> {
  /** Every permission that the Provider's response shows, including implied ones. */
  readonly observed: () => Evidence<readonly Permission[]>;
}

/** The Provider's answer for one request. */
export interface ResolvedExercise extends ExerciseEvidence {
  /** The integration that will issue, never a value that the request names. */
  readonly integration: string;
  /** Called at most once, after the claim. Sets its own deadline. `failed` only when the
   * Provider certainly issued nothing; an exception counts as `unknown`. */
  readonly issue: (exercise: AuthorizedExercise) => Promise<ProviderCredential | { readonly status: 'failed' | 'unknown' }>;
}

/** One RPrv. It can only be registered in code, because `condition` is a literal there. */
export interface ProviderAdapter {
  readonly condition: IntegrationCondition;
  /** Seconds from the claim to the latest expiry to accept. */
  readonly maxLifetime: number;
  /** Confirms the Provider's rules and required approvals now. Issues nothing. */
  readonly resolve: (presented: ConsistentPresentation, requested: readonly Permission[]) => Promise<ResolvedExercise>;
}

export interface DelegatedCredentialSettings extends DelegationVerifierSettings {
  /** By RPrv. A request for any other RPrv, or for several, is refused. */
  readonly providers: ReadonlyMap<string, ProviderAdapter>;
}

/** Room for several assertions of at most 8192 characters each. */
const BODY_LIMIT = 64 * 1024;

/** Exchanges one signed presentation for one Credential, returned only as 201 in the response
 * to that request. Before the claim, a refusal is a problem response. After it, the body names
 * the issuance and its outcome: 409 withheld, 502 failed or unknown, 503 unconfirmed. No
 * refusal may be retried automatically. Rejects when the settings are invalid.
 * docs/contracts/credentials/index.html#verified-delivery */
export async function createDelegatedCredentialHandler(settings: DelegatedCredentialSettings): Promise<(request: Request) => Promise<Response>> {
  const { url, audience, database, now, providers } = settings;
  // The Credential returns on this channel. Another spelling of the URL would never match.
  if (new URL(url).protocol !== 'https:' || new URL(url).href !== url) throw new Error('Invalid verifier URL');
  const verify = await createDelegationVerifier(settings);
  const records = new VerifiedIssuanceStore(database, new Map([...providers].map(([rprv, { condition }]) => [rprv, condition])));

  return async request => {
    try {
      const body = await readBody(request, BODY_LIMIT);
      if (!body) return problem(413);
      let chosen: { readonly provider: ProviderAdapter; readonly resolved: ResolvedExercise } | undefined;
      const result = await verify({ method: request.method, url: request.url, headers: request.headers, body },
        async (presented, requested) => {
          const rprvs = new Set(requested.map(permission => permission.rprv));
          const provider = rprvs.size === 1 ? providers.get([...rprvs][0]!) : undefined;
          if (!provider) return { authority: { status: 'unavailable', reason: 'unsupported-rprv' }, approvals: [] };
          const resolved = await provider.resolve(presented, requested);
          chosen = { provider, resolved };
          return resolved;
        },
        async (exercise, { presenterKeyThumbprint, nonce }, stillAuthorized, refuseClaim) => {
          const { provider, resolved } = chosen!;
          const id = base64urlEncode(crypto.getRandomValues(new Uint8Array(32)));
          const claimedAt = now();
          const notAfter = claimedAt + provider.maxLifetime;
          let claimed: boolean;
          try {
            claimed = await records.claim({ id, presentation: { audience, presenterKeyThumbprint, nonce }, exercise,
              integration: resolved.integration, notAfter }, claimedAt);
          } catch (error) {
            // The claim may exist. Then it stays the only record, and this one is not made.
            try { await refuseClaim('claim-failed', resolved.integration); } catch { /* Nothing is issued all the same. */ }
            throw error;
          }
          // The RPrv or its integration is refused, or the presentation expired and was pruned.
          if (!claimed) {
            await refuseClaim('claim-refused', resolved.integration);
            return problem(403);
          }

          // The verifier has matched this key to the delegatee and the signed recipient.
          const issuance: ClaimedIssuance = { id, recipient: presenterKeyThumbprint, records, now, stillAuthorized };
          const outcome = (status: number, detail: object) =>
            Response.json({ issuanceId: id, ...detail }, { status, headers: { 'Cache-Control': 'no-store' } });
          const issued = await issueCredential(issuance, async () => {
            const provided = await resolved.issue(exercise);
            if (provided.status !== 'issued') return provided;
            const { status, credential, expiresAt } = provided;
            return { status, credential, expiresAt, revoke: () => provided.revoke(),
              scopeMatches: () => carriesExactly(exercise, provided.observed()) };
          });
          if (issued.status === 'unconfirmed') return outcome(503, issued);
          if (issued.status !== 'issued') return outcome(502, { status: issued.status });
          const delivery = await deliverCredential(issuance, issued, notAfter, credential =>
            outcome(201, { credential: credential.reveal(), expiresAt: issued.expiresAt }));
          return delivery.status === 'delivered' ? delivery.value : outcome(delivery.status === 'withheld' ? 409 : 503, delivery);
        });
      return result.ok ? result.value : problem(result.status);
    } catch { return problem(503); }
  };
}
