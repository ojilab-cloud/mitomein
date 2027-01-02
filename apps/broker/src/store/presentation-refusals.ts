import type { ConfirmedApproval, ConsistentPresentation, EffectiveAuthority } from '../domain/delegated-exercise.js';
import type { Permission } from '../domain/delegation-assertion.js';
import type { StoreDatabase } from './index.js';
import type { VerifiedPresentation } from './presentation-replay.js';

/** Why an accepted presentation never started issuing. The first two are decisions; after the
 * others, whether it would have been authorized is unknown. */
export type RefusalReason = 'not-authorized' | 'claim-refused' | 'rules-unavailable' | 'evaluation-failed' | 'claim-failed';

export interface PresentationRefusal {
  /** Already accepted by `PresentationReplayStore.consume`. */
  readonly presentation: VerifiedPresentation;
  readonly presented: ConsistentPresentation;
  readonly requested: readonly Permission[];
  readonly reason: RefusalReason;
  /** What was decided on; null where the Provider's rules were not obtained. */
  readonly evidence: { readonly authority: EffectiveAuthority; readonly approvals: readonly ConfirmedApproval[] } | null;
  /** The integration that could not start issuing. */
  readonly integration: string | null;
}

// Members are chosen one by one, so that nothing else an adapter returns is ever stored.
const permissionOf = ({ rprv, resource, operation }: Permission) => ({ rprv, resource, operation });

/** Audit records only: nothing is authorized from them. They hold no assertion or signature.
 * docs/contracts/storage/index.html#verified-issuance-records */
export class PresentationRefusalStore {
  constructor(private readonly db: StoreDatabase) {}

  /** False when nothing was recorded, such as when a claim for the same presentation exists. */
  async record({ presentation: p, presented, requested, reason, evidence, integration }: PresentationRefusal, now: number): Promise<boolean> {
    const { delegator, delegatee, assertions } = presented;
    const { results } = await this.db.prepare(`INSERT INTO presentation_refusals
      (audience, presenter_key_thumbprint, nonce, proof_expires_at, delegator_issuer, delegator_subject,
        delegatee_issuer, delegatee_subject, requested, delegations, reason, evidence, integration, refused_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) RETURNING nonce`)
      .bind(p.audience, p.presenterKeyThumbprint, p.nonce, p.expiresAt, delegator.issuer, delegator.subject,
        delegatee.issuer, delegatee.subject, JSON.stringify(requested.map(permissionOf)),
        JSON.stringify(assertions.map(({ issuer, issuedAt, expiresAt, delegation: d }) =>
          ({ issuer, delegationId: d.id, permission: permissionOf(d.permission), issuedAt, expiresAt }))),
        reason, evidence && JSON.stringify({
          delegator: { issuer: evidence.authority.delegator.issuer, subject: evidence.authority.delegator.subject },
          requested: evidence.authority.requested.map(permissionOf),
          permissions: evidence.authority.permissions.map(({ permission, held, approvalRequired }) =>
            ({ permission: permissionOf(permission), held, approvalRequired })),
          approvals: evidence.approvals.map(a => ({ issuer: a.issuer, delegationId: a.delegationId, permission: permissionOf(a.permission),
            delegator: { issuer: a.delegator.issuer, subject: a.delegator.subject }, delegatee: { issuer: a.delegatee.issuer, subject: a.delegatee.subject } })),
        }), integration, now).all();
    return results.length === 1;
  }
}
