import type { AuthenticatedAssertion } from '../domain/delegation-assertion.js';
import type { ConfirmedApproval } from '../domain/delegated-exercise.js';
import { canonicalJson } from '../domain/request-content.js';
import type { StoreDatabase } from './index.js';

/** Compare a verified proof with the Console decision published to this verifier.
 * Never infer approval from a signature, a current policy or just a permission name. */
export function confirmedApprovals(db: StoreDatabase) {
  return async (proofs: readonly AuthenticatedAssertion[]): Promise<readonly ConfirmedApproval[]> => {
    const approvals: ConfirmedApproval[] = [];
    for (const { issuer, delegation, audience, presenterKey, issuedAt, expiresAt } of proofs) {
      const { id, delegator, delegatee, permission, conditions } = delegation;
      const { results } = await db.prepare(`SELECT 1 FROM confirmed_approvals WHERE delegation_id = ? AND issuer = ?
        AND delegator = ? AND delegatee = ? AND audience = ? AND presenter_key = ? AND request = ?
        AND issued_at = ? AND expires_at = ?`).bind(id, issuer, canonicalJson(delegator), canonicalJson(delegatee),
          audience, presenterKey, canonicalJson({ permission, conditions }), issuedAt, expiresAt).all();
      if (results.length === 1) approvals.push({ issuer, delegationId: id, delegator, delegatee, permission });
    }
    return approvals;
  };
}
