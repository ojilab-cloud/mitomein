import { base64urlEncode } from '@mitomein/base64url';
import type { DelegationAssertion, Permission } from '../domain/delegation-assertion.js';
import { prepareDelegation, samePermission, type Application, type RequestApproval } from '../domain/delegation-candidate.js';
import { cliCondition } from '../domain/policy.js';
import type { principalNames } from '../domain/principal-names.js';
import { canonicalJson } from '../domain/request-content.js';
import { AssertionBasisStore, type ApplicationChecks } from './assertion-basis.js';
import type { StoreDatabase } from './index.js';
import { MAINTENANCE_BATCH_SIZE } from './maintenance.js';

export type Issuance =
  /** Established, now or earlier: one assertion for every Permission applied for, in order. */
  | { readonly status: 'issued'; readonly delegations: readonly { readonly permission: Permission; readonly assertion: string }[] }
  /** Established, but at least one assertion expired or lost its basis. None is returned, so that
   * no caller goes on with a part, and none is replaced: only a new application can lead further. */
  | { readonly status: 'ended' }
  /** Awaits the delegator's decision on the application with this internal id. */
  | { readonly status: 'pending'; readonly id: string }
  | { readonly status: 'rejected' | 'conflict' | 'refused' };

/** Deletes a bounded batch of responses that can no longer be repeated. Needs no DA configuration
 * or key. Repeating checks the time itself, so a late or early run never extends or reissues. */
export async function pruneAssertionResponses(db: StoreDatabase, now: number): Promise<void> {
  await db.prepare(`DELETE FROM assertion_responses WHERE delegation_id IN (
    SELECT delegation_id FROM assertion_responses WHERE expires_at <= ? ORDER BY expires_at LIMIT ?)`)
    .bind(now, MAINTENANCE_BATCH_SIZE).all();
}

/** Establishes Delegations from the recorded basis and repeats the same response. Holds no key:
 * `sign` belongs to the DA. An exception leaves the outcome unknown; the same application may
 * be sent again, and is never issued twice. */
export class AssertionIssuer {
  private readonly basis: AssertionBasisStore;
  constructor(private readonly db: StoreDatabase, private readonly da: ApplicationChecks & {
    readonly issuer: string;
    readonly sign: (assertion: DelegationAssertion) => Promise<string>;
    readonly identify: ReturnType<typeof principalNames>;
    /** Trusted time in Unix seconds, read again before anything is returned. */
    readonly clock: () => number;
  }) { this.basis = new AssertionBasisStore(db); }

  /** `submitted.applicant` must be authenticated for this call, with possession of its key
   * proven, also when the application is sent again. */
  async issue(submitted: Application, intent: string | null): Promise<Issuance> {
    const receipt = await this.basis.receive(submitted, intent, this.da.clock(), this.da);
    if (receipt.status !== 'received') return receipt;
    const earlier = await this.established(receipt.id, submitted);
    if (earlier) return earlier;

    const delegator = submitted.applicant.delegator;
    const review = await this.basis.review(receipt.id, delegator);
    if (!review) return { status: 'refused' };
    const { application, decision } = review;
    // Use the same resolved targets as admission. D1 checks withdrawal at commit.
    const recorded = receipt.currentPolicies;
    const now = this.da.clock();
    const entries = application.requests.flatMap((request, index) => {
      const policy = recorded.find(p => p.id === review.policyIds[index] && p.permissions.some(value => samePermission(value, request.permission)));
      return policy ? [{ ...request, index, policy }] : [];
    });
    // Whether a part of an application may be issued is undecided, so for now all of it must
    // be supported and, if any of it asks for an approval, approved.
    if (entries.length !== application.requests.length) return { status: 'refused' };
    const asks = entries.some(({ policy }) => policy.rule === 'ApprovalRequest');
    if (asks && !decision) return { status: 'pending', id: receipt.id };
    if (decision?.outcome === 'rejected') return { status: 'rejected' };

    // The store lets only the delegator decide, on exactly this content.
    const approval: RequestApproval | null = decision && { id: review.id, approver: delegator, application, audience: application.audience,
      reviewed: entries.map(({ permission, conditions, policy }) => ({ permission, conditions, policyId: policy.id })),
      validUntil: null, active: decision.withdrawn === null };
    const prepared = entries.map(({ index, permission, policy }) => {
      const permit = policy.rule === 'Permit';
      if (permit && this.da.approvalRequired(permission) !== false) return null;
      const candidate = prepareDelegation({ now, issuer: this.da.issuer, delegationId: base64urlEncode(crypto.getRandomValues(new Uint8Array(32))),
        // The insert below checks again that the registration is active.
        subject: submitted.applicant, registration: { ...application.applicant, active: true }, application, permission, policy,
        approval: permit ? null : approval, conditionHolds: cliCondition, identify: this.da.identify });
      return candidate && { index, ...candidate };
    });
    if (prepared.includes(null)) return { status: 'refused' };
    const signed = await Promise.all(prepared.filter(c => c !== null).map(async c => ({ ...c, signed: await this.da.sign(c.assertion) })));
    if (!await this.commit(receipt.id, application.expiresAt, signed)) return { status: 'refused' };
    // A concurrent call may have been first. Only what is recorded leaves the DA.
    return await this.established(receipt.id, submitted) ?? { status: 'refused' };
  }

  /** All or nothing; false when the basis changed since it was read. */
  private async commit(applicationId: string, deadline: number, signed: readonly { readonly index: number; readonly signed: string;
    readonly assertion: DelegationAssertion; readonly basis: { readonly policyId: string; readonly approvalId: string | null } }[]): Promise<boolean> {
    if (!this.db.batch) throw new Error('Atomic batches are required');
    try {
      await this.db.batch(signed.flatMap(({ index, signed, basis, assertion: { issuer, issuedAt, expiresAt, delegation } }) => [
        this.db.prepare(`INSERT INTO assertion_delegations
          (id, application_id, request_index, policy_id, approval_id, issuer, delegator, delegatee, issued_at, expires_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
          .bind(delegation.id, applicationId, index, basis.policyId, basis.approvalId, issuer,
            canonicalJson(delegation.delegator), canonicalJson(delegation.delegatee), issuedAt, expiresAt),
        // Nothing is kept for a delegation that lost to an earlier one.
        this.db.prepare(`INSERT INTO assertion_responses (delegation_id, assertion, expires_at)
          SELECT id, ?, ? FROM assertion_delegations WHERE id = ?`)
          .bind(signed, Math.min(expiresAt, deadline), delegation.id),
      ]));
      return true;
    } catch (error) {
      if (error instanceof Error && error.message.includes('assertion basis: basis changed')) return false;
      throw error;
    }
  }

  /** One read orders the return against every withdrawal. null when nothing is established. */
  private async established(applicationId: string, { requests }: Application): Promise<Issuance | null> {
    const { results } = await this.db.prepare(`SELECT d.request_index, s.assertion FROM assertion_delegations d
      LEFT JOIN current_delegations c ON c.id = d.id AND c.valid_until > ?1 AND d.issued_at <= ?1
      LEFT JOIN assertion_responses s ON s.delegation_id = c.id AND s.expires_at > ?1
      WHERE d.application_id = ?2 ORDER BY d.request_index`)
      .bind(this.da.clock(), applicationId).all<{ request_index: number; assertion: string | null }>();
    if (results.length === 0) return null;
    const delegations = results.flatMap(({ request_index, assertion }) =>
      assertion === null ? [] : [{ permission: requests[request_index]!.permission, assertion }]);
    return delegations.length === requests.length ? { status: 'issued', delegations } : { status: 'ended' };
  }
}
