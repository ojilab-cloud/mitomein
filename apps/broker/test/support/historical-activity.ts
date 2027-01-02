import { BrokerStore, type WithheldReason } from '../../src/store/index.js';

interface PermissionRequest {
  id: string;
  sessionId: string;
  /** Hash and canonical content must be computed from the same validated request upstream. */
  contentHash: string;
  content: string;
  createdAt: number;
  approvalExpiresAt: number;
  grantExpiresAt: number;
  /** Required Human configuration. There is no default for Permit reissuance. */
  maxIssuances: number;
}

export type DecisionPolicyReference = import('../../src/domain/policy.js').PolicyReference;

export type DecisionRecord = {
  id: string;
  requestId: string;
  reason: string;
  evaluatedAt: number;
} & ({
  status: 'evaluated';
  outcome: 'permit' | 'require_approval';
  policies: readonly [DecisionPolicyReference, ...DecisionPolicyReference[]];
} | {
  status: 'evaluated';
  outcome: 'deny';
  policies: readonly DecisionPolicyReference[];
} | {
  status: 'failed';
  outcome: null;
  policies: readonly DecisionPolicyReference[];
});

/** Populate pre-cutover audit and outstanding token records using the original D1 schema. */
export class HistoricalActivity extends BrokerStore {
  async recordRequest(request: PermissionRequest): Promise<boolean> {
    if (!Number.isSafeInteger(request.maxIssuances) || request.maxIssuances < 1) {
      throw new Error('An explicit positive issuance limit is required');
    }
    return this.change(`INSERT INTO archived_requests
      (id, session_id, content_hash, content, created_at, approval_expires_at, grant_expires_at, max_issuances)
      SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (
        SELECT 1 FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
        WHERE w.id = ? AND h.kind = 'cli' AND w.revoked_at IS NULL AND h.revoked_at IS NULL
          AND w.expires_at > ? AND h.expires_at > ?
      ) ON CONFLICT (id) DO NOTHING RETURNING id`, [
      request.id, request.sessionId, request.contentHash, request.content, request.createdAt,
      request.approvalExpiresAt, request.grantExpiresAt, request.maxIssuances,
      request.sessionId, request.createdAt, request.createdAt,
    ]);
  }

  /** The policy evaluator, not SQL, proves scope containment and dynamic conditions. */
  recordDecision(decision: DecisionRecord): Promise<boolean> {
    return this.change(`INSERT INTO decisions
      (id, request_id, policies, reason, status, outcome, evaluated_at)
      SELECT ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (
        SELECT 1 FROM permission_requests WHERE id = ? AND state = 'pending'
      ) ON CONFLICT (request_id) DO NOTHING RETURNING id`, [
      decision.id, decision.requestId, JSON.stringify(decision.policies),
      decision.reason, decision.status, decision.outcome, decision.evaluatedAt, decision.requestId,
    ]);
  }

  /** Grant ID is the request ID. The trigger records approval and Grant atomically. */
  approve(requestId: string, contentHash: string, consoleSessionId: string, now: number): Promise<boolean> {
    return this.resolveApproved(requestId, contentHash, consoleSessionId, now, 'require_approval');
  }

  grantPermit(requestId: string, contentHash: string, now: number): Promise<boolean> {
    return this.resolveApproved(requestId, contentHash, null, now, 'permit');
  }

  private resolveApproved(
    requestId: string, contentHash: string, consoleSessionId: string | null,
    now: number, outcome: 'permit' | 'require_approval',
  ): Promise<boolean> {
    return this.change(`UPDATE archived_requests
      SET state = 'approved', resolved_at = ?, approver_session_id = ?
      WHERE id = ? AND content_hash = ? AND state = 'pending'
        AND approval_expires_at > ? AND grant_expires_at > ?
        AND EXISTS (SELECT 1 FROM live_request_basis b WHERE b.request_id = archived_requests.id
          AND b.valid_until > ? AND b.outcome = ? AND (
            b.outcome = 'permit' OR EXISTS (
              SELECT 1 FROM human_sessions a WHERE a.id = ? AND a.kind = 'console'
                AND a.human_id = b.human_id AND a.revoked_at IS NULL AND a.expires_at > ?
            )
          )) RETURNING id`,
    [now, consoleSessionId, requestId, contentHash, now, now, now, outcome, consoleSessionId, now]);
  }

  reject(requestId: string, contentHash: string, consoleSessionId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE archived_requests SET state = 'rejected', resolved_at = ?, approver_session_id = ?
      WHERE id = ? AND content_hash = ? AND state = 'pending' AND approval_expires_at > ?
        AND EXISTS (SELECT 1 FROM decisions d WHERE d.request_id = archived_requests.id
          AND d.status = 'evaluated' AND d.outcome = 'require_approval')
        AND EXISTS (SELECT 1 FROM workload_sessions w
          JOIN human_sessions h ON h.id = w.human_session_id
          JOIN human_sessions a ON a.human_id = h.human_id
          WHERE w.id = archived_requests.session_id AND a.id = ? AND a.kind = 'console'
            AND a.revoked_at IS NULL AND a.expires_at > ?) RETURNING id`,
    [now, consoleSessionId, requestId, contentHash, now, consoleSessionId, now]);
  }

  cancel(requestId: string, sessionId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE archived_requests SET state = 'cancelled', resolved_at = ?
      WHERE id = ? AND session_id = ? AND state = 'pending' RETURNING id`, [now, requestId, sessionId]);
  }

  /** acquisitionId identifies the logical retrieval, independently of signature nonce.
   * Unknown/in-flight results block additional claims; H7 has no permissive default.
   * A failed provider call still consumes the claim; no automatic counter refunds.
   */
  claim(id: string, grantId: string, acquisitionId: string, sessionId: string, now: number): Promise<boolean> {
    return this.change(`INSERT INTO archived_issuances (id, grant_id, acquisition_id, state, claimed_at)
      SELECT ?, ?, ?, 'claimed', ? WHERE EXISTS (
        SELECT 1 FROM live_grant_basis b JOIN grants g ON g.id = b.grant_id
        WHERE b.grant_id = ? AND b.session_id = ? AND b.valid_until > ?
          AND g.claim_count < g.max_issuances
      ) AND NOT EXISTS (
        SELECT 1 FROM issuances WHERE grant_id = ? AND state IN ('claimed', 'issued', 'unknown')
      ) AND NOT EXISTS (
        SELECT 1 FROM issuances WHERE grant_id = ? AND acquisition_id = ?
      ) RETURNING id`, [id, grantId, acquisitionId, now, grantId, sessionId, now, grantId, grantId, acquisitionId]);
  }

  recordProviderResult(id: string, result: 'issued' | 'unknown' | 'failed', expiresAt: number | null, now: number): Promise<boolean> {
    if (result === 'issued' && (expiresAt === null || !Number.isSafeInteger(expiresAt))) {
      throw new Error('Issued credentials require a confirmed expiry');
    }
    return this.change(`UPDATE archived_issuances SET state = ?, provider_expires_at = ?, provider_result_at = ?
      WHERE id = ? AND state = 'claimed' RETURNING id`, [result, expiresAt, now, id]);
  }

  withhold(id: string, reason: WithheldReason, now: number): Promise<boolean> {
    return this.change(`UPDATE archived_issuances SET withheld_reason = ?, withheld_at = ?
      WHERE id = ? AND state = 'issued' AND withheld_reason IS NULL RETURNING id`, [reason, now, id]);
  }

  /** False means do not send the token; the caller must attempt provider revocation.
   * This is the database linearization point, not proof of receipt over the network.
   */
  deliver(id: string, sessionId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE archived_issuances SET state = 'delivered', delivered_at = ?
      WHERE id = ? AND state = 'issued' AND revocation_state = 'not_requested' AND withheld_reason IS NULL
        AND provider_expires_at > ? AND EXISTS (
        SELECT 1 FROM live_grant_basis b WHERE b.grant_id = archived_issuances.grant_id
          AND b.session_id = ? AND b.valid_until > ?
      ) RETURNING id`, [now, id, now, sessionId, now]);
  }
}
