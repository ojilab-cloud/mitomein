/** D1's prepare/bind/all subset; tests execute these exact statements in node:sqlite. */
export interface StoreStatement {
  bind(...values: (string | number | null)[]): StoreStatement;
  all<T>(): Promise<{ results: T[] }>;
}
export interface StoreDatabase {
  prepare(sql: string): StoreStatement;
}

export interface PermissionRequest {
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

export type IssuanceState = 'claimed' | 'issued' | 'unknown' | 'failed' | 'delivered';
export type RevocationState = 'not_requested' | 'requested' | 'confirmed' | 'failed' | 'unknown';
export type RevocationActor = 'broker' | 'recipient';
/** The authenticated Human and the authority basis checked by the caller at revocation time. */
export interface BasisRevocationActor {
  humanId: string;
  authorityReference: string;
  humanSessionId: string;
}
export type WithheldReason = 'scope-mismatch' | 'expiry-out-of-range' | 'basis-changed';
export interface IssuanceStatus {
  grantId: string;
  validUntil: number | null;
  claimCount: number;
  maxIssuances: number;
  issuances: {
    issuanceId: string;
    acquisitionId: string;
    state: IssuanceState;
    claimedAt: number;
    providerResultAt: number | null;
    expiresAt: number | null;
    possiblyValidUntil: number | null;
    withheldReason: WithheldReason | null;
    revocation: { state: RevocationState; actor: RevocationActor | null; updatedAt: number | null };
  }[];
}

export interface DecisionPolicyReference {
  policyVersionId: string;
  policyApprovalId: string;
}

export type DecisionRecord = {
  id: string;
  requestId: string;
  reason: string;
  evaluatedAt: number;
} & ({
  status: 'evaluated';
  outcome: 'permit' | 'require_approval';
  delegationPermissionId: string;
  policies: readonly [DecisionPolicyReference, ...DecisionPolicyReference[]];
} | {
  status: 'evaluated';
  outcome: 'deny';
  delegationPermissionId: string | null;
  policies: readonly DecisionPolicyReference[];
} | {
  status: 'failed';
  outcome: null;
  delegationPermissionId: string | null;
  policies: readonly DecisionPolicyReference[];
});

/** Internal persistence boundary, not authentication or policy evaluation.
 * Callers must authenticate, evaluate the complete scope and supply trusted time.
 * No method accepts or persists provider tokens, cookie values or private keys.
 */
export class BrokerStore {
  constructor(private readonly db: StoreDatabase) {}

  static fromD1(database: D1Database): BrokerStore {
    return new BrokerStore(database);
  }

  private async change(sql: string, values: (string | number | null)[]): Promise<boolean> {
    const result = await this.db.prepare(sql).bind(...values).all();
    return result.results.length === 1;
  }

  async recordRequest(request: PermissionRequest): Promise<boolean> {
    if (!Number.isSafeInteger(request.maxIssuances) || request.maxIssuances < 1) {
      throw new Error('An explicit positive issuance limit is required');
    }
    return this.change(`INSERT INTO permission_requests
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
      (id, request_id, delegation_permission_id, policies, reason, status, outcome, evaluated_at)
      SELECT ?, ?, ?, ?, ?, ?, ?, ? WHERE EXISTS (
        SELECT 1 FROM permission_requests WHERE id = ? AND state = 'pending'
      ) ON CONFLICT (request_id) DO NOTHING RETURNING id`, [
      decision.id, decision.requestId, decision.delegationPermissionId, JSON.stringify(decision.policies),
      decision.reason, decision.status, decision.outcome, decision.evaluatedAt, decision.requestId,
    ]);
  }

  /** Only invoke after verifying signature and retention against configured signature limits. */
  consumeNonce(sessionId: string, nonce: string, retainUntil: number, now: number): Promise<boolean> {
    return this.change(`INSERT INTO used_nonces (session_id, nonce, retain_until)
      SELECT ?, ?, ? WHERE ? > ? AND EXISTS (
        SELECT 1 FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
        WHERE w.id = ? AND h.kind = 'cli' AND w.revoked_at IS NULL AND h.revoked_at IS NULL
          AND w.expires_at > ? AND h.expires_at > ?
      ) ON CONFLICT (session_id, nonce) DO NOTHING RETURNING session_id`,
    [sessionId, nonce, retainUntil, retainUntil, now, sessionId, now, now]);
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
    return this.change(`UPDATE permission_requests
      SET state = 'approved', resolved_at = ?, approver_session_id = ?
      WHERE id = ? AND content_hash = ? AND state = 'pending'
        AND approval_expires_at > ? AND grant_expires_at > ?
        AND EXISTS (SELECT 1 FROM live_request_basis b WHERE b.request_id = permission_requests.id
          AND b.valid_until > ? AND b.outcome = ? AND (
            b.outcome = 'permit' OR EXISTS (
              SELECT 1 FROM human_sessions a WHERE a.id = ? AND a.kind = 'console'
                AND a.human_id = b.human_id AND a.revoked_at IS NULL AND a.expires_at > ?
            )
          )) RETURNING id`,
    [now, consoleSessionId, requestId, contentHash, now, now, now, outcome, consoleSessionId, now]);
  }

  reject(requestId: string, contentHash: string, consoleSessionId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE permission_requests SET state = 'rejected', resolved_at = ?, approver_session_id = ?
      WHERE id = ? AND content_hash = ? AND state = 'pending' AND approval_expires_at > ?
        AND EXISTS (SELECT 1 FROM decisions d WHERE d.request_id = permission_requests.id
          AND d.status = 'evaluated' AND d.outcome = 'require_approval')
        AND EXISTS (SELECT 1 FROM workload_sessions w
          JOIN human_sessions h ON h.id = w.human_session_id
          JOIN human_sessions a ON a.human_id = h.human_id
          WHERE w.id = permission_requests.session_id AND a.id = ? AND a.kind = 'console'
            AND a.revoked_at IS NULL AND a.expires_at > ?) RETURNING id`,
    [now, consoleSessionId, requestId, contentHash, now, consoleSessionId, now]);
  }

  cancel(requestId: string, sessionId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE permission_requests SET state = 'cancelled', resolved_at = ?
      WHERE id = ? AND session_id = ? AND state = 'pending' RETURNING id`, [now, requestId, sessionId]);
  }

  expire(requestId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE permission_requests SET state = 'expired', resolved_at = ?
      WHERE id = ? AND state = 'pending' AND approval_expires_at <= ?
        AND EXISTS (SELECT 1 FROM decisions d WHERE d.request_id = permission_requests.id
          AND d.status = 'evaluated' AND d.outcome = 'require_approval') RETURNING id`, [now, requestId, now]);
  }

  /** acquisitionId identifies the logical retrieval, independently of signature nonce.
   * Unknown/in-flight results block additional claims; H7 has no permissive default.
   * A failed provider call still consumes the claim; no automatic counter refunds.
   */
  claim(id: string, grantId: string, acquisitionId: string, sessionId: string, now: number): Promise<boolean> {
    return this.change(`INSERT INTO issuances (id, grant_id, acquisition_id, state, claimed_at)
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
    return this.change(`UPDATE issuances SET state = ?, provider_expires_at = ?, provider_result_at = ?
      WHERE id = ? AND state = 'claimed' RETURNING id`, [result, expiresAt, now, id]);
  }

  withhold(id: string, reason: WithheldReason, now: number): Promise<boolean> {
    return this.change(`UPDATE issuances SET withheld_reason = ?, withheld_at = ?
      WHERE id = ? AND state = 'issued' AND withheld_reason IS NULL RETURNING id`, [reason, now, id]);
  }

  /** False means do not send the token; the caller must attempt provider revocation.
   * This is the database linearization point, not proof of receipt over the network.
   */
  deliver(id: string, sessionId: string, now: number): Promise<boolean> {
    return this.change(`UPDATE issuances SET state = 'delivered', delivered_at = ?
      WHERE id = ? AND state = 'issued' AND revocation_state = 'not_requested' AND withheld_reason IS NULL
        AND provider_expires_at > ? AND EXISTS (
        SELECT 1 FROM live_grant_basis b WHERE b.grant_id = issuances.grant_id
          AND b.session_id = ? AND b.valid_until > ?
      ) RETURNING id`, [now, id, now, sessionId, now]);
  }

  /** Invalid transitions abort. Recipient authentication remains the caller's responsibility. */
  recordRevocation(
    id: string, result: Exclude<RevocationState, 'not_requested'>, actor: RevocationActor,
    now: number, sessionId: string | null,
  ): Promise<boolean> {
    return this.change(`UPDATE issuances SET revocation_state = ?, revocation_actor = ?, revocation_updated_at = ?
      WHERE id = ? AND (? = 'broker' OR EXISTS (
        SELECT 1 FROM grants g JOIN permission_requests r ON r.id = g.request_id
        WHERE g.id = issuances.grant_id AND r.session_id = ?
      )) RETURNING id`, [result, actor, now, id, actor, sessionId]);
  }

  /** Read-only historical status, not permission to issue. NULL means no live basis.
   * GitHub's maximum lifetime is 3600 seconds; unknown issuance stays fail closed (H7).
   */
  async issuanceStatus(grantId: string, sessionId: string): Promise<IssuanceStatus | null> {
    // One statement gives a consistent snapshot even if revocation races this read.
    const { results } = await this.db.prepare(`SELECT g.id AS grantId, b.valid_until AS validUntil,
      g.claim_count AS claimCount, g.max_issuances AS maxIssuances,
      i.id AS issuanceId, i.acquisition_id AS acquisitionId, i.state, i.claimed_at AS claimedAt,
      i.provider_result_at AS providerResultAt, i.provider_expires_at AS expiresAt,
      CASE WHEN i.state IN ('issued', 'delivered') THEN i.provider_expires_at
        WHEN i.state = 'unknown' THEN i.provider_result_at + 3600 END AS possiblyValidUntil,
      i.withheld_reason AS withheldReason, i.revocation_state AS revocationState,
      i.revocation_actor AS revocationActor, i.revocation_updated_at AS revocationUpdatedAt
      FROM grants g JOIN permission_requests r ON r.id = g.request_id
      LEFT JOIN live_grant_basis b ON b.grant_id = g.id
      LEFT JOIN issuances i ON i.grant_id = g.id
      WHERE g.id = ? AND r.session_id = ? ORDER BY i.claimed_at, i.id`)
      .bind(grantId, sessionId).all<{
        grantId: string; validUntil: number | null; claimCount: number; maxIssuances: number;
        issuanceId: string | null; acquisitionId: string; state: IssuanceState; claimedAt: number;
        providerResultAt: number | null; expiresAt: number | null; possiblyValidUntil: number | null;
        withheldReason: WithheldReason | null; revocationState: RevocationState;
        revocationActor: RevocationActor | null; revocationUpdatedAt: number | null;
      }>();
    const grant = results[0];
    if (!grant) return null;
    return { grantId: grant.grantId, validUntil: grant.validUntil, claimCount: grant.claimCount,
      maxIssuances: grant.maxIssuances, issuances: results.flatMap(row => row.issuanceId === null ? [] : [{
        issuanceId: row.issuanceId, acquisitionId: row.acquisitionId, state: row.state, claimedAt: row.claimedAt,
        providerResultAt: row.providerResultAt, expiresAt: row.expiresAt, possiblyValidUntil: row.possiblyValidUntil,
        withheldReason: row.withheldReason, revocation: { state: row.revocationState,
          actor: row.revocationActor, updatedAt: row.revocationUpdatedAt },
      }]) };
  }

  /** Authorization to revoke is checked upstream. Revocations never revive an old basis. */
  revoke(kind: 'grant' | 'delegation' | 'policy' | 'policy_approval' | 'request_approval' | 'human_session' | 'workload_session', id: string, now: number, actor: BasisRevocationActor): Promise<boolean> {
    const tables = {
      grant: ['grants', 'id'], delegation: ['delegation_permissions', 'id'], policy: ['policy_versions', 'id'],
      policy_approval: ['policy_approvals', 'id'], request_approval: ['request_approvals', 'request_id'],
      human_session: ['human_sessions', 'id'], workload_session: ['workload_sessions', 'id'],
    } as const;
    const [table, key] = tables[kind];
    return this.change(`INSERT INTO revocations
      (target_kind, target_id, human_id, authority_reference, human_session_id, revoked_at)
      SELECT ?, ?, ?, ?, ?, ? FROM ${table} WHERE ${key} = ? AND revoked_at IS NULL
      RETURNING target_id`, [kind, id, actor.humanId, actor.authorityReference, actor.humanSessionId, now, id]);
  }
}
