import type { IssuanceState, RevocationActor, RevocationState, StoreDatabase, WithheldReason } from './index.js';

type Expiry = { expiresAt: number; revokedAt: number | null };
type HumanSession = Expiry & { id: string; humanId: string; kind: 'cli' | 'console' };
export interface AuditIssuance {
  id: string;
  grantId: string;
  acquisitionId: string;
  state: IssuanceState;
  claimedAt: number;
  providerResultAt: number | null;
  providerExpiresAt: number | null;
  deliveredAt: number | null;
  withheldReason: WithheldReason | null;
  withheldAt: number | null;
  revocationState: RevocationState;
  revocationActor: RevocationActor | null;
  revocationUpdatedAt: number | null;
}
export interface RequestTrace {
  request: {
    id: string;
    sessionId: string;
    state: 'pending' | 'approved' | 'rejected' | 'expired' | 'cancelled';
    createdAt: number;
    approvalExpiresAt: number;
    grantExpiresAt: number;
    resolvedAt: number | null;
  };
  workload: Expiry & { id: string; humanSessionId: string };
  delegator: HumanSession;
  resolutionSession: HumanSession | null;
  decision: {
    id: string;
    status: 'evaluated' | 'failed';
    outcome: 'permit' | 'require_approval' | 'deny' | null;
    reason: string;
    evaluatedAt: number;
  } | null;
  delegationPermission: (Expiry & { id: string; humanId: string; version: number; authorityReference: string }) | null;
  policies: {
    version: Expiry & { id: string; policyId: string; version: number };
    approval: Expiry & { id: string; humanId: string; authorityReference: string; approvedAt: number };
  }[];
  requestApproval: { requestId: string; session: HumanSession; approvedAt: number; revokedAt: number | null } | null;
  grant: (Expiry & { id: string; requestId: string; decisionId: string }) | null;
  issuances: AuditIssuance[];
  revocations: {
    targetKind: 'grant' | 'delegation' | 'policy' | 'policy_approval' | 'request_approval' | 'human_session' | 'workload_session';
    targetId: string;
    humanId: string;
    authorityReference: string;
    humanSessionId: string;
    revokedAt: number;
  }[];
}
export interface IssuanceTrace {
  issuance: AuditIssuance;
  request: RequestTrace;
}

// Explicit projections are the confidentiality boundary. Never serialize whole rows.
const session = (alias: string) => `json_object('id', ${alias}.id, 'humanId', ${alias}.human_id,
  'kind', ${alias}.kind, 'expiresAt', ${alias}.expires_at, 'revokedAt', ${alias}.revoked_at)`;
const issuance = `json_object('id', i.id, 'grantId', i.grant_id, 'acquisitionId', i.acquisition_id,
  'state', i.state, 'claimedAt', i.claimed_at, 'providerResultAt', i.provider_result_at,
  'providerExpiresAt', i.provider_expires_at, 'deliveredAt', i.delivered_at,
  'withheldReason', i.withheld_reason, 'withheldAt', i.withheld_at,
  'revocationState', i.revocation_state, 'revocationActor', i.revocation_actor,
  'revocationUpdatedAt', i.revocation_updated_at)`;

/** Internal historical read model only; it does not authenticate or authorize readers.
 * One SELECT supplies a consistent snapshot, including expired or revoked evidence.
 * Neither this model nor its audit history may be used as a live permission basis.
 */
export class AuditStore {
  constructor(private readonly db: StoreDatabase) {}

  static fromD1(database: D1Database): AuditStore {
    return new AuditStore(database);
  }

  traceRequest(requestId: string): Promise<RequestTrace | null> {
    return this.trace(requestId, false);
  }

  async traceIssuance(issuanceId: string): Promise<IssuanceTrace | null> {
    const request = await this.trace(issuanceId, true);
    if (!request) return null;
    const selected = request.issuances.find(item => item.id === issuanceId);
    if (!selected) throw new Error('Issuance missing from audit snapshot');
    return { issuance: selected, request };
  }

  private async trace(id: string, byIssuance: boolean): Promise<RequestTrace | null> {
    // json() reasserts JSON subtypes across scalar subqueries, which may yield plain TEXT.
    const result = await this.db.prepare(`WITH basis AS (
      SELECT r.id AS request_id, w.id AS workload_id, h.id AS human_session_id,
        a.id AS resolution_session_id, d.id AS decision_id, dp.id AS delegation_id, g.id AS grant_id
      FROM permission_requests r
      JOIN workload_sessions w ON w.id = r.session_id
      JOIN human_sessions h ON h.id = w.human_session_id
      LEFT JOIN human_sessions a ON a.id = r.approver_session_id
      LEFT JOIN decisions d ON d.request_id = r.id
      LEFT JOIN delegation_permissions dp ON dp.id = d.delegation_permission_id
      LEFT JOIN grants g ON g.request_id = r.id
      WHERE r.id = ${byIssuance ? '(SELECT g.request_id FROM issuances i JOIN grants g ON g.id = i.grant_id WHERE i.id = ?)' : '?'}
    ) SELECT json_object(
      'request', json_object('id', r.id, 'sessionId', r.session_id, 'state', r.state,
        'createdAt', r.created_at, 'approvalExpiresAt', r.approval_expires_at,
        'grantExpiresAt', r.grant_expires_at, 'resolvedAt', r.resolved_at),
      'workload', json_object('id', w.id, 'humanSessionId', w.human_session_id,
        'expiresAt', w.expires_at, 'revokedAt', w.revoked_at),
      'delegator', ${session('h')},
      'resolutionSession', CASE WHEN a.id IS NOT NULL THEN ${session('a')} END,
      'decision', CASE WHEN d.id IS NOT NULL THEN json_object('id', d.id, 'status', d.status,
        'outcome', d.outcome, 'reason', d.reason, 'evaluatedAt', d.evaluated_at) END,
      'delegationPermission', CASE WHEN dp.id IS NOT NULL THEN json_object('id', dp.id,
        'humanId', dp.human_id, 'version', dp.version, 'authorityReference', dp.authority_reference,
        'expiresAt', dp.expires_at, 'revokedAt', dp.revoked_at) END,
      'policies', json((SELECT json_group_array(json_object(
        'version', json_object('id', p.id, 'policyId', p.policy_id, 'version', p.version,
          'expiresAt', p.expires_at, 'revokedAt', p.revoked_at),
        'approval', json_object('id', pa.id, 'humanId', pa.human_id,
          'authorityReference', pa.authority_reference, 'approvedAt', pa.approved_at,
          'expiresAt', pa.expires_at, 'revokedAt', pa.revoked_at)))
        FROM (SELECT * FROM decision_policies WHERE decision_id = d.id
          ORDER BY policy_version_id, policy_approval_id) ref
        JOIN policy_versions p ON p.id = ref.policy_version_id
        JOIN policy_approvals pa ON pa.id = ref.policy_approval_id)),
      'requestApproval', json((SELECT json_object('requestId', ra.request_id, 'session', ${session('s')},
        'approvedAt', ra.approved_at, 'revokedAt', ra.revoked_at)
        FROM request_approvals ra JOIN human_sessions s ON s.id = ra.human_session_id WHERE ra.request_id = r.id)),
      'grant', CASE WHEN g.id IS NOT NULL THEN json_object('id', g.id, 'requestId', g.request_id,
        'decisionId', g.decision_id, 'expiresAt', g.expires_at, 'revokedAt', g.revoked_at) END,
      'issuances', json((SELECT json_group_array(${issuance}) FROM
        (SELECT * FROM issuances WHERE grant_id = g.id ORDER BY claimed_at, id) i)),
      'revocations', json((SELECT json_group_array(json_object('targetKind', v.target_kind,
        'targetId', v.target_id, 'humanId', v.human_id, 'authorityReference', v.authority_reference,
        'humanSessionId', v.human_session_id, 'revokedAt', v.revoked_at)) FROM
        (SELECT v.* FROM revocations v WHERE
          (v.target_kind = 'grant' AND v.target_id = b.grant_id)
          OR (v.target_kind = 'delegation' AND v.target_id = b.delegation_id)
          OR (v.target_kind = 'workload_session' AND v.target_id = b.workload_id)
          OR (v.target_kind = 'human_session' AND v.target_id IN (b.human_session_id, b.resolution_session_id))
          OR (v.target_kind = 'request_approval' AND v.target_id = b.request_id)
          OR EXISTS (SELECT 1 FROM decision_policies ref WHERE ref.decision_id = b.decision_id
            AND ((v.target_kind = 'policy' AND v.target_id = ref.policy_version_id)
              OR (v.target_kind = 'policy_approval' AND v.target_id = ref.policy_approval_id)))
          ORDER BY v.revoked_at, v.target_kind, v.target_id) v))
    ) AS trace FROM basis b
    JOIN permission_requests r ON r.id = b.request_id
    JOIN workload_sessions w ON w.id = b.workload_id
    JOIN human_sessions h ON h.id = b.human_session_id
    LEFT JOIN human_sessions a ON a.id = b.resolution_session_id
    LEFT JOIN decisions d ON d.id = b.decision_id
    LEFT JOIN delegation_permissions dp ON dp.id = b.delegation_id
    LEFT JOIN grants g ON g.id = b.grant_id`).bind(id).all<{ trace: string }>();
    const row = result.results[0];
    return row ? JSON.parse(row.trace) as RequestTrace : null;
  }
}
