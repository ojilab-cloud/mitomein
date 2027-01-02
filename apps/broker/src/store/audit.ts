import type { Permission } from '../domain/delegation-assertion.js';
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
    maxIssuances: number;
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
  policies: (import('../domain/policy.js').PolicyReference & {
    permissionSetId: string; humanId: string; createdAt: number; expiresAt: number | null; revokedAt: number | null;
    condition: import('../domain/policy.js').PolicyCondition; rule: 'Permit' | 'ApprovalRequest';
    name: string;
    maxGrantDuration: number;
    permissionSet: { id: string; humanId: string; name: string; permissions: unknown };
    creation: { humanId: string; sessionId: string; at: number } | null;
  })[];
  requestApproval: { requestId: string; session: HumanSession; approvedAt: number; revokedAt: number | null } | null;
  grant: (Expiry & { id: string; requestId: string; decisionId: string; maxIssuances: number }) | null;
  issuances: AuditIssuance[];
  revocations: {
    targetKind: 'grant' | 'policy' | 'request_approval' | 'human_session' | 'workload_session';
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

interface Ground {
  issuer: string; delegationId: string; requestId: string; policyId: string;
  approvalBasis: 'approved' | 'permit'; approvalRequired: boolean; permission: Permission;
}

// Local IDs alone do not identify either an issuer or a principal. Every ground must
// resolve to the same owner's immutable records, not just one of a mixed presentation.
const matchingGrounds = `FROM json_each(i.grounds) g
  JOIN (SELECT id, issuer, application_id, policy_id, approval_id, delegator, delegatee FROM assertion_delegations
    UNION ALL SELECT id, issuer, application_id, policy_id, approval_id, delegator, delegatee FROM archived_assertion_delegations) d
    ON d.id = g.value ->> '$.delegationId' AND d.issuer = g.value ->> '$.issuer'
  JOIN assertion_applications a ON a.id = d.application_id AND a.human_id = i.delegator_subject
    AND a.audience = i.audience AND a.key_thumbprint = i.presenter_key_thumbprint
  WHERE d.delegator ->> '$.issuer' = i.delegator_issuer AND d.delegator ->> '$.subject' = i.delegator_subject
    AND d.delegatee ->> '$.issuer' = i.delegatee_issuer AND d.delegatee ->> '$.subject' = i.delegatee_subject`;
const ownedClaims = `SELECT i.id, i.claimed_at, (SELECT json_group_array(json_object(
    'issuer', d.issuer, 'delegationId', d.id, 'requestId', a.id, 'policyId', d.policy_id,
    'approvalBasis', CASE WHEN d.approval_id IS NULL THEN 'permit' ELSE 'approved' END,
    'approvalRequired', json(g.value -> '$.approvalRequired'), 'permission', json_object(
      'rprv', i.rprv, 'resource', g.value ->> '$.permission.resource', 'operation', g.value ->> '$.permission.operation')))
    ${matchingGrounds}) AS grounds
  FROM verified_issuances i WHERE i.delegator_subject = ?
    AND (SELECT count(*) ${matchingGrounds}) = json_array_length(i.grounds)`;

/** Shared snapshot for inventory and audit. Only the result of a Broker request is
 * Provider confirmation; the recipient reports its own result, even if 'confirmed'. */
export const verifiedActivity = `SELECT c.id, c.grounds, c.claimed_at AS claimedAt,
    CASE WHEN h.outcome = 'delivered' THEN 'delivered' ELSE coalesce(r.outcome, 'claimed') END AS state,
    r.occurred_at AS providerResultAt, r.provider_expires_at AS expiresAt,
    CASE WHEN h.outcome = 'delivered' THEN h.occurred_at END AS deliveredAt,
    CASE WHEN h.outcome != 'delivered' THEN h.outcome END AS withheldReason,
    CASE WHEN h.outcome != 'delivered' THEN h.occurred_at END AS withheldAt,
    coalesce(v.outcome, q.outcome, 'not_requested') AS revocationState, coalesce(v.actor, q.actor) AS revocationActor,
    coalesce(v.occurred_at, q.occurred_at) AS revocationUpdatedAt
  FROM (${ownedClaims}) c
  LEFT JOIN verified_issuance_events r ON r.issuance_id = c.id AND r.step = 'result'
  LEFT JOIN verified_issuance_events h ON h.issuance_id = c.id AND h.step = 'handover'
  LEFT JOIN verified_issuance_events q ON q.issuance_id = c.id AND q.step = 'revocation_request'
  LEFT JOIN verified_issuance_events v ON v.issuance_id = c.id AND v.step = 'revocation_result'`;

export function readGrounds(raw: string): Ground[] {
  const grounds = JSON.parse(raw) as Ground[];
  if (!grounds.length || grounds.some(g => typeof g.approvalRequired !== 'boolean'
    || typeof g.permission.resource !== 'string' || typeof g.permission.operation !== 'string')) {
    throw Error('Invalid issuance grounds');
  }
  return grounds;
}

/** Internal historical read model only; it does not authenticate or authorize readers.
 * One SELECT supplies a consistent snapshot, including expired or revoked evidence.
 * Neither this model nor its audit history may be used as a live permission basis.
 */
export class AuditStore {
  constructor(private readonly db: StoreDatabase) {}

  static fromD1(database: D1Database): AuditStore {
    return new AuditStore(database);
  }

  /** A bounded historical index includes denied/failed requests, not only live credentials. */
  async history(humanId: string, before?: { createdAt: number; id: string }) {
    const { results } = await this.db.prepare(`SELECT * FROM (
      SELECT r.id, r.created_at AS createdAt, NULL AS kind, d.status,
        d.outcome, (SELECT count(*) FROM issuances i JOIN grants g ON g.id = i.grant_id WHERE g.request_id = r.id) AS issuanceCount
      FROM permission_requests r JOIN workload_sessions w ON w.id = r.session_id
      JOIN human_sessions h ON h.id = w.human_session_id LEFT JOIN decisions d ON d.request_id = r.id
      WHERE h.kind = 'cli' AND h.human_id = ?
      UNION ALL SELECT id, claimed_at, 'issuance', NULL, NULL, 1 FROM (${ownedClaims})
    ) ${before ? 'WHERE (createdAt, id) < (?, ?)' : ''}
      ORDER BY createdAt DESC, id DESC LIMIT 101`)
      .bind(humanId, humanId, ...(before ? [before.createdAt, before.id] : []))
      .all<{ id: string; createdAt: number; kind: 'issuance' | null; status: 'evaluated' | 'failed' | null; outcome: 'permit' | 'require_approval' | 'deny' | null; issuanceCount: number }>();
    const rows = results.slice(0, 100).map(({ kind, ...row }) => kind ? { ...row, kind } : row);
    const last = rows.at(-1);
    return { rows, next: results.length > 100 && last ? { createdAt: last.createdAt, id: last.id } : null };
  }

  async traceVerifiedIssuance(id: string, humanId: string) {
    const { results: [row] } = await this.db.prepare(`SELECT * FROM (${verifiedActivity}) WHERE id = ?`)
      .bind(humanId, id).all<Omit<AuditIssuance, 'grantId' | 'acquisitionId' | 'providerExpiresAt'> & {
        expiresAt: number | null; grounds: string;
      }>();
    if (!row) return null;
    const { grounds, ...issuance } = row;
    return { issuance, grounds: readGrounds(grounds) };
  }

  traceRequest(requestId: string, humanId?: string): Promise<RequestTrace | null> {
    return this.trace(requestId, false, humanId);
  }

  async traceIssuance(issuanceId: string, humanId?: string): Promise<IssuanceTrace | null> {
    const request = await this.trace(issuanceId, true, humanId);
    if (!request) return null;
    const selected = request.issuances.find(item => item.id === issuanceId);
    if (!selected) throw new Error('Issuance missing from audit snapshot');
    return { issuance: selected, request };
  }

  private async trace(id: string, byIssuance: boolean, humanId?: string): Promise<RequestTrace | null> {
    // json() reasserts JSON subtypes across scalar subqueries, which may yield plain TEXT.
    const result = await this.db.prepare(`WITH basis AS (
      SELECT r.id AS request_id, w.id AS workload_id, h.id AS human_session_id,
        a.id AS resolution_session_id, d.id AS decision_id, g.id AS grant_id
      FROM permission_requests r
      JOIN workload_sessions w ON w.id = r.session_id
      JOIN human_sessions h ON h.id = w.human_session_id
      LEFT JOIN human_sessions a ON a.id = r.approver_session_id
      LEFT JOIN decisions d ON d.request_id = r.id
      LEFT JOIN grants g ON g.request_id = r.id
      WHERE r.id = ${byIssuance ? '(SELECT g.request_id FROM issuances i JOIN grants g ON g.id = i.grant_id WHERE i.id = ?)' : '?'}
        ${humanId === undefined ? '' : "AND h.kind = 'cli' AND h.human_id = ?"}
    ) SELECT json_object(
      'request', json_object('id', r.id, 'sessionId', r.session_id, 'state', r.state,
        'createdAt', r.created_at, 'maxIssuances', r.max_issuances, 'approvalExpiresAt', r.approval_expires_at,
        'grantExpiresAt', r.grant_expires_at, 'resolvedAt', r.resolved_at),
      'workload', json_object('id', w.id, 'humanSessionId', w.human_session_id,
        'expiresAt', w.expires_at, 'revokedAt', w.revoked_at),
      'delegator', ${session('h')},
      'resolutionSession', CASE WHEN a.id IS NOT NULL THEN ${session('a')} END,
      'decision', CASE WHEN d.id IS NOT NULL THEN json_object('id', d.id, 'status', d.status,
        'outcome', d.outcome, 'reason', d.reason, 'evaluatedAt', d.evaluated_at) END,
      'policies', json((SELECT json_group_array(json_object(
        'policyId', p.id, 'name', p.name, 'maxGrantDuration', p.max_grant_duration, 'permissionSetId', p.permission_set_id, 'humanId', p.human_id,
        'permissionSet', json_object('id', ps.id, 'humanId', ps.human_id, 'name', ps.name, 'permissions', json(ps.permissions)),
        'creation', json((SELECT json_object('humanId', ac.human_id, 'sessionId', ac.human_session_id, 'at', ac.created_at)
          FROM delegation_actions ac WHERE ac.id = p.id AND ac.human_id = p.human_id
            AND json_extract(ac.change, '$.kind') = 'policy_create')),
        'condition', json(p.condition), 'rule', p.rule, 'capabilities', json(ref.capabilities),
        'createdAt', p.created_at, 'expiresAt', p.expires_at, 'revokedAt', p.revoked_at))
        FROM (SELECT * FROM decision_policies WHERE decision_id = d.id ORDER BY policy_id) ref
        JOIN delegation_policies p ON p.id = ref.policy_id
        JOIN permission_sets ps ON ps.id = p.permission_set_id)),
      'requestApproval', json((SELECT json_object('requestId', ra.request_id, 'session', ${session('s')},
        'approvedAt', ra.approved_at, 'revokedAt', ra.revoked_at)
        FROM request_approvals ra JOIN human_sessions s ON s.id = ra.human_session_id WHERE ra.request_id = r.id)),
      'grant', CASE WHEN g.id IS NOT NULL THEN json_object('id', g.id, 'requestId', g.request_id,
        'decisionId', g.decision_id, 'maxIssuances', g.max_issuances, 'expiresAt', g.expires_at, 'revokedAt', g.revoked_at) END,
      'issuances', json((SELECT json_group_array(${issuance}) FROM
        (SELECT * FROM issuances WHERE grant_id = g.id ORDER BY claimed_at, id) i)),
      'revocations', json((SELECT json_group_array(json_object('targetKind', v.target_kind,
        'targetId', v.target_id, 'humanId', v.human_id, 'authorityReference', v.authority_reference,
        'humanSessionId', v.human_session_id, 'revokedAt', v.revoked_at)) FROM
        (SELECT v.* FROM revocations v WHERE
          (v.target_kind = 'grant' AND v.target_id = b.grant_id)
          OR (v.target_kind = 'workload_session' AND v.target_id = b.workload_id)
          OR (v.target_kind = 'human_session' AND v.target_id IN (b.human_session_id, b.resolution_session_id))
          OR (v.target_kind = 'request_approval' AND v.target_id = b.request_id)
          OR EXISTS (SELECT 1 FROM decision_policies ref WHERE ref.decision_id = b.decision_id
            AND v.target_kind = 'policy' AND v.target_id = ref.policy_id)
          ORDER BY v.revoked_at, v.target_kind, v.target_id) v))
    ) AS trace FROM basis b
    JOIN permission_requests r ON r.id = b.request_id
    JOIN workload_sessions w ON w.id = b.workload_id
    JOIN human_sessions h ON h.id = b.human_session_id
    LEFT JOIN human_sessions a ON a.id = b.resolution_session_id
    LEFT JOIN decisions d ON d.id = b.decision_id
    LEFT JOIN grants g ON g.id = b.grant_id`).bind(...(humanId === undefined ? [id] : [id, humanId])).all<{ trace: string }>();
    const row = result.results[0];
    return row ? JSON.parse(row.trace) as RequestTrace : null;
  }
}
