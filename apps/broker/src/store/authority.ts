import { classifyPermission } from '../github/scope.js';
import type { StoreDatabase } from './index.js';

export type AuthorityActionKind = 'delegation_set' | 'delegation_revoke' | 'policy_version_create'
  | 'policy_approve' | 'policy_revoke' | 'administrator_grant' | 'administrator_revoke';

/** Trusted actor identity and time come from the Broker, never the request body.
 * New basis IDs are targetId; a Policy approval's ID is the action ID.
 * payload contains JSON scope/Policy content, or exactly {} for other kinds.
 * expiresAt is mandatory for set/create/approve and null for other kinds.
 */
export interface AuthorityAction {
  id: string;
  kind: AuthorityActionKind;
  actorHumanId: string;
  actorAdministratorId: string;
  actorSessionId: string;
  targetHumanId: string;
  targetId: string;
  replacesId: string | null;
  payload: string;
  expiresAt: number | null;
  occurredAt: number;
}
export interface Administrator {
  id: string; humanId: string; grantedByActionId: string | null; authorityReference: string;
  grantedAt: number; revokedAt: number | null; revokedByActionId: string | null;
}
export interface AuthorityHuman {
  id: string; issuer: string; subject: string;
}
export interface AuthorityDelegation {
  id: string; humanId: string; version: number; scope: string; authorityReference: string;
  expiresAt: number; revokedAt: number | null;
}
export interface AuthorityPolicy {
  id: string; policyId: string; version: number; content: string; expiresAt: number; revokedAt: number | null;
}
export interface AuthorityApproval {
  id: string; policyVersionId: string; humanId: string; authorityReference: string;
  approvedAt: number; expiresAt: number; revokedAt: number | null;
}
export interface AuthorityState {
  humans: AuthorityHuman[];
  administrators: Administrator[];
  delegations: AuthorityDelegation[];
  policies: AuthorityPolicy[];
  approvals: AuthorityApproval[];
  actions: AuthorityAction[];
}

const actionColumns = `id, kind, actor_human_id AS actorHumanId, actor_administrator_id AS actorAdministratorId,
  actor_session_id AS actorSessionId, target_human_id AS targetHumanId, target_id AS targetId,
  replaces_id AS replacesId, payload, expires_at AS expiresAt, occurred_at AS occurredAt`;
const administratorColumns = `id, human_id AS humanId, granted_by_action_id AS grantedByActionId,
  authority_reference AS authorityReference, granted_at AS grantedAt, revoked_at AS revokedAt,
  revoked_by_action_id AS revokedByActionId`;

/** Internal persistence boundary. SQL rechecks the Console session, administrator,
 * optimistic replacement basis and scope containment in the same statement as audit.
 * Provider-specific syntax validation belongs to the HTTP/domain boundary.
 */
export class AuthorityStore {
  constructor(private readonly db: StoreDatabase) {}

  async administrator(humanId: string, sessionId: string, now: number): Promise<Administrator | null> {
    const { results } = await this.db.prepare(`SELECT ${administratorColumns} FROM administrators
      WHERE human_id = ? AND revoked_at IS NULL AND granted_at <= ? AND EXISTS (
        SELECT 1 FROM human_sessions WHERE id = ? AND human_id = ? AND kind = 'console'
          AND revoked_at IS NULL AND expires_at > ?)`)
      .bind(humanId, now, sessionId, humanId, now).all<Administrator>();
    return results[0] ?? null;
  }

  async action(id: string): Promise<AuthorityAction | null> {
    const { results } = await this.db.prepare(`SELECT ${actionColumns} FROM authority_actions WHERE id = ?`)
      .bind(id).all<AuthorityAction>();
    return results[0] ?? null;
  }

  async policy(id: string): Promise<AuthorityPolicy | null> {
    const { results } = await this.db.prepare(`SELECT id, policy_id AS policyId, version, content,
      expires_at AS expiresAt, revoked_at AS revokedAt FROM policy_versions WHERE id = ?`)
      .bind(id).all<AuthorityPolicy>();
    return results[0] ?? null;
  }

  /** Duplicate IDs throw; callers may read the immutable action for exact replay comparison.
   * Do not use INSERT OR IGNORE: a failed mutation must never look like a successful replay.
   */
  async record(action: AuthorityAction): Promise<void> {
    // Defense in depth, using the evaluator's shared classification rather than a SQL copy.
    // SQL additionally checks the complete approval scope against live delegation authority.
    if (action.kind === 'policy_version_create') this.checkMandatoryApproval(action.payload);
    if (action.kind === 'policy_approve') {
      const { results } = await this.db.prepare('SELECT content FROM policy_versions WHERE id = ?')
        .bind(action.targetId).all<{ content: string }>();
      if (results[0]) this.checkMandatoryApproval(results[0].content);
    }
    await this.db.prepare(`INSERT INTO authority_actions
      (id, kind, actor_human_id, actor_administrator_id, actor_session_id, target_human_id,
        target_id, replaces_id, payload, expires_at, occurred_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .bind(action.id, action.kind, action.actorHumanId, action.actorAdministratorId, action.actorSessionId,
        action.targetHumanId, action.targetId, action.replacesId, action.payload, action.expiresAt, action.occurredAt).all();
  }

  private checkMandatoryApproval(content: string): void {
    const policy = JSON.parse(content) as { rules?: { effect?: unknown; operation?: unknown }[] };
    if (!Array.isArray(policy.rules)) throw new Error('policy content invalid');
    for (const rule of policy.rules) {
      if (rule?.effect === 'Permit' && typeof rule.operation === 'string' && rule.operation.startsWith('github:')
        && classifyPermission(rule.operation.split(':')[1] ?? '') !== 'preapproved') {
        throw new Error('policy requires individual approval');
      }
    }
  }

  /** Historical rows are included, so clients can show drafts and missing legacy attribution
   * without inferring who created a basis. This read is not an authorization snapshot.
   */
  async state(): Promise<AuthorityState> {
    const humans = await this.db.prepare('SELECT id, issuer, subject FROM humans ORDER BY id').all<AuthorityHuman>();
    const administrators = await this.db.prepare(`SELECT ${administratorColumns} FROM administrators ORDER BY granted_at, id`)
      .all<Administrator>();
    const delegations = await this.db.prepare(`SELECT id, human_id AS humanId, version, scope,
      authority_reference AS authorityReference, expires_at AS expiresAt, revoked_at AS revokedAt
      FROM delegation_permissions ORDER BY human_id, version`).all<AuthorityDelegation>();
    const policies = await this.db.prepare(`SELECT id, policy_id AS policyId, version, content,
      expires_at AS expiresAt, revoked_at AS revokedAt FROM policy_versions ORDER BY policy_id, version`).all<AuthorityPolicy>();
    const approvals = await this.db.prepare(`SELECT id, policy_version_id AS policyVersionId, human_id AS humanId,
      authority_reference AS authorityReference, approved_at AS approvedAt, expires_at AS expiresAt,
      revoked_at AS revokedAt FROM policy_approvals ORDER BY approved_at, id`).all<AuthorityApproval>();
    const actions = await this.db.prepare(`SELECT ${actionColumns} FROM authority_actions ORDER BY occurred_at DESC, id LIMIT 100`)
      .all<AuthorityAction>();
    return { humans: humans.results, administrators: administrators.results, delegations: delegations.results,
      policies: policies.results, approvals: approvals.results, actions: actions.results };
  }
}
