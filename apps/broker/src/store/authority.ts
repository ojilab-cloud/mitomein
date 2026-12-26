import { classifyPermission } from '../github/scope.js';
import type { StoreDatabase } from './index.js';

export type AuthorityActionKind = 'policy_version_create' | 'policy_approve' | 'policy_revoke';

/** Actor identity and time come from the Broker. actorAdministratorId is the Human ID for UI compatibility. */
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
export interface AuthorityHuman {
  id: string; issuer: string; subject: string;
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
  administrators: [];
  delegations: [];
  policies: AuthorityPolicy[];
  approvals: AuthorityApproval[];
  actions: AuthorityAction[];
}

const actionColumns = `id, kind, actor_human_id AS actorHumanId, actor_administrator_id AS actorAdministratorId,
  actor_session_id AS actorSessionId, target_human_id AS targetHumanId, target_id AS targetId,
  replaces_id AS replacesId, payload, expires_at AS expiresAt, occurred_at AS occurredAt`;

/** Persists sole-Human policy changes. SQL rechecks the Console session, ownership and replacement basis atomically with audit. */
export class AuthorityStore {
  constructor(private readonly db: StoreDatabase) {}

  async isSoleHuman(humanId: string): Promise<boolean> {
    const { results } = await this.db.prepare(`SELECT id FROM humans
      WHERE id = ? AND (SELECT count(*) FROM humans) = 1`).bind(humanId).all<{ id: string }>();
    return results.length === 1;
  }

  async action(id: string): Promise<AuthorityAction | null> {
    const { results } = await this.db.prepare(`SELECT ${actionColumns} FROM self_policy_actions WHERE id = ?`)
      .bind(id).all<AuthorityAction>();
    return results[0] ?? null;
  }

  async policy(id: string): Promise<AuthorityPolicy | null> {
    const { results } = await this.db.prepare(`SELECT id, policy_id AS policyId, version, content,
      expires_at AS expiresAt, revoked_at AS revokedAt FROM policy_versions WHERE id = ?`)
      .bind(id).all<AuthorityPolicy>();
    return results[0] ?? null;
  }

  /** Duplicate IDs throw; callers may read the immutable action for exact replay comparison. */
  async record(action: AuthorityAction): Promise<void> {
    if (action.kind === 'policy_version_create') this.checkMandatoryApproval(action.payload);
    if (action.kind === 'policy_approve') {
      const policy = await this.policy(action.targetId);
      if (policy) this.checkMandatoryApproval(policy.content);
    }
    await this.db.prepare(`INSERT INTO self_policy_actions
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

  /** Includes historical self-policy versions and drafts, but never infers authority from their history. */
  async state(): Promise<AuthorityState> {
    const humans = await this.db.prepare('SELECT id, issuer, subject FROM humans ORDER BY id').all<AuthorityHuman>();
    if (humans.results.length !== 1) throw new Error('authority actor forbidden');
    const humanId = humans.results[0]!.id;
    const policies = await this.db.prepare(`SELECT id, policy_id AS policyId, version, content,
      expires_at AS expiresAt, revoked_at AS revokedAt FROM policy_versions
      WHERE policy_id = 'human:' || ? AND json_extract(content, '$.delegator') = ? ORDER BY version`)
      .bind(humanId, humanId).all<AuthorityPolicy>();
    const approvals = await this.db.prepare(`SELECT id, policy_version_id AS policyVersionId, human_id AS humanId,
      authority_reference AS authorityReference, approved_at AS approvedAt, expires_at AS expiresAt,
      revoked_at AS revokedAt FROM policy_approvals WHERE human_id = ? AND policy_version_id IN (
        SELECT id FROM policy_versions WHERE policy_id = 'human:' || ? AND json_extract(content, '$.delegator') = ?)
      ORDER BY approved_at, id`).bind(humanId, humanId, humanId).all<AuthorityApproval>();
    const actions = await this.db.prepare(`SELECT ${actionColumns} FROM self_policy_actions
      WHERE actor_human_id = ? AND target_human_id = ? ORDER BY occurred_at DESC, id LIMIT 100`)
      .bind(humanId, humanId).all<AuthorityAction>();
    return { humans: humans.results, administrators: [], delegations: [],
      policies: policies.results, approvals: approvals.results, actions: actions.results };
  }
}
