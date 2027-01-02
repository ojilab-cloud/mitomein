import { parseChange, requiresApproval, type Change, type ManagedPolicy, type ManagedSession, type PermissionSet, type Proposal } from '../domain/authority.js';
import type { StoreDatabase } from './index.js';

type SetRow = Omit<PermissionSet, 'permissions'> & { permissions: string };
type PolicyRow = Omit<ManagedPolicy, 'condition'> & { condition: string };
type ProposalRow = Omit<Proposal, 'change'> & { change: string };
export class ManagementError extends Error {
  constructor(readonly status: 400 | 409, message: string) { super(message); }
}
/** SQL triggers are the final atomic actor, target, proposal and audit boundary. */
export class ManagementStore {
  constructor(private readonly db: StoreDatabase) {}
  async sessions(human: string, now: number): Promise<ManagedSession[]> {
    return (await this.db.prepare(`SELECT w.id, coalesce((SELECT label FROM cli_logins l
      WHERE l.workload_session_id = w.id), '') AS label, min(w.expires_at, h.expires_at) AS expiresAt
      FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
      WHERE h.human_id = ? AND h.kind = 'cli' AND h.revoked_at IS NULL AND w.revoked_at IS NULL
        AND h.expires_at > ? AND w.expires_at > ? ORDER BY w.id`).bind(human, now, now).all<ManagedSession>()).results;
  }
  async catalog(humanId: string, now: number) {
    const sets = (await this.db.prepare(`SELECT id, name, description, permissions, created_at AS createdAt,
      retired_at AS retiredAt FROM permission_sets WHERE human_id = ? ORDER BY created_at, id`).bind(humanId).all<SetRow>()).results;
    const policies = (await this.db.prepare(`SELECT id, name, description, condition, permission_set_id AS permissionSetId,
      rule, expires_at AS expiresAt, created_at AS createdAt,
      revoked_at AS revokedAt FROM delegation_policies p WHERE human_id = ?
        AND NOT EXISTS (SELECT 1 FROM archived_basis WHERE kind = 'policy' AND id = p.id) ORDER BY created_at, id`).bind(humanId).all<PolicyRow>()).results;
    const proposals = (await this.db.prepare(`SELECT p.id, p.session_id AS sessionId, p.expires_at AS expiresAt, p.change
      FROM delegation_proposals p JOIN workload_sessions w ON w.id = p.session_id
      JOIN human_sessions h ON h.id = w.human_session_id WHERE p.human_id = ? AND p.accepted_at IS NULL
        AND NOT EXISTS (SELECT 1 FROM archived_basis WHERE kind = 'proposal' AND id = p.id)
        AND p.expires_at > ? AND w.revoked_at IS NULL AND h.revoked_at IS NULL AND h.human_id = p.human_id
        AND h.kind = 'cli' AND w.expires_at > ? AND h.expires_at > ? ORDER BY p.created_at, p.id`)
      .bind(humanId, now, now, now).all<ProposalRow>()).results;
    return { now, humanId, sets: sets.map(s => ({ ...s, permissions: JSON.parse(s.permissions) as PermissionSet['permissions'] })),
      policies: policies.map(p => ({ ...p, condition: JSON.parse(p.condition) as ManagedPolicy['condition'] })),
      sessions: await this.sessions(humanId, now), proposals: proposals.map(p => ({ ...p, change: JSON.parse(p.change) as Change })) };
  }
  async validate(human: string, change: Change, now: number): Promise<void> {
    if (change.kind !== 'policy_create') return;
    if (change.expiresAt !== null && change.expiresAt <= now) throw new ManagementError(400, 'Expired policy');
    if (change.condition.kind === 'cli-session') {
      const sessionId = change.condition.sessionId;
      if (!(await this.sessions(human, now)).some(s => s.id === sessionId)) throw new ManagementError(409, 'Inactive session');
    }
    const { results } = await this.db.prepare(`SELECT permissions FROM permission_sets WHERE id = ? AND human_id = ? AND retired_at IS NULL`)
      .bind(change.permissionSetId, human).all<{ permissions: string }>();
    if (!results[0]) throw new ManagementError(409, 'Inactive permission set');
    if (change.rule === 'Permit' && requiresApproval(JSON.parse(results[0].permissions) as PermissionSet['permissions'])) {
      throw new ManagementError(400, 'Mandatory approval');
    }
  }
  async propose(id: string, human: string, session: string, change: Change, now: number): Promise<void> {
    await this.validate(human, change, now);
    await this.db.prepare(`INSERT INTO delegation_proposals(id,human_id,session_id,change,created_at,expires_at,accepted_at)
      VALUES(?,?,?,?,?,?,NULL)`).bind(id, human, session, JSON.stringify(change), now, now + 900).all();
  }
  async accept(proposalId: string, human: string, session: string, actionId: string, now: number): Promise<string> {
    const { results } = await this.db.prepare(`SELECT change FROM delegation_proposals p WHERE id = ? AND human_id = ?
      AND NOT EXISTS (SELECT 1 FROM archived_basis WHERE kind = 'proposal' AND id = p.id)
      AND accepted_at IS NULL AND expires_at > ?`).bind(proposalId, human, now).all<{ change: string }>();
    if (!results[0]) throw new ManagementError(409, 'Proposal unavailable');
    const change = parseChange(JSON.parse(results[0].change));
    if (!change) throw new ManagementError(400, 'Invalid proposal');
    return this.save(actionId, human, session, change, now, proposalId);
  }
  async save(actionId: string, human: string, session: string, change: Change, now: number, proposalId: string | null = null): Promise<string> {
    await this.validate(human, change, now);
    await this.db.prepare(`INSERT INTO delegation_actions(id,human_id,human_session_id,proposal_id,change,created_at)
      VALUES(?,?,?,?,?,?)`).bind(actionId, human, session, proposalId, JSON.stringify(change), now).all();
    return change.kind === 'set_retire' || change.kind === 'policy_revoke' ? change.id : actionId;
  }
}
