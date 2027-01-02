import type { AuthenticatedSubject, CurrentRegistration } from '../domain/authenticated-subject.js';
import type { DelegationPolicy, Evidence } from '../domain/policy.js';
import { parsePolicyCondition } from '../domain/policy-content.js';
import { parsePermissions } from '../domain/authority.js';
import type { StoreDatabase } from './index.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const unavailable = (reason: string): Evidence<never> => ({ status: 'unavailable', reason });

export interface PolicySnapshot {
  registration: Evidence<CurrentRegistration>;
  policies: Evidence<readonly DelegationPolicy[]>;
}
export interface StoredRequest {
  id: string; session_id: string; content_hash: string; content: string;
  state: string; created_at: number; approval_expires_at: number; grant_expires_at: number;
  outcome: 'permit' | 'require_approval' | 'deny' | null;
  status: 'failed' | 'evaluated' | null; reason: string | null; grant_id: string | null;
}

/** Read-only SQL boundary. The store rechecks the selected policies at Grant creation and credential delivery. */
export class RequestSnapshotStore {
  constructor(private readonly db: StoreDatabase) {}
  async request(id: string, sessionId: string): Promise<StoredRequest | null> {
    const { results } = await this.db.prepare(`SELECT r.*, d.outcome, d.status, d.reason, g.id AS grant_id
      FROM permission_requests r LEFT JOIN decisions d ON d.request_id = r.id
      LEFT JOIN grants g ON g.request_id = r.id WHERE r.id = ? AND r.session_id = ?`)
      .bind(id, sessionId).all<StoredRequest>();
    return results[0] ?? null;
  }
  /** CLI adapter for current evidence. humanSessionId is the CLI login that the registration depends on. */
  async read(subject: AuthenticatedSubject, humanSessionId: string, now: number): Promise<PolicySnapshot> {
    const humanId = subject.delegator;
    try {
      const { results: sessions } = await this.db.prepare(`SELECT w.id, w.key_thumbprint, w.expires_at AS workload_expiry,
        w.revoked_at AS workload_revoked, h.expires_at AS human_expiry, h.revoked_at AS human_revoked
        FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
        WHERE w.id = ? AND h.human_id = ? AND h.id = ? AND h.kind = 'cli'`)
        .bind(subject.binding.id, humanId, humanSessionId).all<{
          id: string; key_thumbprint: string; workload_expiry: number; human_expiry: number;
          workload_revoked: number | null; human_revoked: number | null;
        }>();
      const s = sessions[0];
      const registration: Evidence<CurrentRegistration> = s ? verified({ principal: s.id, delegator: humanId,
        binding: { method: 'cli', id: s.id, keyThumbprint: s.key_thumbprint, validUntil: Math.min(s.workload_expiry, s.human_expiry) },
        active: s.workload_revoked === null && s.human_revoked === null }) : unavailable('session-not-found');
      const { results } = await this.db.prepare(`SELECT p.id, p.permission_set_id, p.condition, p.rule,
        p.created_at, p.expires_at, p.max_grant_duration, s.permissions
        FROM delegation_policies p JOIN permission_sets s ON s.id = p.permission_set_id AND s.human_id = p.human_id
        WHERE p.human_id = ? AND s.retired_at IS NULL AND p.revoked_at IS NULL
          AND p.created_at <= ? AND (p.expires_at IS NULL OR p.expires_at > ?)`)
        .bind(humanId, now, now).all<{
          id: string; permission_set_id: string; condition: string; rule: DelegationPolicy['rule'];
          created_at: number; expires_at: number | null; max_grant_duration: number; permissions: string;
        }>();
      const policies: DelegationPolicy[] = [];
      for (const row of results) {
        const condition = parsePolicyCondition(JSON.parse(row.condition));
        const permissions = parsePermissions(JSON.parse(row.permissions));
        if (!condition || !permissions) return { registration, policies: unavailable('invalid-policy') };
        policies.push({ id: row.id, delegator: humanId, permissionSetId: row.permission_set_id, condition,
          validFrom: row.created_at, validUntil: row.expires_at, maxGrantDuration: row.max_grant_duration,
          rule: row.rule, permissions: permissions.map(({ resource, operation }) => ({ resource, operation })) });
      }
      return { registration, policies: verified(policies) };
    } catch {
      return { registration: unavailable('snapshot-unavailable'), policies: unavailable('snapshot-unavailable') };
    }
  }
}
