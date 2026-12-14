import type { Capability, DelegationAuthority, Evidence, PolicyVersion, Session } from '../domain/policy.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import type { StoreDatabase } from './index.js';

const verified = <T>(value: T): Evidence<T> => ({ status: 'verified', value });
const unavailable = (reason: string): Evidence<never> => ({ status: 'unavailable', reason });
const integer = (n: unknown): n is number => typeof n === 'number' && Number.isSafeInteger(n);
function parseJson(value: string): unknown {
  try { return JSON.parse(value); } catch { return null; }
}
const capability = (c: unknown): c is Capability => isObject(c)
  && typeof c.resource === 'string' && c.resource.length > 0 && typeof c.operation === 'string' && c.operation.length > 0;

export interface PolicySnapshot {
  session: Evidence<Session>;
  authority: Evidence<DelegationAuthority | null>;
  policies: Evidence<readonly PolicyVersion[]>;
}
export interface StoredRequest {
  id: string; session_id: string; content_hash: string; content: string;
  state: string; created_at: number; approval_expires_at: number; grant_expires_at: number;
  outcome: 'permit' | 'require_approval' | 'deny' | null;
  status: 'failed' | 'evaluated' | null; reason: string | null; grant_id: string | null;
}

/** Read-only SQL boundary. All mutable authorization bases are rechecked by the store on Grant creation. */
export class RequestSnapshotStore {
  constructor(private readonly db: StoreDatabase) {}
  async request(id: string, sessionId: string): Promise<StoredRequest | null> {
    const { results } = await this.db.prepare(`SELECT r.*, d.outcome, d.status, d.reason, g.id AS grant_id
      FROM permission_requests r LEFT JOIN decisions d ON d.request_id = r.id
      LEFT JOIN grants g ON g.request_id = r.id WHERE r.id = ? AND r.session_id = ?`)
      .bind(id, sessionId).all<StoredRequest>();
    return results[0] ?? null;
  }
  async read(sessionId: string, humanId: string, humanSessionId: string, now: number): Promise<PolicySnapshot> {
    try {
      const { results: sessions } = await this.db.prepare(`SELECT w.id, w.expires_at AS workload_expiry,
        w.revoked_at AS workload_revoked, h.expires_at AS human_expiry, h.revoked_at AS human_revoked
        FROM workload_sessions w JOIN human_sessions h ON h.id = w.human_session_id
        WHERE w.id = ? AND h.human_id = ? AND h.id = ? AND h.kind = 'cli'`)
        .bind(sessionId, humanId, humanSessionId).all<{
          id: string; workload_expiry: number; human_expiry: number;
          workload_revoked: number | null; human_revoked: number | null;
        }>();
      const s = sessions[0];
      const session: Evidence<Session> = s ? verified({ id: s.id, delegator: humanId, workload: s.id, recipient: s.id,
        active: s.workload_revoked === null, loginActive: s.human_revoked === null,
        expiresAt: Math.min(s.workload_expiry, s.human_expiry) }) : unavailable('session-not-found');
      const { results: authorities } = await this.db.prepare(`SELECT id, scope FROM delegation_permissions
        WHERE human_id = ? AND revoked_at IS NULL AND expires_at > ?`).bind(humanId, now)
        .all<{ id: string; scope: string }>();
      let authority: Evidence<DelegationAuthority | null>;
      if (authorities.length > 1) authority = unavailable('ambiguous-authority');
      else if (!authorities[0]) authority = verified(null);
      else {
        const row = authorities[0];
        const scope = parseJson(row.scope);
        if (!isObject(scope) || !exactKeys(scope, ['capabilities']) || !Array.isArray(scope.capabilities)
          || !scope.capabilities.every(c => capability(c) && exactKeys(c as unknown as Record<string, unknown>, ['resource', 'operation']))) {
          authority = unavailable('invalid-authority');
        } else authority = verified({ id: row.id, delegator: humanId, active: true, capabilities: scope.capabilities });
      }
      const { results: rows } = await this.db.prepare(`SELECT p.id, p.policy_id, p.version, p.content,
        p.expires_at AS policy_expiry, a.id AS approval_id, a.expires_at AS approval_expiry
        FROM policy_versions p JOIN policy_approvals a ON a.policy_version_id = p.id
        WHERE p.revoked_at IS NULL AND p.expires_at > ? AND a.revoked_at IS NULL
          AND a.approved_at <= ? AND a.expires_at > ?`).bind(now, now, now).all<{
            id: string; policy_id: string; version: number; content: string;
            policy_expiry: number; approval_id: string; approval_expiry: number;
          }>();
      const policies: PolicyVersion[] = [];
      const ids = new Set<string>();
      for (const row of rows) {
        if (ids.has(row.policy_id)) return { session, authority, policies: unavailable('ambiguous-policy') };
        ids.add(row.policy_id);
        const p = parseJson(row.content);
        // Never translate a legacy fixed recipient list into a broader principal set.
        if (!isObject(p) || !exactKeys(p, ['delegator', 'principalSet', 'validFrom', 'maxGrantDuration', 'rules'])
          || typeof p.delegator !== 'string' || !isObject(p.principalSet)
          || !exactKeys(p.principalSet, ['kind']) || p.principalSet.kind !== 'delegator-cli-workloads'
          || !integer(p.validFrom) || !integer(p.maxGrantDuration) || p.maxGrantDuration <= 0
          || !Array.isArray(p.rules) || !p.rules.every(r => capability(r)
            && isObject(r) && exactKeys(r, ['resource', 'operation', 'effect'])
            && ['Permit', 'Deny', 'RequireApproval'].includes(String(r.effect)))) {
          return { session, authority, policies: unavailable('invalid-policy') };
        }
        policies.push({ id: row.id, version: String(row.version), approvalId: row.approval_id, active: true,
          validUntil: Math.min(row.policy_expiry, row.approval_expiry), validFrom: p.validFrom,
          delegator: p.delegator, principalSet: { kind: 'delegator-cli-workloads' },
          maxGrantDuration: p.maxGrantDuration, rules: p.rules as PolicyVersion['rules'] });
      }
      return { session, authority, policies: verified(policies) };
    } catch {
      return { session: unavailable('snapshot-unavailable'), authority: unavailable('snapshot-unavailable'),
        policies: unavailable('snapshot-unavailable') };
    }
  }
}
