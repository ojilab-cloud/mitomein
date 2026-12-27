import { canonicalJson, hash, type RequestContent } from '../domain/request-content.js';
import type { Capability } from '../domain/policy.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

interface Dependencies { database: StoreDatabase; consoleOrigin: string; now(): number }
interface RequestRow { id: string; content: string; contentHash: string; sessionId: string; humanId: string;
  createdAt: number; state: string; resolvedAt: number | null }
interface DecisionRow { id: string; status: string; outcome: string | null; reason: string; evaluatedAt: number }
interface PolicyRow { id: string; name: string; condition: string; rule: string; expiresAt: number | null;
  maxGrantDuration: number; createdAt: number; revokedAt: number | null; capabilities: string;
  permissionSetId: string; permissionSetName: string; permissions: string }
interface ActorRow { humanId: string; sessionId: string; at: number }

/** Historical ownership, not live authorization, controls access to this read-only projection.
 * Only immutable decision references are traversed; current policies never re-evaluate history. */
export function createConsoleAuditHandlers(deps: Dependencies) {
  const login = new ConsoleLoginStore(deps.database);
  async function all<T>(sql: string, ...values: (string | number)[]): Promise<T[]> {
    return (await deps.database.prepare(sql).bind(...values).all<T>()).results;
  }
  return {
    async detail(request: Request, id: string, kind: 'request' | 'issuance'): Promise<Response> {
      try {
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < 0) return problem(503);
        if (new URL(request.url).origin !== deps.consoleOrigin) return problem(403);
        const session = await readConsoleSession(request, login, now);
        if (!session) return problem(401);
        if (new URL(request.url).search) return problem(400);
        const [row] = await all<RequestRow>(`SELECT r.id, r.content, r.content_hash AS contentHash,
          r.session_id AS sessionId, h.human_id AS humanId, r.created_at AS createdAt, r.state, r.resolved_at AS resolvedAt
          FROM permission_requests r JOIN workload_sessions w ON w.id = r.session_id
          JOIN human_sessions h ON h.id = w.human_session_id
          WHERE h.kind = 'cli' AND h.human_id = ? AND ${kind === 'request' ? 'r.id = ?' :
            'r.id = (SELECT g.request_id FROM issuances i JOIN grants g ON g.id = i.grant_id WHERE i.id = ?)'} `,
        session.humanId, id);
        if (!row) return problem(404);
        const content = JSON.parse(row.content) as RequestContent;
        if (await hash(canonicalJson(content)) !== row.contentHash || content.schema !== 'mitomein-request-content-v1'
          || content.requestId !== row.id || content.workload !== row.sessionId || content.recipient !== row.sessionId
          || content.delegator !== row.humanId) throw Error('Invalid stored request');
        const [decision] = await all<DecisionRow>(`SELECT id, status, outcome, reason, evaluated_at AS evaluatedAt
          FROM decisions WHERE request_id = ?`, row.id);
        const policies = decision ? await all<PolicyRow>(`SELECT p.id, p.name, p.condition, p.rule,
          p.expires_at AS expiresAt, p.max_grant_duration AS maxGrantDuration, p.created_at AS createdAt,
          p.revoked_at AS revokedAt, ref.capabilities, ps.id AS permissionSetId, ps.name AS permissionSetName, ps.permissions
          FROM decision_policies ref JOIN delegation_policies p ON p.id = ref.policy_id
          JOIN permission_sets ps ON ps.id = p.permission_set_id
          WHERE ref.decision_id = ? AND p.human_id = ? AND ps.human_id = ? ORDER BY p.id`,
        decision.id, session.humanId, session.humanId) : [];
        const basis = await Promise.all(policies.map(async p => {
          const [creation] = await all<ActorRow>(`SELECT human_id AS humanId, human_session_id AS sessionId, created_at AS at
            FROM delegation_actions WHERE id = ? AND human_id = ? AND json_extract(change, '$.kind') = 'policy_create'`, p.id, session.humanId);
          const [revocation] = await all<ActorRow>(`SELECT human_id AS humanId, human_session_id AS sessionId, revoked_at AS at
            FROM revocations WHERE target_kind = 'policy' AND target_id = ? AND human_id = ?`, p.id, session.humanId);
          return { id: p.id, name: p.name, condition: JSON.parse(p.condition) as unknown, rule: p.rule,
            expiresAt: p.expiresAt, maxGrantDuration: p.maxGrantDuration, createdAt: p.createdAt, revokedAt: p.revokedAt,
            capabilities: JSON.parse(p.capabilities) as Capability[],
            permissionSet: { id: p.permissionSetId, name: p.permissionSetName, permissions: JSON.parse(p.permissions) as unknown },
            creation: creation ?? null, revocation: revocation ?? null };
        }));
        const [approval] = await all<ActorRow & { revokedAt: number | null }>(`SELECT h.human_id AS humanId,
          a.human_session_id AS sessionId, a.approved_at AS at, a.revoked_at AS revokedAt
          FROM request_approvals a JOIN human_sessions h ON h.id = a.human_session_id
          WHERE a.request_id = ? AND h.human_id = ?`, row.id, session.humanId);
        const [resolution] = await all<ActorRow>(`SELECT h.human_id AS humanId, h.id AS sessionId, r.resolved_at AS at
          FROM permission_requests r JOIN human_sessions h ON h.id = r.approver_session_id
          WHERE r.id = ? AND r.resolved_at IS NOT NULL AND h.human_id = ?`, row.id, session.humanId);
        const [grant] = await all<{ id: string; expiresAt: number; maxIssuances: number; revokedAt: number | null }>(
          `SELECT id, expires_at AS expiresAt, max_issuances AS maxIssuances, revoked_at AS revokedAt FROM grants WHERE request_id = ?`, row.id);
        const issuances = grant ? await all<{ id: string; state: string; claimedAt: number; providerResultAt: number | null;
          expiresAt: number | null; deliveredAt: number | null; withheldReason: string | null; withheldAt: number | null;
          revocationState: string; revocationActor: string | null; revocationUpdatedAt: number | null }>(
          `SELECT id, state, claimed_at AS claimedAt, provider_result_at AS providerResultAt,
            provider_expires_at AS expiresAt, delivered_at AS deliveredAt, withheld_reason AS withheldReason,
            withheld_at AS withheldAt, revocation_state AS revocationState, revocation_actor AS revocationActor,
            revocation_updated_at AS revocationUpdatedAt FROM issuances WHERE grant_id = ? ORDER BY claimed_at, id`, grant.id) : [];
        return Response.json({ request: { id: row.id, contentHash: row.contentHash, workload: content.workload,
          delegator: content.delegator, recipient: content.recipient, intent: content.intent, environment: content.environment,
          github: content.github, capabilities: content.capabilities, createdAt: row.createdAt, state: row.state, resolvedAt: row.resolvedAt },
        decision: decision ?? null, policies: basis, approval: approval ?? null, resolution: resolution ?? null,
        grant: grant ?? null, issuances, authorityEvidence: 'not_recorded' }, { headers: { 'Cache-Control': 'no-store' } });
      } catch { return problem(503); }
    },
  };
}
