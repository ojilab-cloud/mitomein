import { canonicalJson, hash, type RequestContent } from '../domain/request-content.js';
import { prepareInstallationTokenRequest } from '../github/scope.js';
import { AssertionBasisStore } from '../store/assertion-basis.js';
import { readGrounds, verifiedActivity } from '../store/audit.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { readConsoleSession, type ConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

interface Dependencies { database: StoreDatabase; consoleOrigin: string; now(): number }
interface ContentRow {
  requestId: string; sessionId: string; humanId: string; content: string; contentHash: string;
  approvalExpiresAt: number; grantExpiresAt: number; maxIssuances: number;
}
type TokenRow = {
  id: string; issuedAt: number; expiresAt: number | null; status: 'active' | 'uncertain';
} & ((ContentRow & { grounds: null }) | { grounds: string });
const json = (body: unknown) => Response.json(body, { headers: { 'Cache-Control': 'no-store' } });
// Historical ownership is independent of current authorization/Grant/session validity.
// Losing a live basis prevents new issuance, not continued use of a delivered provider token.
const ownership = `JOIN permission_requests r ON r.id = g.request_id
  JOIN workload_sessions w ON w.id = r.session_id
  JOIN human_sessions h ON h.id = w.human_session_id`;
const possibleIssuances = `WITH activity AS (
  SELECT i.id, g.request_id, NULL AS grounds, i.state, i.claimed_at AS claimedAt,
    i.provider_result_at AS providerResultAt, i.provider_expires_at AS expiresAt, i.revocation_state AS revocationState
  FROM issuances i JOIN grants g ON g.id = i.grant_id ${ownership}
  WHERE h.kind = 'cli' AND h.human_id = ? AND i.revocation_state != 'confirmed'
  UNION ALL
  SELECT id, NULL, grounds, state, claimedAt, providerResultAt, expiresAt, revocationState
  FROM (${verifiedActivity}) WHERE revocationState != 'confirmed' OR revocationActor = 'recipient'
), possible_issuances AS (
  SELECT id, request_id, grounds, coalesce(providerResultAt, claimedAt) AS issuedAt, expiresAt,
    CASE WHEN state = 'delivered' AND revocationState = 'not_requested' THEN 'active' ELSE 'uncertain' END AS status
  FROM activity WHERE state = 'claimed' OR (state = 'unknown' AND providerResultAt + 3600 > ?)
    OR (state IN ('issued', 'delivered') AND expiresAt > ?)
)`;

/** Read-only projections. They never infer provider revocation from local basis expiry or audit events. */
export function createConsoleOverviewHandlers(deps: Dependencies) {
  const login = new ConsoleLoginStore(deps.database);
  const basis = new AssertionBasisStore(deps.database);
  async function content(row: ContentRow): Promise<RequestContent & { github: NonNullable<RequestContent['github']> }> {
    const value = JSON.parse(row.content) as RequestContent;
    if (await hash(canonicalJson(value)) !== row.contentHash || value.schema !== 'mitomein-request-content-v1'
      || value.requestId !== row.requestId || value.workload !== row.sessionId || value.recipient !== row.sessionId
      || value.delegator !== row.humanId || value.approvalExpiresAt !== row.approvalExpiresAt
      || value.grantExpiresAt !== row.grantExpiresAt || value.maxIssuances !== row.maxIssuances
      || typeof value.intent !== 'string' || value.github === null
      || value.providerMaxDurationSeconds !== 3600
      || prepareInstallationTokenRequest({ status: 'verified', value: value.github }).status !== 'prepared') {
      throw new Error('Invalid stored request content');
    }
    return value as RequestContent & { github: NonNullable<RequestContent['github']> };
  }
  async function authenticated(request: Request, run: (session: ConsoleSession, now: number) => Promise<Response>) {
    try {
      const now = deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return problem(503);
      if (new URL(request.url).origin !== deps.consoleOrigin) return problem(403);
      const session = await readConsoleSession(request, login, now);
      if (!session) return problem(401);
      if (new URL(request.url).search) return problem(400);
      return await run(session, now);
    } catch { return problem(503); }
  }
  return {
    overview(request: Request): Promise<Response> {
      return authenticated(request, async (session, now) => {
        const requests = (await basis.pending(session.humanId, now)).slice(0, 5);
        // Aggregate in SQL: the home page does not load the full token inventory or its scopes.
        const { results } = await deps.database.prepare(`${possibleIssuances}
          SELECT count(CASE WHEN status = 'active' THEN 1 END) AS count,
            count(CASE WHEN status = 'uncertain' THEN 1 END) AS uncertain,
            min(CASE WHEN status = 'active' THEN expiresAt END) AS nextExpiry
          FROM possible_issuances`).bind(session.humanId, session.humanId, now, now)
          .all<{ count: number; uncertain: number; nextExpiry: number | null }>();
        if (!results[0]) throw new Error('Unavailable inventory');
        return json({ now, requests: requests.map(row => ({ id: row.id, intent: row.intent, state: 'pending',
          createdAt: row.receivedAt, approvalExpiresAt: row.application.expiresAt })), tokens: results[0] });
      });
    },
    tokens(request: Request): Promise<Response> {
      return authenticated(request, async (session, now) => {
        // A claimed attempt may still call the provider later; claimed_at is not an expiry bound.
        // Unknown results have a conservative lifetime bound but no confirmed provider expiry.
        const { results } = await deps.database.prepare(`${possibleIssuances}
          SELECT i.id, i.grounds, r.id AS requestId, r.session_id AS sessionId, h.human_id AS humanId,
            r.content, r.content_hash AS contentHash, r.approval_expires_at AS approvalExpiresAt,
            r.grant_expires_at AS grantExpiresAt, r.max_issuances AS maxIssuances,
            i.issuedAt, i.expiresAt, i.status
          FROM possible_issuances i LEFT JOIN permission_requests r ON r.id = i.request_id
          LEFT JOIN workload_sessions w ON w.id = r.session_id LEFT JOIN human_sessions h ON h.id = w.human_session_id
          ORDER BY i.issuedAt DESC, i.id DESC`).bind(session.humanId, session.humanId, now, now).all<TokenRow>();
        return json({ now, tokens: await Promise.all(results.map(async row => {
          if (row.grounds !== null) return { kind: 'issuance', id: row.id, grounds: readGrounds(row.grounds),
            issuedAt: row.issuedAt, expiresAt: row.expiresAt, status: row.status };
          const value = await content(row);
          return { id: row.id, requestId: row.requestId, intent: value.intent,
            repositoryIds: value.github.repositoryIds, permissions: value.github.permissions,
            issuedAt: row.issuedAt, expiresAt: row.expiresAt, status: row.status };
        })) });
      });
    },
  };
}
