import { canonicalJson, hash, type RequestContent } from '../domain/request-content.js';
import { prepareInstallationTokenRequest } from '../github/scope.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { readConsoleSession, type ConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

interface Dependencies { database: StoreDatabase; consoleOrigin: string; now(): number }
interface ContentRow {
  requestId: string; sessionId: string; humanId: string; content: string; contentHash: string;
  approvalExpiresAt: number; grantExpiresAt: number; maxIssuances: number;
}
interface RequestRow extends ContentRow { state: string; createdAt: number }
interface TokenRow extends ContentRow {
  id: string; issuedAt: number; expiresAt: number | null; status: 'active' | 'uncertain';
}
const json = (body: unknown) => Response.json(body, { headers: { 'Cache-Control': 'no-store' } });
// Historical ownership is independent of current authorization/Grant/session validity.
// Losing a live basis prevents new issuance, not continued use of a delivered provider token.
const ownership = `JOIN permission_requests r ON r.id = g.request_id
  JOIN workload_sessions w ON w.id = r.session_id
  JOIN human_sessions h ON h.id = w.human_session_id`;
const possibleIssuances = `WITH possible_issuances AS (
  SELECT i.*, g.request_id,
    CASE WHEN i.state = 'delivered' AND i.revocation_state = 'not_requested' THEN 'active'
      ELSE 'uncertain' END AS status
  FROM issuances i JOIN grants g ON g.id = i.grant_id ${ownership}
  WHERE h.kind = 'cli' AND h.human_id = ? AND i.revocation_state != 'confirmed'
    AND (i.state = 'claimed'
      OR (i.state = 'unknown' AND i.provider_result_at + 3600 > ?)
      OR (i.state IN ('issued', 'delivered') AND i.provider_expires_at > ?))
)`;

/** Read-only projections. They never infer provider revocation from local basis expiry or audit events. */
export function createConsoleOverviewHandlers(deps: Dependencies) {
  const login = new ConsoleLoginStore(deps.database);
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
        const { results: requests } = await deps.database.prepare(`SELECT r.id AS requestId, r.session_id AS sessionId,
          h.human_id AS humanId, r.content, r.content_hash AS contentHash, r.state,
          r.created_at AS createdAt, r.approval_expires_at AS approvalExpiresAt,
          r.grant_expires_at AS grantExpiresAt, r.max_issuances AS maxIssuances
          FROM permission_requests r JOIN workload_sessions w ON w.id = r.session_id
          JOIN human_sessions h ON h.id = w.human_session_id JOIN decisions d ON d.request_id = r.id
          WHERE h.kind = 'cli' AND h.human_id = ? AND d.status = 'evaluated' AND d.outcome = 'require_approval'
          ORDER BY r.created_at DESC, r.id DESC LIMIT 5`).bind(session.humanId).all<RequestRow>();
        // Aggregate in SQL: the home page does not load the full token inventory or its scopes.
        const { results } = await deps.database.prepare(`${possibleIssuances}
          SELECT count(CASE WHEN status = 'active' THEN 1 END) AS count,
            count(CASE WHEN status = 'uncertain' THEN 1 END) AS uncertain,
            min(CASE WHEN status = 'active' THEN provider_expires_at END) AS nextExpiry
          FROM possible_issuances`).bind(session.humanId, now, now)
          .all<{ count: number; uncertain: number; nextExpiry: number | null }>();
        if (!results[0]) throw new Error('Unavailable inventory');
        return json({ now, requests: await Promise.all(requests.map(async row => ({
          id: row.requestId, intent: (await content(row)).intent,
          state: row.state === 'pending' && row.approvalExpiresAt <= now ? 'expired' : row.state,
          createdAt: row.createdAt,
        }))), tokens: results[0] });
      });
    },
    tokens(request: Request): Promise<Response> {
      return authenticated(request, async (session, now) => {
        // A claimed attempt may still call the provider later; claimed_at is not an expiry bound.
        // Unknown results have a conservative lifetime bound but no confirmed provider expiry.
        const { results } = await deps.database.prepare(`${possibleIssuances}
          SELECT i.id, r.id AS requestId, r.session_id AS sessionId, h.human_id AS humanId,
            r.content, r.content_hash AS contentHash, r.approval_expires_at AS approvalExpiresAt,
            r.grant_expires_at AS grantExpiresAt, r.max_issuances AS maxIssuances,
            coalesce(i.provider_result_at, i.claimed_at) AS issuedAt,
            i.provider_expires_at AS expiresAt, i.status
          FROM possible_issuances i JOIN grants g ON g.id = i.grant_id ${ownership}
          ORDER BY issuedAt DESC, i.id DESC`).bind(session.humanId, now, now).all<TokenRow>();
        return json({ now, tokens: await Promise.all(results.map(async row => {
          const value = await content(row);
          return { id: row.id, requestId: row.requestId, intent: value.intent,
            repositoryIds: value.github.repositoryIds, permissions: value.github.permissions,
            issuedAt: row.issuedAt, expiresAt: row.expiresAt, status: row.status };
        })) });
      });
    },
  };
}
