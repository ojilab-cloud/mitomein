import { canonicalJson, hash, type RequestContent } from '../domain/request-content.js';
import { githubImpacts } from '../github/impact.js';
import { prepareInstallationTokenRequest } from '../github/scope.js';
import { BrokerStore, type StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { checkConsoleMutation, readConsoleSession, type ConsoleSession } from './console-guard.js';

export interface ConsoleRequestDependencies {
  database: StoreDatabase;
  consoleOrigin: string;
  now: () => number;
}
const PAGE_SIZE = 100;
type ListState = 'pending' | 'resolved';
interface Cursor { createdAt: number; id: string; state: ListState }
function encodeCursor(cursor: Cursor): string {
  return btoa(JSON.stringify(cursor)).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
}
function decodeCursor(value: string, state: ListState): Cursor {
  if (!/^[A-Za-z0-9_-]{1,2048}$/.test(value)) throw new Error('Invalid cursor');
  const cursor = JSON.parse(atob(value.replaceAll('-', '+').replaceAll('_', '/'))) as Cursor;
  if (typeof cursor !== 'object' || cursor === null || Object.keys(cursor).length !== 3
    || cursor.state !== state || !Number.isSafeInteger(cursor.createdAt) || cursor.createdAt < 0
    || typeof cursor.id !== 'string' || !/^[A-Za-z0-9_-]{1,256}$/.test(cursor.id)) throw new Error('Invalid cursor');
  return cursor;
}
interface Row {
  id: string;
  session_id: string;
  created_at: number;
  human_id: string;
  content: string;
  content_hash: string;
  state: 'pending' | 'approved' | 'rejected' | 'cancelled' | 'expired';
  resolved_at: number | null;
  approval_expires_at: number;
  grant_expires_at: number;
  max_issuances: number;
}
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
});
const problem = (status: number) => new Response(JSON.stringify({ type: 'about:blank', status,
  title: ({ 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 503: 'Service Unavailable' } as Record<number, string>)[status] }),
{ status, headers: { 'Content-Type': 'application/problem+json', 'Cache-Control': 'no-store' } });

/** Internal handlers, not route registration. Authentication is always read from the guarded Cookie. */
export function createConsoleRequestHandlers(deps: ConsoleRequestDependencies) {
  const store = new BrokerStore(deps.database);
  const login = new ConsoleLoginStore(deps.database);
  async function rows(session: ConsoleSession, id?: string,
    page?: { state: ListState; now: number; cursor?: Cursor }): Promise<Row[]> {
    // Ownership is derived from the original CLI session, never from shared delegation authority
    // or the self-reported request content. Keep non-individual Decisions indistinguishable from 404.
    const values: (string | number)[] = [session.humanId];
    let filter = '';
    if (id !== undefined) { filter += ' AND r.id = ?'; values.push(id); }
    if (page) {
      filter += page.state === 'pending' ? " AND r.state = 'pending' AND r.approval_expires_at > ?"
        : " AND (r.state != 'pending' OR r.approval_expires_at <= ?)";
      values.push(page.now);
      if (page.cursor) {
        filter += ' AND (r.created_at < ? OR (r.created_at = ? AND r.id < ?))';
        values.push(page.cursor.createdAt, page.cursor.createdAt, page.cursor.id);
      }
    }
    const { results } = await deps.database.prepare(`SELECT r.id, r.session_id, r.created_at, h.human_id,
      r.content, r.content_hash, r.state, r.resolved_at, r.approval_expires_at, r.grant_expires_at, r.max_issuances
      FROM permission_requests r JOIN workload_sessions w ON w.id = r.session_id
      JOIN human_sessions h ON h.id = w.human_session_id
      JOIN decisions d ON d.request_id = r.id
      WHERE h.kind = 'cli' AND h.human_id = ? AND d.status = 'evaluated' AND d.outcome = 'require_approval'
        ${filter} ORDER BY r.created_at DESC, r.id DESC ${page ? `LIMIT ${PAGE_SIZE + 1}` : ''}`)
      .bind(...values).all<Row>();
    return results;
  }
  async function readCurrent(session: ConsoleSession, id: string, now: number) {
    let row = (await rows(session, id))[0];
    if (row?.state === 'pending' && row.approval_expires_at <= now) {
      await store.expire(id, now);
      row = (await rows(session, id))[0];
    }
    return row;
  }
  async function detail(row: Row, now: number) {
    const content = JSON.parse(row.content) as RequestContent;
    // Return the original hash-bound representation unchanged. The Console parses the
    // retry submission for schema completeness but never displays it as verified facts.
    if (await hash(canonicalJson(content)) !== row.content_hash || content.schema !== 'mitomein-request-content-v1'
      || content.requestId !== row.id || content.workload !== row.session_id || content.recipient !== row.session_id
      || content.delegator !== row.human_id || content.approvalExpiresAt !== row.approval_expires_at
      || content.grantExpiresAt !== row.grant_expires_at || content.maxIssuances !== row.max_issuances
      || content.providerMaxDurationSeconds !== 3600 || content.github === null
      || prepareInstallationTokenRequest({ status: 'verified', value: content.github }).status !== 'prepared') {
      throw new Error('Invalid stored approval content');
    }
    // Lists project unread expired requests; detail and decision reads persist expiry first.
    const expired = row.state === 'pending' && row.approval_expires_at <= now;
    return {
      content,
      contentHash: row.content_hash, state: expired ? 'expired' : row.state, decision: 'require_approval',
      impacts: githubImpacts(content.github.permissions), resolvedAt: expired ? row.approval_expires_at : row.resolved_at,
    };
  }
  async function authenticated(request: Request, run: (session: ConsoleSession, now: number) => Promise<Response>) {
    try {
      const now = deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return problem(503);
      const session = await readConsoleSession(request, login, now);
      return session ? await run(session, now) : problem(401);
    } catch { return problem(503); }
  }
  return {
    list(request: Request): Promise<Response> {
      return authenticated(request, async (session, now) => {
        const query = new URL(request.url).searchParams;
        const state = query.get('state');
        if ((state !== 'pending' && state !== 'resolved') || query.getAll('state').length !== 1
          || query.getAll('cursor').length > 1 || [...query.keys()].some(key => key !== 'state' && key !== 'cursor')) return problem(400);
        let cursor: Cursor | undefined;
        try { if (query.has('cursor')) cursor = decodeCursor(query.get('cursor')!, state); } catch { return problem(400); }
        // State filtering, keyset seeking and the bound happen in SQL before hashing/rendering.
        const candidates = await rows(session, undefined, { state, now, ...(cursor ? { cursor } : {}) });
        const page = candidates.slice(0, PAGE_SIZE);
        const last = page.at(-1);
        return json({ requests: await Promise.all(page.map(row => detail(row, now))),
          nextCursor: candidates.length > PAGE_SIZE && last
            ? encodeCursor({ createdAt: last.created_at, id: last.id, state }) : null });
      });
    },
    detail(request: Request, id: string): Promise<Response> {
      return authenticated(request, async (session, now) => {
        const row = await readCurrent(session, id, now);
        return row ? json(await detail(row, now)) : problem(404);
      });
    },
    decide(request: Request, id: string): Promise<Response> {
      // CSRF is checked before parsing body or reading authentication/application state.
      if (!checkConsoleMutation(request, deps.consoleOrigin)) return Promise.resolve(problem(403));
      return authenticated(request, async (session, now) => {
        const row = await readCurrent(session, id, now);
        if (!row) return problem(404);
        let body: unknown;
        try { body = await request.json(); } catch { return problem(400); }
        if (typeof body !== 'object' || body === null || Array.isArray(body)) return problem(400);
        const value = body as Record<string, unknown>;
        if (Object.keys(value).length !== 2 || !Object.hasOwn(value, 'action') || !Object.hasOwn(value, 'contentHash')
          || (value.action !== 'approve' && value.action !== 'reject')
          || typeof value.contentHash !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(value.contentHash)) return problem(400);
        // Validate the displayable stored facts before any authorization-changing write.
        await detail(row, now);
        const changed = await (value.action === 'approve'
          ? store.approve(id, value.contentHash, session.id, now)
          : store.reject(id, value.contentHash, session.id, now));
        const current = (await rows(session, id))[0];
        if (!current) throw new Error('Approval target disappeared');
        return json(await detail(current, now), changed ? 200 : 409);
      });
    },
  };
}
