import { BrokerStore, type StoreDatabase } from '../store/index.js';
import { problem } from './problem.js';
import type { VerifiedCaller } from './signature.js';

/** Routing verifies the signature; logout can only revoke its own CLI Human Session. */
export function createSessionHandlers(deps: { database: StoreDatabase; now: () => number }) {
  const store = new BrokerStore(deps.database);
  return {
    async logout(request: Request, caller: VerifiedCaller): Promise<Response> {
      const now = deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return problem(503);
      let body: unknown;
      try { body = await request.json(); } catch { return problem(400); }
      if (typeof body !== 'object' || body === null || Array.isArray(body) || Object.keys(body).length !== 0) return problem(400);
      const { results } = await deps.database.prepare(`SELECT h.id FROM human_sessions h
        JOIN workload_sessions w ON w.human_session_id = h.id
        WHERE w.id = ? AND h.id = ? AND h.human_id = ? AND h.kind = 'cli'
          AND w.revoked_at IS NULL AND h.revoked_at IS NULL AND w.expires_at > ? AND h.expires_at > ?`)
        .bind(caller.workloadSessionId, caller.humanSessionId, caller.humanId, now, now).all<{ id: string }>();
      if (results.length !== 1) return problem(401);
      const changed = await store.revoke('human_session', caller.humanSessionId, now, {
        humanId: caller.humanId, humanSessionId: caller.humanSessionId,
        authorityReference: `human-session:${caller.humanSessionId}`,
      });
      return changed ? Response.json({ humanSessionId: caller.humanSessionId }, {
        headers: { 'Cache-Control': 'no-store' },
      }) : problem(401);
    },
  };
}
