import { exactKeys, isObject } from '../domain/request-content.js';
import { BrokerStore, type StoreDatabase } from '../store/index.js';
import { VerifiedIssuanceStore } from '../store/verified-issuance.js';
import { problem } from './problem.js';
import type { VerifiedCaller } from './signature.js';

interface CredentialDependencies {
  database: StoreDatabase;
  /** Names CLI principals in assertions. Without it, no report on a verified issuance is accepted. */
  cliIssuer?: string;
  now: () => number;
}
const json = (body: unknown) => Response.json(body, { headers: { 'Cache-Control': 'no-store' } });

export function createCredentialHandlers(deps: CredentialDependencies) {
  const store = new BrokerStore(deps.database);
  // Reports require no Provider and confer no authority to issue credentials.
  const verified = new VerifiedIssuanceStore(deps.database, new Map());
  return {
    /** Includes outstanding Grant issuances. An ID found in both is refused, never guessed. */
    async report(request: Request, id: string, caller: VerifiedCaller): Promise<Response> {
      try {
        const { results } = await deps.database.prepare(`SELECT i.grant_id AS grantId FROM issuances i
          JOIN grants g ON g.id = i.grant_id JOIN permission_requests r ON r.id = g.request_id
          WHERE i.id = ? AND r.session_id = ?`).bind(id, caller.workloadSessionId).all<{ grantId: string }>();
        const grantId = results[0]?.grantId;
        const recipient = { keyThumbprint: caller.keyThumbprint, principal: { issuer: deps.cliIssuer ?? '', subject: caller.workloadSessionId } };
        const issued = deps.cliIssuer ? await verified.issuedTo(id, recipient) : null;
        if (!grantId && !issued) return problem(404);
        let body: unknown;
        try { body = await request.json(); } catch { return problem(400); }
        if (!isObject(body) || !exactKeys(body, ['result'])
          || (body.result !== 'confirmed' && body.result !== 'failed' && body.result !== 'unknown')) return problem(400);
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < 60 || !Number.isSafeInteger(now + 3660)) return problem(503);
        if (issued) {
          return !grantId && await verified.reportRevocation(id, recipient, body.result, now)
            ? json({ issuanceId: id, expiresAt: issued.expiresAt, revocation: { state: body.result, actor: 'recipient', updatedAt: now } })
            : problem(409);
        }
        if (!grantId) return problem(404);
        try {
          if (!await store.recordRevocation(id, 'requested', 'recipient', now, caller.workloadSessionId)
            || !await store.recordRevocation(id, body.result, 'recipient', now, caller.workloadSessionId)) return problem(409);
        } catch { return problem(409); }
        const snapshot = await store.issuanceStatus(grantId, caller.workloadSessionId);
        const issuance = snapshot?.issuances.find(i => i.issuanceId === id);
        return issuance ? json(issuance) : problem(503);
      } catch { return problem(503); }
    },
  };
}
