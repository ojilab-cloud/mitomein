import type { GithubAppConfig } from '../config/github.js';
import { deliverCredential, issueCredential, type ClaimedIssuance } from '../domain/credential-delivery.js';
import { canonicalJson, exactKeys, isObject, type RequestContent } from '../domain/request-content.js';
import { githubAppJwt } from '../github/app-auth.js';
import { createInstallationToken, revokeInstallationToken } from '../github/installation-token.js';
import { unavailableGithubScopeResolver, type GithubScopeResolver } from '../github/resolver.js';
import { prepareInstallationTokenRequest, verifyInstallationTokenScope } from '../github/scope.js';
import type { OidcFetch } from '../oidc/client.js';
import { BrokerStore, type StoreDatabase } from '../store/index.js';
import { RequestSnapshotStore } from '../store/snapshot.js';
import { VerifiedIssuanceStore } from '../store/verified-issuance.js';
import { problem } from './problem.js';
import type { VerifiedCaller } from './signature.js';

export interface CredentialDependencies {
  database: StoreDatabase;
  githubApp?: GithubAppConfig | Promise<GithubAppConfig | undefined>;
  resolveGithubScope?: GithubScopeResolver;
  /** Names CLI principals in assertions. Without it, no report on a verified issuance is accepted. */
  cliIssuer?: string;
  fetch?: OidcFetch;
  now: () => number;
}
const json = (body: unknown, status = 200) => Response.json(body, { status, headers: { 'Cache-Control': 'no-store' } });
const trustedTime = (now: number) => Number.isSafeInteger(now) && now >= 60 && Number.isSafeInteger(now + 3660);

/** Tokens live only in this invocation. The SQL delivery transition is the last authorization check. */
export function createCredentialHandlers(deps: CredentialDependencies) {
  const store = new BrokerStore(deps.database);
  // Reports need no integration. With none configured, this instance can neither claim nor deliver.
  const verified = new VerifiedIssuanceStore(deps.database, new Map());
  const snapshots = new RequestSnapshotStore(deps.database);
  const network: { fetch: typeof fetch } = { fetch: (input, init) => {
    const fetch = deps.fetch ?? globalThis.fetch;
    return fetch(String(input), init);
  } };
  async function statusResponse(grantId: string, sessionId: string, issuanceId: string, status: number) {
    const snapshot = await store.issuanceStatus(grantId, sessionId);
    const issuance = snapshot?.issuances.find(i => i.issuanceId === issuanceId);
    return issuance ? json(issuance, status) : problem(503);
  }
  return {
    async get(id: string, caller: VerifiedCaller): Promise<Response> {
      try {
        const status = await store.issuanceStatus(id, caller.workloadSessionId);
        return status ? json(status) : problem(404);
      } catch { return problem(503); }
    },
    async acquire(request: Request, id: string, caller: VerifiedCaller): Promise<Response> {
      try {
        const sessionId = caller.workloadSessionId;
        let status = await store.issuanceStatus(id, sessionId);
        if (!status) return problem(404);
        let body: unknown;
        try { body = await request.json(); } catch { return problem(400); }
        if (!isObject(body) || !exactKeys(body, ['acquisitionId']) || typeof body.acquisitionId !== 'string'
          || !/^[A-Za-z0-9_-]{1,128}$/.test(body.acquisitionId)) return problem(400);
        const app = await deps.githubApp;
        let now = deps.now();
        if (!app || !trustedTime(now)) return problem(503);
        const existing = status.issuances.find(i => i.acquisitionId === body.acquisitionId);
        if (existing) return json(existing, 409);
        const row = await snapshots.request(id, sessionId);
        if (!row) return problem(404);
        const content = JSON.parse(row.content) as RequestContent;
        if (!content.github) return problem(409);
        const resolved = await (deps.resolveGithubScope ?? unavailableGithubScopeResolver)(content.github, caller.humanId)
          .catch(() => ({ status: 'unavailable' as const, reason: 'resolution-failed' }));
        if (resolved.status !== 'verified' || canonicalJson(resolved.value) !== canonicalJson(content.github)) return problem(409);
        const prepared = prepareInstallationTokenRequest({ status: 'verified', value: content.github });
        if (prepared.status !== 'prepared') return problem(409);
        now = deps.now();
        if (!trustedTime(now)) return problem(503);
        const issuanceId = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
          .replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
        if (!await store.claim(issuanceId, id, body.acquisitionId, sessionId, now)) {
          status = await store.issuanceStatus(id, sessionId);
          const winner = status?.issuances.find(i => i.acquisitionId === body.acquisitionId);
          return winner ? json(winner, 409) : problem(409);
        }
        const { github } = content;
        const issuance: ClaimedIssuance = { id: issuanceId, recipient: sessionId, records: store,
          now: () => {
            const at = deps.now();
            if (!trustedTime(at)) throw new Error('Unavailable clock');
            return at;
          },
          // This request was accepted once, and `deliver` checks its Grant and sessions again.
          stillAuthorized: () => true };
        const result = await issueCredential(issuance, async () => {
          const created = await createInstallationToken(prepared.request, { ...network, now: deps.now,
            jwt: () => githubAppJwt(app.key, app.clientId, deps.now()) });
          if (created.status !== 'issued') return { status: created.status };
          const { token, expiresAt, response } = created;
          return { status: 'issued', credential: token, expiresAt, revoke: () => revokeInstallationToken(token, network),
            scopeMatches: () => verifyInstallationTokenScope({ status: 'verified', value: github }, response,
              { organizationId: github.organizationId }).status === 'matched' };
        });
        if (result.status === 'unconfirmed') return problem(503);
        if (result.status !== 'issued') return await statusResponse(id, sessionId, issuanceId, 502);
        const delivery = await deliverCredential(issuance, result, now + 3660, token =>
          json({ issuanceId, token: token.reveal(), expiresAt: result.expiresAt,
            revocation: { target: 'github-installation-access-token' } }, 201));
        if (delivery.status === 'delivered') return delivery.value;
        return delivery.status === 'withheld' ? await statusResponse(id, sessionId, issuanceId, 409) : problem(503);
      } catch { return problem(503); }
    },
    /** The caller's own issuance of either path. An ID found in both is refused, never guessed. */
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
        if (!trustedTime(now)) return problem(503);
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
        return await statusResponse(grantId, caller.workloadSessionId, id, 200);
      } catch { return problem(503); }
    },
  };
}
