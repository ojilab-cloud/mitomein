import { validRequestLimits, type RequestLimits } from '../config/limits.js';
import { evaluatePolicy, type Evidence, type EvaluationResult } from '../domain/policy.js';
import { canonicalJson, hash, parseRequestSubmission, requestId, type RequestContent } from '../domain/request-content.js';
import { unavailableGithubScopeResolver, type GithubScopeResolver } from '../github/resolver.js';
import { resolveRepositoryRules } from '../github/repository-policy.js';
import { prepareInstallationTokenRequest, type ResolvedScope } from '../github/scope.js';
import { BrokerStore, type DecisionRecord, type StoreDatabase } from '../store/index.js';
import { RequestSnapshotStore, type StoredRequest } from '../store/snapshot.js';

import type { VerifiedCaller } from './signature.js';
export type { VerifiedCaller } from './signature.js';
export interface RequestDependencies {
  database: StoreDatabase;
  limits?: RequestLimits;
  resolveGithubScope?: GithubScopeResolver;
  now: () => number;
}
const json = (body: unknown, status: number) => new Response(JSON.stringify(body), {
  status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' },
});
const problem = (status: number) => new Response(JSON.stringify({ type: 'about:blank', status,
  title: ({ 400: 'Bad Request', 404: 'Not Found', 409: 'Conflict', 503: 'Service Unavailable' } as Record<number, string>)[status] }),
{ status, headers: { 'Content-Type': 'application/problem+json', 'Cache-Control': 'no-store' } });

/** Internal handlers only. Public routing and signature verification belong to the integration slice. */
export function createRequestHandlers(deps: RequestDependencies) {
  const store = new BrokerStore(deps.database);
  const snapshots = new RequestSnapshotStore(deps.database);
  async function response(row: StoredRequest, status: number, now: number): Promise<Response> {
    let reason = row.reason;
    if (status === 201 && row.outcome === 'permit' && row.state === 'pending' && row.grant_id === null) {
      await store.grantPermit(row.id, row.content_hash, now);
      row = (await snapshots.request(row.id, row.session_id))!;
      if (row.grant_id === null) reason = 'basis-changed';
    }
    return json({ requestId: row.id, contentHash: row.content_hash,
      decision: row.status === 'failed' ? 'failed' : row.outcome,
      reason, grantId: row.grant_id,
      approvalPath: row.outcome === 'require_approval' ? '/#request=' + row.id : null,
      state: row.state }, status);
  }
  async function readCurrent(id: string, sessionId: string, now: number) {
    let row = await snapshots.request(id, sessionId);
    if (row?.state === 'pending' && row.approval_expires_at <= now) {
      await store.expire(id, now);
      row = await snapshots.request(id, sessionId);
    }
    return row;
  }
  return {
    async create(request: Request, caller: VerifiedCaller): Promise<Response> {
      if (!validRequestLimits(deps.limits)) return problem(503);
      const limits = deps.limits;
      const now = deps.now();
      if (!Number.isSafeInteger(now) || now < 0) return problem(503);
      let submission;
      try { submission = parseRequestSubmission(await request.json()); } catch { return problem(400); }
      if (!submission || submission.grantDurationSeconds > limits.maxGrantDurationSeconds) return problem(400);
      try {
        const id = await requestId(caller.workloadSessionId, submission.idempotencyKey);
        let row = await snapshots.request(id, caller.workloadSessionId);
        let content: RequestContent;
        let resolution: Evidence<ResolvedScope>;
        if (row) {
          content = JSON.parse(row.content) as RequestContent;
          if (canonicalJson(content.submission) !== canonicalJson(submission)) return problem(409);
          if (content.delegator !== caller.humanId) return problem(404);
          resolution = content.github === null ? { status: 'unavailable', reason: 'unresolved-target' }
            : { status: 'verified', value: content.github };
        } else {
          try { resolution = await (deps.resolveGithubScope ?? unavailableGithubScopeResolver)(submission.github, caller.humanId); }
          catch { resolution = { status: 'unavailable', reason: 'unresolved-target' }; }
          const prepared = prepareInstallationTokenRequest(resolution);
          const approvalExpiresAt = now + limits.approvalDurationSeconds;
          const grantExpiresAt = now + submission.grantDurationSeconds;
          if (![approvalExpiresAt, grantExpiresAt].every(Number.isSafeInteger)) return problem(503);
          content = { schema: 'mitomein-request-content-v1', requestId: id, workload: caller.workloadSessionId,
            delegator: caller.humanId, recipient: caller.workloadSessionId, intent: submission.intent,
            environment: submission.environment, github: resolution.status === 'verified' ? resolution.value : null,
            capabilities: prepared.status === 'prepared' ? prepared.capabilities : [], approvalExpiresAt,
            grantExpiresAt, maxIssuances: prepared.status === 'prepared'
              && prepared.mandatoryApproval.status === 'verified' && prepared.mandatoryApproval.value.length > 0
              ? 1 : limits.permitMaxIssuances, providerMaxDurationSeconds: 3600, submission };
          const canonical = canonicalJson(content);
          await store.recordRequest({ id, sessionId: caller.workloadSessionId, contentHash: await hash(canonical),
            content: canonical, createdAt: now, approvalExpiresAt, grantExpiresAt, maxIssuances: content.maxIssuances });
          // Re-read the winner, including on parallel retries. Do not evaluate losing content.
          row = await snapshots.request(id, caller.workloadSessionId);
          if (!row) return problem(503);
          const winner = JSON.parse(row.content) as RequestContent;
          if (canonicalJson(winner.submission) !== canonicalJson(submission)) return problem(409);
          content = winner;
          resolution = content.github === null ? { status: 'unavailable', reason: 'unresolved-target' }
            : { status: 'verified', value: content.github };
        }
        if (row.status === null && row.state === 'pending') {
          const prepared = prepareInstallationTokenRequest(resolution);
          const snapshot = await snapshots.read(caller.workloadSessionId, caller.humanId, caller.humanSessionId, now);
          let result: EvaluationResult;
          if (resolution.status === 'unavailable') result = { status: 'failed', stage: 'effectiveCapabilities', reason: 'unresolved-target' };
          else if (prepared.status === 'rejected') result = { status: 'evaluated', decision: 'Deny', reason: 'no-whole-request-policy', policies: [] };
          else result = evaluatePolicy({ session: snapshot.session, ...resolveRepositoryRules(snapshot, resolution.value),
            now, mandatoryApproval: prepared.mandatoryApproval,
            request: { status: 'verified', value: { id, delegator: content.delegator, workload: content.workload,
              session: caller.workloadSessionId, recipient: content.recipient, expiresAt: content.approvalExpiresAt,
              grantExpiresAt: content.grantExpiresAt, effectiveCapabilities: { status: 'verified', value: prepared.capabilities } } } });
          const base = { id: 'decision:' + id, requestId: id, evaluatedAt: now,
            delegationPermissionId: snapshot.authority.status === 'verified' ? snapshot.authority.value?.id ?? null : null };
          let decision: DecisionRecord;
          if (result.status === 'failed') decision = { ...base, status: 'failed', outcome: null, reason: result.stage, policies: [] };
          else {
            const policies = result.policies.map(p => ({ policyVersionId: p.id, policyApprovalId: p.approvalId }));
            const reason = prepared.status === 'rejected' && resolution.status === 'verified' ? prepared.reason : result.reason;
            if (result.decision === 'Deny') decision = { ...base, status: 'evaluated', outcome: 'deny', reason, policies };
            else {
              if (!base.delegationPermissionId || !policies[0]) return problem(503);
              decision = { ...base, delegationPermissionId: base.delegationPermissionId, status: 'evaluated',
                outcome: result.decision === 'Permit' ? 'permit' : 'require_approval', reason,
                policies: [policies[0], ...policies.slice(1)] };
            }
          }
          await store.recordDecision(decision);
          row = (await snapshots.request(id, caller.workloadSessionId))!;
        }
        return await response(row, 201, now);
      } catch { return problem(503); }
    },
    async get(id: string, caller: VerifiedCaller): Promise<Response> {
      if (!validRequestLimits(deps.limits)) return problem(503);
      try {
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < 0) return problem(503);
        const row = await readCurrent(id, caller.workloadSessionId, now);
        return row ? await response(row, 200, now) : problem(404);
      } catch { return problem(503); }
    },
    async cancel(id: string, caller: VerifiedCaller): Promise<Response> {
      if (!validRequestLimits(deps.limits)) return problem(503);
      try {
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < 0) return problem(503);
        const row = await readCurrent(id, caller.workloadSessionId, now);
        if (!row) return problem(404);
        if (!await store.cancel(id, caller.workloadSessionId, now)) return problem(409);
        return await response((await snapshots.request(id, caller.workloadSessionId))!, 200, now);
      } catch { return problem(503); }
    },
  };
}
