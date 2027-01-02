import { canonicalJson, hash, isObject, type RequestContent } from '../domain/request-content.js';
import { AuditStore } from '../store/audit.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

interface Dependencies { database: StoreDatabase; consoleOrigin: string; now(): number }
function capabilities(value: unknown) {
  if (!Array.isArray(value)) throw Error('Invalid historical capabilities');
  return value.map(row => {
    if (!isObject(row) || typeof row.resource !== 'string' || typeof row.operation !== 'string') throw Error('Invalid historical capability');
    return { resource: row.resource, operation: row.operation };
  });
}

/** The internal trace owns historical traversal. This boundary authenticates the owner
 * and allowlists displayable fields, excluding acquisition IDs and authority references. */
export function createConsoleAuditHandlers(deps: Dependencies) {
  const login = new ConsoleLoginStore(deps.database);
  const store = new AuditStore(deps.database);
  return {
    async history(request: Request): Promise<Response> {
      try {
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < 0) return problem(503);
        const url = new URL(request.url);
        if (url.origin !== deps.consoleOrigin) return problem(403);
        const session = await readConsoleSession(request, login, now);
        if (!session) return problem(401);
        if ([...url.searchParams.keys()].some(key => key !== 'before') || url.searchParams.getAll('before').length > 1) return problem(400);
        const cursor = url.searchParams.get('before');
        const match = cursor === null ? null : /^(0|[1-9][0-9]*)\.([A-Za-z0-9_-]{43})$/.exec(cursor);
        if (cursor !== null && (!match || !Number.isSafeInteger(Number(match[1])))) return problem(400);
        const page = await store.history(session.humanId, match ? { createdAt: Number(match[1]), id: match[2]! } : undefined);
        return Response.json({ rows: page.rows, next: page.next ? `${page.next.createdAt}.${page.next.id}` : null },
          { headers: { 'Cache-Control': 'no-store' } });
      } catch { return problem(503); }
    },
    async detail(request: Request, id: string, kind: 'request' | 'issuance'): Promise<Response> {
      try {
        const now = deps.now();
        if (!Number.isSafeInteger(now) || now < 0) return problem(503);
        if (new URL(request.url).origin !== deps.consoleOrigin) return problem(403);
        const session = await readConsoleSession(request, login, now);
        if (!session) return problem(401);
        if (new URL(request.url).search) return problem(400);
        if (kind === 'issuance') {
          const verified = await store.traceVerifiedIssuance(id, session.humanId);
          if (verified) return Response.json({ kind, ...verified, authorityEvidence: 'not_recorded' },
            { headers: { 'Cache-Control': 'no-store' } });
        }
        const trace = kind === 'request' ? await store.traceRequest(id, session.humanId)
          : (await store.traceIssuance(id, session.humanId))?.request;
        if (!trace) return problem(404);
        const row = trace.request;
        // Content is immutable, but may contain untrusted submission fields. Keep it out
        // of the internal trace as well as the public response and project only below.
        const { results } = await deps.database.prepare('SELECT content, content_hash AS contentHash FROM permission_requests WHERE id = ?')
          .bind(row.id).all<{ content: string; contentHash: string }>();
        const stored = results[0];
        if (!stored) throw Error('Missing stored content');
        const content = JSON.parse(stored.content) as RequestContent;
        if (await hash(canonicalJson(content)) !== stored.contentHash || content.schema !== 'mitomein-request-content-v1'
          || content.requestId !== row.id || content.workload !== row.sessionId || content.recipient !== row.sessionId
          || content.delegator !== session.humanId || content.approvalExpiresAt !== row.approvalExpiresAt
          || content.grantExpiresAt !== row.grantExpiresAt || content.maxIssuances !== row.maxIssuances
          || trace.policies.some(p => p.humanId !== session.humanId || p.permissionSet.humanId !== session.humanId)
          || trace.requestApproval && trace.requestApproval.session.humanId !== session.humanId
          || trace.resolutionSession && trace.resolutionSession.humanId !== session.humanId) throw Error('Invalid stored audit');
        const policies = trace.policies.map(p => {
          const revocation = trace.revocations.find(v => v.targetKind === 'policy' && v.targetId === p.policyId);
          if (p.creation && p.creation.humanId !== session.humanId || revocation && revocation.humanId !== session.humanId) throw Error('Invalid audit actor');
          if (!Array.isArray(p.permissionSet.permissions) || p.permissionSet.permissions.some(c => !isObject(c) || c.provider !== 'github')) throw Error('Invalid historical permission set');
          const permissions = capabilities(p.permissionSet.permissions).map(c => ({ provider: 'github', ...c }));
          return { id: p.policyId, name: p.name,
            condition: p.condition.kind === 'cli' ? { kind: 'cli' } : { kind: 'cli-session', sessionId: p.condition.sessionId }, rule: p.rule,
            expiresAt: p.expiresAt, maxGrantDuration: p.maxGrantDuration, createdAt: p.createdAt, revokedAt: p.revokedAt,
            capabilities: capabilities(p.capabilities),
            permissionSet: { id: p.permissionSet.id, name: p.permissionSet.name, permissions },
            creation: p.creation, revocation: revocation ? { humanId: revocation.humanId, sessionId: revocation.humanSessionId, at: revocation.revokedAt } : null };
        });
        const approval = trace.requestApproval;
        const resolution = trace.resolutionSession;
        const grant = trace.grant;
        return Response.json({ request: { id: row.id, contentHash: stored.contentHash, workload: content.workload,
          delegator: content.delegator, recipient: content.recipient, intent: content.intent, environment: content.environment,
          github: content.github === null ? null : { installationId: content.github.installationId, organizationId: content.github.organizationId,
            repositoryIds: content.github.repositoryIds, permissions: Object.fromEntries(Object.entries(content.github.permissions)) },
          capabilities: capabilities(content.capabilities), createdAt: row.createdAt, state: row.state, resolvedAt: row.resolvedAt },
        decision: trace.decision, policies,
        approval: approval ? { humanId: approval.session.humanId, sessionId: approval.session.id, at: approval.approvedAt, revokedAt: approval.revokedAt } : null,
        resolution: resolution && row.resolvedAt !== null ? { humanId: resolution.humanId, sessionId: resolution.id, at: row.resolvedAt } : null,
        grant: grant ? { id: grant.id, expiresAt: grant.expiresAt, maxIssuances: grant.maxIssuances, revokedAt: grant.revokedAt } : null,
        issuances: trace.issuances.map(i => ({ id: i.id, state: i.state, claimedAt: i.claimedAt, providerResultAt: i.providerResultAt,
          expiresAt: i.providerExpiresAt, deliveredAt: i.deliveredAt, withheldReason: i.withheldReason, withheldAt: i.withheldAt,
          revocationState: i.revocationState, revocationActor: i.revocationActor, revocationUpdatedAt: i.revocationUpdatedAt })),
        authorityEvidence: 'not_recorded' }, { headers: { 'Cache-Control': 'no-store' } });
      } catch { return problem(503); }
    },
  };
}
