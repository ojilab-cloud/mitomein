import { parseCondition } from '../domain/authority.js';
import type { Condition, Permission } from '../domain/delegation-assertion.js';
import type { ApprovalRequired } from '../domain/policy-adoption.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { AssertionBasisStore, type PolicyDraft } from '../store/assertion-basis.js';
import { createConsoleHypervContext, hypervReply as reply, readHypervCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { problem } from './problem.js';

interface Dependencies extends ConsoleHypervDependencies {
  /** The management side's classification. A Permit needs a known `false` for every Permission. */
  approvalRequired: ApprovalRequired;
}

const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.isWellFormed();
const isPermission = (v: unknown): v is Permission & Record<string, unknown> => isObject(v)
  && exactKeys(v, ['rprv', 'resource', 'operation']) && text(v.rprv) && text(v.resource) && text(v.operation);
const isCondition = (v: unknown): v is Condition & Record<string, unknown> => isObject(v)
  && exactKeys(v, ['type', 'value']) && text(v.type) && typeof v.value === 'string' && v.value.isWellFormed();

/** Identifiers are opaque: they are neither normalized nor interpreted here. */
function parseDraft(v: unknown, now: number): PolicyDraft | null {
  if (!isObject(v) || !exactKeys(v, ['condition', 'audiences', 'permissions', 'conditions', 'rule', 'validUntil'])) return null;
  const condition = parseCondition(v.condition);
  const { audiences, permissions, conditions, rule, validUntil } = v;
  if (!condition || (rule !== 'Permit' && rule !== 'ApprovalRequest')
    || !Array.isArray(audiences) || !audiences.length || !audiences.every(text) || new Set(audiences).size !== audiences.length
    || !Array.isArray(permissions) || !permissions.length || !permissions.every(isPermission)
    || new Set(permissions.map(p => JSON.stringify([p.rprv, p.resource, p.operation]))).size !== permissions.length
    || !Array.isArray(conditions) || !conditions.every(isCondition)
    || (validUntil !== null && !(typeof validUntil === 'number' && Number.isSafeInteger(validUntil) && validUntil > now))) return null;
  return { condition, audiences, permissions, conditions, rule, validUntil };
}

function failure(error: unknown): Response {
  const message = error instanceof Error ? error.message : '';
  return problem(message.includes('assertion basis: forbidden actor') ? 403
    : /assertion basis: (already withdrawn|inactive registration)/.test(message) ? 409 : 503);
}

/** Management of the basis for Delegation Assertions, for the delegator's Console session only.
 * Not registered as routes: the product does not accept or issue Assertions yet. */
export function createConsoleAssertionBasisHandlers(deps: Dependencies) {
  const store = new AssertionBasisStore(deps.database);
  const context = createConsoleHypervContext(deps);
  return {
    async confirmPolicy(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const draft = parseDraft(await readHypervCandidate(request, 65536), ctx.now);
        // The store refuses such a Permit as well; here it is told apart from an outage.
        if (!draft || (draft.rule === 'Permit' && !draft.permissions.every(p => deps.approvalRequired(p) === false))) return reply(problem(400));
        const id = await store.confirmPolicy(draft, { humanId: ctx.session.humanId, sessionId: ctx.session.id }, ctx.now, deps.approvalRequired);
        return reply(Response.json({ id }, { status: 201 }));
      } catch (error) { return reply(failure(error)); }
    },
    /** Stops new Assertions resting on the policy. Those already issued stay valid until they expire. */
    async withdrawPolicy(request: Request, id: string): Promise<Response> {
      try {
        const ctx = await context(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const body = await readHypervCandidate(request);
        if (!isObject(body) || !exactKeys(body, [])) return reply(problem(400));
        await store.withdrawPolicy(id, { humanId: ctx.session.humanId, sessionId: ctx.session.id }, ctx.now);
        return reply(Response.json({ id, withdrawnAt: ctx.now }));
      } catch (error) { return reply(failure(error)); }
    },
  };
}
