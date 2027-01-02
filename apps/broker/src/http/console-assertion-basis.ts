import { parseCondition } from '../domain/authority.js';
import type { Condition, Permission } from '../domain/delegation-assertion.js';
import type { ApprovalRequired } from '../domain/policy-adoption.js';
import { canonicalJson, exactKeys, hash, isObject } from '../domain/request-content.js';
import { AssertionBasisStore, type ApplicationReview, type ConsoleActor, type PolicyDraft, type PolicyRecord } from '../store/assertion-basis.js';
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

/** The store's refusals that a later reading explains. */
const conflicts = {
  'already decided': 'already_decided',
  'not awaiting a decision': 'not_awaiting_decision',
  'basis changed': 'basis_changed',
  'not approved': 'not_approved',
  'already withdrawn': 'already_withdrawn',
  'inactive registration': 'inactive_registration',
} as const;
const conflict = (reason: typeof conflicts[keyof typeof conflicts] | 'review_changed'): Response => Response.json({ reason }, { status: 409 });

/** Anything the store did not name is an outage, never a conflict. */
function failure(error: unknown): Response {
  const message = error instanceof Error ? error.message : '';
  if (message.includes('assertion basis: forbidden actor')) return problem(403);
  const known = Object.entries(conflicts).find(([refusal]) => message.includes(`assertion basis: ${refusal}`));
  return known ? conflict(known[1]) : problem(503);
}

/** `reviewHash` names exactly the content shown, all of it immutable once received. What can
 * change since is shown beside it and rechecked by the store when deciding. */
async function present(review: ApplicationReview, policies: ReadonlyMap<string, PolicyRecord>, now: number) {
  const { application: { id: applicationId, applicant: { principal, delegator, binding }, audience, expiresAt }, decision } = review;
  const adopted = review.policyIds.map(id => {
    const record = id === null ? null : policies.get(id);
    if (record === undefined) throw new Error('Missing adopted policy');
    return record;
  });
  const content = {
    id: review.id, receivedAt: review.receivedAt, expiresAt, audience,
    verified: { method: binding.method, principal, bindingId: binding.id, keyThumbprint: binding.keyThumbprint, delegator },
    declared: { applicationId, intent: review.intent },
    requests: review.application.requests.map(({ permission, conditions }, i) => {
      const policy = adopted[i]?.policy;
      // null only records that no policy supported this Permission when it was received.
      return { permission, conditions, policy: policy ? { id: policy.id, rule: policy.rule, validUntil: policy.validUntil } : null };
    }),
  };
  const state = decision ? (decision.withdrawn ? 'withdrawn' : decision.outcome)
    : !adopted.some(record => record?.policy.rule === 'ApprovalRequest') ? 'not_awaiting_decision'
    : expiresAt <= now ? 'expired' : 'pending';
  return { content, reviewHash: await hash(canonicalJson(content)), state, decision,
    policyWithdrawals: adopted.map(record => record?.withdrawn ?? null) };
}

/** Management of the basis for Delegation Assertions, for the delegator's Console session only. */
export function createConsoleAssertionBasisHandlers(deps: Dependencies) {
  const store = new AssertionBasisStore(deps.database);
  const context = createConsoleHypervContext(deps);
  async function handle(request: Request, method: 'HEAD' | 'GET' | 'POST', run: (actor: ConsoleActor, now: number) => Promise<Response>): Promise<Response> {
    try {
      const ctx = await context(request, method);
      return reply(ctx instanceof Response ? ctx : await run({ humanId: ctx.session.humanId, sessionId: ctx.session.id }, ctx.now));
    } catch (error) { return reply(failure(error)); }
  }
  /** Policies are read after the applications, so that every one they name is included. */
  async function presentAll(reviews: readonly ApplicationReview[], delegator: string, now: number) {
    const policies = new Map((await store.policies(delegator)).map(record => [record.policy.id, record]));
    return Promise.all(reviews.map(review => present(review, policies, now)));
  }
  const withdrawal = (request: Request, id: string, withdraw: (actor: ConsoleActor, now: number) => Promise<void>) =>
    handle(request, 'POST', async (actor, now) => {
      const body = await readHypervCandidate(request);
      if (!isObject(body) || !exactKeys(body, [])) return problem(400);
      await withdraw(actor, now);
      return Response.json({ id, withdrawnAt: now });
    });
  return {
    /** Whether this session may manage the basis here. Reads none of it. */
    probe: (request: Request) => handle(request, 'HEAD', async () => new Response(null)),
    /** Withdrawn and expired policies included, with who confirmed and withdrew them. */
    policies: (request: Request) => handle(request, 'GET', async ({ humanId }, now) => Response.json({ now,
      policies: (await store.policies(humanId)).map(({ policy: { id, condition, audiences, permissions, conditions, rule, validUntil }, confirmed, withdrawn }) =>
        ({ id, condition, audiences, permissions, conditions, rule, validUntil, confirmed, withdrawn })) })),
    confirmPolicy: (request: Request) => handle(request, 'POST', async (actor, now) => {
      const draft = parseDraft(await readHypervCandidate(request, 65536), now);
      // The store refuses such a Permit as well; here it is told apart from an outage.
      if (!draft || (draft.rule === 'Permit' && !draft.permissions.every(p => deps.approvalRequired(p) === false))) return problem(400);
      return Response.json({ id: await store.confirmPolicy(draft, actor, now, deps.approvalRequired) }, { status: 201 });
    }),
    /** Stops new Assertions resting on the policy. Those already issued stay valid until they expire. */
    withdrawPolicy: (request: Request, id: string) => withdrawal(request, id, (actor, now) => store.withdrawPolicy(id, actor, now)),
    pending: (request: Request) => handle(request, 'GET', async ({ humanId }, now) =>
      Response.json({ now, applications: await presentAll(await store.pending(humanId, now), humanId, now) })),
    /** Applications in any state, with who decided and who withdrew the approval. */
    history(request: Request): Promise<Response> {
      const url = new URL(request.url), { searchParams } = url;
      const before = searchParams.get('before'), only = searchParams.size === (before === null ? 0 : 1);
      url.search = '';
      return handle(new Request(url, request), 'GET', async ({ humanId }, now) => {
        const match = /^(0|[1-9][0-9]{0,14})\.([A-Za-z0-9_-]{43})$/.exec(before ?? '');
        if (!only || (before !== null && !match)) return problem(400);
        const { page, next } = await store.history(humanId, match && { at: Number(match[1]), id: match[2]! });
        return Response.json({ now, applications: await presentAll(page, humanId, now), next: next && `${next.at}.${next.id}` });
      });
    },
    review: (request: Request, id: string) => handle(request, 'GET', async ({ humanId }, now) => {
      const review = await store.review(id, humanId);
      return review ? Response.json({ now, application: (await presentAll([review], humanId, now))[0] }) : problem(404);
    }),
    /** Decides one application, and only as the delegator was shown it. */
    decide: (request: Request, id: string) => handle(request, 'POST', async (actor, now) => {
      const body = await readHypervCandidate(request);
      if (!isObject(body) || !exactKeys(body, ['action', 'reviewHash']) || (body.action !== 'approve' && body.action !== 'reject')
        || typeof body.reviewHash !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(body.reviewHash)) return problem(400);
      const review = await store.review(id, actor.humanId);
      if (!review) return problem(404);
      if ((await presentAll([review], actor.humanId, now))[0]!.reviewHash !== body.reviewHash) return conflict('review_changed');
      const outcome = body.action === 'approve' ? 'approved' : 'rejected';
      await store.decide(id, outcome, actor, now);
      return Response.json({ id, outcome, decidedAt: now });
    }),
    /** Stops new Assertions resting on this approval and leaves the policies. Those already
     * issued stay valid until they expire. */
    withdrawApproval: (request: Request, id: string) => withdrawal(request, id, (actor, now) => store.withdrawApproval(id, actor, now)),
  };
}

/** Register these only where trusted configuration supplies `approvalRequired`. Without them the
 * Console finds no management here and offers none. */
export function consoleAssertionRoutes(deps: Dependencies) {
  const h = createConsoleAssertionBasisHandlers(deps);
  type Handle = (request: Request, params: Readonly<Record<string, string>>) => Promise<Response>;
  const route = (method: 'HEAD' | 'GET' | 'POST', path: string, handle: Handle) =>
    ({ method, pattern: `/v1/console/assertions/${path}`, auth: 'cookie' as const, handle });
  return [
    route('HEAD', 'policies', request => h.probe(request)),
    route('GET', 'policies', request => h.policies(request)),
    route('POST', 'policies', request => h.confirmPolicy(request)),
    route('POST', 'policies/:id/withdrawal', (request, { id }) => h.withdrawPolicy(request, id!)),
    route('GET', 'applications', request => h.pending(request)),
    route('GET', 'applications/history', request => h.history(request)),
    route('GET', 'applications/:id', (request, { id }) => h.review(request, id!)),
    route('POST', 'applications/:id/decision', (request, { id }) => h.decide(request, id!)),
    route('POST', 'applications/:id/withdrawal', (request, { id }) => h.withdrawApproval(request, id!)),
  ];
}
