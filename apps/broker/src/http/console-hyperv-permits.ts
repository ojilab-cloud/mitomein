import { validRequestLimits, type RequestLimits } from '../config/limits.js';
import { authorityOperationId } from '../domain/authority.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import type { GithubTargetResolver } from '../github/resolver.js';
import { HypervDirectPermitStore, type HypervDirectPermitConsent, type HypervDirectPermitOutcome, type HypervDirectPermitTarget } from '../store/hyperv-direct-permits.js';
import { createConsoleHypervContext, hypervReply as reply, readHypervCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { problem } from './problem.js';

/** Time allowed from authentication to commit, not since the Human saw the page. */
const confirmationLifetime = 60;
const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 128 && v.trim() === v;
const id = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

/** Permits that may hold at once in this instance, which has one Human. */
const maxActive = 1;
/** The whole effective scope. A request cannot name permissions. */
const permissions = { contents: 'read', metadata: 'read' } as const;
interface PermitDependencies extends ConsoleHypervDependencies {
  readonly limits?: RequestLimits;
  readonly resolveGithubTarget?: GithubTargetResolver;
}
type GithubTarget = Pick<HypervDirectPermitTarget, 'organizationId' | 'installationId' | 'repositoryId'>;

function githubTarget(value: unknown): GithubTarget | undefined {
  if (!isObject(value) || !exactKeys(value, ['organizationId', 'installationId', 'repositoryId'])) return undefined;
  const { organizationId, installationId, repositoryId } = value;
  return id(organizationId) && id(installationId) && id(repositoryId) ? { organizationId, installationId, repositoryId } : undefined;
}
function permitConsent({ confirmation, maxIssuances }: Record<string, unknown>): HypervDirectPermitConsent | undefined {
  if (confirmation === 'explicit-direct-read-permit-v1') return { confirmation };
  return confirmation === 'explicit-direct-iat-issuance-v2' && maxIssuances === 1 ? { confirmation, maxIssuances } : undefined;
}
interface PermitDecision { readonly consent: HypervDirectPermitConsent; readonly target: HypervDirectPermitTarget }
function permitDecision(value: unknown): PermitDecision | undefined {
  const consent = isObject(value) ? permitConsent(value) : undefined;
  if (!isObject(value) || !consent || !exactKeys(value, [...Object.keys(consent), 'permitId', 'host', 'guest', 'organizationId', 'installationId',
    'repositoryId', 'bindingId', 'githubUserId', 'validUntil', 'maxTtl'])) return undefined;
  const { permitId, host, guest, organizationId, installationId, repositoryId, bindingId, githubUserId, validUntil, maxTtl } = value;
  if (!authorityOperationId(permitId)
    || !text(host) || !text(guest) || !text(bindingId) || !id(organizationId) || !id(installationId) || !id(repositoryId)
    || !id(githubUserId) || !id(validUntil) || !id(maxTtl)) return undefined;
  return { consent, target: { permitId, host, guest, organizationId, installationId, repositoryId, bindingId, githubUserId, validUntil, maxTtl } };
}
const refused = (outcome: Exclude<HypervDirectPermitOutcome, 'done'>) => problem(outcome === 'forbidden' ? 403 : 409);

/** A Console Session authenticates the decision about a permit and is never
 * evidence for issuance, which no deployed router offers. */
export function createConsoleHypervPermitHandlers(deps: PermitDependencies) {
  const authenticate = createConsoleHypervContext(deps);
  const store = new HypervDirectPermitStore(deps.database);
  /** The approved Grant limit bounds both the permit and each request under it.
   * Null while that limit or GitHub is not configured: nothing can be confirmed. */
  const longest = validRequestLimits(deps.limits) && deps.resolveGithubTarget ? Math.min(3600, deps.limits.maxGrantDurationSeconds) : null;
  const limits = longest === null ? null : { maxDurationSeconds: longest, maxTtl: longest, maxActive };
  /** Asks GitHub each time: an ID or an earlier display proves nothing about now. */
  async function resolve(target: GithubTarget, humanId: string) {
    const result = await deps.resolveGithubTarget?.({ organizationId: target.organizationId, installationId: target.installationId,
      repositoryIds: [target.repositoryId], permissions }, humanId);
    return result?.status === 'verified' ? result.value : undefined;
  }
  type Actor = { sessionId: string; humanId: string };
  /** `prepare` validates before the commit time is taken; it records nothing. */
  async function decide<T>(request: Request, prepare: (candidate: unknown, humanId: string) => Promise<T | Response>,
    commit: (actor: Actor, target: T, now: number) => Promise<Response>) {
    try {
      const ctx = await authenticate(request, 'POST');
      if (ctx instanceof Response) return reply(ctx);
      const candidate = await readHypervCandidate(request);
      if (candidate === undefined) return reply(problem(400));
      const target = await prepare(candidate, ctx.session.humanId), now = deps.now();
      if (target instanceof Response) return reply(target);
      if (!Number.isSafeInteger(now) || now < ctx.now) return reply(problem(503));
      if (now >= ctx.now + confirmationLifetime) return reply(problem(409));
      return reply(await commit({ sessionId: ctx.session.id, humanId: ctx.session.humanId }, target, now));
    } catch { return reply(problem(503)); }
  }
  return {
    async permits(request: Request): Promise<Response> {
      try {
        const ctx = await authenticate(request, 'GET');
        if (ctx instanceof Response) return reply(ctx);
        return reply(Response.json({ now: ctx.now, limits, permits: await store.list(ctx.session.humanId, ctx.now) }));
      } catch { return reply(problem(503)); }
    },
    /** Shows the Human what the IDs denote. It creates no permit, but it asks GitHub
     * for a short-lived probe, so it has the same mutation boundary. */
    async target(request: Request): Promise<Response> {
      try {
        const ctx = await authenticate(request, 'POST');
        if (ctx instanceof Response) return reply(ctx);
        const target = githubTarget(await readHypervCandidate(request));
        if (!target) return reply(problem(400));
        if (!deps.resolveGithubTarget) return reply(problem(503));
        const found = await resolve(target, ctx.session.humanId), repositoryName = found?.repositoryNames.get(target.repositoryId);
        // The Session may have ended while GitHub answered; then nothing found is shown.
        const current = await authenticate(request, 'POST');
        if (current instanceof Response) return reply(current);
        if (current.now < ctx.now) return reply(problem(503));
        if (!found || repositoryName === undefined) return reply(problem(409));
        return reply(Response.json({ ...target, organizationLogin: found.organizationLogin, repositoryName,
          private: found.privateRepositoryIds.has(target.repositoryId), bindingId: found.bindingId, githubUserId: found.githubUserId }));
      } catch { return reply(problem(503)); }
    },
    confirm: (request: Request): Promise<Response> => decide(request, async (candidate, humanId) => {
      const decision = permitDecision(candidate);
      if (!decision) return problem(400);
      const { consent, target } = decision;
      if (!limits) return problem(503);
      if (target.maxTtl > limits.maxTtl) return problem(400);
      const found = await resolve(target, humanId);
      // The link GitHub was checked with must be the one the Human saw. The commit
      // checks again that it is still current.
      return found && found.bindingId === target.bindingId && found.githubUserId === target.githubUserId
        // The issuance confirmation names a private repository, so it must be one now.
        && (consent.confirmation !== 'explicit-direct-iat-issuance-v2' || found.privateRepositoryIds.has(target.repositoryId)) ? decision : problem(409);
    }, async (actor, { consent, target }, now) => {
      if (!limits) return problem(503);
      if (target.validUntil <= now || target.validUntil - now > limits.maxDurationSeconds) return problem(400);
      const outcome = await store.confirm(actor, consent, target, now, maxActive);
      return outcome === 'done' ? Response.json({ id: target.permitId, validFrom: now, validUntil: target.validUntil }, { status: 201 }) : refused(outcome);
    }),
    withdraw: (request: Request): Promise<Response> => decide(request, async candidate =>
      isObject(candidate) && exactKeys(candidate, ['confirmation', 'permitId'])
        && candidate.confirmation === 'explicit-direct-permit-withdrawal-v1' && authorityOperationId(candidate.permitId)
        ? candidate.permitId : problem(400), async (actor, permitId, now) => {
      const outcome = await store.withdraw(actor, permitId, now);
      // Delivered IATs may remain valid for up to an hour; this only stops new use.
      return outcome === 'done' ? Response.json({ id: permitId, revoked: true, tokenRevocation: 'unconfirmed' }) : refused(outcome);
    }),
  };
}
