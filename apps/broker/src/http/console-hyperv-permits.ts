import { authorityOperationId } from '../domain/authority.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { HypervDirectPermitStore, type HypervDirectPermitOutcome, type HypervDirectPermitTarget } from '../store/hyperv-direct-permits.js';
import { createConsoleHypervContext, hypervReply as reply, readHypervCandidate, type ConsoleHypervDependencies } from './console-hyperv-guard.js';
import { problem } from './problem.js';

/** Time allowed from authentication to commit, not since the Human saw the page. */
const confirmationLifetime = 60;
const text = (v: unknown): v is string => typeof v === 'string' && v.length > 0 && v.length <= 128 && v.trim() === v;
const id = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

function permitTarget(value: unknown, now: number): HypervDirectPermitTarget | undefined {
  if (!isObject(value) || !exactKeys(value, ['confirmation', 'permitId', 'host', 'guest', 'organizationId', 'installationId',
    'repositoryId', 'bindingId', 'githubUserId', 'validUntil', 'maxTtl'])) return undefined;
  const { confirmation, permitId, host, guest, organizationId, installationId, repositoryId, bindingId, githubUserId, validUntil, maxTtl } = value;
  // No maximum period is chosen here: that limit still needs the Human's decision.
  if (confirmation !== 'explicit-direct-read-permit-v1' || !authorityOperationId(permitId)
    || !text(host) || !text(guest) || !text(bindingId) || !id(organizationId) || !id(installationId) || !id(repositoryId)
    || !id(githubUserId) || !id(validUntil) || validUntil <= now || !id(maxTtl) || maxTtl > 3600) return undefined;
  return { permitId, host, guest, organizationId, installationId, repositoryId, bindingId, githubUserId, validUntil, maxTtl };
}
const refused = (outcome: Exclude<HypervDirectPermitOutcome, 'done'>) => problem(outcome === 'forbidden' ? 403 : 409);

/** Internal #190 trial only; no deployed router imports this. A Console Session
 * authenticates the decision about a permit and is never evidence for issuance. */
export function createConsoleHypervPermitHandlers(deps: ConsoleHypervDependencies) {
  const authenticate = createConsoleHypervContext(deps);
  const store = new HypervDirectPermitStore(deps.database);
  async function decide(request: Request, action: (actor: { sessionId: string; humanId: string }, candidate: unknown, now: number) => Promise<Response>) {
    try {
      const ctx = await authenticate(request, 'POST');
      if (ctx instanceof Response) return reply(ctx);
      const candidate = await readHypervCandidate(request), now = deps.now();
      if (candidate === undefined) return reply(problem(400));
      if (!Number.isSafeInteger(now) || now < ctx.now) return reply(problem(503));
      if (now >= ctx.now + confirmationLifetime) return reply(problem(409));
      return reply(await action({ sessionId: ctx.session.id, humanId: ctx.session.humanId }, candidate, now));
    } catch { return reply(problem(503)); }
  }
  return {
    confirm: (request: Request): Promise<Response> => decide(request, async (actor, candidate, now) => {
      const target = permitTarget(candidate, now);
      if (!target) return problem(400);
      const outcome = await store.confirm(actor, target, now);
      return outcome === 'done' ? Response.json({ id: target.permitId, validFrom: now, validUntil: target.validUntil }, { status: 201 }) : refused(outcome);
    }),
    withdraw: (request: Request): Promise<Response> => decide(request, async (actor, candidate, now) => {
      if (!isObject(candidate) || !exactKeys(candidate, ['confirmation', 'permitId'])
        || candidate.confirmation !== 'explicit-direct-permit-withdrawal-v1' || !authorityOperationId(candidate.permitId)) return problem(400);
      const outcome = await store.withdraw(actor, candidate.permitId, now);
      // Delivered IATs may remain valid for up to an hour; this only stops new use.
      return outcome === 'done' ? Response.json({ id: candidate.permitId, revoked: true, tokenRevocation: 'unconfirmed' }) : refused(outcome);
    }),
  };
}
