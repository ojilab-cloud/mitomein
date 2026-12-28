import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { authorityOperationId, parseChange } from '../domain/authority.js';
import { exactKeys, isObject } from '../domain/request-content.js';
import { AuthorityStore } from '../store/authority.js';
import { BrokerStore, type StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { ManagementError, ManagementStore } from '../store/management.js';
import { PresetStore } from '../store/presets.js';
import { checkConsoleMutation, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';
import { discoverGithubPermissions } from '../github/permissions.js';
import type { BrokerDependencies } from '../app.js';
import type { VerifiedCaller } from './signature.js';

interface Dependencies extends Pick<BrokerDependencies, 'githubApp' | 'fetch'> { database: StoreDatabase; config?: ConsoleLoginConfig; now(): number }
const reply = (response: Response): Response => {
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('Referrer-Policy', 'no-referrer');
  return response;
};
const objectId = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))
  .replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
function failure(error: unknown): Response {
  if (error instanceof ManagementError) return reply(problem(error.status));
  const message = error instanceof Error ? error.message : '';
  return reply(problem(message.includes('delegation: forbidden actor') ? 403
    : message.includes('delegation: invalid change') ? 400
    : /delegation: (proposal conflict|target conflict|set still referenced|forbidden proposal)|UNIQUE constraint failed|FOREIGN KEY constraint failed/.test(message) ? 409 : 503));
}

/** Callers on the CLI routes have already passed the existing signed-request authentication. */
export function createConsoleAdminHandlers(deps: Dependencies) {
  const authority = new AuthorityStore(deps.database), humans = new ConsoleLoginStore(deps.database);
  const store = new ManagementStore(deps.database), discovery = new PresetStore(deps.database);
  async function context(request: Request, mutation: boolean, caller?: VerifiedCaller) {
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0) return problem(503);
    if (new URL(request.url).search) return problem(400);
    if (caller) {
      if (caller.sessionExpiresAt <= now) return problem(401);
      if (!await authority.isSoleHuman(caller.humanId)) return problem(403);
      if (mutation && request.headers.get('Content-Type')?.split(';', 1)[0]?.trim().toLowerCase() !== 'application/json') return problem(403);
      return { now, session: { id: caller.humanSessionId, humanId: caller.humanId } };
    }
    if (!validConsoleLoginConfig(deps.config)) return problem(503);
    if (mutation ? !checkConsoleMutation(request, deps.config.consoleOrigin)
      : new URL(request.url).origin !== deps.config.consoleOrigin) return problem(403);
    const session = await readConsoleSession(request, humans, now);
    if (!session) return problem(401);
    if (!await authority.isSoleHuman(session.humanId)) return problem(403);
    return { now, session };
  }
  return {
    async probe(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, false);
        const response = ctx instanceof Response ? reply(ctx) : reply(new Response(null));
        return new Response(null, { status: response.status, headers: response.headers });
      } catch (error) {
        const response = failure(error);
        return new Response(null, { status: response.status, headers: response.headers });
      }
    },
    async delegation(request: Request, caller?: VerifiedCaller): Promise<Response> {
      try {
        if (request.method !== 'GET' && request.method !== 'POST') return reply(problem(405));
        const mutation = request.method === 'POST', ctx = await context(request, mutation, caller);
        if (ctx instanceof Response) return reply(ctx);
        const { humanId, id: humanSessionId } = ctx.session;
        if (!mutation) return reply(Response.json(await store.catalog(humanId, ctx.now)));
        const value: unknown = await request.json().catch(() => null);
        if (!caller && isObject(value) && value.kind === 'proposal_accept') {
          if (!exactKeys(value, ['kind', 'proposalId']) || !authorityOperationId(value.proposalId)) return reply(problem(400));
          const id = await store.accept(value.proposalId, humanId, humanSessionId, objectId(), ctx.now);
          return reply(Response.json({ id }, { status: 201 }));
        }
        const change = parseChange(value);
        if (!change) return reply(problem(400));
        const id = objectId();
        if (caller) {
          await store.propose(id, humanId, caller.workloadSessionId, change, ctx.now);
          return reply(Response.json({ id }, { status: 202 }));
        }
        const targetId = await store.save(id, humanId, humanSessionId, change, ctx.now);
        return reply(Response.json({ id: targetId }, { status: 201 }));
      } catch (error) { return failure(error); }
    },
    async sessions(request: Request): Promise<Response> {
      try {
        if (request.method !== 'GET' && request.method !== 'POST') return reply(problem(405));
        const mutation = request.method === 'POST', ctx = await context(request, mutation);
        if (ctx instanceof Response) return reply(ctx);
        const sessions = await store.sessions(ctx.session.humanId, ctx.now);
        if (!mutation) return reply(Response.json({ sessions }));
        const value: unknown = await request.json().catch(() => null);
        if (!isObject(value) || !exactKeys(value, ['sessionId']) || typeof value.sessionId !== 'string' || !value.sessionId || value.sessionId.length > 128) return reply(problem(400));
        if (!sessions.some(session => session.id === value.sessionId)) return reply(problem(409));
        const changed = await new BrokerStore(deps.database).revoke('workload_session', value.sessionId, ctx.now, {
          humanId: ctx.session.humanId, humanSessionId: ctx.session.id,
          authorityReference: `human-session:${ctx.session.id}`,
        });
        return reply(changed ? Response.json({ sessionId: value.sessionId, sessionRevoked: true, tokenRevocation: 'unconfirmed' }) : problem(409));
      } catch (error) { return failure(error); }
    },
    async permissions(request: Request, caller?: VerifiedCaller): Promise<Response> {
      try {
        if (request.method !== 'GET') return reply(problem(405));
        const ctx = await context(request, false, caller);
        if (ctx instanceof Response) return reply(ctx);
        const bindings = await discovery.bindings(ctx.session.humanId), app = await deps.githubApp;
        if (bindings.length && !app) return reply(problem(503));
        const permissions = app ? await discoverGithubPermissions({ app, humanId: ctx.session.humanId,
          bindings, now: ctx.now, fetch: deps.fetch ?? globalThis.fetch }) : [];
        if (JSON.stringify(bindings) !== JSON.stringify(await discovery.bindings(ctx.session.humanId))) return reply(problem(409));
        return reply(Response.json({ permissions }));
      } catch { return reply(problem(503)); }
    },
  };
}
