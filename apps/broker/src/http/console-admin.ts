import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { parseAuthorityCommand, validAuthorityPolicy, type AuthorityCommand } from '../domain/authority.js';
import { parsePolicyContent } from '../domain/policy-content.js';
import { AuthorityStore, type AuthorityAction } from '../store/authority.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { checkConsoleMutation, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';
import { parseChange, PresetStore } from '../store/presets.js';
import { discoverGithubPermissions } from '../github/permissions.js';
import type { BrokerDependencies } from '../app.js';
import type { VerifiedCaller } from './signature.js';

interface Dependencies extends Pick<BrokerDependencies, 'githubApp' | 'fetch'> { database: StoreDatabase; config?: ConsoleLoginConfig; now(): number }
const reply = (response: Response): Response => {
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('Referrer-Policy', 'no-referrer');
  return response;
};
function replay(saved: AuthorityAction, command: AuthorityCommand, humanId: string, administratorId: string): Response {
  const same = saved.actorHumanId === humanId && saved.actorAdministratorId === administratorId
    && saved.kind === command.kind && saved.targetHumanId === command.targetHumanId && saved.targetId === command.targetId
    && saved.replacesId === command.replacesId && saved.payload === command.payload && saved.expiresAt === command.expiresAt;
  return same ? Response.json({ action: saved }) : problem(409);
}
// Only known constraint rejections are conflicts. Operational/storage failures remain 503.
const conflict = /policy target conflict|policy replacement conflict|UNIQUE constraint failed|FOREIGN KEY constraint failed/;

export function createConsoleAdminHandlers(deps: Dependencies) {
  const store = new AuthorityStore(deps.database), humans = new ConsoleLoginStore(deps.database);
  async function context(request: Request, mutation: boolean) {
    if (!validConsoleLoginConfig(deps.config)) return problem(503);
    if (mutation ? !checkConsoleMutation(request, deps.config.consoleOrigin)
      : new URL(request.url).origin !== deps.config.consoleOrigin) return problem(403);
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0) return problem(503);
    const session = await readConsoleSession(request, humans, now);
    if (!session) return problem(401);
    if (!await store.isSoleHuman(session.humanId)) return problem(403);
    return { now, session };
  }
  const sets = new PresetStore(deps.database);
  async function catalog(humanId: string, now: number) {
    const bindings = await sets.bindings(humanId);
    const app = await deps.githubApp;
    if (bindings.length && !app) return problem(503);
    const permissions = app ? await discoverGithubPermissions({ app, humanId, bindings, now, fetch: deps.fetch ?? globalThis.fetch }) : [];
    if (bindings.length && JSON.stringify(bindings) !== JSON.stringify(await sets.bindings(humanId))) return problem(409);
    return Response.json({ ...await sets.catalog(humanId, now), permissions });
  }
  return {
    async presets(request: Request, caller?: VerifiedCaller): Promise<Response> {
      try {
        const mutation = request.method === 'POST';
        const ctx = caller ? { session: { id: caller.humanSessionId, humanId: caller.humanId }, now: deps.now() }
          : await context(request, mutation);
        if (ctx instanceof Response) return reply(ctx);
        const { humanId, id } = ctx.session;
        if (caller && !await store.isSoleHuman(humanId)) return reply(problem(403));
        if (!mutation) return reply(await catalog(humanId, ctx.now));
        const change = parseChange(await request.json().catch(() => null));
        if (!change) return reply(problem(400));
        if (caller) return reply(await sets.propose(humanId, change, ctx.now)
          ? Response.json({ pending: true }, { status: 202 }) : problem(409));
        await sets.save(id, change, ctx.now);
        return reply(Response.json({ ok: true }, { status: 201 }));
      } catch (error) {
        const message = error instanceof Error ? error.message : '';
        return reply(problem(message.includes('preset conflict') ? 409 : message.includes('authority actor forbidden') ? 403 : 503));
      }
    },
    async state(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, false);
        if (ctx instanceof Response) return reply(ctx);
        return reply(Response.json({ administratorId: ctx.session.humanId, now: ctx.now, ...await store.state() }));
      } catch { return reply(problem(503)); }
    },
    async action(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, true);
        if (ctx instanceof Response) return reply(ctx);
        let value: unknown;
        try { value = await request.json(); } catch { return reply(problem(400)); }
        const command = parseAuthorityCommand(value);
        if (!command) return reply(problem(400));
        if (command.targetHumanId !== ctx.session.humanId) return reply(problem(403));
        const saved = await store.action(command.id);
        if (saved) return reply(replay(saved, command, ctx.session.humanId, ctx.session.humanId));
        if (command.expiresAt !== null && command.expiresAt <= ctx.now) return reply(problem(400));
        if (command.kind === 'policy_approve') {
          const policy = await store.policy(command.targetId);
          if (!policy) return reply(problem(409));
          let content: unknown;
          try { content = JSON.parse(policy.content); } catch { return reply(problem(400)); }
          const parsed = parsePolicyContent(content);
          if (!parsed) return reply(problem(400));
          if (parsed.delegator !== command.targetHumanId) return reply(problem(409));
          if (!validAuthorityPolicy(content, command.targetHumanId, policy.expiresAt)) return reply(problem(400));
        }
        const action: AuthorityAction = { ...command, actorHumanId: ctx.session.humanId,
          actorAdministratorId: ctx.session.humanId, actorSessionId: ctx.session.id, occurredAt: ctx.now };
        try {
          await store.record(action);
        } catch (error) {
          const message = error instanceof Error ? error.message : '';
          if (message.includes('authority actor forbidden')) return reply(problem(403));
          if (message.includes('invalid preset binding')) return reply(problem(400));
          // A concurrent identical submission may have committed after the first lookup.
          const concurrent = await store.action(command.id);
          if (concurrent) return reply(replay(concurrent, command, ctx.session.humanId, ctx.session.humanId));
          return reply(problem(conflict.test(message) ? 409 : 503));
        }
        return reply(Response.json({ action }, { status: 201 }));
      } catch { return reply(problem(503)); }
    },
  };
}
