import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { parseAuthorityCommand, validAuthorityPolicy, type AuthorityCommand } from '../domain/authority.js';
import { parsePolicyContent } from '../domain/policy-content.js';
import { AuthorityStore, type AuthorityAction } from '../store/authority.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { checkConsoleMutation, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

interface Dependencies { database: StoreDatabase; config?: ConsoleLoginConfig; now(): number }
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
const conflict = /delegation replacement conflict|delegation target conflict|policy target conflict|policy replacement conflict|policy exceeds delegation authority|administrator target conflict|ambiguous delegation authority|ambiguous approved policy|UNIQUE constraint failed|FOREIGN KEY constraint failed/;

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
    const administrator = await store.administrator(session.humanId, session.id, now);
    if (!administrator) return problem(403);
    return { now, session, administrator };
  }
  return {
    async state(request: Request): Promise<Response> {
      try {
        const ctx = await context(request, false);
        if (ctx instanceof Response) return reply(ctx);
        return reply(Response.json({ administratorId: ctx.administrator.id, now: ctx.now, ...await store.state() }));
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
        const saved = await store.action(command.id);
        if (saved) return reply(replay(saved, command, ctx.session.humanId, ctx.administrator.id));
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
          actorAdministratorId: ctx.administrator.id, actorSessionId: ctx.session.id, occurredAt: ctx.now };
        try {
          await store.record(action);
        } catch (error) {
          const message = error instanceof Error ? error.message : '';
          if (message.includes('authority actor forbidden')) return reply(problem(403));
          // A concurrent identical submission may have committed after the first lookup.
          const concurrent = await store.action(command.id);
          if (concurrent) return reply(replay(concurrent, command, ctx.session.humanId, ctx.administrator.id));
          return reply(problem(conflict.test(message) ? 409 : 503));
        }
        return reply(Response.json({ action }, { status: 201 }));
      } catch { return reply(problem(503)); }
    },
  };
}
