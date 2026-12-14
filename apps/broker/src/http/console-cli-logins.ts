import { ConsoleLoginStore } from '../store/login.js';
import { checkConsoleMutation, readConsoleSession } from './console-guard.js';
import { cliLoginContext, confirmationHash, credential, json, members, reply, type CliLoginPrototypeDependencies } from './cli-login.js';

export interface ConsoleCliLoginDependencies extends CliLoginPrototypeDependencies {
  humans: ConsoleLoginStore;
}
/** Cookie authentication reuses the existing Console session; no fresh OIDC login is required. */
export function createConsoleCliLoginHandlers(deps: ConsoleCliLoginDependencies) {
  return {
    async detail(request: Request, id: string): Promise<Response> {
      const ctx = cliLoginContext(deps, request, 'GET', `/v1/console/cli-logins/${id}`);
      if (ctx instanceof Response) return ctx;
      try {
        if (!await readConsoleSession(request, deps.humans, ctx.now)) return reply(401);
        if (!credential.test(id)) return reply(404);
        const row = await deps.store.find(id);
        if (!row || row.expiresAt <= ctx.now || row.approvedAt !== null || row.deniedAt !== null
          || row.lockedAt !== null || row.consumedAt !== null) return reply(404);
        return reply(200, { label: row.label, initiatorIp: row.initiatorIp, initiatorCountry: row.initiatorCountry,
          createdAt: row.createdAt, expiresAt: row.expiresAt, sessionLifetimeSeconds: ctx.lifetimes.cliSessionLifetimeSeconds });
      } catch { return reply(503); }
    },
    async decision(request: Request, id: string): Promise<Response> {
      const ctx = cliLoginContext(deps, request, 'POST', `/v1/console/cli-logins/${id}/decision`);
      if (ctx instanceof Response) return ctx;
      if (!checkConsoleMutation(request, ctx.config.consoleOrigin)) return reply(403);
      try {
        const session = await readConsoleSession(request, deps.humans, ctx.now);
        if (!session) return reply(401);
        const body = await json(request);
        if (!body || !(body['decision'] === 'deny' && members(body, ['decision'])
          || body['decision'] === 'approve' && members(body, ['decision', 'confirmationCode'])
            && typeof body['confirmationCode'] === 'string' && body['confirmationCode'].length <= 64)) return reply(400);
        if (!credential.test(id)) return reply(404);
        const row = await deps.store.find(id);
        if (!row || row.expiresAt <= ctx.now || row.lockedAt !== null || row.consumedAt !== null) return reply(404);
        if (row.approvedAt !== null || row.deniedAt !== null) return reply(409);
        if (body['decision'] === 'deny') {
          return await deps.store.deny(id, ctx.now) ? reply(200, { status: 'denied' }) : reply(409);
        }
        const hash = await confirmationHash(id, body['confirmationCode'] as string);
        if (hash !== row.confirmationHash) {
          return await deps.store.wrongCode(id, hash, ctx.now) ? reply(422) : reply(409);
        }
        if (await deps.store.approve(id, hash, session.humanId, session.id, ctx.now)) return reply(200, { status: 'approved' });
        const current = await deps.store.find(id);
        if (current && (current.approvedAt !== null || current.deniedAt !== null)) return reply(409);
        if (!current || current.lockedAt !== null || current.expiresAt <= ctx.now) return reply(404);
        return reply(403);
      } catch { return reply(503); }
    },
  };
}
