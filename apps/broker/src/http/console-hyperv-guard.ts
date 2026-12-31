import { validConsoleLoginConfig, type ConsoleLoginConfig } from '../config/oidc.js';
import { AuthorityStore } from '../store/authority.js';
import type { StoreDatabase } from '../store/index.js';
import { ConsoleLoginStore } from '../store/login.js';
import { checkConsoleMutation, readConsoleSession } from './console-guard.js';
import { problem } from './problem.js';

export interface ConsoleHypervDependencies {
  database: StoreDatabase;
  config?: ConsoleLoginConfig;
  now(): number;
}
export function hypervReply(response: Response): Response {
  response.headers.set('Cache-Control', 'no-store');
  response.headers.set('Referrer-Policy', 'no-referrer');
  return response;
}
/** Cookie authentication only, with the same owner and mutation boundary for both registration kinds. */
export function createConsoleHypervContext(deps: ConsoleHypervDependencies) {
  const sessions = new ConsoleLoginStore(deps.database);
  return async (request: Request, method: string) => {
    if (request.method !== method) return problem(405);
    if (!validConsoleLoginConfig(deps.config)) return problem(503);
    const now = deps.now();
    if (!Number.isSafeInteger(now) || now < 0) return problem(503);
    if (new URL(request.url).search) return problem(400);
    if (method === 'POST' ? !checkConsoleMutation(request, deps.config.consoleOrigin)
      : new URL(request.url).origin !== deps.config.consoleOrigin) return problem(403);
    const session = await readConsoleSession(request, sessions, now);
    if (!session) return problem(401);
    if (!await new AuthorityStore(deps.database).isSoleHuman(session.humanId)) return problem(403);
    return { now, session, origin: deps.config.consoleOrigin, config: deps.config };
  };
}
/** Limit both declared length and transferred bytes before decoding or parsing. */
export async function readHypervCandidate(request: Request, maximum = 10240): Promise<unknown> {
  const length = request.headers.get('Content-Length');
  if (length !== null && (!/^\d+$/.test(length) || Number(length) > maximum)) return undefined;
  const reader = request.body?.getReader();
  if (!reader) return undefined;
  try {
    const bytes = new Uint8Array(maximum);
    let size = 0;
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (size + value.length > maximum) { void reader.cancel().catch(() => {}); return undefined; }
      bytes.set(value, size); size += value.length;
    }
    return JSON.parse(new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes.subarray(0, size)));
  } catch { return undefined; }
  finally { reader.releaseLock(); }
}
