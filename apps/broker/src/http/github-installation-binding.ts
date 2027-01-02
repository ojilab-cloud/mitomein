import { exactKeys, isObject } from '../domain/request-content.js';
import { GitHubInstallationStore } from '../store/github-installations.js';
import type { StoreDatabase } from '../store/index.js';
import { problem } from './problem.js';
import type { VerifiedCaller } from './signature.js';

const positiveId = (v: unknown): v is number => typeof v === 'number' && Number.isSafeInteger(v) && v > 0;

/** Pin this registration, not a future binding of the same installation. This lookup supplies
 * a condition for the application, not evidence of current GitHub authority at exercise time. */
export async function installationBinding(database: StoreDatabase, caller: VerifiedCaller, request: Request): Promise<Response> {
  let body: unknown;
  try { body = await request.json(); } catch { return problem(400); }
  if (!isObject(body) || !exactKeys(body, ['installationId', 'organizationId'])
    || !positiveId(body.installationId) || !positiveId(body.organizationId)) return problem(400);
  const binding = await new GitHubInstallationStore(database).findBinding(body.installationId, body.organizationId);
  if (!binding || binding.boundBy !== caller.humanId) return problem(404);
  return Response.json({ bindingId: binding.id }, { headers: { 'Cache-Control': 'no-store' } });
}
