import type { AuthenticatedSubject } from '../domain/authenticated-subject.js';
import type { Condition, Permission } from '../domain/delegation-assertion.js';
import type { Application } from '../domain/delegation-candidate.js';
import { canonicalJson, exactKeys, isObject } from '../domain/request-content.js';
import type { AssertionIssuer, Issuance } from '../store/assertion-issuance.js';
import { readHypervCandidate } from './console-hyperv-guard.js';
import { problem } from './problem.js';

export interface AssertionApplicationDependencies {
  /** Without one nothing is accepted. */
  readonly issuer: Pick<AssertionIssuer, 'issue'> | undefined;
  /** The furthest ahead, in seconds, that an application may set its deadline. A Human's
   * choice, so there is no default and nothing is accepted without it. */
  readonly maxAcceptanceSeconds: number | undefined;
  /** Trusted time in Unix seconds. */
  readonly now: () => number;
}

const MAX_BODY_BYTES = 65536;
/** The CLI reads at most 64 KiB of a response, and an assertion has up to 8192 characters. */
const MAX_REQUESTS = 7;
/** What an applicant chooses in one assertion, in UTF-8. Keeps the signed form within those
 * 8192 characters, so that no application is recorded that could never be signed. */
const MAX_ENTRY_BYTES = 1536;

// NUL is refused as in MVP requests, because these are also stored as plain text columns.
const text = (v: unknown, max: number): v is string =>
  typeof v === 'string' && v.length > 0 && v.length <= max && v.isWellFormed() && !v.includes('\0');
const isPermission = (v: unknown): v is Permission & Record<string, unknown> => isObject(v)
  && exactKeys(v, ['rprv', 'resource', 'operation']) && Object.values(v).every(part => text(part, MAX_ENTRY_BYTES));
const isCondition = (v: unknown): v is Condition & Record<string, unknown> => isObject(v)
  && exactKeys(v, ['type', 'value']) && text(v.type, MAX_ENTRY_BYTES) && typeof v.value === 'string' && v.value.isWellFormed();
const isEntry = (v: unknown): v is Application['requests'][number] & Record<string, unknown> => isObject(v)
  && exactKeys(v, ['permission', 'conditions']) && isPermission(v.permission)
  && Array.isArray(v.conditions) && v.conditions.every(isCondition);

/** Identifiers are opaque: neither normalized nor interpreted. Who applies is not among the
 * members, so a body that names anyone is refused. Nothing over a limit is shortened. */
function parse(v: unknown, latest: number): { readonly submitted: Omit<Application, 'applicant'>; readonly intent: string | null } | null {
  if (!isObject(v) || !exactKeys(v, ['applicationId', 'audience', 'expiresAt', 'requests', 'intent'])) return null;
  const { applicationId: id, audience, expiresAt, requests, intent } = v;
  if (!text(id, 256) || !text(audience, MAX_ENTRY_BYTES) || (intent !== null && !text(intent, 2000))
    || typeof expiresAt !== 'number' || !Number.isSafeInteger(expiresAt) || expiresAt > latest
    || !Array.isArray(requests) || requests.length === 0 || requests.length > MAX_REQUESTS || !requests.every(isEntry)
    || new Set(requests.map(({ permission }) => canonicalJson(permission))).size !== requests.length
    || requests.some(entry => new TextEncoder().encode(canonicalJson({ audience, ...entry })).length > MAX_ENTRY_BYTES)) return null;
  return { submitted: { id, audience, expiresAt, requests }, intent };
}

const statuses = { issued: 200, pending: 202, rejected: 403, refused: 403, ended: 403, conflict: 409 } as const;

/** Members are chosen here one by one. Assertions keep the order applied for; the issuer
 * returns all of them or none. */
function outcome(result: Issuance) {
  if (result.status === 'pending') return { status: result.status, id: result.id };
  return result.status === 'issued' ? { status: result.status, assertions: result.delegations.map(d => d.assertion) } : { status: result.status };
}

/** Receives an application and returns what came of it. Sending the same application again,
 * authenticated anew, is also the only way to ask for a lost response.
 * The Broker authenticates the caller before passing the application to this handler. */
export function createAssertionApplicationHandlers({ issuer, maxAcceptanceSeconds: max, now }: AssertionApplicationDependencies) {
  return {
    /** `applicant` must come from authenticating this very request, by a signature that covers
     * its body, such as `cliSubject(caller)`. 503 may hide an outcome that was recorded. */
    async submit(request: Request, applicant: AuthenticatedSubject): Promise<Response> {
      if (!issuer || max === undefined || !Number.isSafeInteger(max) || max <= 0) return problem(503);
      try {
        const time = now();
        if (!Number.isSafeInteger(time) || time < 0) return problem(503);
        const parsed = parse(await readHypervCandidate(request, MAX_BODY_BYTES), Math.min(time + max, applicant.binding.validUntil));
        if (!parsed) return problem(400);
        const body = outcome(await issuer.issue({ ...parsed.submitted, applicant }, parsed.intent));
        return Response.json(body, { status: statuses[body.status], headers: { 'Cache-Control': 'no-store' } });
      } catch { return problem(503); }
    },
  };
}
