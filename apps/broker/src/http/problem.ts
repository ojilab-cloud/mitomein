import { PROBLEM_JSON_MEDIA_TYPE, type ProblemDetails } from '@mitomein/problem-details';

const titles: Record<number, string> = {
  400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
  405: 'Method Not Allowed', 409: 'Conflict', 503: 'Service Unavailable',
};

export function problem(status: number, title = titles[status] ?? 'Request Failed', headers?: HeadersInit): Response {
  const safeHeaders = new Headers(headers);
  safeHeaders.set('Content-Type', PROBLEM_JSON_MEDIA_TYPE);
  safeHeaders.set('Cache-Control', 'no-store');
  return Response.json({ status, title } satisfies ProblemDetails, { status, headers: safeHeaders });
}

// Temporary first-login diagnostics. Keep this allowlist explicit: error bodies and
// arbitrary header values must never become public problem extensions.
const loginStages = new Set([
  'request', 'state', 'response', 'discovery', 'exchange', 'keys', 'verification',
  'human-lookup', 'deadline', 'session', 'verification-context', 'verification-signature',
  'verification-iss', 'verification-iss-google-bare', 'verification-iss-google-https',
  'verification-sub', 'verification-aud', 'verification-azp', 'verification-hd-missing',
  'verification-hd-mismatch', 'verification-nonce', 'verification-time',
]);

/** Normalize internal handlers at the public boundary without exposing their error bodies. */
export function normalizeProblem(response: Response): Response {
  if (response.headers.get('Content-Type')?.split(';')[0] !== PROBLEM_JSON_MEDIA_TYPE) return response;
  const normalized = problem(response.status, undefined, response.headers);
  const stage = response.headers.get('X-Mitomein-Login-Stage');
  if (response.status !== 401 || !stage || !loginStages.has(stage)) return normalized;
  return Response.json({ status: response.status, title: titles[response.status], code: stage }, {
    status: response.status, headers: normalized.headers,
  });
}
