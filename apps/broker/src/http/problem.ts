import { PROBLEM_JSON_MEDIA_TYPE, type ProblemDetails } from '@mitomein/problem-details';

const titles: Record<number, string> = {
  400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found',
  405: 'Method Not Allowed', 409: 'Conflict', 502: 'Bad Gateway', 503: 'Service Unavailable',
};

export function problem(status: number, title = titles[status] ?? 'Request Failed', headers?: HeadersInit): Response {
  const safeHeaders = new Headers(headers);
  safeHeaders.set('Content-Type', PROBLEM_JSON_MEDIA_TYPE);
  safeHeaders.set('Cache-Control', 'no-store');
  return Response.json({ status, title } satisfies ProblemDetails, { status, headers: safeHeaders });
}

/** Normalize internal handlers at the public boundary without exposing their error bodies. */
export function normalizeProblem(response: Response): Response {
  return response.headers.get('Content-Type')?.split(';')[0] === PROBLEM_JSON_MEDIA_TYPE
    ? problem(response.status, undefined, response.headers) : response;
}
