import { describe, expect, it } from 'vitest';
import { normalizeProblem } from '../src/http/problem.js';

describe('Public problem normalization', () => {
  it.each([
    [401, 'Unauthorized'], [503, 'Service Unavailable'],
  ] as const)('returns only the public problem fields for %s', async (status, title) => {
    const response = normalizeProblem(Response.json({ title: 'private exception', detail: 'private token',
      code: 'verification-hd-missing', identity: 'private subject' }, { status,
      headers: { 'Content-Type': 'application/problem+json; charset=utf-8',
        'Set-Cookie': 'binding=; Max-Age=0', 'Referrer-Policy': 'no-referrer' } }));
    expect(await response.json()).toEqual({ status, title });
    expect(response.headers.has('X-Mitomein-Login-Stage')).toBe(false);
    expect(response.headers.get('Content-Type')).toBe('application/problem+json');
    expect(response.headers.get('Cache-Control')).toBe('no-store');
    expect(response.headers.get('Set-Cookie')).toBe('binding=; Max-Age=0');
    expect(response.headers.get('Referrer-Policy')).toBe('no-referrer');
  });

  it('leaves non-problem responses untouched', async () => {
    const original = new Response('<h1>未登録</h1>', { status: 403,
      headers: { 'Content-Type': 'text/html; charset=utf-8' } });
    expect(normalizeProblem(original)).toBe(original);
    expect(await original.text()).toBe('<h1>未登録</h1>');
  });
});
