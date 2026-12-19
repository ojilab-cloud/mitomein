import { describe, expect, it } from 'vitest';
import { normalizeProblem } from '../src/http/problem.js';

describe('Public problem normalization', () => {
  it.each(['request', 'verification-signature', 'verification-iss-google-bare', 'verification-hd-missing'])(
    'retains the fixed %s diagnostic without retaining internal error fields', async stage => {
      const response = normalizeProblem(Response.json({ title: 'private exception', detail: 'private token',
        code: 'private code', identity: 'private subject' }, { status: 401,
        headers: { 'Content-Type': 'application/problem+json', 'X-Mitomein-Login-Stage': stage } }));
      expect(await response.json()).toEqual({ status: 401, title: 'Unauthorized', code: stage });
    });

  it.each(['private-token-value', 'request private-token-value', 'REQUEST', ''])('rejects an unrecognized diagnostic %j', async stage => {
    const response = normalizeProblem(Response.json({ code: 'request', detail: 'private token' }, {
      status: 401, headers: { 'Content-Type': 'application/problem+json', 'X-Mitomein-Login-Stage': stage },
    }));
    expect(await response.json()).toEqual({ status: 401, title: 'Unauthorized' });
  });

  it('does not infer a diagnostic from an internal body or add one to service failures', async () => {
    for (const [status, headers] of [[401, {}], [503, { 'X-Mitomein-Login-Stage': 'session' }]] as const) {
      const response = normalizeProblem(Response.json({ code: 'request', detail: 'private token' }, {
        status, headers: { 'Content-Type': 'application/problem+json', ...headers },
      }));
      expect(await response.json()).toEqual({ status, title: status === 401 ? 'Unauthorized' : 'Service Unavailable' });
    }
  });
});
