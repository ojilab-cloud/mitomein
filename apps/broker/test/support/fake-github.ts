import { generateKeyPairSync, verify } from 'node:crypto';
import { expect } from 'vitest';
import type { InstallationTokenRequest } from '../../src/github/scope.js';

/** Generated synthetic keys only. No provider SDK or network fallback. */
export function fakeGithub(request: InstallationTokenRequest, clock: number | (() => number), clientId: string, organizationId = 2) {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  const calls: { url: string; method: string | undefined }[] = [];
  const token = 'synthetic-installation-token-do-not-log';
  const fetch: typeof globalThis.fetch = async (input, init) => {
    const now = typeof clock === 'function' ? clock() : clock;
    const url = String(input);
    calls.push({ url, method: init?.method });
    expect(init?.redirect).toBe('manual');
    const headers = new Headers(init?.headers);
    expect(headers.get('Accept')).toBe('application/vnd.github+json');
    expect(headers.get('X-GitHub-Api-Version')).toBe('2022-11-28');
    expect(headers.get('User-Agent')).toBe('mitomein-broker');
    if (init?.method === 'DELETE') {
      expect(url).toBe('https://api.github.com/installation/token');
      expect(headers.get('Authorization')).toBe(`Bearer ${token}`);
      return new Response(null, { status: 204 });
    }
    expect(init?.method).toBe('POST');
    expect(url).toBe(`https://api.github.com/app/installations/${request.installationId}/access_tokens`);
    expect(JSON.parse(String(init?.body))).toEqual(request.body);
    const jwt = headers.get('Authorization')!.replace(/^Bearer /, '');
    const [header, payload, signature] = jwt.split('.');
    expect(verify('RSA-SHA256', Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature!, 'base64url'))).toBe(true);
    expect(JSON.parse(Buffer.from(header!, 'base64url').toString())).toEqual({ alg: 'RS256', kid: 'github-app', typ: 'JWT' });
    expect(JSON.parse(Buffer.from(payload!, 'base64url').toString())).toEqual({ iss: clientId, iat: now - 60, exp: now + 540 });
    return Response.json({ token, expires_at: new Date((now + 3600) * 1000).toISOString().replace('.000Z', 'Z'),
      repository_selection: 'selected', repositories: request.body.repository_ids.map(id => ({ id, name: `repo-${id}`, owner: { id: organizationId } })), permissions: request.body.permissions,
      ignored_secret: token,
    }, { status: 201 });
  };
  return { pem, fetch, calls, token };
}
