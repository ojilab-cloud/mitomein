import { generateKeyPairSync } from 'node:crypto';
import { inspect } from 'node:util';
import { describe, expect, it, vi } from 'vitest';
import { githubAppJwt, importGithubAppKey } from '../src/github/app-auth.js';
import { githubAppConfig } from '../src/config/github.js';
import { createInstallationToken, ProviderToken, revokeInstallationToken } from '../src/github/installation-token.js';
import { prepareInstallationTokenRequest, verifyInstallationTokenScope as verifyScope } from '../src/github/scope.js';
import { fakeGithub } from './support/fake-github.js';

const verifyInstallationTokenScope = (grant: Parameters<typeof verifyScope>[0], response: Parameters<typeof verifyScope>[1]) =>
  verifyScope(grant, response, { organizationId: 29 });
const now = 1_800_000_000;
const scope = { status: 'verified', value: { installationId: 17, organizationId: 29, repositoryIds: [31, 37], permissions: { metadata: 'read', contents: 'read' } } } as const;
const prepared = prepareInstallationTokenRequest(scope);
if (prepared.status !== 'prepared') throw new Error('Invalid test scope');
const request = prepared.request;
const fake = fakeGithub(request, now, 'synthetic-client', scope.value.organizationId);
const deps = { fetch: fake.fetch, jwt: async () => githubAppJwt(await importGithubAppKey(fake.pem), 'synthetic-client', now), now: () => now };
const secret = fake.token;
function redacted(value: unknown) {
  for (const output of [JSON.stringify(value), String(value), inspect(value, { showHidden: true, depth: null })]) {
    expect(output).not.toContain(secret);
  }
}
const transport = (response: () => Response | Promise<Response>) => vi.fn<typeof fetch>(async () => response());

describe('offline GitHub App client', () => {
  it('signs RS256 JWTs and sends exactly the prepared request to fixed issuance and revocation endpoints', async () => {
    const key = await importGithubAppKey(fake.pem);
    expect(key.privateKey.extractable).toBe(false);
    expect(key.privateKey.usages).toEqual(['sign']);
    const result = await createInstallationToken(request, deps);
    expect(result.status).toBe('issued');
    redacted(result);
    if (result.status !== 'issued') throw new Error('Expected issuance');
    expect(result.token.reveal()).toBe(secret);
    expect(result.expiresAt).toBe(now + 3600);
    expect(verifyInstallationTokenScope(scope, result.response)).toEqual({ status: 'matched' });
    expect(await revokeInstallationToken(result.token, deps)).toBe('confirmed');
    expect(fake.calls).toEqual([
      { url: 'https://api.github.com/app/installations/17/access_tokens', method: 'POST' },
      { url: 'https://api.github.com/installation/token', method: 'DELETE' },
    ]);
  });

  it('rejects PKCS#1, weak RSA, corrupt keys, and empty configuration without exposing input', async () => {
    const weak = generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey;
    const strong = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    for (const pem of ['', secret, `-----BEGIN PRIVATE KEY-----\n${secret}\n-----END PRIVATE KEY-----`,
      strong.export({ type: 'pkcs1', format: 'pem' }).toString(), weak.export({ type: 'pkcs8', format: 'pem' }).toString()]) {
      try { await importGithubAppKey(pem); throw new Error('Expected rejection'); }
      catch (error) { expect(String(error)).toBe('Error: Invalid GitHub App private key'); redacted(error); }
      expect(await githubAppConfig({ clientId: 'client', privateKeyPem: pem })).toBeUndefined();
    }
    for (const clientId of [undefined, '', '   ', 42]) expect(await githubAppConfig({ clientId, privateKeyPem: fake.pem })).toBeUndefined();
    expect(await githubAppConfig({ clientId: 'client' })).toBeUndefined();
    expect((await githubAppConfig({ clientId: 'client', privateKeyPem: fake.pem }))?.clientId).toBe('client');
  });

  it('keeps GitHub App JWT signing restricted to RS256 after shared JWS adds ML-DSA-65', async () => {
    const pair = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
    await expect(githubAppJwt({ alg: 'ML-DSA-65', kid: 'da', privateKey: pair.privateKey }, 'client', now))
      .rejects.toThrow('Invalid GitHub App authentication configuration');
  });

  it('rejects invalid JWT inputs and sanitizes signing errors', async () => {
    const key = await importGithubAppKey(fake.pem);
    for (const time of [NaN, Infinity, 59, 1.5, Number.MAX_SAFE_INTEGER]) {
      await expect(githubAppJwt(key, 'client', time)).rejects.toThrow('Invalid GitHub App authentication configuration');
    }
    await expect(githubAppJwt(key, ' ', now)).rejects.toThrow('Invalid GitHub App authentication configuration');
    const verifyOnly = await crypto.subtle.generateKey({ name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' }, false, ['sign', 'verify']);
    await expect(githubAppJwt({ ...key, privateKey: verifyOnly.publicKey }, 'client', now)).rejects.toThrow('GitHub App signing failed');
  });

  it.each([400, 401, 403, 404, 422, 429])('classifies issuance %s as failed without returning provider text', async status => {
    const fetch = transport(() => new Response(secret, { status }));
    const result = await createInstallationToken(request, { ...deps, fetch });
    expect(result.status).toBe('failed'); redacted(result); expect(fetch).toHaveBeenCalledTimes(1);
  });

  it.each([200, 201, 202])('treats corrupt or incomplete successful issuance %s as unknown', async status => {
    for (const body of [secret, '{}', JSON.stringify({ token: secret }), JSON.stringify({ token: secret, expires_at: 'not-a-date' }),
      JSON.stringify({ token: secret, expires_at: '2027-02-30T00:00:00Z' }), JSON.stringify({ token: '', expires_at: '2027-01-01T00:00:00Z' })]) {
      const result = await createInstallationToken(request, { ...deps, fetch: transport(() => new Response(body, { status })) });
      expect(result.status).toBe('unknown'); redacted(result);
    }
  });

  it.each([301, 302, 303, 307, 308, 500, 502, 503])('does not follow issuance redirects or retry unknown status %s', async status => {
    const fetch = transport(() => new Response(secret, { status, headers: { Location: 'https://attacker.invalid/steal' } }));
    const result = await createInstallationToken(request, { ...deps, fetch });
    expect(result.status).toBe('unknown'); redacted(result);
    expect(fetch).toHaveBeenCalledTimes(1);
    expect(fetch.mock.calls[0]![0]).toBe('https://api.github.com/app/installations/17/access_tokens');
    expect(fetch.mock.calls[0]![1]?.redirect).toBe('manual');
  });

  it('contains network and signing exceptions, and does not call fetch on signing failure', async () => {
    const fetch = transport(() => { throw new Error(secret); });
    const result = await createInstallationToken(request, { ...deps, fetch });
    expect(result.status).toBe('unknown'); redacted(result);
    const auth = await createInstallationToken(request, { ...deps, fetch, jwt: async () => { throw new Error(secret); } });
    expect(auth.status).toBe('failed'); redacted(auth); expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('deadlines cover both an uncooperative fetch and response body', async () => {
    for (const fetch of [transport(() => new Promise<Response>(() => {})),
      transport(() => new Response(new ReadableStream({ start() {} }), { status: 201 }))]) {
      const result = await createInstallationToken(request, { ...deps, fetch, timeoutMs: 5 });
      expect(result.status).toBe('unknown'); redacted(result);
      expect(fetch.mock.calls[0]![1]?.signal?.aborted).toBe(true);
      expect(fetch).toHaveBeenCalledTimes(1);
    }
  });

  it('does not preserve arbitrary provider data, even inside scope fields', async () => {
    for (const extra of [ { unexpected: secret }, { permissions: { [secret]: 'read' } },
      { repositories: [{ id: secret }] }, { repository_selection: secret }, { permissions: { contents: secret } },
      { permissions: { contents: 'read', metadata: 'write' } },
      { permissions: { contents: 'read', metadata: 'read', checks: 'read' } },
      { repositories: [{ id: 31, nested: secret }, { id: 37 }] }]) {
      const result = await createInstallationToken(request, { ...deps, fetch: transport(() => Response.json({
        token: secret, expires_at: '2027-01-01T00:00:00Z', repository_selection: 'selected',
        repositories: [{ id: 31 }, { id: 37 }], permissions: scope.value.permissions, ...extra,
      }, { status: 201 })) });
      expect(result.status).toBe('issued'); redacted(result);
      if (result.status === 'issued' && ('permissions' in extra || 'repository_selection' in extra || extra.repositories?.[0]?.id === secret)) {
        expect(verifyInstallationTokenScope(scope, result.response).status).toBe('rejected');
      }
    }
  });

  it('sanitizes explicit read-only permissions and preserves exact comparison for added rights', async () => {
    for (const name of ['metadata', 'checks', 'statuses']) {
      for (const level of ['read', 'write']) {
        const permissions = { ...scope.value.permissions, [name]: level };
        const result = await createInstallationToken(request, { ...deps, fetch: transport(() => Response.json({
          token: secret, expires_at: '2027-01-01T00:00:00Z', repository_selection: 'selected',
          repositories: [{ id: 31, owner: { id: 29 } }, { id: 37, owner: { id: 29 } }], permissions,
        }, { status: 201 })) });
        expect(result.status).toBe('issued'); redacted(result);
        if (result.status !== 'issued') throw new Error('Expected issuance');
        expect(result.response.status).toBe(level === 'read' ? 'verified' : 'unavailable');
        const expected = { ...scope, value: { ...scope.value, permissions: { ...scope.value.permissions, [name]: 'read' as const } } };
        expect(verifyInstallationTokenScope(expected, result.response).status).toBe(level === 'read' ? 'matched' : 'rejected');
        expect(verifyInstallationTokenScope(scope, result.response).status)
          .toBe(name === 'metadata' && level === 'read' ? 'matched' : 'rejected');
      }
    }
  });

  it.each([[204, 'confirmed'], [200, 'unknown'], [401, 'failed'], [404, 'failed'], [429, 'failed'],
    [500, 'unknown'], [503, 'unknown'], [301, 'unknown'], [302, 'unknown'], [307, 'unknown'], [308, 'unknown']] as const)(
    'classifies revocation %s as %s without redirects or retry', async (status, expected) => {
      const fetch = transport(() => new Response(status === 204 ? null : secret, { status, headers: { Location: 'https://attacker.invalid/' } }));
      expect(await revokeInstallationToken(new ProviderToken(secret), { fetch })).toBe(expected);
      expect(fetch).toHaveBeenCalledTimes(1);
      expect(fetch.mock.calls[0]![0]).toBe('https://api.github.com/installation/token');
      expect(fetch.mock.calls[0]![1]?.redirect).toBe('manual');
    });

  it('contains revocation exceptions and timeouts without echoing credentials', async () => {
    const token = new ProviderToken(secret); redacted(token);
    expect(await revokeInstallationToken(token, { fetch: transport(() => { throw new Error(secret); }) })).toBe('unknown');
    const fetch = transport(() => new Promise<Response>(() => {}));
    expect(await revokeInstallationToken(token, { fetch, timeoutMs: 5 })).toBe('unknown');
    expect(fetch.mock.calls[0]![1]?.signal?.aborted).toBe(true);
  });

  it('rejects invalid installation IDs without interpolating untrusted paths', async () => {
    const fetch = transport(() => { throw new Error('Must not call'); });
    for (const installationId of [0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
      expect((await createInstallationToken({ ...request, installationId }, { ...deps, fetch })).status).toBe('failed');
    }
    expect(fetch).not.toHaveBeenCalled();
  });
});
