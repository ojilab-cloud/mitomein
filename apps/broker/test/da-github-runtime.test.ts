import { readFile } from 'node:fs/promises';
import { Response as MiniflareResponse } from 'miniflare';
import { expect, it } from 'vitest';
import { jwkThumbprint } from '@mitomein/jwk-thumbprint';
import { daExchangeProofBytes } from '../src/domain/da-exchange.js';
import type { DaIssuanceResult } from '../src/domain/da-issuance.js';
import { fakeGithub } from './support/fake-github.js';
import { githubOwnerResponse } from './support/github-owner.js';
import { startWorkerd } from './support/workerd.js';
import { applyD1Migrations } from './support/migrations.js';

const verified = <T>(value: T) => ({ status: 'verified' as const, value });
const scope = { installationId: 17, organizationId: 29, repositoryIds: [31],
  permissions: { metadata: 'read' as const, contents: 'read' as const } };
const now = 1_800_000_000;
const permissions = ['metadata', 'contents'].map(name => ({ resource: 'github:repository:31', operation: `github:${name}:read` }));
const context = { request: 'github-read', delegator: { kind: 'human' as const, id: 'human' },
  delegatee: 'w1', recipient: 'w1', useMode: 'direct' as const };

it('connects GitHub resolution and exact effective rights to DA/D1; withdrawal and unshortenable IATs never amplify authority', async () => {
  for (const kind of ['policy', 'approval'] as const) {
    const fake = fakeGithub({ installationId: 17, body: { repository_ids: [31], permissions: scope.permissions } }, now, 'synthetic-client', 29);
    let userTokenAttempts = 0;
    let probeAttempts = 0;
    let transferred = false;
    const runtime = await startWorkerd(new URL('./support/da-d1/github-worker.ts', import.meta.url), {
      env: { DB: { type: 'd1', id: `github-da-${kind}` } }, outboundService: { type: 'fetcher', async handler(request) {
        if (new URL(request.url).origin !== 'https://api.github.com') throw new Error('External access forbidden');
        const body = request.method === 'POST' ? await request.text() : null;
        const init = { method: request.method, headers: Object.fromEntries(request.headers), body, redirect: 'manual' as const };
        const path = new URL(request.url).pathname;
        if (path === '/app/installations/17' && request.method === 'GET') return MiniflareResponse.json({ id: 17,
          account: { id: 29, type: 'Organization' }, suspended_at: null, permissions: { metadata: 'read', contents: 'write', members: 'read' } });
        let repositoryIds = [31];
        if (body !== null) {
          const tokenRequest = JSON.parse(body) as { permissions: { members?: string }; repository_ids: number[] };
          if (tokenRequest.permissions.members !== 'read') { userTokenAttempts++; throw new Error('User token issuance forbidden'); }
          probeAttempts++;
          repositoryIds = tokenRequest.repository_ids;
        }
        const response = githubOwnerResponse(request.url, init, { installationId: 17, organizationId: transferred ? 30 : 29,
          repositoryIds, userId: 7 });
        if (!response) throw new Error('Unexpected synthetic GitHub request');
        return new MiniflareResponse(response.status === 204 ? null : await response.text(), {
          status: response.status, headers: Object.fromEntries(response.headers),
        });
      } },
    });
    try {
      const db = await runtime.getD1Database('DB');
      await applyD1Migrations(db);
      await db.exec(await readFile(new URL('./support/da-d1/schema.sql', import.meta.url), 'utf8'));
      await db.exec(await readFile(new URL('./support/da-d1/exchange-schema.sql', import.meta.url), 'utf8'));
      await db.prepare("INSERT INTO humans VALUES ('human', 'issuer', 'subject')").run();
      await db.prepare(`INSERT INTO github_accounts (human_id, expected_github_user_id, linked_github_user_id, linked_login, linked_at)
        VALUES ('human', 7, 7, 'old-user', 1)`).run();
      await db.prepare(`INSERT INTO github_installation_bindings (id, installation_id, organization_id, bound_by, authority_reference, bound_at)
        VALUES ('binding', 17, 29, 'human', 'confirmed-fixture', 1)`).run();
      const post = async <T = unknown>(path: string, input: object = {}): Promise<T> => {
        const response = await runtime.dispatchFetch(`https://local.invalid${path}`, { method: 'POST', redirect: 'manual',
          body: JSON.stringify({ pem: fake.pem, scope, now, ...input }) });
        expect(response.status).toBe(200);
        return response.json() as Promise<T>;
      };
      const presenter = await crypto.subtle.generateKey('ML-DSA-65', false, ['sign', 'verify']) as CryptoKeyPair;
      const presenterJwk = await crypto.subtle.exportKey('jwk', presenter.publicKey);
      const presenterKeyRef = await jwkThumbprint(presenterJwk as Record<string, unknown>);
      const issue = { context, permissions, parentId: null, approvalId: kind === 'approval' ? 'approval' : null, ttl: 600, redelegates: false };
      const checks = { authentication: verified({ context, actor: 'w1', sessionId: 'test-session', sessionUntil: now + 3600 }),
        presenter: verified({ context, presenterKeyRef, sessionUntil: now + 3600 }),
        verifier: verified({ context, permissions, audience: 'github-test-verifier' }) };
      await post('/initialize', { config: { human: 'human', now, maxTtl: 600 }, confirmed: verified({ human: 'human',
        policies: [{ binding: context, allowsRedelegation: false, policy: { id: 'policy', delegator: 'human', permissionSetId: 'set',
          condition: { kind: 'cli' }, rule: kind === 'approval' ? 'ApprovalRequest' : 'Permit',
          permissions: permissions.map(p => ({ ...p, resource: 'github:repositories:29' })),
          validFrom: now, validUntil: now + 3600, maxGrantDuration: 600 } }],
        approvals: [{ id: 'approval', context, permissions, validFrom: now, validUntil: now + 3600, allowsRedelegation: false }],
      }) });
      const issueWith = (changes: object = {}) => post<DaIssuanceResult | { status: 'unavailable'; reason: string }>('/issue', { issue, checks, ...changes });
      const first = await issueWith();
      expect(first.status).toBe('issued');
      if (first.status !== 'issued') throw new Error('Initial delegation was rejected');
      const d = first.delegation;
      expect(d.permissions).toEqual(permissions);
      expect(d.policies.map(p => p.policyId)).toEqual(['policy']);
      expect(d.approvalId).toBe(issue.approvalId);
      const second = await issueWith();
      expect(second.status).toBe('issued');
      if (second.status !== 'issued') throw new Error('Repeated approved delegation was rejected');
      expect(second.delegation.id).not.toBe(d.id);
      expect(await issueWith({ scope: { ...scope, repositoryIds: [32] } })).toMatchObject({ status: 'rejected', reason: 'policy' });
      expect(await issueWith({ scope: { ...scope, permissions: { metadata: 'read', contents: 'write' } } }))
        .toMatchObject({ status: 'rejected', reason: 'policy' });
      for (const changed of [{ ...scope, installationId: 18 }, { ...scope, organizationId: 30 },
        { ...scope, permissions: { contents: 'read' } }]) {
        expect(await issueWith({ scope: changed })).toMatchObject({ status: 'unavailable' });
      }
      transferred = true;
      expect(await issueWith()).toMatchObject({ status: 'unavailable' });
      transferred = false;
      await post('/withdraw', { confirmation: verified({ human: 'human', reference: { kind, id: kind } }) });
      expect(await issueWith()).toMatchObject({ status: 'rejected', reason: kind });
      expect((await db.prepare('SELECT id FROM da_delegations').all()).results).toHaveLength(2);
      // Existing assertions remain valid after withdrawal, but GitHub cannot
      // force their derived credential to expire by this 600-second deadline.
      const signed = await post<string>('/sign', { id: d.id });
      const { nonce } = await post<{ nonce: string }>('/challenge');
      const request = { audience: d.audience, delegatee: 'w1', recipient: 'w1', useMode: 'direct' as const,
        permissions, expiresAt: d.expiresAt };
      const proof = await crypto.subtle.sign('ML-DSA-65', presenter.privateKey, daExchangeProofBytes(signed, nonce, request));
      const beforeExchange = probeAttempts;
      expect(await post('/exchange', { presentation: { signed, nonce, request, presenterJwk, proof: [...new Uint8Array(proof)] } }))
        .toEqual({ status: 'rejected', reason: 'unenforceable' });
      expect((await db.prepare('SELECT * FROM da_exchange_claims').all()).results).toEqual([]);
      expect(userTokenAttempts).toBe(0);
      expect(probeAttempts).toBe(beforeExchange);
    } finally { await runtime.dispose(); }
  }
}, 30_000);
